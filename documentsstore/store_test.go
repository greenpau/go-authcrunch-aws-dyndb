package documentsstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

// documentBlobFixture is a versioned immutable object fixture. A retirement
// marker takes the place of content and fences an in-flight conditional writer.
type documentBlobFixture struct {
	mu          sync.Mutex
	version     string
	objects     map[string][]byte
	fences      map[string]bool
	puts        int
	reconciles  int
	gets        int
	beforePut   func(context.Context, string) error
	afterPut    func(string) error
	afterGet    func(string)
	afterRetire func(string)
	retireError error
}

const documentBlobVersion = "fixture-version"

func newDocumentBlobFixture() *documentBlobFixture {
	return &documentBlobFixture{version: documentBlobVersion, objects: make(map[string][]byte), fences: make(map[string]bool)}
}

func (b *documentBlobFixture) put(ctx context.Context, key string, data []byte) (string, error) {
	if b.beforePut != nil {
		if err := b.beforePut(ctx, key); err != nil {
			return "", err
		}
	}
	b.mu.Lock()
	b.puts++
	if b.fences[key] || b.objects[key] != nil {
		b.mu.Unlock()
		return "", errBlobConflict
	}
	b.objects[key] = slices.Clone(data)
	b.mu.Unlock()
	if b.afterPut != nil {
		if err := b.afterPut(key); err != nil {
			return "", err
		}
	}
	return b.version, nil
}

func (b *documentBlobFixture) read(key, version string, size int, digest [32]byte) ([]byte, error) {
	data := b.objects[key]
	if data == nil {
		return nil, errBlobNotFound
	}
	if version != b.version || len(data) != size || sha256.Sum256(data) != digest {
		return nil, errBlobUnavailable
	}
	return slices.Clone(data), nil
}

func (b *documentBlobFixture) reconcile(_ context.Context, key string, size int, digest [32]byte) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reconciles++
	if _, err := b.read(key, b.version, size, digest); err != nil {
		return "", err
	}
	return b.version, nil
}

func (b *documentBlobFixture) get(_ context.Context, key, version string, size int, digest [32]byte) ([]byte, error) {
	b.mu.Lock()
	b.gets++
	data, err := b.read(key, version, size, digest)
	b.mu.Unlock()
	if err == nil && b.afterGet != nil {
		b.afterGet(key)
	}
	return data, err
}

func (b *documentBlobFixture) retire(_ context.Context, key string) error {
	b.mu.Lock()
	if b.retireError != nil {
		b.mu.Unlock()
		return b.retireError
	}
	b.fences[key] = true
	delete(b.objects, key)
	b.mu.Unlock()
	if b.afterRetire != nil {
		b.afterRetire(key)
	}
	return nil
}

func newFileStoreFixture(t *testing.T, client *dynamo.Client) (*Store, *documentBlobFixture, *atomic.Int64) {
	t.Helper()
	b := newDocumentBlobFixture()
	s := newAccountFixture(t, client, 4)
	s.blob = b
	const maxSize = 2 * maxCiphertextChunk
	s.limits.MaxFileBytes, s.limits.MaxUserBytes, s.limits.MaxTotalBytes = maxSize, 2*maxSize, 4*maxSize
	s.limits.MaxUserFiles, s.limits.MaxTotalFiles = 2, 4
	s.limits.MaxRecipients, s.limits.UploadTTLSeconds = 2, 60
	now := new(atomic.Int64)
	now.Store(1796050000)
	s.now = func() time.Time { return time.Unix(now.Load(), 0) }
	return s, b, now
}

func peerFileStore(t *testing.T, s *Store) *Store {
	t.Helper()
	m, err := openMetadata(t.Context(), s.db, s.binding, s.timeout)
	requireAccountError(t, err, nil)
	peer := &Store{metadata: m, limits: s.limits, blob: s.blob, now: s.now}
	t.Cleanup(func() { _ = peer.Close() })
	return peer
}

func fixtureManifest(key documents.Key) documents.Manifest {
	return documents.Manifest{Metadata: accountFixtureEncoding(16), Envelope: grantEnvelope(key, 1)}
}

func uploadFixtureFile(t *testing.T, s *Store, key documents.Key, data []byte) documents.File {
	t.Helper()
	ctx := t.Context()
	f, err := s.Allocate(ctx, key.UserID, int64(len(data)), 1)
	requireAccountError(t, err, nil)
	requireAccountError(t, s.PutManifest(ctx, key.UserID, f.ID, fixtureManifest(key)), nil)
	requireAccountError(t, s.PutChunk(ctx, key.UserID, f.ID, 0, data), nil)
	requireAccountError(t, s.Commit(ctx, key.UserID, f.ID), nil)
	return f
}

func TestDocumentsUploadDeleteLifecycle(t *testing.T) {
	verifyDocumentsUploadDeleteLifecycle(t, testunit.Open(t))
}

func TestDynamoLocalDocumentsUploadDeleteLifecycle(t *testing.T) {
	verifyDocumentsUploadDeleteLifecycle(t, testdynamo.Open(t))
}

func verifyDocumentsUploadDeleteLifecycle(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	store, blob, _ := newFileStoreFixture(t, client)
	alice := enrollGrantAccount(t, store, accountAlice)
	bob := enrollGrantAccount(t, store, accountBob)
	peer := peerFileStore(t, store)
	first := bytes.Repeat([]byte{0x8b}, maxCiphertextChunk)
	last := bytes.Repeat([]byte{0xd2}, 19)
	f, err := store.Allocate(ctx, accountAlice, int64(len(first)+len(last)), 2)
	requireAccountError(t, err, nil)
	if f.CreatedAt+store.limits.UploadTTLSeconds != f.ExpiresAt || f.State != "uploading" {
		t.Fatal("upload reservation lost its deadline")
	}
	if firstMax := dynamo.MaxPayloadSize; len(first) <= firstMax {
		t.Fatal("test ciphertext must exceed the DynamoDB item bound")
	}
	requireAccountError(t, store.Commit(ctx, accountAlice, f.ID), documents.ErrConflict)
	requireAccountError(t, store.PutManifest(ctx, accountAlice, f.ID, documents.Manifest{}), documents.ErrInvalid)
	requireAccountError(t, store.PutManifest(ctx, accountAlice, f.ID, fixtureManifest(bob)), documents.ErrConflict)
	manifest := fixtureManifest(alice)
	requireAccountError(t, store.PutManifest(ctx, accountAlice, f.ID, manifest), nil)
	requireAccountError(t, peer.PutManifest(ctx, accountAlice, f.ID, manifest), nil)
	changed := manifest
	changed.Envelope = grantEnvelope(alice, 2)
	requireAccountError(t, store.PutManifest(ctx, accountAlice, f.ID, changed), documents.ErrConflict)
	requireAccountError(t, store.PutChunk(ctx, accountAlice, f.ID, -1, first), documents.ErrInvalid)
	requireAccountError(t, store.PutChunk(ctx, accountAlice, f.ID, 0, last), documents.ErrInvalid)
	requireAccountError(t, store.PutChunk(ctx, accountBob, f.ID, 0, first), documents.ErrNotFound)
	requireAccountError(t, store.PutChunk(ctx, accountAlice, f.ID, 1, last), nil)
	requireAccountError(t, store.Commit(ctx, accountAlice, f.ID), documents.ErrConflict)
	_, err = store.GetChunk(ctx, accountAlice, f.ID, 1)
	requireAccountError(t, err, documents.ErrNotFound)

	requireAccountError(t, peer.PutChunk(ctx, accountAlice, f.ID, 0, first), nil)
	requireAccountError(t, store.PutChunk(ctx, accountAlice, f.ID, 0, first), nil)
	requireAccountError(t, peer.Commit(ctx, accountAlice, f.ID), nil)
	requireAccountError(t, store.Commit(ctx, accountAlice, f.ID), nil)
	requireAccountError(t, store.PutManifest(ctx, accountAlice, f.ID, manifest), nil)
	requireAccountError(t, store.PutChunk(ctx, accountAlice, f.ID, 1, last), nil)
	if blob.puts != 2 {
		t.Fatal("an identical retry wrote another ciphertext object")
	}
	first[0] ^= 1
	requireAccountError(t, store.PutChunk(ctx, accountAlice, f.ID, 0, first), documents.ErrConflict)
	first[0] ^= 1
	fetched, err := peer.GetFile(ctx, accountAlice, f.ID)
	requireAccountError(t, err, nil)
	if fetched.State != "ready" || fetched.ExpiresAt != 0 || fetched.Size != f.Size {
		t.Fatal("ready file retained a pending expiry or lost its reservation")
	}
	_, err = store.db.Get(ctx, expiryKey(f.ID, f.ExpiresAt), new(expiryRecord))
	requireAccountError(t, err, dynamo.ErrNotFound)
	_, err = store.GetChunk(ctx, accountAlice, f.ID, -1)
	requireAccountError(t, err, documents.ErrInvalid)
	_, err = store.GetChunk(ctx, accountAlice, f.ID, 2)
	requireAccountError(t, err, documents.ErrNotFound)
	_, err = store.GetChunk(ctx, accountBob, f.ID, 0)
	requireAccountError(t, err, documents.ErrNotFound)
	if blob.gets != 0 {
		t.Fatal("an inaccessible or pending chunk reached the blob backend")
	}
	requireAccountError(t, store.Share(ctx, accountAlice, f.ID, accountBob, grantEnvelope(bob, 3)), nil)
	for i, want := range [][]byte{first, last} {
		got, err := peer.GetChunk(ctx, accountBob, f.ID, i)
		requireAccountError(t, err, nil)
		if !bytes.Equal(got, want) {
			t.Fatal("stored ciphertext failed round trip", i)
		}
		got[0] ^= 1
	}

	requireAccountError(t, peer.Delete(ctx, accountBob, f.ID), documents.ErrNotFound)
	requireAccountError(t, peer.Delete(ctx, accountAlice, f.ID), nil)
	requireAccountError(t, store.Delete(ctx, accountAlice, f.ID), documents.ErrNotFound)
	if data, err := store.GetChunk(ctx, accountBob, f.ID, 0); data != nil || !errors.Is(err, documents.ErrNotFound) {
		t.Fatal("logical deletion permitted blob disclosure", err)
	}
	wantUsage := usage{}
	control, _, err := store.control(ctx)
	requireAccountError(t, err, nil)
	if control.Usage != wantUsage || len(blob.objects) != 2 {
		t.Fatal("logical deletion and quota release depended on blob cleanup")
	}
	blob.retireError = errBlobUnavailable
	requireAccountError(t, store.Sweep(ctx, 1), errUnavailable)
	_, err = store.db.Get(ctx, retiredFileKey(f.ID), new(cleanupRecord))
	requireAccountError(t, err, nil)
	blob.retireError = nil
	requireAccountError(t, peer.Sweep(ctx, 1), nil)
	if len(blob.objects) != 1 {
		t.Fatal("one sweep step did not retire exactly one object")
	}
	requireAccountError(t, store.Sweep(ctx, 16), nil)
	requireAccountError(t, peer.Sweep(ctx, 16), nil)
	if len(blob.objects) != 0 || len(blob.fences) != 2 {
		t.Fatal("cleanup did not remove and fence the remaining objects")
	}
	_, _, err = store.readFile(ctx, f.ID)
	requireAccountError(t, err, documents.ErrNotFound)
	b, _, err := store.account(ctx, accountBob)
	requireAccountError(t, err, nil)
	for _, key := range []dynamo.Key{grantKey(f.ID, accountBob), visibleKey(accountBob, b.Epoch, f.ID), chunkKey(f.ID, 1), retiredFileKey(f.ID)} {
		_, err := store.db.Get(ctx, key, new(json.RawMessage))
		requireAccountError(t, err, dynamo.ErrNotFound)
	}
}

func TestDocumentsDownloadRechecksConcurrentRevocation(t *testing.T) {
	verifyDocumentsDownloadRechecksConcurrentRevocation(t, testunit.Open(t))
}

func TestDynamoLocalDocumentsDownloadRechecksConcurrentRevocation(t *testing.T) {
	verifyDocumentsDownloadRechecksConcurrentRevocation(t, testdynamo.Open(t))
}

func verifyDocumentsDownloadRechecksConcurrentRevocation(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	store, blob, _ := newFileStoreFixture(t, client)
	owner := enrollGrantAccount(t, store, accountAlice)
	recipient := enrollGrantAccount(t, store, accountBob)
	peer := peerFileStore(t, store)
	ciphertext := bytes.Repeat([]byte{0x9a}, 28)
	f := uploadFixtureFile(t, store, owner, ciphertext)
	requireAccountError(t, store.Share(ctx, accountAlice, f.ID, accountBob, grantEnvelope(recipient, 3)), nil)

	calls := 0
	blob.afterGet = func(string) {
		calls++
		requireAccountError(t, peer.Revoke(ctx, accountAlice, f.ID, accountBob), nil)
	}
	data, err := store.GetChunk(ctx, accountBob, f.ID, 0)
	requireAccountError(t, err, documents.ErrNotFound)
	if data != nil || calls != 1 {
		t.Fatal("a revoked download returned ciphertext or retried the blob read")
	}
	blob.afterGet = nil
	data, err = store.GetChunk(ctx, accountAlice, f.ID, 0)
	requireAccountError(t, err, nil)
	if !bytes.Equal(data, ciphertext) {
		t.Fatal("revocation removed the owner's ciphertext")
	}
}

func TestDocumentsUploadValidationAndStorageFaults(t *testing.T) {
	ctx := t.Context()
	store, blob, _ := newFileStoreFixture(t, testunit.Open(t))
	alice := enrollGrantAccount(t, store, accountAlice)
	bob := accountFixtureKey(t, accountBob)
	requireAccountError(t, store.BindIdentity(ctx, accountBob, "accounts", "staff"), nil)
	for _, request := range []struct {
		size   int64
		chunks int
	}{
		{15, 1}, {32, 0}, {32, 4097}, {int64(maxCiphertextChunk) + 16, 2},
		{int64(maxCiphertextChunk) + 1, 2}, {store.limits.MaxFileBytes + 1, 2},
	} {
		_, err := store.Allocate(ctx, accountAlice, request.size, request.chunks)
		requireAccountError(t, err, documents.ErrInvalid)
	}
	_, err := store.Allocate(nil, accountAlice, 18, 1)
	requireAccountError(t, err, errUnavailable)
	_, err = store.Allocate(ctx, accountBob, 18, 1)
	requireAccountError(t, err, documents.ErrNotFound)
	requireAccountError(t, store.RegisterKey(ctx, accountBob, bob), nil)
	data := bytes.Repeat([]byte{0x16}, 18)
	ctxCanceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = store.Allocate(ctxCanceled, accountAlice, int64(len(data)), 1)
	requireAccountError(t, err, context.Canceled)

	db := store.db
	store.db = grantFixtureDB{metadataDB: db, denyQuery: "expiry"}
	_, err = store.Allocate(ctx, accountAlice, int64(len(data)), 1)
	requireAccountError(t, err, errUnavailable)
	store.db = grantFixtureDB{metadataDB: db, deny: accountKey(accountAlice)}
	_, err = store.Allocate(ctx, accountAlice, int64(len(data)), 1)
	requireAccountError(t, err, errUnavailable)
	store.db = db
	file, err := store.Allocate(ctx, accountAlice, int64(len(data)), 1)
	requireAccountError(t, err, nil)
	requireAccountError(t, store.PutManifest(ctx, accountBob, file.ID, fixtureManifest(bob)), documents.ErrNotFound)
	requireAccountError(t, store.PutManifest(ctx, accountAlice, file.ID, fixtureManifest(alice)), nil)
	requireAccountError(t, store.PutChunk(nil, accountAlice, file.ID, 0, data), errUnavailable)
	requireAccountError(t, store.PutChunk(ctx, accountAlice, file.ID, 1, data), documents.ErrInvalid)
	store.db = grantFixtureDB{metadataDB: db, deny: chunkKey(file.ID, 0)}
	requireAccountError(t, store.PutChunk(ctx, accountAlice, file.ID, 0, data), errUnavailable)
	store.db = db

	// A competing writer can reconcile the same immutable object before the
	// first caller returns from PUT. Count it only once.
	peer := peerFileStore(t, store)
	blob.afterPut = func(string) error {
		return peer.PutChunk(ctx, accountAlice, file.ID, 0, data)
	}
	requireAccountError(t, store.PutChunk(ctx, accountAlice, file.ID, 0, data), nil)
	blob.afterPut = nil
	if blob.puts != 2 || blob.reconciles != 1 {
		t.Fatal("the concurrent object reuse path was not exercised")
	}
	record, _, err := store.readFile(ctx, file.ID)
	requireAccountError(t, err, nil)
	if record.UploadedChunks != 1 || record.UploadedBytes != int64(len(data)) {
		t.Fatal("competing upload acknowledgement counted the same object twice")
	}
	requireAccountError(t, peer.Commit(ctx, accountAlice, file.ID), nil)
	state, revision, err := store.readChunk(ctx, file, 0)
	requireAccountError(t, err, nil)
	objectKey := store.objectKey(file.ID, 0, state.Object)
	original := slices.Clone(blob.objects[objectKey])
	blob.objects[objectKey][0] ^= 1
	result, err := store.GetChunk(ctx, accountAlice, file.ID, 0)
	requireAccountError(t, err, errUnavailable)
	if result != nil {
		t.Fatal("corrupt blob escaped content validation")
	}
	blob.objects[objectKey] = original

	malformed := state
	malformed.Size++
	overwriteGrantFixtureRow(t, store, chunkKey(file.ID, 0), malformed)
	gets := blob.gets
	result, err = store.GetChunk(ctx, accountAlice, file.ID, 0)
	requireAccountError(t, err, errUnavailable)
	if result != nil || blob.gets != gets {
		t.Fatal("invalid metadata queried the blob backend")
	}
	overwriteGrantFixtureRow(t, store, chunkKey(file.ID, 0), state)
	_, revision, err = store.readChunk(ctx, file, 0)
	requireAccountError(t, err, nil)
	requireAccountError(t, store.run(ctx, func(_ context.Context, view *snapshot) error {
		view.mutations = append(view.mutations, dynamo.Mutation{Key: chunkKey(file.ID, 0), Version: revision, Delete: true})
		return nil
	}), nil)
	requireAccountError(t, store.PutChunk(ctx, accountAlice, file.ID, 0, data), documents.ErrConflict)
	gets = blob.gets
	result, err = store.GetChunk(ctx, accountAlice, file.ID, 0)
	requireAccountError(t, err, errUnavailable)
	if result != nil || blob.gets != gets {
		t.Fatal("missing published chunk metadata leaked or queried ciphertext")
	}
}

func TestDocumentsStoredFileShapeAndEnvelopeAuthority(t *testing.T) {
	ctx := t.Context()
	store, _, clock := newFileStoreFixture(t, testunit.Open(t))
	alice := enrollGrantAccount(t, store, accountAlice)
	bob := enrollGrantAccount(t, store, accountBob)
	file := uploadFixtureFile(t, store, alice, bytes.Repeat([]byte{0x27}, 18))
	original, _, err := store.readFile(ctx, file.ID)
	requireAccountError(t, err, nil)
	for _, scenario := range []struct {
		name   string
		update func(*fileRecord)
	}{
		{"unknown state", func(f *fileRecord) { f.File.State = "unknown" }},
		{"expired ready file", func(f *fileRecord) { f.File.ExpiresAt = clock.Load() }},
		{"invalid pending deadline", func(f *fileRecord) { f.File.State, f.File.ExpiresAt = "uploading", f.File.CreatedAt }},
		{"partial manifest", func(f *fileRecord) { f.File.Envelope = nil }},
		{"invalid ciphertext metadata", func(f *fileRecord) { f.File.Metadata = "not-ciphertext" }},
		{"incomplete bytes for complete chunk count", func(f *fileRecord) { f.UploadedBytes = maxCiphertextChunk }},
		{"foreign owner envelope", func(f *fileRecord) {
			envelope := grantEnvelope(bob, 3)
			f.File.Envelope = &envelope
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			changed := original
			scenario.update(&changed)
			overwriteGrantFixtureRow(t, store, fileKey(file.ID), changed)
			defer overwriteGrantFixtureRow(t, store, fileKey(file.ID), original)
			if got, err := store.GetFile(ctx, accountAlice, file.ID); got.ID != "" || !errors.Is(err, errUnavailable) {
				t.Fatal("invalid durable file was exposed", err)
			}
		})
	}
	_, err = store.GetFile(ctx, accountAlice, "bad")
	requireAccountError(t, err, documents.ErrInvalid)
	_, err = store.GetFile(ctx, "bad", file.ID)
	requireAccountError(t, err, documents.ErrInvalid)
	_, err = store.GetFile(ctx, accountAlice, newDocumentID())
	requireAccountError(t, err, documents.ErrNotFound)

	requireAccountError(t, store.Share(ctx, accountAlice, file.ID, accountBob, grantEnvelope(bob, 2)), nil)
	bobState, _, err := store.account(ctx, accountBob)
	requireAccountError(t, err, nil)
	grant := grantKey(file.ID, accountBob)
	overwriteGrantFixtureRow(t, store, grant, grantRecord{Epoch: bobState.Epoch, Envelope: grantEnvelope(alice, 2)})
	_, err = store.GetFile(ctx, accountBob, file.ID)
	requireAccountError(t, err, errUnavailable)
	_, err = store.GetFile(ctx, accountAlice, file.ID)
	requireAccountError(t, err, nil)
}

func TestDocumentsChunkPublicationRejectsChangedIntent(t *testing.T) {
	ctx := t.Context()
	store, blob, _ := newFileStoreFixture(t, testunit.Open(t))
	alice := enrollGrantAccount(t, store, accountAlice)
	data := bytes.Repeat([]byte{0x98}, 18)
	file, err := store.Allocate(ctx, accountAlice, int64(len(data)), 1)
	requireAccountError(t, err, nil)
	requireAccountError(t, store.PutManifest(ctx, accountAlice, file.ID, fixtureManifest(alice)), nil)
	blob.afterPut = func(string) error {
		intent, _, err := store.readChunk(ctx, file, 0)
		requireAccountError(t, err, nil)
		intent.Object = newDocumentID()
		overwriteGrantFixtureRow(t, store, chunkKey(file.ID, 0), intent)
		return nil
	}
	requireAccountError(t, store.PutChunk(ctx, accountAlice, file.ID, 0, data), errUnavailable)
	requireAccountError(t, store.Commit(ctx, accountAlice, file.ID), documents.ErrConflict)
	stillPending, err := store.GetFile(ctx, accountAlice, file.ID)
	requireAccountError(t, err, nil)
	if stillPending.State != "uploading" {
		t.Fatal("ciphertext was published without matching the upload intent")
	}
}
