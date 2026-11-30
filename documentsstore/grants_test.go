package documentsstore

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

func enrollGrantAccount(t *testing.T, store *Store, userID string) documents.Key {
	t.Helper()
	ctx := t.Context()
	requireAccountError(t, store.BindIdentity(ctx, userID, "accounts", "staff"), nil)
	key := accountFixtureKey(t, userID)
	requireAccountError(t, store.RegisterKey(ctx, userID, key), nil)
	return key
}

func grantEnvelope(key documents.Key, value byte) documents.Envelope {
	ciphertext := make([]byte, 48)
	ciphertext[0] = value
	return documents.Envelope{
		KeyID: key.KeyID, EphemeralKey: key.PublicKey, Ciphertext: base64.RawURLEncoding.EncodeToString(ciphertext),
	}
}

func grantFixtureID(sequence int) string {
	var id [32]byte
	binary.BigEndian.PutUint64(id[:8], uint64(sequence))
	return base64.RawURLEncoding.EncodeToString(id[:])
}

func grantFixtureFile(key documents.Key, id string, now time.Time) documents.File {
	envelope := grantEnvelope(key, 1)
	return documents.File{
		ID: id, Owner: key.UserID, Size: 19, Chunks: 1, State: "ready",
		CreatedAt: now.Unix(), Metadata: accountFixtureEncoding(16), Envelope: &envelope,
	}
}

// Seed file authority independently of S3. Upload and cleanup suites cover
// the physical chunk records referenced by a complete file.
func seedGrantedFiles(t *testing.T, store *Store, owner string, files ...documents.File) {
	t.Helper()
	for len(files) != 0 {
		batch := files[:min(len(files), 40)]
		files = files[len(batch):]
		err := store.run(t.Context(), func(ctx context.Context, view *snapshot) error {
			account, revision, err := store.account(ctx, owner)
			if err != nil {
				return err
			}
			for _, file := range batch {
				record := fileRecord{File: file, OwnerEpoch: account.Epoch}
				if file.State == "ready" {
					record.UploadedChunks, record.UploadedBytes = file.Chunks, file.Size
				}
				account.Usage.Files++
				account.Usage.Bytes += file.Size
				view.control.Usage.Files++
				view.control.Usage.Bytes += file.Size
				view.mutations = append(view.mutations,
					dynamo.Mutation{Key: fileKey(file.ID), Value: record},
					dynamo.Mutation{Key: visibleKey(owner, account.Epoch, file.ID), Value: visibleRecord{Owned: true}},
				)
			}
			view.mutations = append(view.mutations, dynamo.Mutation{
				Key: accountKey(owner), Version: revision, Value: account,
			})
			return nil
		})
		requireAccountError(t, err, nil)
	}
}

func TestDocumentsGrantTransitions(t *testing.T) {
	verifyDocumentsGrantTransitions(t, testunit.Open(t))
}

func TestDynamoLocalDocumentsGrantTransitions(t *testing.T) {
	verifyDocumentsGrantTransitions(t, testdynamo.Open(t))
}

func verifyDocumentsGrantTransitions(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	store := newAccountFixture(t, client, 4)
	store.limits.MaxRecipients = 1
	alice := enrollGrantAccount(t, store, accountAlice)
	bob := enrollGrantAccount(t, store, accountBob)
	carol := enrollGrantAccount(t, store, accountCarol)
	bobOriginal, _, err := store.account(ctx, accountBob)
	requireAccountError(t, err, nil)

	ready := grantFixtureFile(alice, grantFixtureID(1), time.Now())
	upload := grantFixtureFile(alice, grantFixtureID(2), time.Now())
	upload.State, upload.ExpiresAt, upload.Metadata, upload.Envelope = "uploading", time.Now().Add(time.Minute).Unix(), "", nil
	seedGrantedFiles(t, store, accountAlice, ready, upload)
	bobGrant := grantEnvelope(bob, 2)
	carolGrant := grantEnvelope(carol, 3)
	requireAccountError(t, store.Share(ctx, accountAlice, ready.ID, accountAlice, *ready.Envelope), documents.ErrInvalid)
	requireAccountError(t, store.Share(ctx, accountAlice, ready.ID, accountBob, documents.Envelope{}), documents.ErrInvalid)
	requireAccountError(t, store.Share(ctx, accountAlice, ready.ID, accountBob, carolGrant), documents.ErrConflict)
	requireAccountError(t, store.Share(ctx, accountAlice, upload.ID, accountBob, bobGrant), documents.ErrConflict)
	requireAccountError(t, store.Share(ctx, accountBob, ready.ID, accountCarol, carolGrant), documents.ErrNotFound)
	if pending, err := store.Recipients(ctx, accountAlice, upload.ID); pending == nil || len(pending) != 0 || err != nil {
		t.Fatal("unfinished upload showed a grant", err)
	}

	_, err = store.GetFile(ctx, accountBob, upload.ID)
	requireAccountError(t, err, documents.ErrNotFound)
	_, err = store.GetFile(ctx, accountBob, ready.ID)
	requireAccountError(t, err, documents.ErrNotFound)
	requireAccountError(t, store.Share(ctx, accountAlice, ready.ID, accountBob, bobGrant), nil)
	_, revision, err := store.control(ctx)
	requireAccountError(t, err, nil)
	requireAccountError(t, store.Share(ctx, accountAlice, ready.ID, accountBob, bobGrant), nil)
	_, afterRetry, err := store.control(ctx)
	requireAccountError(t, err, nil)
	if afterRetry != revision {
		t.Fatal("an exact grant retry changed the stored revision")
	}
	requireAccountError(t, store.Share(ctx, accountAlice, ready.ID, accountBob, grantEnvelope(bob, 4)), documents.ErrConflict)
	requireAccountError(t, store.Share(ctx, accountAlice, ready.ID, accountCarol, carolGrant), documents.ErrQuota)

	for _, test := range []struct {
		userID string
		want   documents.Envelope
	}{{accountAlice, *ready.Envelope}, {accountBob, bobGrant}} {
		file, err := store.GetFile(ctx, test.userID, ready.ID)
		requireAccountError(t, err, nil)
		if file.Envelope == nil || *file.Envelope != test.want || file.Metadata != ready.Metadata {
			t.Fatal("file descriptor exposed a different recipient's envelope")
		}
		file.Envelope.KeyID = "mutated"
	}
	page, err := store.ListFiles(ctx, accountAlice, "")
	requireAccountError(t, err, nil)
	if len(page.Files) != 2 || page.Next != "" || page.Files[1].State != "uploading" {
		t.Fatal("owner did not see its pending and committed descriptors")
	}
	page, err = store.ListFiles(ctx, accountBob, "")
	requireAccountError(t, err, nil)
	if len(page.Files) != 1 || page.Files[0].ID != ready.ID || page.Files[0].Envelope != nil || page.Files[0].Metadata != "" {
		t.Fatal("recipient list returned unauthorized data or omitted the grant")
	}
	grantees, err := store.Recipients(ctx, accountAlice, ready.ID)
	requireAccountError(t, err, nil)
	if !slices.Equal(grantees, []string{accountBob}) {
		t.Fatal("owner did not see exactly the grantee")
	}
	if grantees, err := store.Recipients(ctx, accountBob, ready.ID); grantees != nil || !errors.Is(err, documents.ErrNotFound) {
		t.Fatal("recipient could enumerate other recipient identities", err)
	}
	requireAccountError(t, store.Revoke(ctx, accountBob, ready.ID, accountAlice), documents.ErrNotFound)
	requireAccountError(t, store.Revoke(ctx, accountAlice, ready.ID, accountAlice), documents.ErrInvalid)

	requireAccountError(t, store.ResetKey(ctx, accountBob, bob.KeyID), nil)
	_, err = store.GetFile(ctx, accountBob, ready.ID)
	requireAccountError(t, err, documents.ErrNotFound)
	grantees, err = store.Recipients(ctx, accountAlice, ready.ID)
	requireAccountError(t, err, nil)
	if grantees == nil || len(grantees) != 0 {
		t.Fatal("reset recipient remained in the recipient list")
	}
	// Reclaim the stale physical row and index in the same transaction that
	// publishes a different grant at the configured capacity.
	requireAccountError(t, store.Share(ctx, accountAlice, ready.ID, accountCarol, carolGrant), nil)
	_, err = store.db.Get(ctx, grantKey(ready.ID, accountBob), new(json.RawMessage))
	requireAccountError(t, err, dynamo.ErrNotFound)
	_, err = store.db.Get(ctx, visibleKey(accountBob, bobOriginal.Epoch, ready.ID), new(json.RawMessage))
	requireAccountError(t, err, dynamo.ErrNotFound)

	// The original fingerprint may be enrolled again, but an old grant
	// belongs to its previous registration incarnation.
	requireAccountError(t, store.RegisterKey(ctx, accountBob, bob), nil)
	_, err = store.GetFile(ctx, accountBob, ready.ID)
	requireAccountError(t, err, documents.ErrNotFound)
	requireAccountError(t, store.Share(ctx, accountAlice, ready.ID, accountBob, bobGrant), documents.ErrQuota)
	requireAccountError(t, store.Revoke(ctx, accountAlice, ready.ID, accountCarol), nil)
	requireAccountError(t, store.Revoke(ctx, accountAlice, ready.ID, accountCarol), nil)
	_, err = store.GetFile(ctx, accountCarol, ready.ID)
	requireAccountError(t, err, documents.ErrNotFound)
	requireAccountError(t, store.Share(ctx, accountAlice, ready.ID, accountBob, bobGrant), nil)
	requireAccountError(t, store.ResetKey(ctx, accountBob, bob.KeyID), nil)
	requireAccountError(t, store.RegisterKey(ctx, accountBob, bob), nil)
	requireAccountError(t, store.Share(ctx, accountAlice, ready.ID, accountBob, bobGrant), nil)
	shareResult := make(chan error, 1)
	resetResult := make(chan error, 1)
	go func() { shareResult <- store.Share(ctx, accountAlice, ready.ID, accountBob, bobGrant) }()
	go func() { resetResult <- store.ResetKey(ctx, accountBob, bob.KeyID) }()
	requireAccountError(t, <-resetResult, nil)
	if err := <-shareResult; err != nil && !errors.Is(err, documents.ErrNotFound) {
		t.Fatal("grant retry reported an unexpected result during reset", err)
	}
	_, err = store.GetFile(ctx, accountBob, ready.ID)
	requireAccountError(t, err, documents.ErrNotFound)
	requireAccountError(t, store.RegisterKey(ctx, accountBob, bob), nil)
	requireAccountError(t, store.Share(ctx, accountAlice, ready.ID, accountBob, bobGrant), nil)

	requireAccountError(t, store.ResetKey(ctx, accountAlice, alice.KeyID), nil)
	_, err = store.GetFile(ctx, accountAlice, ready.ID)
	requireAccountError(t, err, documents.ErrNotFound)
	_, err = store.GetFile(ctx, accountBob, ready.ID)
	requireAccountError(t, err, documents.ErrNotFound)
	page, err = store.ListFiles(ctx, accountBob, "")
	requireAccountError(t, err, nil)
	if page.Files == nil || len(page.Files) != 0 {
		t.Fatal("owner reset exposed a stale visibility entry")
	}
}

func TestDocumentsListVisibilityKeyset(t *testing.T) {
	verifyDocumentsListVisibilityKeyset(t, testunit.Open(t))
}

func TestDynamoLocalDocumentsListVisibilityKeyset(t *testing.T) {
	verifyDocumentsListVisibilityKeyset(t, testdynamo.Open(t))
}

func verifyDocumentsListVisibilityKeyset(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	store := newAccountFixture(t, client, 3)
	store.limits.MaxRecipients = 2
	now := time.Unix(1796050000, 0)
	store.now = func() time.Time { return now }
	alice := enrollGrantAccount(t, store, accountAlice)
	bob := enrollGrantAccount(t, store, accountBob)
	carol := enrollGrantAccount(t, store, accountCarol)

	files := make([]documents.File, documentPageSize+1)
	for i := range files {
		files[i] = grantFixtureFile(alice, grantFixtureID(i+1), now)
	}
	slices.SortFunc(files, func(a, b documents.File) int { return cmp.Compare(a.ID, b.ID) })
	seedGrantedFiles(t, store, accountAlice, files...)
	shared := grantFixtureFile(bob, grantFixtureID(200), now)
	private := grantFixtureFile(bob, grantFixtureID(201), now)
	seedGrantedFiles(t, store, accountBob, shared, private)
	requireAccountError(t, store.Share(ctx, accountBob, shared.ID, accountAlice, grantEnvelope(alice, 2)), nil)

	expired := grantFixtureFile(alice, grantFixtureID(255), now.Add(-time.Hour))
	expired.State, expired.ExpiresAt, expired.Metadata, expired.Envelope = "uploading", now.Unix(), "", nil
	seedGrantedFiles(t, store, accountAlice, expired)
	_, _, err := store.readFile(ctx, expired.ID)
	requireAccountError(t, err, nil)
	_, err = store.GetFile(ctx, accountAlice, expired.ID)
	requireAccountError(t, err, documents.ErrNotFound)
	_, err = store.ListFiles(ctx, accountAlice, "not-a-cursor")
	requireAccountError(t, err, documents.ErrInvalid)

	page, err := store.ListFiles(ctx, accountAlice, "")
	requireAccountError(t, err, nil)
	if len(page.Files) != documentPageSize || page.Next != page.Files[len(page.Files)-1].ID {
		t.Fatal("missing first page or exclusive cursor")
	}
	after, err := store.ListFiles(ctx, accountAlice, page.Next)
	requireAccountError(t, err, nil)
	if len(after.Files) != 2 || after.Next != "" {
		t.Fatal("unexpected final page")
	}
	expected := append(slices.Clone(files), shared)
	slices.SortFunc(expected, func(a, b documents.File) int { return cmp.Compare(a.ID, b.ID) })
	for i, got := range append(page.Files, after.Files...) {
		if got.ID != expected[i].ID || got.Envelope != nil || got.Metadata != "" {
			t.Fatal("listing order or data minimization violated", i)
		}
	}

	page, err = store.ListFiles(ctx, carol.UserID, "")
	requireAccountError(t, err, nil)
	if page.Files == nil || len(page.Files) != 0 || page.Next != "" {
		t.Fatal("unrelated caller observed other documents")
	}
}

func TestDocumentsGrantRereadsAfterRecipientReset(t *testing.T) {
	f := testunit.New(t)
	ctx := t.Context()
	store := newAccountFixture(t, f.Client, 2)
	store.limits.MaxRecipients = 1
	alice := enrollGrantAccount(t, store, accountAlice)
	bob := enrollGrantAccount(t, store, accountBob)
	file := grantFixtureFile(alice, grantFixtureID(1), time.Now())
	seedGrantedFiles(t, store, accountAlice, file)
	peerMetadata, err := openMetadata(ctx, store.db, store.binding, store.timeout)
	requireAccountError(t, err, nil)
	peer := &Store{metadata: peerMetadata, limits: store.limits, now: store.now}
	defer peer.Close()

	var reset atomic.Bool
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "TransactWriteItems" && reset.CompareAndSwap(false, true) {
			if err := peer.ResetKey(ctx, accountBob, bob.KeyID); err != nil {
				t.Error("concurrent recipient reset failed", err)
			}
		}
		return 0, nil
	})
	requireAccountError(t, store.Share(ctx, accountAlice, file.ID, accountBob, grantEnvelope(bob, 2)), documents.ErrNotFound)
	if !reset.Load() {
		t.Fatal("did not exercise a conflicting recipient reset")
	}
	_, err = store.db.Get(ctx, grantKey(file.ID, accountBob), new(json.RawMessage))
	requireAccountError(t, err, dynamo.ErrNotFound)
}

func TestDocumentsRejectCorruptFileAndGrantMetadata(t *testing.T) {
	f := testunit.New(t)
	ctx := t.Context()
	store := newAccountFixture(t, f.Client, 2)
	store.limits.MaxRecipients = 1
	alice := enrollGrantAccount(t, store, accountAlice)
	bob := enrollGrantAccount(t, store, accountBob)
	file := grantFixtureFile(alice, grantFixtureID(1), time.Now())
	seedGrantedFiles(t, store, accountAlice, file)
	requireAccountError(t, store.Share(ctx, accountAlice, file.ID, accountBob, grantEnvelope(bob, 2)), nil)

	var original json.RawMessage
	key := fileKey(file.ID)
	_, err := store.db.Get(ctx, key, &original)
	requireAccountError(t, err, nil)
	for _, scenario := range []struct {
		field string
		value json.RawMessage
	}{
		{"UploadedChunks", nil},
		{"UploadedBytes", json.RawMessage("null")},
		{"UploadedBytes", json.RawMessage("18")},
		{"Retired", json.RawMessage("null")},
		{"OwnerEpoch", json.RawMessage("\"unknown\"")},
	} {
		t.Run(scenario.field+string(scenario.value), func(t *testing.T) {
			var fields map[string]json.RawMessage
			requireAccountError(t, json.Unmarshal(original, &fields), nil)
			if scenario.value == nil {
				delete(fields, scenario.field)
			} else {
				fields[scenario.field] = scenario.value
			}
			overwriteGrantFixtureRow(t, store, key, fields)
			defer overwriteGrantFixtureRow(t, store, key, original)
			_, err := store.GetFile(ctx, accountAlice, file.ID)
			requireAccountError(t, err, errUnavailable)
			_, err = store.ListFiles(ctx, accountBob, "")
			requireAccountError(t, err, errUnavailable)
		})
	}
	grant := grantKey(file.ID, accountBob)
	overwriteGrantFixtureRow(t, store, grant, map[string]string{"Epoch": "invalid"})
	_, err = store.GetFile(ctx, accountBob, file.ID)
	requireAccountError(t, err, errUnavailable)
	_, err = store.GetFile(ctx, accountAlice, file.ID)
	requireAccountError(t, err, nil)
	_, err = store.Recipients(ctx, accountAlice, file.ID)
	requireAccountError(t, err, errUnavailable)
	requireAccountError(t, store.Revoke(ctx, accountAlice, file.ID, accountBob), errUnavailable)

	// A failing read must withhold descriptors regardless of which partition
	// the provider could not read.
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "Query" {
			return testunit.Failure(400, "AccessDeniedException")
		}
		return 0, nil
	})
	_, err = store.ListFiles(ctx, accountAlice, "")
	requireAccountError(t, err, errUnavailable)
}

func overwriteGrantFixtureRow(t *testing.T, store *Store, key dynamo.Key, value any) {
	t.Helper()
	err := store.run(t.Context(), func(ctx context.Context, view *snapshot) error {
		revision, err := store.db.Get(ctx, key, new(json.RawMessage))
		if err != nil {
			return err
		}
		view.mutations = append(view.mutations, dynamo.Mutation{Key: key, Version: revision, Value: value})
		return nil
	})
	requireAccountError(t, err, nil)
}

type grantFixtureDB struct {
	metadataDB
	deny      dynamo.Key
	denyQuery string
	pageSize  int
}

func (f grantFixtureDB) Get(ctx context.Context, key dynamo.Key, dst any) (string, error) {
	if key == f.deny {
		return "", dynamo.ErrUnavailable
	}
	return f.metadataDB.Get(ctx, key, dst)
}

func (f grantFixtureDB) Query(ctx context.Context, partition, prefix, cursor string, limit int) ([]dynamo.Record, string, error) {
	if partition == f.denyQuery {
		return nil, "", dynamo.ErrUnavailable
	}
	if f.pageSize != 0 {
		limit = min(limit, f.pageSize)
	}
	return f.metadataDB.Query(ctx, partition, prefix, cursor, limit)
}

func TestDocumentsGrantReadFailuresAndShortPages(t *testing.T) {
	ctx := t.Context()
	store := newAccountFixture(t, testunit.Open(t), 3)
	store.limits.MaxRecipients = 2
	alice := enrollGrantAccount(t, store, accountAlice)
	bob := enrollGrantAccount(t, store, accountBob)
	carol := enrollGrantAccount(t, store, accountCarol)
	file := grantFixtureFile(alice, grantFixtureID(100), time.Now())
	extra := grantFixtureFile(alice, grantFixtureID(200), time.Now())
	seedGrantedFiles(t, store, accountAlice, file, extra)
	bobEnvelope, carolEnvelope := grantEnvelope(bob, 2), grantEnvelope(carol, 3)
	requireAccountError(t, store.Share(ctx, accountAlice, file.ID, accountBob, bobEnvelope), nil)
	owner, _, err := store.account(ctx, accountAlice)
	requireAccountError(t, err, nil)
	bobAccount, _, err := store.account(ctx, accountBob)
	requireAccountError(t, err, nil)
	carolAccount, _, err := store.account(ctx, accountCarol)
	requireAccountError(t, err, nil)
	db := store.db
	t.Cleanup(func() { store.db = db })
	for _, key := range []dynamo.Key{fileKey(file.ID), accountKey(accountAlice), accountKey(accountBob), grantKey(file.ID, accountBob)} {
		store.db = grantFixtureDB{metadataDB: db, deny: key}
		if out, err := store.GetFile(ctx, accountBob, file.ID); out.ID != "" || !errors.Is(err, errUnavailable) {
			t.Fatal("failed metadata read exposed a file or lost the failure", err)
		}
	}
	store.db = grantFixtureDB{metadataDB: db, deny: accountKey(accountBob)}
	_, err = store.ListFiles(ctx, accountBob, "")
	requireAccountError(t, err, errUnavailable)
	_, err = store.Recipients(ctx, accountAlice, file.ID)
	requireAccountError(t, err, errUnavailable)
	requireAccountError(t, store.Share(ctx, accountAlice, file.ID, accountBob, bobEnvelope), errUnavailable)
	store.db = grantFixtureDB{metadataDB: db, deny: grantKey(file.ID, accountBob)}
	requireAccountError(t, store.Share(ctx, accountAlice, file.ID, accountBob, bobEnvelope), errUnavailable)
	store.db = grantFixtureDB{metadataDB: db, deny: visibleKey(accountBob, bobAccount.Epoch, file.ID)}
	requireAccountError(t, store.Share(ctx, accountAlice, file.ID, accountBob, bobEnvelope), errUnavailable)
	requireAccountError(t, store.Revoke(ctx, accountAlice, file.ID, accountBob), errUnavailable)

	store.db = grantFixtureDB{metadataDB: db, denyQuery: grantKey(file.ID, accountBob).Partition}
	_, err = store.Recipients(ctx, accountAlice, file.ID)
	requireAccountError(t, err, errUnavailable)
	requireAccountError(t, store.Share(ctx, accountAlice, file.ID, accountCarol, carolEnvelope), errUnavailable)

	store.db = grantFixtureDB{metadataDB: db, pageSize: 1}
	requireAccountError(t, store.Share(ctx, accountAlice, file.ID, accountCarol, carolEnvelope), nil)
	recipients, err := store.Recipients(ctx, accountAlice, file.ID)
	requireAccountError(t, err, nil)
	if !slices.Equal(recipients, []string{accountBob, accountCarol}) {
		t.Fatal("recipient listing stopped at the first database page", recipients)
	}
	page, err := store.ListFiles(ctx, accountAlice, "")
	requireAccountError(t, err, nil)
	if len(page.Files) != 2 || page.Next != "" {
		t.Fatal("visible file listing stopped at the first database page")
	}

	store.db = db
	requireAccountError(t, store.ResetKey(ctx, accountBob, bob.KeyID), nil)
	requireAccountError(t, store.Revoke(ctx, accountAlice, file.ID, accountCarol), nil)
	requireAccountError(t, store.Share(ctx, accountAlice, file.ID, accountBob, bobEnvelope), documents.ErrNotFound)
	page, err = store.ListFiles(ctx, accountBob, "")
	requireAccountError(t, err, nil)
	if page.Files == nil || len(page.Files) != 0 {
		t.Fatal("an unenrolled account retained a file")
	}

	// Missing or corrupt derived visibility may not create authority or turn a
	// conflicting retry into a new grant.
	owned := visibleKey(accountAlice, owner.Epoch, file.ID)
	overwriteGrantFixtureRow(t, store, owned, json.RawMessage("{}"))
	_, err = store.ListFiles(ctx, accountAlice, "")
	requireAccountError(t, err, errUnavailable)
	overwriteGrantFixtureRow(t, store, owned, visibleRecord{Owned: false})
	_, err = store.ListFiles(ctx, accountAlice, "")
	requireAccountError(t, err, errUnavailable)
	overwriteGrantFixtureRow(t, store, owned, visibleRecord{Owned: true})

	orphan := visibleKey(accountCarol, carolAccount.Epoch, file.ID)
	err = store.run(ctx, func(_ context.Context, view *snapshot) error {
		view.mutations = append(view.mutations, dynamo.Mutation{Key: orphan, Value: visibleRecord{Owned: false}})
		return nil
	})
	requireAccountError(t, err, nil)
	requireAccountError(t, store.Share(ctx, accountAlice, file.ID, accountCarol, carolEnvelope), errUnavailable)
	_, err = store.GetFile(ctx, accountCarol, file.ID)
	requireAccountError(t, err, documents.ErrNotFound)
}
