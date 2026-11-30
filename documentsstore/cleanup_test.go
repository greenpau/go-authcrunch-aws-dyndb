package documentsstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

func TestDocumentsExpiryAndResetCleanup(t *testing.T) {
	verifyDocumentsExpiryAndResetCleanup(t, testunit.Open(t))
}

func TestDynamoLocalDocumentsExpiryAndResetCleanup(t *testing.T) {
	verifyDocumentsExpiryAndResetCleanup(t, testdynamo.Open(t))
}

type blockedRetirement struct {
	ciphertextStore
	key string
}

func (b blockedRetirement) retire(ctx context.Context, key string) error {
	if key == b.key {
		return errBlobUnavailable
	}
	return b.ciphertextStore.retire(ctx, key)
}

func TestDocumentsSweepContinuesAfterOneObjectFails(t *testing.T) {
	verifyDocumentsSweepContinues(t, testunit.Open(t))
}

func TestDynamoLocalDocumentsSweepContinuesAfterOneObjectFails(t *testing.T) {
	verifyDocumentsSweepContinues(t, testdynamo.Open(t))
}

func verifyDocumentsSweepContinues(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	store, blob, _ := newFileStoreFixture(t, client)
	alice := enrollGrantAccount(t, store, accountAlice)
	data := bytes.Repeat([]byte{0x42}, 20)
	blocked, independent := uploadFixtureFile(t, store, alice, data), uploadFixtureFile(t, store, alice, data)
	if blocked.ID > independent.ID {
		blocked, independent = independent, blocked
	}
	chunk, _, err := store.readChunk(ctx, blocked, 0)
	requireAccountError(t, err, nil)
	store.blob = blockedRetirement{blob, store.objectKey(blocked.ID, 0, chunk.Object)}
	requireAccountError(t, store.Delete(ctx, alice.UserID, blocked.ID), nil)
	requireAccountError(t, store.Delete(ctx, alice.UserID, independent.ID), nil)
	requireAccountError(t, store.Sweep(ctx, 16), errUnavailable)
	_, err = store.db.Get(ctx, retiredFileKey(blocked.ID), new(cleanupRecord))
	requireAccountError(t, err, nil)
	_, err = store.db.Get(ctx, retiredFileKey(independent.ID), new(cleanupRecord))
	requireAccountError(t, err, dynamo.ErrNotFound)
	store.blob = blob
	requireAccountError(t, store.Sweep(ctx, 16), nil)
	if len(blob.objects) != 0 {
		t.Fatal("resuming cleanup left ciphertext")
	}
}

func verifyDocumentsExpiryAndResetCleanup(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	store, blob, clock := newFileStoreFixture(t, client)
	store.limits.MaxUserFiles, store.limits.MaxTotalFiles = 2, 3
	alice := enrollGrantAccount(t, store, accountAlice)
	bob := enrollGrantAccount(t, store, accountBob)
	carol := enrollGrantAccount(t, store, accountCarol)
	peer := peerFileStore(t, store)
	data := bytes.Repeat([]byte{0x92}, 18)

	expiring, err := store.Allocate(ctx, accountAlice, int64(len(data)), 1)
	requireAccountError(t, err, nil)
	requireAccountError(t, store.PutChunk(ctx, accountAlice, expiring.ID, 0, data), nil)
	a := uploadFixtureFile(t, store, alice, data)
	_, err = store.Allocate(ctx, accountAlice, int64(len(data)), 1)
	requireAccountError(t, err, documents.ErrQuota)
	b := uploadFixtureFile(t, peer, bob, data)
	_, err = store.Allocate(ctx, accountCarol, int64(len(data)), 1)
	requireAccountError(t, err, documents.ErrQuota)
	clock.Store(expiring.ExpiresAt)
	requireAccountError(t, store.PutChunk(ctx, accountAlice, expiring.ID, 0, data), documents.ErrNotFound)
	requireAccountError(t, store.Commit(ctx, accountAlice, expiring.ID), documents.ErrNotFound)
	second, err := peer.Allocate(ctx, accountCarol, int64(len(data)), 1)
	requireAccountError(t, err, nil)
	if len(blob.objects) != 3 || second.ID == expiring.ID {
		t.Fatal("expiry depended on blob retirement or reused a file identifier")
	}
	requireAccountError(t, store.Delete(ctx, carol.UserID, second.ID), nil)
	_, err = store.db.Get(ctx, expiryKey(second.ID, second.ExpiresAt), new(expiryRecord))
	requireAccountError(t, err, dynamo.ErrNotFound)
	requireAccountError(t, store.Sweep(ctx, 16), nil)
	if len(blob.objects) != 2 {
		t.Fatal("pruning removed a committed object or left the expired upload")
	}

	preserved := uploadFixtureFile(t, store, bob, data)
	requireAccountError(t, store.Share(ctx, accountAlice, a.ID, accountBob, grantEnvelope(bob, 2)), nil)
	requireAccountError(t, store.Share(ctx, accountBob, b.ID, accountAlice, grantEnvelope(alice, 3)), nil)
	requireAccountError(t, store.Share(ctx, accountBob, preserved.ID, accountAlice, grantEnvelope(alice, 4)), nil)
	old, _, err := store.account(ctx, accountAlice)
	requireAccountError(t, err, nil)
	requireAccountError(t, peer.ResetKey(ctx, accountAlice, alice.KeyID), nil)
	for _, state := range []struct {
		user string
		id   string
	}{{accountAlice, a.ID}, {accountBob, a.ID}, {accountAlice, b.ID}, {accountAlice, preserved.ID}} {
		_, err := store.GetFile(ctx, state.user, state.id)
		requireAccountError(t, err, documents.ErrNotFound)
	}
	newAlice := accountFixtureKey(t, accountAlice)
	requireAccountError(t, store.RegisterKey(ctx, accountAlice, newAlice), nil)
	requireAccountError(t, peer.Share(ctx, accountBob, preserved.ID, accountAlice, grantEnvelope(newAlice, 5)), nil)
	requireAccountError(t, store.Sweep(ctx, 32), nil)

	after, _, err := store.control(ctx)
	requireAccountError(t, err, nil)
	if after.Usage != (usage{Files: 2, Bytes: int64(2 * len(data))}) || len(blob.objects) != 2 {
		t.Fatal("reset deducted quotas twice or removed another owner's files", after.Usage)
	}
	for _, key := range []dynamo.Key{retiredEpochKey(accountAlice, old.Epoch), grantKey(b.ID, accountAlice), grantKey(a.ID, accountBob)} {
		_, err := store.db.Get(ctx, key, new(json.RawMessage))
		requireAccountError(t, err, dynamo.ErrNotFound)
	}
	published, err := store.GetFile(ctx, accountAlice, preserved.ID)
	requireAccountError(t, err, nil)
	if published.Envelope == nil || published.Envelope.KeyID != newAlice.KeyID {
		t.Fatal("cleanup of old epoch removed the new grant")
	}
}

type fileCommitFixture struct {
	metadataDB
	after func([]dynamo.Mutation) error
}

func (f fileCommitFixture) Commit(ctx context.Context, changes ...dynamo.Mutation) error {
	if err := f.metadataDB.Commit(ctx, changes...); err != nil {
		return err
	}
	return f.after(changes)
}

func TestDocumentsChunkReconcilesS3AndMetadataUncertainty(t *testing.T) {
	verifyDocumentsChunkReconcilesUncertainty(t, testunit.Open(t))
}

func TestDynamoLocalDocumentsChunkReconcilesS3AndMetadataUncertainty(t *testing.T) {
	verifyDocumentsChunkReconcilesUncertainty(t, testdynamo.Open(t))
}

func verifyDocumentsChunkReconcilesUncertainty(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	store, blob, _ := newFileStoreFixture(t, client)
	alice := enrollGrantAccount(t, store, accountAlice)
	peer := peerFileStore(t, store)
	data := bytes.Repeat([]byte{0xab}, 19)
	file, err := store.Allocate(ctx, accountAlice, int64(len(data)), 1)
	requireAccountError(t, err, nil)
	requireAccountError(t, store.PutManifest(ctx, accountAlice, file.ID, fixtureManifest(alice)), nil)

	blob.beforePut = func(context.Context, string) error { return errBlobUncertain }
	requireAccountError(t, store.PutChunk(ctx, accountAlice, file.ID, 0, data), errUnavailable)
	requireAccountError(t, peer.Commit(ctx, accountAlice, file.ID), documents.ErrConflict)
	blob.beforePut = nil
	blob.afterPut = func(string) error { return errBlobUncertain }

	var lost atomic.Bool
	db := store.db
	store.db = fileCommitFixture{metadataDB: db, after: func(changes []dynamo.Mutation) error {
		for _, mutation := range changes {
			if record, ok := mutation.Value.(chunkRecord); ok && record.Uploaded && lost.CompareAndSwap(false, true) {
				return dynamo.ErrUncertain
			}
		}
		return nil
	}}
	requireAccountError(t, store.PutChunk(ctx, accountAlice, file.ID, 0, data), errUncertain)
	if !lost.Load() || blob.reconciles != 2 || blob.puts != 1 {
		t.Fatal("accepted S3 and DynamoDB writes did not reach both uncertainty paths")
	}
	store.db = db
	blob.afterPut = nil
	requireAccountError(t, peer.PutChunk(ctx, accountAlice, file.ID, 0, data), nil)
	if blob.puts != 1 {
		t.Fatal("reconciling the published chunk wrote S3 again")
	}
	requireAccountError(t, peer.Commit(ctx, accountAlice, file.ID), nil)
	result, err := store.GetChunk(ctx, accountAlice, file.ID, 0)
	requireAccountError(t, err, nil)
	if !bytes.Equal(result, data) {
		t.Fatal("accepting an uncertain result failed to preserve ciphertext")
	}
}

func TestDocumentsRetirementFencesLateChunkWriter(t *testing.T) {
	verifyDocumentsRetirementFencesLateChunkWriter(t, testunit.Open(t))
}

func TestDynamoLocalDocumentsRetirementFencesLateChunkWriter(t *testing.T) {
	verifyDocumentsRetirementFencesLateChunkWriter(t, testdynamo.Open(t))
}

func verifyDocumentsRetirementFencesLateChunkWriter(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	store, blob, _ := newFileStoreFixture(t, client)
	enrollGrantAccount(t, store, accountAlice)
	peer := peerFileStore(t, store)
	data := bytes.Repeat([]byte{0xac}, 19)
	for _, order := range []string{"retired before object write", "retired after object write"} {
		t.Run(order, func(t *testing.T) {
			file, err := store.Allocate(ctx, accountAlice, int64(len(data)), 1)
			requireAccountError(t, err, nil)
			var object string
			retire := func(key string) error {
				object = key
				requireAccountError(t, peer.Delete(ctx, accountAlice, file.ID), nil)
				requireAccountError(t, peer.Sweep(ctx, 16), nil)
				return nil
			}
			want := documents.ErrNotFound
			if order == "retired before object write" {
				want = errUnavailable
				blob.beforePut = func(_ context.Context, key string) error { return retire(key) }
				t.Cleanup(func() { blob.beforePut = nil })
			} else {
				blob.afterPut = retire
				t.Cleanup(func() { blob.afterPut = nil })
			}
			requireAccountError(t, store.PutChunk(ctx, accountAlice, file.ID, 0, data), want)
			if object == "" || !blob.fences[object] || blob.objects[object] != nil {
				t.Fatal("retired chunk was resurrected by a late writer")
			}
			_, err = store.db.Get(ctx, chunkKey(file.ID, 0), new(chunkRecord))
			requireAccountError(t, err, dynamo.ErrNotFound)
			_, err = store.GetFile(ctx, accountAlice, file.ID)
			requireAccountError(t, err, documents.ErrNotFound)
		})
	}
}

func TestDocumentsCleanupWithholdsUncertainLogicalDeletion(t *testing.T) {
	ctx := t.Context()
	store, blob, _ := newFileStoreFixture(t, testunit.Open(t))
	alice := enrollGrantAccount(t, store, accountAlice)
	file := uploadFixtureFile(t, store, alice, bytes.Repeat([]byte{1}, 16))
	db := store.db
	store.db = fileCommitFixture{metadataDB: db, after: func([]dynamo.Mutation) error { return dynamo.ErrUncertain }}
	requireAccountError(t, store.Delete(ctx, accountAlice, file.ID), errUncertain)
	store.db = db
	if len(blob.objects) != 1 {
		t.Fatal("uncertain metadata deletion prematurely removed a blob")
	}
	_, err := store.GetFile(ctx, accountAlice, file.ID)
	requireAccountError(t, err, documents.ErrNotFound)
	requireAccountError(t, store.Sweep(ctx, 8), nil)
	if len(blob.objects) != 0 {
		t.Fatal("a known durable retirement was not reconciled")
	}
}

func TestDocumentsUploadRejectsCorruptReservations(t *testing.T) {
	ctx := t.Context()
	store, blob, clock := newFileStoreFixture(t, testunit.Open(t))
	alice := enrollGrantAccount(t, store, accountAlice)
	data := bytes.Repeat([]byte{0x44}, 17)
	pending, err := store.Allocate(ctx, accountAlice, int64(len(data)), 1)
	requireAccountError(t, err, nil)
	requireAccountError(t, store.PutChunk(ctx, accountAlice, pending.ID, 0, data), nil)
	requireAccountError(t, store.PutManifest(ctx, accountAlice, pending.ID, fixtureManifest(alice)), nil)
	index := expiryKey(pending.ID, pending.ExpiresAt)
	removeCleanupFixtureRow(t, store, index)
	requireAccountError(t, store.Commit(ctx, accountAlice, pending.ID), errUnavailable)
	commitCleanupFixtureMutation(t, store, dynamo.Mutation{Key: index, Value: expiryRecord{File: pending.ID}})
	overwriteGrantFixtureRow(t, store, index, expiryRecord{File: newDocumentID()})
	requireAccountError(t, store.Commit(ctx, accountAlice, pending.ID), errUnavailable)
	requireAccountError(t, store.Delete(ctx, accountAlice, pending.ID), errUnavailable)
	clock.Store(pending.ExpiresAt)
	_, err = store.Allocate(ctx, accountAlice, int64(len(data)), 1)
	requireAccountError(t, err, errUnavailable)
	overwriteGrantFixtureRow(t, store, index, expiryRecord{File: "invalid"})
	_, err = store.Allocate(ctx, accountAlice, int64(len(data)), 1)
	requireAccountError(t, err, errUnavailable)
	if len(blob.objects) != 1 {
		t.Fatal("corrupt index triggered physical deletion")
	}
	overwriteGrantFixtureRow(t, store, index, expiryRecord{File: pending.ID})
	requireAccountError(t, store.Sweep(ctx, 10), nil)
	if len(blob.objects) != 0 {
		t.Fatal("validated cleanup did not remove the expired object")
	}
	_, err = store.GetFile(ctx, accountAlice, pending.ID)
	if !errors.Is(err, documents.ErrNotFound) {
		t.Fatal("corrupt reservations were retained after recovery", err)
	}
}

func TestDocumentsChunkRequiresUploadedPresence(t *testing.T) {
	verifyDocumentsChunkRequiresUploadedPresence(t, testunit.Open(t))
}

func TestDynamoLocalDocumentsChunkRequiresUploadedPresence(t *testing.T) {
	verifyDocumentsChunkRequiresUploadedPresence(t, testdynamo.Open(t))
}

func verifyDocumentsChunkRequiresUploadedPresence(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	store, blob, _ := newFileStoreFixture(t, client)
	blob.version = "" // An unversioned bucket publishes an empty VersionId.
	alice := enrollGrantAccount(t, store, accountAlice)
	full := bytes.Repeat([]byte{0x2a}, maxCiphertextChunk)
	file, err := store.Allocate(ctx, accountAlice, int64(2*len(full)), 2)
	requireAccountError(t, err, nil)
	requireAccountError(t, store.PutManifest(ctx, accountAlice, file.ID, fixtureManifest(alice)), nil)
	requireAccountError(t, store.PutChunk(ctx, accountAlice, file.ID, 0, full), nil)

	key := chunkKey(file.ID, 0)
	var fields map[string]json.RawMessage
	_, err = store.db.Get(ctx, key, &fields)
	requireAccountError(t, err, nil)
	delete(fields, "Uploaded")
	overwriteGrantFixtureRow(t, store, key, fields)
	if err := store.PutChunk(ctx, accountAlice, file.ID, 0, full); !errors.Is(err, errUnavailable) {
		t.Error("a missing Uploaded marker let an already-counted chunk stage again", err)
	}
	if err := store.Commit(ctx, accountAlice, file.ID); !errors.Is(err, documents.ErrConflict) {
		t.Error("one chunk was counted twice and published an incomplete file", err)
	}
}

func TestDocumentsCleanupRequiresOldVisibilityRole(t *testing.T) {
	verifyDocumentsCleanupRequiresOldVisibilityRole(t, testunit.Open(t))
}

func TestDynamoLocalDocumentsCleanupRequiresOldVisibilityRole(t *testing.T) {
	verifyDocumentsCleanupRequiresOldVisibilityRole(t, testdynamo.Open(t))
}

func verifyDocumentsCleanupRequiresOldVisibilityRole(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	store, blob, _ := newFileStoreFixture(t, client)
	alice := enrollGrantAccount(t, store, accountAlice)
	file := uploadFixtureFile(t, store, alice, bytes.Repeat([]byte{0x28}, 17))
	owner, _, err := store.account(ctx, accountAlice)
	requireAccountError(t, err, nil)
	visibility := visibleKey(accountAlice, owner.Epoch, file.ID)
	overwriteGrantFixtureRow(t, store, visibility, json.RawMessage("{}"))
	requireAccountError(t, store.ResetKey(ctx, accountAlice, alice.KeyID), nil)
	if err := store.Sweep(ctx, 16); !errors.Is(err, errUnavailable) {
		t.Error("erased owner visibility and lost the cleanup job", err)
	}
	_, err = store.db.Get(ctx, visibility, new(json.RawMessage))
	requireAccountError(t, err, nil)
	_, err = store.db.Get(ctx, retiredEpochKey(accountAlice, owner.Epoch), new(cleanupRecord))
	requireAccountError(t, err, nil)
	overwriteGrantFixtureRow(t, store, visibility, visibleRecord{Owned: true})
	requireAccountError(t, store.Sweep(ctx, 16), nil)
	if len(blob.objects) != 0 {
		t.Fatal("restored cleanup evidence did not retire the ciphertext")
	}
}

func TestDocumentsCleanupVerifiesRetirementEvidence(t *testing.T) {
	ctx := t.Context()
	store, blob, _ := newFileStoreFixture(t, testunit.Open(t))
	alice := enrollGrantAccount(t, store, accountAlice)
	bob := enrollGrantAccount(t, store, accountBob)
	file := uploadFixtureFile(t, store, alice, bytes.Repeat([]byte{0xaa}, 20))
	requireAccountError(t, store.Share(ctx, accountAlice, file.ID, accountBob, grantEnvelope(bob, 2)), nil)
	owner, _, err := store.account(ctx, accountAlice)
	requireAccountError(t, err, nil)
	grantee, _, err := store.account(ctx, accountBob)
	requireAccountError(t, err, nil)

	requireAccountError(t, store.Sweep(nil, 1), errUnavailable)
	requireAccountError(t, store.Sweep(ctx, 0), documents.ErrInvalid)
	requireAccountError(t, store.Sweep(ctx, 129), documents.ErrInvalid)

	ownership := visibleKey(accountAlice, owner.Epoch, file.ID)
	overwriteGrantFixtureRow(t, store, ownership, visibleRecord{Owned: false})
	requireAccountError(t, store.Delete(ctx, accountAlice, file.ID), errUnavailable)
	overwriteGrantFixtureRow(t, store, ownership, visibleRecord{Owned: true})
	originalOwner := owner
	owner.Usage = usage{}
	overwriteGrantFixtureRow(t, store, accountKey(accountAlice), owner)
	requireAccountError(t, store.Delete(ctx, accountAlice, file.ID), errUnavailable)
	overwriteGrantFixtureRow(t, store, accountKey(accountAlice), originalOwner)

	// A wrong job must not make an active account's files eligible for S3
	// cleanup. Dropping this invalid job restores normal sweeps.
	activeJob := retiredEpochKey(accountAlice, owner.Epoch)
	commitCleanupFixtureMutation(t, store, dynamo.Mutation{Key: activeJob, Value: cleanupRecord{Owner: accountAlice, Epoch: owner.Epoch}})
	requireAccountError(t, store.Sweep(ctx, 1), errUnavailable)
	removeCleanupFixtureRow(t, store, activeJob)
	if len(blob.objects) != 1 {
		t.Fatal("bad ownership or retirement evidence removed an active object")
	}

	requireAccountError(t, store.Delete(ctx, accountAlice, file.ID), nil)
	job := retiredFileKey(file.ID)
	originalJob := cleanupRecord{File: file.ID, Owner: accountAlice, Epoch: owner.Epoch}
	for _, malformed := range []cleanupRecord{{File: "bad"}, {File: file.ID, Owner: accountBob, Epoch: owner.Epoch}} {
		overwriteGrantFixtureRow(t, store, job, malformed)
		requireAccountError(t, store.Sweep(ctx, 1), errUnavailable)
	}
	overwriteGrantFixtureRow(t, store, job, originalJob)

	db := store.db
	for _, partition := range []string{"retired", chunkKey(file.ID, 0).Partition} {
		store.db = grantFixtureDB{metadataDB: db, denyQuery: partition}
		requireAccountError(t, store.Sweep(ctx, 1), errUnavailable)
	}
	store.db = grantFixtureDB{metadataDB: db, deny: chunkKey(file.ID, 0)}
	requireAccountError(t, store.Sweep(ctx, 1), errUnavailable)
	store.db = db

	badChunk := dynamo.Key{Partition: chunkKey(file.ID, 0).Partition, ID: "-1"}
	commitCleanupFixtureMutation(t, store, dynamo.Mutation{Key: badChunk, Value: struct{}{}})
	requireAccountError(t, store.Sweep(ctx, 1), errUnavailable)
	removeCleanupFixtureRow(t, store, badChunk)
	if len(blob.objects) != 1 {
		t.Fatal("unavailable cleanup metadata removed the object")
	}
	requireAccountError(t, store.Sweep(ctx, 1), nil)

	store.db = grantFixtureDB{metadataDB: db, denyQuery: grantKey(file.ID, accountBob).Partition}
	requireAccountError(t, store.Sweep(ctx, 1), errUnavailable)
	store.db = db
	grant := grantKey(file.ID, accountBob)
	var granted grantRecord
	_, err = db.Get(ctx, grant, &granted)
	requireAccountError(t, err, nil)
	overwriteGrantFixtureRow(t, store, grant, grantRecord{})
	requireAccountError(t, store.Sweep(ctx, 1), errUnavailable)
	overwriteGrantFixtureRow(t, store, grant, granted)
	visibility := visibleKey(accountBob, grantee.Epoch, file.ID)
	store.db = grantFixtureDB{metadataDB: db, deny: visibility}
	requireAccountError(t, store.Sweep(ctx, 1), errUnavailable)
	store.db = db
	removeCleanupFixtureRow(t, store, visibility)
	requireAccountError(t, store.Sweep(ctx, 2), nil)
	_, err = store.db.Get(ctx, job, new(cleanupRecord))
	requireAccountError(t, err, dynamo.ErrNotFound)
}

func commitCleanupFixtureMutation(t *testing.T, store *Store, mutation dynamo.Mutation) {
	t.Helper()
	requireAccountError(t, store.run(t.Context(), func(_ context.Context, view *snapshot) error {
		view.mutations = append(view.mutations, mutation)
		return nil
	}), nil)
}

func removeCleanupFixtureRow(t *testing.T, store *Store, key dynamo.Key) {
	t.Helper()
	version, err := store.db.Get(t.Context(), key, new(json.RawMessage))
	requireAccountError(t, err, nil)
	commitCleanupFixtureMutation(t, store, dynamo.Mutation{Key: key, Version: version, Delete: true})
}

func TestDocumentsCleanupReconcilesWorkersAfterBlobFence(t *testing.T) {
	ctx := t.Context()
	store, blob, _ := newFileStoreFixture(t, testunit.Open(t))
	alice := enrollGrantAccount(t, store, accountAlice)
	peer := peerFileStore(t, store)
	db := store.db
	for _, scenario := range []string{"peer already removed row", "lookup unavailable", "revision altered"} {
		t.Run(scenario, func(t *testing.T) {
			file := uploadFixtureFile(t, store, alice, bytes.Repeat([]byte{0x89}, 18))
			requireAccountError(t, store.Delete(ctx, accountAlice, file.ID), nil)
			key := chunkKey(file.ID, 0)
			var original chunkRecord
			_, err := store.db.Get(ctx, key, &original)
			requireAccountError(t, err, nil)
			blob.afterRetire = func(string) {
				blob.afterRetire = nil
				switch scenario {
				case "peer already removed row":
					requireAccountError(t, peer.Sweep(ctx, 1), nil)
				case "lookup unavailable":
					store.db = grantFixtureDB{metadataDB: db, deny: key}
				case "revision altered":
					changed := original
					changed.Version = "intervening-revision"
					overwriteGrantFixtureRow(t, store, key, changed)
				}
			}
			want := errUnavailable
			if scenario == "peer already removed row" {
				want = nil
			}
			requireAccountError(t, store.Sweep(ctx, 1), want)
			store.db = db
			if scenario == "revision altered" {
				overwriteGrantFixtureRow(t, store, key, original)
			}
			requireAccountError(t, store.Sweep(ctx, 8), nil)
			if len(blob.objects) != 0 {
				t.Fatal("cleanup did not complete after reconciling metadata")
			}
		})
	}
}
