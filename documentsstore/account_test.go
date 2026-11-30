package documentsstore

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

const (
	accountAlice = "00000000-0000-0000-0000-000000000001"
	accountBob   = "00000000-0000-0000-0000-000000000002"
	accountCarol = "00000000-0000-0000-0000-000000000003"
)

func newAccountFixture(t *testing.T, client *dynamo.Client, maxKeys int) *Store {
	t.Helper()
	db, err := client.Scope("documents", "account-test")
	requireAccountError(t, err, nil)
	meta, err := openMetadata(t.Context(), db, newDocumentID(), 5*time.Second)
	requireAccountError(t, err, nil)
	store := &Store{metadata: meta, limits: documents.Config{MaxKeys: maxKeys}, now: time.Now}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func requireAccountError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error %v, want %v", err, want)
	}
}

func accountFixtureKey(t *testing.T, userID string) documents.Key {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	requireAccountError(t, err, nil)
	public := key.PublicKey().Bytes()
	digest := sha256.Sum256(public)
	return documents.Key{
		UserID: userID, KeyID: base64.RawURLEncoding.EncodeToString(digest[:]), PublicKey: base64.RawURLEncoding.EncodeToString(public),
		Vault: &documents.Vault{Salt: accountFixtureEncoding(32), Nonce: accountFixtureEncoding(12), Ciphertext: accountFixtureEncoding(48)},
	}
}

func accountFixtureEncoding(size int) string {
	return base64.RawURLEncoding.EncodeToString(make([]byte, size))
}

func TestDocumentsIdentityAndKeyLifecycle(t *testing.T) {
	store := newAccountFixture(t, testunit.Open(t), 2)
	ctx := t.Context()
	aliceKey := accountFixtureKey(t, accountAlice)
	bobKey := accountFixtureKey(t, accountBob)
	requireAccountError(t, store.BindIdentity(ctx, "not-a-user", "accounts", "staff"), documents.ErrInvalid)
	requireAccountError(t, store.BindIdentity(ctx, accountAlice, " bad", "staff"), documents.ErrInvalid)
	requireAccountError(t, store.BindIdentity(ctx, accountAlice, "accounts", ""), documents.ErrInvalid)
	requireAccountError(t, store.RegisterKey(ctx, accountAlice, aliceKey), documents.ErrNotFound)
	requireAccountError(t, store.ResetKey(ctx, accountAlice, aliceKey.KeyID), nil)
	requireAccountError(t, store.ResetKey(ctx, accountAlice, "bad"), documents.ErrInvalid)
	requireAccountError(t, store.BindIdentity(ctx, accountAlice, "accounts", "staff"), nil)
	requireAccountError(t, store.BindIdentity(ctx, accountAlice, "accounts", "staff"), nil)
	requireAccountError(t, store.BindIdentity(ctx, accountAlice, "other", "staff"), documents.ErrIdentityConflict)
	requireAccountError(t, store.BindIdentity(ctx, accountAlice, "accounts", "other"), documents.ErrIdentityConflict)
	requireAccountError(t, store.BindIdentity(ctx, accountBob, "accounts", "staff"), nil)
	requireAccountError(t, store.BindIdentity(ctx, accountCarol, "accounts", "staff"), documents.ErrQuota)
	if key, err := store.GetKey(ctx, accountBob, accountAlice); key != (documents.Key{}) || !errors.Is(err, documents.ErrNotFound) {
		t.Fatal("a permanent identity reservation returned key data", err)
	}
	_, err := store.GetKey(ctx, "bad", accountAlice)
	requireAccountError(t, err, documents.ErrInvalid)
	requireAccountError(t, store.RegisterKey(ctx, accountBob, aliceKey), documents.ErrInvalid)
	requireAccountError(t, store.RegisterKey(ctx, accountAlice, aliceKey), nil)
	first, revision, err := store.account(ctx, accountAlice)
	requireAccountError(t, err, nil)
	if !documents.ValidID(first.Epoch) {
		t.Fatal("registration did not acquire a canonical epoch")
	}
	requireAccountError(t, store.RegisterKey(ctx, accountAlice, aliceKey), nil)
	retry, retryRevision, err := store.account(ctx, accountAlice)
	requireAccountError(t, err, nil)
	if retry.Epoch != first.Epoch || retryRevision != revision {
		t.Fatal("an exact retry replaced the registration")
	}
	change := aliceKey
	vault := *aliceKey.Vault
	vault.Nonce = base64.RawURLEncoding.EncodeToString([]byte("different-nc"))
	change.Vault = &vault
	requireAccountError(t, store.RegisterKey(ctx, accountAlice, change), documents.ErrConflict)
	limited := &Store{metadata: store.metadata, limits: documents.Config{MaxKeys: 1}, now: time.Now}
	requireAccountError(t, limited.RegisterKey(ctx, accountBob, bobKey), documents.ErrQuota)
	requireAccountError(t, store.RegisterKey(ctx, accountBob, bobKey), nil)
	public, err := store.GetKey(ctx, accountBob, accountAlice)
	requireAccountError(t, err, nil)
	if public.UserID != accountAlice || public.KeyID != aliceKey.KeyID || public.PublicKey != aliceKey.PublicKey || public.Vault != nil {
		t.Fatal("the recipient lookup did not return exactly the public key")
	}
	private, err := store.GetKey(ctx, accountAlice, accountAlice)
	requireAccountError(t, err, nil)
	if private.Vault == nil || *private.Vault != *aliceKey.Vault {
		t.Fatal("the owner did not receive the exact encrypted vault")
	}
	private.Vault.Nonce = "invalid"
	again, err := store.GetKey(ctx, accountAlice, accountAlice)
	requireAccountError(t, err, nil)
	if again.Vault == nil || *again.Vault != *aliceKey.Vault {
		t.Fatal("the returned vault aliased stored data")
	}

	// Model reservations already charged by the file transaction. A reset
	// deducts only this account's generation from the portal totals.
	err = store.run(ctx, func(ctx context.Context, view *snapshot) error {
		for id, size := range map[string]int64{accountAlice: 35, accountBob: 29} {
			account, revision, err := store.account(ctx, id)
			if err != nil {
				return err
			}
			account.Usage = usage{Files: 1, Bytes: size}
			view.control.Usage.Files++
			view.control.Usage.Bytes += size
			view.mutations = append(view.mutations, dynamo.Mutation{Key: accountKey(id), Version: revision, Value: account})
		}
		return nil
	})
	requireAccountError(t, err, nil)
	requireAccountError(t, store.ResetKey(ctx, accountAlice, bobKey.KeyID), documents.ErrConflict)
	requireAccountError(t, store.ResetKey(ctx, accountAlice, aliceKey.KeyID), nil)
	requireAccountError(t, store.ResetKey(ctx, accountAlice, aliceKey.KeyID), nil)
	control, _, err := store.control(ctx)
	requireAccountError(t, err, nil)
	if control.Usage != (usage{Files: 1, Bytes: 29}) || control.Keys != 1 || control.Sources != 2 {
		t.Fatalf("reset did not release exact key and usage reservations: %+v", control)
	}
	var retired cleanupRecord
	_, err = store.db.Get(ctx, retiredEpochKey(accountAlice, first.Epoch), &retired)
	requireAccountError(t, err, nil)
	if retired != (cleanupRecord{Owner: accountAlice, Epoch: first.Epoch}) {
		t.Fatalf("unexpected cleanup job: %+v", retired)
	}
	bound, _, err := store.account(ctx, accountAlice)
	requireAccountError(t, err, nil)
	if bound.Backend != "accounts" || bound.Realm != "staff" || bound.Key != nil || bound.Epoch != "" || bound.Usage != (usage{}) {
		t.Fatal("reset changed source ownership or retained old authority")
	}
	requireAccountError(t, store.BindIdentity(ctx, accountAlice, "other", "staff"), documents.ErrIdentityConflict)
	requireAccountError(t, store.BindIdentity(ctx, accountCarol, "accounts", "staff"), documents.ErrQuota)
	replacement := accountFixtureKey(t, accountAlice)
	requireAccountError(t, store.RegisterKey(ctx, accountAlice, replacement), nil)
	requireAccountError(t, store.ResetKey(ctx, accountAlice, aliceKey.KeyID), documents.ErrConflict)
	reenrolled, _, err := store.account(ctx, accountAlice)
	requireAccountError(t, err, nil)
	if reenrolled.Epoch == first.Epoch || reenrolled.Key == nil || reenrolled.Key.KeyID != replacement.KeyID {
		t.Fatal("replacement retained old authority or was removed by a stale reset")
	}
	peer, err := openMetadata(ctx, store.db, store.binding, store.timeout)
	requireAccountError(t, err, nil)
	peerStore := &Store{metadata: peer, limits: store.limits, now: time.Now}
	defer peerStore.Close()
	if key, err := peerStore.GetKey(ctx, accountAlice, accountAlice); err != nil || key.KeyID != replacement.KeyID {
		t.Fatal("the replacement registration did not survive a new handle", err)
	}
	_, err = store.GetKey(ctx, accountCarol, accountCarol)
	requireAccountError(t, err, documents.ErrNotFound)
}

func TestDocumentsAccountRejectsDamagedRows(t *testing.T) {
	store := newAccountFixture(t, testunit.Open(t), 5)
	ctx := t.Context()
	key := accountFixtureKey(t, accountAlice)
	requireAccountError(t, store.BindIdentity(ctx, accountAlice, "accounts", "staff"), nil)
	requireAccountError(t, store.RegisterKey(ctx, accountAlice, key), nil)
	saved, revision, err := store.account(ctx, accountAlice)
	requireAccountError(t, err, nil)
	encoded, err := json.Marshal(saved)
	requireAccountError(t, err, nil)
	for _, corruption := range []struct{ field, data string }{
		{"Backend", `null`}, {"Realm", `" staff"`}, {"Epoch", ""}, {"Epoch", `null`}, {"Epoch", `"invalid"`},
		{"Key", ""}, {"Key", `null`}, {"Key", `true`}, {"Key", `{"key_id":"wrong"}`},
		{"Usage", ""}, {"Usage", `null`}, {"Usage", `{"Files":1,"Bytes":15}`},
		{"Usage", `{"Files":100001,"Bytes":1600016}`},
	} {
		t.Run(corruption.field+corruption.data, func(t *testing.T) {
			var fields map[string]json.RawMessage
			requireAccountError(t, json.Unmarshal(encoded, &fields), nil)
			if corruption.data == "" {
				delete(fields, corruption.field)
			} else {
				fields[corruption.field] = json.RawMessage(corruption.data)
			}
			requireAccountError(t, store.db.Commit(ctx, dynamo.Mutation{Key: accountKey(accountAlice), Version: revision, Value: fields}), nil)
			defer func() {
				corruptRevision, err := store.db.Get(ctx, accountKey(accountAlice), new(json.RawMessage))
				requireAccountError(t, err, nil)
				requireAccountError(t, store.db.Commit(ctx, dynamo.Mutation{Key: accountKey(accountAlice), Version: corruptRevision, Value: saved}), nil)
				_, revision, err = store.account(ctx, accountAlice)
				requireAccountError(t, err, nil)
			}()
			if row, err := store.GetKey(ctx, accountAlice, accountAlice); row != (documents.Key{}) || !errors.Is(err, errUnavailable) {
				t.Fatal("damaged registration published key data", err)
			}
			requireAccountError(t, store.BindIdentity(ctx, accountAlice, "accounts", "staff"), errUnavailable)
			requireAccountError(t, store.ResetKey(ctx, accountAlice, key.KeyID), errUnavailable)
		})
	}
	_, _, err = store.account(ctx, "bad")
	requireAccountError(t, err, documents.ErrInvalid)
}

func TestDocumentsAccountResetRejectsInconsistentUsage(t *testing.T) {
	store := newAccountFixture(t, testunit.Open(t), 5)
	ctx := t.Context()
	key := accountFixtureKey(t, accountAlice)
	requireAccountError(t, store.BindIdentity(ctx, accountAlice, "accounts", "staff"), nil)
	requireAccountError(t, store.RegisterKey(ctx, accountAlice, key), nil)
	account, revision, err := store.account(ctx, accountAlice)
	requireAccountError(t, err, nil)
	account.Usage = usage{Files: 1, Bytes: 17}
	requireAccountError(t, store.db.Commit(ctx, dynamo.Mutation{Key: accountKey(accountAlice), Version: revision, Value: account}), nil)
	requireAccountError(t, store.ResetKey(ctx, accountAlice, key.KeyID), errUnavailable)
	if _, err := store.db.Get(ctx, retiredEpochKey(accountAlice, account.Epoch), new(cleanupRecord)); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("rejected reset staged a cleanup job", err)
	}
	current, err := store.GetKey(ctx, accountAlice, accountAlice)
	requireAccountError(t, err, nil)
	if current.KeyID != key.KeyID {
		t.Fatal("rejected reset changed the registration")
	}
}

func TestDocumentsAccountRejectsMissingCapacityReservation(t *testing.T) {
	fixture := testunit.New(t)
	store := newAccountFixture(t, fixture.Client, 5)
	ctx := t.Context()
	fixture.Before(func(operation string, _ []byte) (int, any) {
		if operation == "Query" {
			return testunit.Failure(400, "AccessDeniedException")
		}
		return 0, nil
	})
	requireAccountError(t, store.BindIdentity(ctx, accountAlice, "accounts", "staff"), errUnavailable)
	fixture.Before(nil)
	requireAccountError(t, store.BindIdentity(ctx, accountAlice, "accounts", "staff"), nil)
	control, revision, err := store.control(ctx)
	requireAccountError(t, err, nil)
	control.Sources = 0
	requireAccountError(t, store.db.Commit(ctx, dynamo.Mutation{Key: controlKey, Version: revision, Value: control}), nil)
	requireAccountError(t, store.BindIdentity(ctx, accountAlice, "accounts", "staff"), errUnavailable)
	requireAccountError(t, store.BindIdentity(ctx, accountBob, "accounts", "staff"), errUnavailable)
	requireAccountError(t, store.RegisterKey(ctx, accountAlice, accountFixtureKey(t, accountAlice)), errUnavailable)
	_, _, err = store.account(ctx, accountBob)
	requireAccountError(t, err, documents.ErrNotFound)
}

func TestDocumentsIdentityReservationRejectsCompetingSource(t *testing.T) {
	store := newAccountFixture(t, testunit.Open(t), 1)
	ctx := t.Context()
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, source := range []string{"accounts", "other"} {
		go func() {
			<-start
			results <- store.BindIdentity(ctx, accountAlice, source, "staff")
		}()
	}
	close(start)
	successes, conflicts := 0, 0
	for range 2 {
		switch err := <-results; {
		case err == nil:
			successes++
		case errors.Is(err, documents.ErrIdentityConflict):
			conflicts++
		default:
			t.Fatal("unexpected identity reservation result", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("reservation published %d successes and %d conflicts", successes, conflicts)
	}
}
