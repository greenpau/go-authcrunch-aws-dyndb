package ephemeral

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
)

func TestE2EAdmissionWithExpiredBacklog(t *testing.T) {
	checkAdmissionWithExpiredBacklog(t, testdynamo.Open(t))
}

func TestAdmissionWithExpiredBacklog(t *testing.T) {
	checkAdmissionWithExpiredBacklog(t, testunit.Open(t))
}

func TestRejectsInvalidCapacityMetadata(t *testing.T) {
	checkRejectsInvalidCapacityMetadata(t, testunit.Open(t))
}

func TestE2ERejectsInvalidCapacityMetadata(t *testing.T) {
	checkRejectsInvalidCapacityMetadata(t, testdynamo.Open(t))
}

func checkRejectsInvalidCapacityMetadata(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	db, err := client.Scope("test", "capacity-shape")
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(ctx, db, 1, client.Config().Timeout)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Minute).Unix()
	if err := store.Create(ctx, "existing", expires, "kept"); err != nil {
		t.Fatal(err)
	}
	version, _, err := store.Get(ctx, "existing", new(string))
	if err != nil {
		t.Fatal(err)
	}
	valid, counterVersion, err := store.counter(ctx)
	if err != nil || valid.Count != 1 {
		t.Fatal("fixture admission did not reserve capacity", err)
	}
	for _, invalid := range []json.RawMessage{
		json.RawMessage(`{"limit":1}`),
		json.RawMessage(`{"limit":1,"count":null}`),
		json.RawMessage(`{"limit":1,"count":0}`),
		json.RawMessage(`{"count":1}`),
		json.RawMessage(`{"limit":null,"count":1}`),
		json.RawMessage(`null`),
	} {
		if err := db.Commit(ctx, dynamo.Mutation{Key: counterKey, Version: counterVersion, Value: invalid}); err != nil {
			t.Fatal(err)
		}
		if err := store.CheckReady(ctx); !errors.Is(err, dynamo.ErrUnavailable) {
			t.Fatalf("readiness accepted invalid capacity %s: %v", invalid, err)
		}
		if err := store.Create(ctx, "extra", expires, "unexpected"); !errors.Is(err, dynamo.ErrUnavailable) {
			t.Fatalf("admission accepted invalid capacity %s: %v", invalid, err)
		}
		if err := store.Delete(ctx, "existing", version, expires); !errors.Is(err, dynamo.ErrUnavailable) {
			t.Fatalf("deletion accepted invalid capacity %s: %v", invalid, err)
		}
		counterVersion, err = db.Get(ctx, counterKey, new(json.RawMessage))
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Commit(ctx, dynamo.Mutation{Key: counterKey, Version: counterVersion, Value: valid}); err != nil {
		t.Fatal(err)
	}
	var payload string
	if revision, _, err := store.Get(ctx, "existing", &payload); err != nil || revision != version || payload != "kept" {
		t.Fatal("metadata rejection did not preserve the original record", err)
	}
	if err := store.Create(ctx, "extra", expires, "unexpected"); !errors.Is(err, ErrFull) {
		t.Fatal("restored capacity failed to protect admission", err)
	}
	counterVersion, err = db.Get(ctx, counterKey, new(json.RawMessage))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Commit(ctx, dynamo.Mutation{Key: counterKey, Version: counterVersion, Delete: true}); err != nil {
		t.Fatal(err)
	}
	if reopened, err := New(ctx, db, 1, client.Config().Timeout); reopened != nil || !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("missing counter was recreated for an occupied scope", err)
	}
	if err := db.Commit(ctx, dynamo.Mutation{Key: recordKey("existing"), Version: version, Delete: true}); err != nil {
		t.Fatal(err)
	}
	if reopened, err := New(ctx, db, 1, client.Config().Timeout); reopened != nil || !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("missing counter was recreated while the expiry index remained", err)
	}
	if _, err := db.Get(ctx, counterKey, new(json.RawMessage)); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("failed constructor replaced the missing counter", err)
	}
}

func TestUpdatesPreserveAdmissionLifetime(t *testing.T) {
	checkUpdatesPreserveAdmissionLifetime(t, testunit.Open(t))
}

func TestE2EUpdatesPreserveAdmissionLifetime(t *testing.T) {
	checkUpdatesPreserveAdmissionLifetime(t, testdynamo.Open(t))
}

func checkUpdatesPreserveAdmissionLifetime(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	db, err := client.Scope("test", "lifetime")
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(ctx, db, 1, client.Config().Timeout)
	if err != nil {
		t.Fatal(err)
	}
	other, err := dynamo.Open(ctx, client.Config())
	if err != nil {
		t.Fatal(err)
	}
	peerDB, err := other.Scope("test", "lifetime")
	if err != nil {
		t.Fatal(err)
	}
	peer, err := New(ctx, peerDB, 1, other.Config().Timeout)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(2 * time.Minute).Unix()
	if err := store.Create(ctx, "key", expires, "initial"); err != nil {
		t.Fatal(err)
	}
	version, _, err := peer.Get(ctx, "key", new(string))
	if err != nil {
		t.Fatal(err)
	}
	for _, different := range []int64{expires - 30, expires + 30} {
		if err := peer.Update(ctx, "key", version, different, "unexpected"); !errors.Is(err, dynamo.ErrConflict) {
			t.Fatalf("updating with a different deadline returned %v", err)
		}
	}
	if err := peer.Update(ctx, "key", version, expires, "updated"); err != nil {
		t.Fatal(err)
	}
	var payload string
	latest, actualExpiry, err := store.Get(ctx, "key", &payload)
	if err != nil || actualExpiry != expires || payload != "updated" {
		t.Fatal("record and admission deadline diverged", err)
	}
	if err := peer.Update(ctx, "key", version, expires, "stale"); !errors.Is(err, dynamo.ErrConflict) {
		t.Fatalf("updating with a stale revision returned %v", err)
	}
	if err := store.Delete(ctx, "key", latest, expires); err != nil {
		t.Fatal(err)
	}
	if err := peer.Create(ctx, "next", expires, "accepted"); err != nil {
		t.Fatal("retiring updated record did not release capacity", err)
	}
}

func checkAdmissionWithExpiredBacklog(t *testing.T, client *dynamo.Client) {
	t.Helper()
	db, err := client.Scope("test", "expiry")
	if err != nil {
		t.Fatal(err)
	}
	const total = attempts*batch + 1
	const capacity = total + 1
	now := time.Now()
	expires := now.Add(-time.Minute).Unix()
	if err := db.Commit(t.Context(), dynamo.Mutation{Key: counterKey, Value: counter{Limit: capacity, Count: total}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < total; i += 40 {
		var records []dynamo.Mutation
		for j := i; j < min(i+40, total); j++ {
			id := fmt.Sprintf("id-%04d", j)
			records = append(records,
				dynamo.Mutation{Key: recordKey(id), Value: record{Expires: expires, Payload: json.RawMessage(`"old"`)}},
				dynamo.Mutation{Key: indexKey(id, expires), Value: index{ID: id, Expires: expires}},
			)
		}
		if err := db.Commit(t.Context(), records...); err != nil {
			t.Fatal(err)
		}
	}
	s, err := New(t.Context(), db, capacity, client.Config().Timeout)
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("id-%04d", total-1)
	if err := s.Create(t.Context(), id, now.Add(time.Minute).Unix(), "new"); err != nil {
		t.Fatal(err)
	}
	var value string
	if _, _, err := s.Get(t.Context(), id, &value); err != nil || value != "new" {
		t.Fatal(value, err)
	}
	count, _, err := s.counter(t.Context())
	if err != nil || count.Count != total-batch {
		t.Fatal(count, err)
	}
	if err := s.Create(t.Context(), id, now.Add(time.Minute).Unix(), "duplicate"); !errors.Is(err, dynamo.ErrConflict) {
		t.Fatal("active ID must remain occupied", err)
	}
}
