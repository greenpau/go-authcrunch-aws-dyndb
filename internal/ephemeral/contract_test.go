package ephemeral

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
)

func conflict() (int, any) {
	return 400, map[string]any{"__type": "TransactionCanceledException", "CancellationReasons": []map[string]string{
		{"Code": "ConditionalCheckFailed"},
	}}
}

func fixtureStore(t *testing.T, capacity int) (*testunit.Fixture, *Store) {
	t.Helper()
	f := testunit.New(t)
	db, err := f.Client.Scope("test", "pending")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(t.Context(), db, capacity, f.Config.Timeout)
	if err != nil {
		t.Fatal(err)
	}
	return f, s
}

func TestConditionalLifecycle(t *testing.T) {
	f, s := fixtureStore(t, 1)
	ctx := t.Context()
	expires := time.Now().Add(time.Minute).Unix()
	if err := s.CheckReady(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := New(ctx, s.db, 2, s.timeout); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("accepted contradictory capacity", err)
	}
	if err := s.Create(ctx, "first", expires, func() {}); !errors.Is(err, dynamo.ErrInvalid) {
		t.Fatal("unserializable payload created", err)
	}
	triggers := new(atomic.Int32)
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "TransactWriteItems" && triggers.Add(1) == 1 {
			return conflict()
		}
		return 0, nil
	})
	if err := s.Create(ctx, "first", expires, "old"); err != nil || triggers.Load() != 2 {
		t.Fatal("known conflict did not permit a retry", err)
	}
	f.Before(nil)
	if err := s.Create(ctx, "another", expires, "value"); !errors.Is(err, ErrFull) {
		t.Fatal("capacity was not enforced", err)
	}
	if version, _, err := s.Get(ctx, "first", new(int)); version != "" || !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("unreadable payload published", err)
	}
	version, deadline, err := s.Get(ctx, "first", new(string))
	if err != nil || deadline != expires {
		t.Fatal(err)
	}
	if err := s.Update(ctx, "first", "", expires, nil); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("missing revision updated record", err)
	}
	if err := s.Update(ctx, "first", version, expires, func() {}); !errors.Is(err, dynamo.ErrInvalid) {
		t.Fatal("invalid replacement committed", err)
	}
	if err := s.Delete(ctx, "first", "", expires); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("missing revision revoked record", err)
	}
	if err := s.Update(ctx, "first", version, expires, "updated"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "first", version, expires); !errors.Is(err, dynamo.ErrConflict) {
		t.Fatal("stale revision revoked current record", err)
	}
	var value string
	version, _, err = s.Get(ctx, "first", &value)
	if err != nil || value != "updated" {
		t.Fatal("unexpected record", value, err)
	}
	triggers.Store(0)
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "TransactWriteItems" && triggers.Add(1) == 1 {
			return conflict()
		}
		return 0, nil
	})
	if err := s.Delete(ctx, "first", version, expires); err != nil || triggers.Load() != 2 {
		t.Fatal("transient contention lost cleanup", err)
	}
	f.Before(nil)
	if _, _, err := s.Get(ctx, "first", &value); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("revoked record still available", err)
	}
	if err := s.Create(ctx, "another", expires, "fresh"); err != nil {
		t.Fatal("delete did not release capacity", err)
	}
}

func TestDeleteAfterConcurrentRetirementAndReadmission(t *testing.T) {
	_, s := fixtureStore(t, 1)
	ctx := t.Context()
	expires := time.Now().Add(time.Minute).Unix()
	if err := s.Create(ctx, "state", expires, "first"); err != nil {
		t.Fatal(err)
	}
	old, _, err := s.Get(ctx, "state", new(string))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "state", old, expires); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "state", old, expires); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("no record remained after the competing retirement", err)
	}
	if err := s.Create(ctx, "state", expires+10, "second"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "state", old, expires); !errors.Is(err, dynamo.ErrConflict) {
		t.Fatal("a stale deletion did not recognize readmission", err)
	}
	var value string
	if _, _, err := s.Get(ctx, "state", &value); err != nil || value != "second" {
		t.Fatal("a stale deletion changed the new record", err)
	}
}

func TestPrunesTTLOrphanAndPreviousIncarnation(t *testing.T) {
	_, s := fixtureStore(t, 4)
	ctx := t.Context()
	now := time.Now()
	expiry := now.Add(-time.Minute).Unix()
	current := now.Add(time.Minute).Unix()
	c, version, err := s.counter(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c.Count = 4
	if err := s.db.Commit(ctx,
		dynamo.Mutation{Key: counterKey, Version: version, Value: c},
		dynamo.Mutation{Key: indexKey("gone", expiry), Value: index{ID: "gone", Expires: expiry}},
		dynamo.Mutation{Key: indexKey("gone", expiry+1), Value: index{ID: "gone", Expires: expiry + 1}},
		dynamo.Mutation{Key: indexKey("reused", expiry), Value: index{ID: "reused", Expires: expiry}},
		dynamo.Mutation{Key: indexKey("reused", current), Value: index{ID: "reused", Expires: current}},
		dynamo.Mutation{Key: recordKey("reused"), Value: record{Expires: current, Payload: json.RawMessage(`"current"`)}},
	); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, "fresh", current, "fresh"); err != nil {
		t.Fatal(err)
	}
	var value string
	if _, _, err := s.Get(ctx, "reused", &value); err != nil || value != "current" {
		t.Fatal("cleanup discarded live incarnation", value, err)
	}
	c, _, err = s.counter(ctx)
	if err != nil || c.Count != 2 {
		t.Fatal("expired slots were not released", c, err)
	}
	if _, err := s.db.Get(ctx, indexKey("gone", expiry), new(index)); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("orphan expiry index survived", err)
	}
}

func TestEphemeralRejectsFaultsAndIncoherentState(t *testing.T) {
	f, s := fixtureStore(t, 2)
	ctx := t.Context()
	expiry := time.Now().Add(time.Minute).Unix()
	if err := s.Create(ctx, "record", expiry, "value"); err != nil {
		t.Fatal(err)
	}
	version, _, err := s.Get(ctx, "record", new(string))
	if err != nil {
		t.Fatal(err)
	}
	deny := func(op string, predicate func([]byte) bool) {
		f.Before(func(operation string, body []byte) (int, any) {
			if operation == op && (predicate == nil || predicate(body)) {
				return testunit.Failure(400, "ResourceNotFoundException")
			}
			return 0, nil
		})
	}
	match := func(part string) func([]byte) bool {
		return func(body []byte) bool { return bytes.Contains(body, []byte(part)) }
	}
	deny("GetItem", match(`"capacity"`))
	if err := s.Create(ctx, "other", expiry, "value"); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("failed quota read admitted record", err)
	}
	if err := s.Delete(ctx, "record", version, expiry); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("failed quota read deleted record", err)
	}
	deny("GetItem", match(`"other"`))
	if err := s.Create(ctx, "other", expiry, "value"); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("failed collision read admitted record", err)
	}
	deny("Query", nil)
	if err := s.Create(ctx, "other", expiry, "value"); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("failed expiry query admitted record", err)
	}
	deny("GetItem", match("#record"))
	if err := s.Delete(ctx, "record", version, expiry); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("failed expiry read deleted record", err)
	}
	f.Before(nil)

	invalid := index{ID: "wrong", Expires: expiry}
	key := indexKey("record", expiry)
	v, err := s.db.Get(ctx, key, new(index))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Commit(ctx, dynamo.Mutation{Key: key, Version: v, Value: invalid}); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "record", version, expiry); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("bad index deleted live record", err)
	}
	if err := s.Create(ctx, "other", expiry, "value"); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("bad index allowed new record", err)
	}
	if _, _, err := s.Get(ctx, "record", new(string)); err != nil {
		t.Fatal("database fault destroyed record", err)
	}
}

func TestBackoffAndInitializationConflict(t *testing.T) {
	f := testunit.New(t)
	ctx := t.Context()
	db, err := f.Client.Scope("test", "fresh")
	if err != nil {
		t.Fatal(err)
	}
	calls := new(atomic.Int32)
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "TransactWriteItems" && calls.Add(1) <= attempts {
			return conflict()
		}
		return 0, nil
	})
	if _, err := New(ctx, db, 1, f.Config.Timeout); !errors.Is(err, dynamo.ErrUnavailable) || calls.Load() != attempts {
		t.Fatal("bounded initialization contention", calls.Load(), err)
	}
	f.Before(nil)
	s, err := New(ctx, db, 1, f.Config.Timeout)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := wait(cancelled, 3); !errors.Is(err, context.Canceled) {
		t.Fatal("backoff ignored cancellation", err)
	}
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "TransactWriteItems" {
			return conflict()
		}
		return 0, nil
	})
	if err := s.Create(ctx, "admission", time.Now().Add(time.Minute).Unix(), "value"); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("bounded admission contention", err)
	}
	if _, _, err := s.Get(ctx, "admission", new(string)); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("contended write published a record", err)
	}
}

func TestInitializationRechecksCounterAfterPeerAdmission(t *testing.T) {
	f, existing := fixtureStore(t, 1)
	ctx := t.Context()
	expires := time.Now().Add(time.Minute).Unix()
	if err := existing.Create(ctx, "peer-record", expires, "preserved"); err != nil {
		t.Fatal(err)
	}
	var first atomic.Bool
	f.Before(func(op string, body []byte) (int, any) {
		if op == "GetItem" && bytes.Contains(body, []byte(`"capacity"`)) && !first.Swap(true) {
			// Model a read just before the peer initialized and admitted the
			// record that our following Query will observe.
			return 200, struct{}{}
		}
		return 0, nil
	})
	reopened, err := New(ctx, existing.db, 1, existing.timeout)
	if err != nil || reopened == nil || !first.Load() {
		t.Fatal("initialization did not recover from a peer's admission", err)
	}
	if err := reopened.Create(ctx, "extra", expires, "unexpected"); !errors.Is(err, ErrFull) {
		t.Fatal("initialization replaced the peer's occupied counter", err)
	}
}
