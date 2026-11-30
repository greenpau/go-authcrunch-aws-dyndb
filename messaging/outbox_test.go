package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/credentials"
	authmessaging "github.com/greenpau/go-authcrunch/pkg/messaging"
)

func TestMessageValidation(t *testing.T) {
	for _, message := range []Message{
		{},
		{Subject: "bad\nheader", Body: "body", Recipients: []string{"a@example.test"}},
		{Subject: "notice", Body: "\x00", Recipients: []string{"a@example.test"}},
		{Subject: "notice", Body: strings.Repeat("\\", 60000), Recipients: []string{"a@example.test"}},
		{Subject: "notice", Body: "body", Recipients: []string{"Alice <a@example.test>"}},
	} {
		if err := validateMessage(message); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid message accepted", err)
		}
	}
	message := Message{Subject: "notice", Body: "body\n", Recipients: []string{"a@example.test"}}
	if err := validateMessage(message); err != nil {
		t.Fatal(err)
	}
	message.Lease = "runtime-only-lease"
	message.LeaseExpiresAt = 123456789
	data, err := json.Marshal(message)
	if err != nil || strings.Contains(string(data), message.Lease) || strings.Contains(string(data), "123456789") {
		t.Fatal("lease leaked through serialized worker message", err)
	}
}

func TestDynamoDBOutboxLeaseAndSharedCapacity(t *testing.T) {
	checkOutboxLeaseAndSharedCapacity(t, testdynamo.Open(t))
}

func TestOutboxLeaseAndSharedCapacity(t *testing.T) {
	checkOutboxLeaseAndSharedCapacity(t, testunit.Open(t))
}

func checkOutboxLeaseAndSharedCapacity(t *testing.T, db *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	first, err := NewWithClient(ctx, &Config{Name: "first", DynamoDB: db.Config()}, db)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewWithClient(ctx, &Config{Name: "second", DynamoDB: db.Config()}, db)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	input := &authmessaging.SendInput{Subject: "first", Body: "body", Recipients: []string{"alice@example.test"}}
	input.Credentials = &credentials.GenericCredential{Password: "synthetic"}
	if err := first.SendContext(ctx, input); !errors.Is(err, ErrInvalid) {
		t.Fatal("credentials accepted for persistence", err)
	}
	input.Credentials = nil
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := first.SendContext(cancelled, input); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled submission succeeded", err)
	}
	if err := first.SendContext(ctx, input); err != nil {
		t.Fatal(err)
	}
	input.Subject = "next"
	input.Recipients[0] = "bob@example.test"
	if err := first.SendContext(ctx, input); err != nil {
		t.Fatal(err)
	}
	a, err := first.Claim(ctx)
	if err != nil || a.Subject != "first" || a.Recipients[0] != "alice@example.test" {
		t.Fatal("first queued message was not preserved", err)
	}
	b, err := first.Claim(ctx)
	if err != nil || b.Subject != "next" || b.ID <= a.ID {
		t.Fatal("pending message after lease unavailable", err)
	}
	if err := second.Acknowledge(ctx, a.ID, a.Lease); !errors.Is(err, ErrLease) {
		t.Fatal("cross-queue acknowledgement accepted", err)
	}
	if err := first.Release(ctx, a.ID, a.Lease); err != nil {
		t.Fatal(err)
	}
	released, err := first.Claim(ctx)
	if err != nil || released.ID != a.ID || released.Lease == a.Lease {
		t.Fatal("released message did not receive another lease", err)
	}
	if err := first.Acknowledge(ctx, a.ID, a.Lease); !errors.Is(err, ErrLease) {
		t.Fatal("stale acknowledgement accepted", err)
	}
	var record messageRecord
	key := first.messageKey(b.ID)
	version, err := first.store.Get(ctx, key, &record)
	if err != nil {
		t.Fatal(err)
	}
	record.LeaseUntil = time.Now().Add(-time.Second).Unix()
	if err := first.store.Commit(ctx, dynamo.Mutation{Key: key, Version: version, Value: record}); err != nil {
		t.Fatal(err)
	}
	if err := first.Acknowledge(ctx, b.ID, b.Lease); !errors.Is(err, ErrLease) {
		t.Fatal("expired acknowledgement accepted", err)
	}
	expired, err := first.Claim(ctx)
	if err != nil || expired.ID != b.ID || expired.Lease == b.Lease {
		t.Fatal("expired work unavailable to another worker", err)
	}
	for _, message := range []*Message{released, expired} {
		if err := first.Acknowledge(ctx, message.ID, message.Lease); err != nil {
			t.Fatal(err)
		}
		if err := first.Acknowledge(ctx, message.ID, message.Lease); !errors.Is(err, ErrLease) {
			t.Fatal("repeated acknowledgement accepted", err)
		}
	}
	state, version, err := first.readState(ctx)
	if err != nil || state.Count != 0 || state.LastID != b.ID {
		t.Fatal("counter was not decremented with acknowledged work", err)
	}
	state.Count = maxMessages
	state.LastID = maxMessages
	if err := first.store.Commit(ctx, dynamo.Mutation{Key: stateKey, Version: version, Value: state}); err != nil {
		t.Fatal(err)
	}
	if err := second.SendContext(ctx, input); !errors.Is(err, ErrFull) {
		t.Fatal("queue admitted work past shared capacity", err)
	}
}

func checkCorruptOutboxStateBlocksStartup(t *testing.T, db *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	config := &Config{DynamoDB: db.Config(), Name: "queue"}
	existing, err := NewWithClient(ctx, config, db)
	if err != nil {
		t.Fatal(err)
	}
	defer existing.Close()
	if err := existing.SendContext(ctx, &authmessaging.SendInput{
		Subject: "already delivered", Body: "body", Recipients: []string{"alice@example.test"},
	}); err != nil {
		t.Fatal(err)
	}
	delivered, err := existing.Claim(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := existing.Acknowledge(ctx, delivered.ID, delivered.Lease); err != nil {
		t.Fatal(err)
	}
	input := &authmessaging.SendInput{Subject: "original", Body: "body", Recipients: []string{"alice@example.test"}}
	if err := existing.SendContext(ctx, input); err != nil {
		t.Fatal(err)
	}
	state, _, err := existing.readState(ctx)
	if err != nil {
		t.Fatal(err)
	}

	for _, bad := range []struct {
		name  string
		value any
	}{
		{"inconsistent count", queueState{Count: 5, LastID: 2}},
		{"null state", json.RawMessage("null")},
		{"empty state", json.RawMessage("{}")},
		{"missing count", map[string]int{"last_id": 1}},
		{"missing last id", map[string]int{"count": 0}},
		{"null count", map[string]any{"count": nil, "last_id": 1}},
		{"zero count", queueState{LastID: state.LastID}},
		{"missing state", nil},
	} {
		t.Run(bad.name, func(t *testing.T) {
			version, err := existing.store.Get(ctx, stateKey, new(json.RawMessage))
			if err != nil {
				t.Fatal(err)
			}
			if err := existing.store.Commit(ctx, dynamo.Mutation{
				Key: stateKey, Version: version, Value: bad.value, Delete: bad.value == nil,
			}); err != nil {
				t.Fatal(err)
			}
			version, err = existing.store.Get(ctx, stateKey, new(json.RawMessage))
			if bad.value == nil {
				if !errors.Is(err, dynamo.ErrNotFound) {
					t.Fatal("test did not remove metadata", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if outbox, err := NewWithClient(ctx, config, db); outbox != nil || !errors.Is(err, ErrUnavailable) {
				t.Error("published an outbox with corrupt queue metadata", err)
				_ = outbox.Close()
			}
			if err := existing.SendContext(ctx, input); !errors.Is(err, ErrUnavailable) {
				t.Fatal("invalid queue metadata admitted more work", err)
			}
			if message, err := existing.Claim(ctx); message != nil || !errors.Is(err, ErrUnavailable) {
				t.Fatal("invalid queue metadata obscured pending work", err)
			}
			if err := existing.store.Commit(ctx, dynamo.Mutation{Key: stateKey, Version: version, Value: state}); err != nil {
				t.Fatal("rejected operations changed queue metadata", err)
			}
		})
	}
	message, err := existing.Claim(ctx)
	if err != nil || message == nil || message.ID != 2 || message.Subject != input.Subject {
		t.Fatal("queue metadata rejection displaced the previous message", err)
	}
	if err := existing.Acknowledge(ctx, message.ID, message.Lease); err != nil {
		t.Fatal(err)
	}
	if message, err := existing.Claim(ctx); message != nil || !errors.Is(err, ErrEmpty) {
		t.Fatal("rejected operations left unexpected queued messages", err)
	}
}

func TestCorruptOutboxStateBlocksStartup(t *testing.T) {
	checkCorruptOutboxStateBlocksStartup(t, testunit.Open(t))
}

func TestDynamoDBCorruptOutboxStateBlocksStartup(t *testing.T) {
	checkCorruptOutboxStateBlocksStartup(t, testdynamo.Open(t))
}

func TestOutboxReadinessRetriesConcurrentFirstAdmission(t *testing.T) {
	f := testunit.New(t)
	ctx := t.Context()
	config := &Config{DynamoDB: f.Config, Name: "queue"}
	producer, err := NewWithClient(ctx, config, f.Client)
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close()
	var sent atomic.Bool
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "Query" && sent.CompareAndSwap(false, true) {
			input := &authmessaging.SendInput{Subject: "pending", Body: "body", Recipients: []string{"alice@example.test"}}
			if err := producer.SendContext(ctx, input); err != nil {
				t.Error("concurrent admission failed", err)
			}
		}
		return 0, nil
	})
	consumer, err := NewWithClient(ctx, config, f.Client)
	if consumer == nil || err != nil || !sent.Load() {
		t.Fatal("readiness did not reconcile concurrent initialization", err)
	}
	defer consumer.Close()
	if message, err := consumer.Claim(ctx); err != nil || message == nil || message.Subject != "pending" {
		t.Fatal("concurrent admission was not preserved", err)
	}
}
