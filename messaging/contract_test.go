package messaging

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/emersion/go-smtp"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	authmessaging "github.com/greenpau/go-authcrunch/pkg/messaging"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestOutboxReadinessAndFaults(t *testing.T) {
	f := testunit.New(t)
	ctx := t.Context()
	cfg := &Config{Name: "queue", DynamoDB: f.Config}
	if err := (*Config)(nil).Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	for _, bad := range []*Config{nil, {}, {Name: "bad\nname", DynamoDB: f.Config}} {
		if _, err := New(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid config passed", err)
		}
		if _, err := NewWithClient(ctx, bad, f.Client); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid borrowed config passed", err)
		}
	}
	if _, err := NewWithClient(ctx, cfg, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil connection accepted", err)
	}
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "DescribeTable" {
			return testunit.Failure(400, "ResourceNotFoundException")
		}
		return 0, nil
	})
	if _, err := New(ctx, cfg); !errors.Is(err, ErrUnavailable) {
		t.Fatal("constructor assumed missing table exists", err)
	}
	if _, err := NewWithClient(ctx, cfg, f.Client); !errors.Is(err, ErrUnavailable) {
		t.Fatal("borrowed constructor assumed missing table exists", err)
	}
	f.Before(nil)
	box, err := New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if box.Kind() != Kind || box.AsMap()["name"] != cfg.Name || len(box.AsMap()) != 2 || (*Outbox)(nil).AsMap() != nil {
		t.Fatal("unexpected runtime metadata")
	}
	if err := box.CheckReady(ctx); err != nil {
		t.Fatal("empty queue must be ready", err)
	}
	if msg, err := box.Claim(ctx); msg != nil || !errors.Is(err, ErrEmpty) {
		t.Fatal("empty queue returned delivery", err)
	}
	if err := box.Send(nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("empty message persisted", err)
	}
	if err := box.Send(&authmessaging.SendInput{Subject: "bad\nsubject"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("malformed message persisted", err)
	}
	if err := box.Acknowledge(ctx, 0, "bad"); !errors.Is(err, ErrLease) {
		t.Fatal("malformed lease accepted", err)
	}
	input := &authmessaging.SendInput{Subject: "unit queue", Body: "body", Recipients: []string{"alice@example.test"}}
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "GetItem" {
			return testunit.Failure(400, "ResourceNotFoundException")
		}
		return 0, nil
	})
	if err := box.CheckReady(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("read failure did not affect readiness", err)
	}
	if err := box.Send(input); !errors.Is(err, ErrUnavailable) {
		t.Fatal("quota failure admitted work", err)
	}
	if msg, err := box.Claim(ctx); msg != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("read failure produced a lease", err)
	}
	if err := box.Release(ctx, 1, strings.Repeat("a", 26)); !errors.Is(err, ErrUnavailable) {
		t.Fatal("failed lookup released lease", err)
	}
	f.Before(nil)
	if err := box.store.Commit(ctx, dynamo.Mutation{Key: stateKey, Value: queueState{Count: -1}}); err != nil {
		t.Fatal(err)
	}
	if err := box.Send(input); !errors.Is(err, ErrUnavailable) {
		t.Fatal("invalid queue state admitted work", err)
	}
	ver, err := box.store.Get(ctx, stateKey, new(queueState))
	if err != nil {
		t.Fatal(err)
	}
	if err := box.store.Commit(ctx, dynamo.Mutation{Key: stateKey, Version: ver, Value: queueState{}}); err != nil {
		t.Fatal(err)
	}
	n := new(atomic.Int32)
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "TransactWriteItems" && n.Add(1) == 1 {
			return 400, map[string]any{"__type": "TransactionCanceledException", "CancellationReasons": []map[string]string{{"Code": "ConditionalCheckFailed"}}}
		}
		return 0, nil
	})
	if err := box.Send(input); err != nil || n.Load() != 2 {
		t.Fatal("known conflict did not retry", err)
	}
	for _, badOp := range []string{"Query", "TransactWriteItems"} {
		f.Before(func(op string, _ []byte) (int, any) {
			if op == badOp {
				return testunit.Failure(400, "ResourceNotFoundException")
			}
			return 0, nil
		})
		if msg, err := box.Claim(ctx); msg != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatal("failed claim produced a lease", err)
		}
	}
	f.Before(nil)
	msg, err := box.Claim(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.Before(func(op string, raw []byte) (int, any) {
		if op == "GetItem" && bytes.Contains(raw, []byte(`"queue_state"`)) {
			return testunit.Failure(400, "ResourceNotFoundException")
		}
		return 0, nil
	})
	if err := box.Acknowledge(ctx, msg.ID, msg.Lease); !errors.Is(err, ErrUnavailable) {
		t.Fatal("failed counter read accepted completion", err)
	}
	f.Before(nil)
	if err := box.Close(); err != nil {
		t.Fatal(err)
	}
	if err := box.CheckReady(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed queue ready", err)
	}
	if err := box.Send(input); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed queue accepted work", err)
	}
	if _, err := box.Claim(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed queue claimed work", err)
	}
	if err := box.Release(ctx, msg.ID, msg.Lease); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed queue released work", err)
	}
}

func TestOutboxPaginationAndCorruptMessage(t *testing.T) {
	f := testunit.New(t)
	box, err := New(t.Context(), &Config{Name: "queue", DynamoDB: f.Config})
	if err != nil {
		t.Fatal(err)
	}
	input := &authmessaging.SendInput{Subject: "fast", Body: "body", Recipients: []string{"alice@example.test"}}
	for range 33 {
		if err := box.Send(input); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 33; i++ {
		msg, err := box.Claim(t.Context())
		if err != nil || msg == nil || msg.ID != int64(i) {
			t.Fatal("outbox did not walk past active leases in FIFO order", i, err)
		}
	}
	if _, err := box.Claim(t.Context()); !errors.Is(err, ErrEmpty) {
		t.Fatal("no work should remain claimable", err)
	}
	key := box.messageKey(1)
	ver, err := box.store.Get(t.Context(), key, new(messageRecord))
	if err != nil {
		t.Fatal(err)
	}
	if err := box.store.Commit(t.Context(), dynamo.Mutation{Key: key, Version: ver, Value: messageRecord{}}); err != nil {
		t.Fatal(err)
	}
	if msg, err := box.Claim(t.Context()); msg != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("corrupt queue item produced delivery", err)
	}
	if err := box.Acknowledge(t.Context(), 1, strings.Repeat("a", 26)); !errors.Is(err, ErrUnavailable) {
		t.Fatal("corrupt queue item acknowledged", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := retryConflicts(ctx, func() error { return dynamo.ErrConflict }); !errors.Is(err, context.Canceled) {
		t.Fatal("conflict retry ignored cancellation", err)
	}
}

func TestWorkerDoesNotAcknowledgeBeforeAcceptance(t *testing.T) {
	f := testunit.New(t)
	box := workerOutbox(t, f.Client)
	if w, err := StartSMTPWorker(nil, nil, nil, nil); w != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("nil outbox started", err)
	}
	if w, err := StartSMTPWorker(box, nil, nil, nil); w != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid transport started", err)
	}
	if err := (*Worker)(nil).Close(); err != nil {
		t.Fatal(err)
	}
	log, observed := observer.New(zap.WarnLevel)
	logger := zap.New(log)
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "GetItem" {
			return testunit.Failure(400, "ResourceNotFoundException")
		}
		return 0, nil
	})
	if deliver(t.Context(), box, nil, logger) || observed.FilterMessage("DynamoDB outbox claim failed").Len() != 1 {
		t.Fatal("claim failure kicked off delivery")
	}
	f.Before(nil)
	socket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := socket.Addr().String()
	_ = socket.Close()
	transport, err := newSMTPTransport(&authmessaging.EmailProvider{
		Name: "fixture", Address: address, Protocol: "smtp", Passwordless: true, SenderEmail: "mail@example.test",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if deliver(t.Context(), box, transport, logger) || observed.FilterMessage("DynamoDB outbox delivery failed").Len() != 1 {
		t.Fatal("failed delivery acknowledged")
	}
	state, _, err := box.readState(t.Context())
	if err != nil || state.Count != 1 {
		t.Fatal("failed message was dropped", err)
	}
}

func TestWorkerHandlesUncertainAcknowledgement(t *testing.T) {
	f := testunit.New(t)
	box := workerOutbox(t, f.Client)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	captured := make(chan capturedMail, 1)
	server := smtp.NewServer(smtp.BackendFunc(func(*smtp.Conn) (smtp.Session, error) {
		return &deliverySession{out: captured}, nil
	}))
	defer server.Close()
	go func() { _ = server.Serve(listener) }()
	transport, err := newSMTPTransport(&authmessaging.EmailProvider{
		Name: "fixture", Address: listener.Addr().String(), Protocol: "smtp", Passwordless: true, SenderEmail: "mail@example.test",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.Before(func(op string, body []byte) (int, any) {
		if op == "TransactWriteItems" && bytes.Contains(body, []byte(`"Delete"`)) {
			return testunit.Failure(500, "InternalServerError")
		}
		return 0, nil
	})
	log, observed := observer.New(zap.WarnLevel)
	if deliver(t.Context(), box, transport, zap.New(log)) || observed.FilterMessage("DynamoDB outbox acknowledgement failed").Len() != 1 {
		t.Fatal("uncertain acknowledgement was treated as definitive")
	}
	select {
	case <-captured:
	default:
		t.Fatal("acknowledgement attempted without SMTP acceptance")
	}
	if _, err := box.Claim(t.Context()); !errors.Is(err, ErrEmpty) {
		t.Fatal("uncertain acknowledgement released an active lease", err)
	}
}
