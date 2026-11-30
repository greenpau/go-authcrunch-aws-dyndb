package oauthlogin

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch/pkg/idp/oauth"
)

func TestE2EOAuthClaimUsesOneDynamoDBTimeout(t *testing.T) {
	conn, delayed := testdynamo.Delay(t, testdynamo.Config(t), "GetItem", 1100*time.Millisecond)
	conn.Timeout = 2 * time.Second
	store, err := New(t.Context(), &Config{Name: "timeout", DynamoDB: conn})
	assertError(t, err, nil)
	t.Cleanup(func() { _ = store.Close() })
	value := transaction(time.Now())
	assertError(t, store.Create(t.Context(), "timeout", value), nil)

	delayed.Enabled.Store(true)
	claimed, err := store.Claim(t.Context(), "timeout", value.State, value.Binding, "slow")
	delayed.Enabled.Store(false)
	if claimed != (oauth.LoginTransaction{}) || !errors.Is(err, oauth.ErrLoginUnavailable) ||
		!errors.Is(err, context.DeadlineExceeded) || delayed.Requests.Load() != 2 {
		t.Fatal("claim did not share its DynamoDB budget across both record reads", err)
	}
	stillPending, err := store.Get(t.Context(), "timeout", value.State)
	if err != nil || stillPending.Claim != "" {
		t.Fatal("timed-out acquisition staged an OAuth claim", err)
	}
	claimed, err = store.Claim(t.Context(), "timeout", value.State, value.Binding, "retry")
	if err != nil || claimed.Claim != "retry" {
		t.Fatal("definitively unclaimed evidence could not be claimed", err)
	}
	assertError(t, store.Complete(t.Context(), "timeout", value.State, "retry"), nil)
}
