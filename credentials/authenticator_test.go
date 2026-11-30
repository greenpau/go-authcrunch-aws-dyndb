package credentials

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/authproxy"
)

func TestAPIKeyCredentials(t *testing.T) {
	fixture := testunit.New(t)
	ctx := t.Context()
	cfg := Config{Name: "keys", Realm: "staff", DynamoDB: fixture.Config}
	if _, err := New(ctx, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil config should be invalid", err)
	}
	if _, err := New(ctx, &Config{}); !errors.Is(err, ErrInvalid) {
		t.Fatal("empty config should be invalid", err)
	}
	broken := cfg
	broken.DynamoDB.Table = "x"
	if _, err := New(ctx, &broken); !errors.Is(err, dynamo.ErrConfig) {
		t.Fatal("invalid DynamoDB config", err)
	}
	if _, err := NewWithClient(ctx, &cfg, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil client should be invalid", err)
	}
	if _, err := NewWithClient(ctx, &Config{}, fixture.Client); !errors.Is(err, ErrInvalid) {
		t.Fatal("empty config with client should be invalid", err)
	}
	other := cfg
	other.DynamoDB.Namespace = "other"
	if _, err := NewWithClient(ctx, &other, fixture.Client); !errors.Is(err, ErrInvalid) {
		t.Fatal("a different scope may not borrow this client", err)
	}
	fixture.Before(func(string, []byte) (int, any) { return testunit.Failure(400, "ResourceNotFoundException") })
	if _, err := New(ctx, &cfg); !errors.Is(err, ErrUnavailable) {
		t.Fatal("constructor accepted an unavailable table", err)
	}
	if _, err := NewWithClient(ctx, &cfg, fixture.Client); !errors.Is(err, ErrUnavailable) {
		t.Fatal("constructor accepted unavailable quota", err)
	}
	fixture.Before(nil)

	auth, err := New(ctx, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.CheckReady(ctx); err != nil {
		t.Fatal(err)
	}
	meta := auth.GetConfig()
	if auth.GetName() != "keys" || !auth.RequireFreshAuthentication() || meta["realm"] != "staff" || meta["kind"] != "dynamodb" || len(meta) != 3 {
		t.Fatal("invalid consumer metadata", meta)
	}
	expiry := time.Now().Add(time.Hour)
	for _, tc := range []struct {
		sub, email string
		roles      []string
		expiry     time.Time
	}{
		{"", "a@example.test", []string{"staff"}, expiry},
		{"alice", "invalid", []string{"staff"}, expiry},
		{"alice", "Alice <a@example.test>", []string{"staff"}, expiry},
		{"alice", "a@example.test", []string{""}, expiry},
		{"alice", "a@example.test", nil, expiry},
		{"alice", "a@example.test", []string{"staff"}, expiry.Add(31 * 24 * time.Hour)},
		{"alice", "a@example.test", []string{"staff"}, time.Now().Add(-time.Second)},
	} {
		if key, err := auth.Issue(ctx, tc.sub, tc.email, tc.roles, tc.expiry); key != "" || !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid issuance returned", err)
		}
	}
	fixture.Before(func(op string, _ []byte) (int, any) {
		if op == "TransactWriteItems" {
			return testunit.Failure(500, "InternalServerError")
		}
		return 0, nil
	})
	if key, err := auth.Issue(ctx, "alice", "alice@example.test", []string{"staff"}, expiry); key != "" || !errors.Is(err, dynamo.ErrUncertain) {
		t.Fatal("uncertain commit released key", err)
	}
	fixture.Before(nil)
	key, err := auth.Issue(ctx, "alice", "alice@example.test", []string{"staff"}, expiry)
	if err != nil || !validKey(key) {
		t.Fatal("issue valid key", err)
	}
	if validKey(strings.Repeat("?", 43)) || validKey(strings.Repeat("a", 43)) {
		t.Fatal("malformed key accepted")
	}
	request := &authproxy.Request{Realm: "staff", Secret: key}
	if err := auth.APIKeyAuth(request); err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal([]byte(request.Response.Payload), &claims); err != nil ||
		claims["sub"] != "alice" || claims["email"] != "alice@example.test" || claims["origin"] != "staff" ||
		!request.Response.IsPlainPayload || request.Response.Name != "access_token" {
		t.Fatal("invalid verified access claims", err)
	}
	request.Realm = "other"
	if err := auth.APIKeyAuthContext(ctx, request); !errors.Is(err, ErrDenied) || request.Response.Payload != "" {
		t.Fatal("cross-realm request retained credentials", err)
	}
	request.Realm = "staff"
	if err := auth.APIKeyAuth(nil); !errors.Is(err, ErrDenied) {
		t.Fatal("nil request", err)
	}
	if err := auth.BasicAuth(request); !errors.Is(err, ErrDenied) || request.Response.Payload != "" {
		t.Fatal("Basic auth resolved an API key", err)
	}
	if err := auth.BasicAuthContext(ctx, nil); !errors.Is(err, ErrDenied) {
		t.Fatal("nil basic request", err)
	}
	if err := auth.Revoke(ctx, "bad key"); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid key accepted for revocation", err)
	}
	fixture.Before(func(op string, _ []byte) (int, any) {
		if op == "GetItem" {
			return testunit.Failure(http.StatusBadRequest, "ResourceNotFoundException")
		}
		return 0, nil
	})
	if err := auth.APIKeyAuth(request); !errors.Is(err, ErrUnavailable) || request.Response.Payload != "" {
		t.Fatal("failed auth released credentials", err)
	}
	fixture.Before(nil)
	if err := auth.Revoke(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := auth.Revoke(ctx, key); err != nil {
		t.Fatal("revocation must be idempotent", err)
	}
	if err := auth.APIKeyAuth(request); !errors.Is(err, ErrDenied) {
		t.Fatal("revoked key authenticated", err)
	}

	unknown := &Authenticator{}
	if err := unknown.CheckReady(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := unknown.Issue(ctx, "", "", nil, expiry); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if err := unknown.Revoke(ctx, key); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if err := auth.Close(); err != nil {
		t.Fatal(err)
	}
	if err := auth.APIKeyAuth(request); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed backend authenticated", err)
	}
	var nilAuth *Authenticator
	if err := nilAuth.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidKeyRecordAndCanceledLookup(t *testing.T) {
	fixture := testunit.New(t)
	cfg := &Config{Name: "keys", Realm: "staff", DynamoDB: fixture.Config}
	auth, err := NewWithClient(t.Context(), cfg, fixture.Client)
	if err != nil {
		t.Fatal(err)
	}
	key, err := auth.Issue(t.Context(), "alice", "alice@example.test", []string{"staff"}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var value record
	id := digestKey(key)
	version, expiry, err := auth.db.Get(t.Context(), id, &value)
	if err != nil {
		t.Fatal(err)
	}
	bad := value
	bad.Subject = ""
	if err := auth.db.Update(t.Context(), id, version, expiry, bad); err != nil {
		t.Fatal(err)
	}
	request := &authproxy.Request{Realm: "staff", Secret: key}
	if err := auth.APIKeyAuthContext(t.Context(), request); !errors.Is(err, ErrUnavailable) || request.Response.Payload != "" {
		t.Fatal("malformed durable subject produced access claims", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := auth.APIKeyAuthContext(ctx, request); !errors.Is(err, context.Canceled) || request.Response.Payload != "" {
		t.Fatal("cancelled verification released credentials", err)
	}
}
