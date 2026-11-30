package identitystore

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch/pkg/identity"
)

func TestDelayedIdentityAcquisitionFenced(t *testing.T) {
	direct, _ := openUnitStore(t)
	checkDelayedAcquisition(t, direct)
}

func TestE2EDelayedIdentityAcquisitionFenced(t *testing.T) {
	client := testdynamo.Open(t)
	cfg := &Config{Name: "accounts", Realm: "staff", DynamoDB: client.Config()}
	direct, err := NewWithClient(t.Context(), cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = direct.Close() })
	checkDelayedAcquisition(t, direct)
}

func checkDelayedAcquisition(t *testing.T, direct *Store) {
	t.Helper()
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	account, err := direct.CreateEnrollment(t.Context(), uuid.NewString(), &unitAccount, []byte(dummyHash))
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := direct.lookupID(t.Context(), account["id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	cfg := direct.config
	endpoint, err := url.Parse(cfg.DynamoDB.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(endpoint)
	delayed := make(chan *http.Request, 1)
	var intercepted atomic.Bool
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".TransactWriteItems") || !intercepted.CompareAndSwap(false, true) {
			proxy.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			t.Error("read synthetic acquisition", err)
			http.Error(w, "fixture could not read operation", http.StatusBadRequest)
			return
		}
		original := r.Clone(t.Context())
		original.Body = io.NopCloser(bytes.NewReader(body))
		delayed <- original
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"__type":"InternalServerError"}`)
	}))
	t.Cleanup(listener.Close)
	cfg.DynamoDB.Endpoint = listener.URL
	candidate, err := New(t.Context(), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = candidate.Close() })
	proof := unitAuthRequest(candidate, a).Authentication
	err = candidate.WithRefreshIdentity(t.Context(), proof, func(identity.RefreshIdentity) error {
		t.Fatal("uncertain acquisition published identity")
		return nil
	})
	expectError(t, err, ErrCommitUncertain)

	// Deliver the exact originally submitted operation only after cleanup
	// returned. It can no longer create an orphaned lock on that old revision.
	recorder := httptest.NewRecorder()
	select {
	case original := <-delayed:
		proxy.ServeHTTP(recorder, original)
	default:
		t.Fatal("acquisition did not reach the service")
	}
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "ConditionalCheckFailed") {
		t.Fatalf("delayed write could still acquire the lock, status %d", recorder.Code)
	}
	current, _, err := direct.lookupID(t.Context(), a.ID)
	if err != nil || current.Lock != "" || current.Generation != a.Generation || current.Hash != a.Hash {
		t.Fatal("reconciliation failed to preserve the unlocked credential", err)
	}
	if err := candidate.WithRefreshIdentity(t.Context(), proof, func(identity.RefreshIdentity) error { return nil }); err != nil {
		t.Fatal("reconciled account could not acquire a new lock", err)
	}
	if err := direct.DisableUser(a.Username, a.Email); err != nil {
		t.Fatal("reconciled account was unavailable to another runtime", err)
	}
}
