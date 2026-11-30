package registration

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/messaging"
)

const testCode = "safe123"
const testPassword = "Synthetic enrollment password 26!"

func TestPendingRegistrationEvidence(t *testing.T) {
	id := strings.Repeat("x", 64)
	digest := codeDigest(id, testCode)
	p := pending{
		Binding: [32]byte{1}, State: pendingState, Expires: time.Now().Add(time.Minute),
		Username: "alice", Email: "alice@example.test", Enrollment: uuid.NewString(),
		Password: make([]byte, 60), Code: digest[:], ReturnURL: "https://example.test/next",
	}
	if !p.valid() || !p.live() || !p.matches(id, testCode) || p.matches(strings.Repeat("y", 64), testCode) || p.matches(id, "wrongXX") {
		t.Fatal("pending evidence was not bound to both the code and registration ID")
	}
	for _, state := range []string{confirmedState, cancelledState, exhaustedState} {
		value := p.terminal(state)
		if !value.valid() || value.live() || value.matches(id, testCode) || value.Binding != p.Binding || value.ReturnURL != "" || len(value.Password) != 0 {
			t.Fatal("terminal entry did not retain a credential-free tombstone")
		}
	}
}

func TestE2EDynamoDBRegistrationRecoveryAndAttemptBudget(t *testing.T) {
	client := testdynamo.Open(t)
	base := client.Config()
	store, err := identitystore.NewWithClient(t.Context(), &identitystore.Config{Name: "accounts", Realm: "staff", DynamoDB: base}, client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	outbox, err := messaging.NewWithClient(t.Context(), &messaging.Config{Name: "mail", DynamoDB: base}, client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outbox.Close() })
	cfg := &Config{
		Name: "signup", IdentityStore: "accounts", Realm: "staff", EmailProvider: "mail",
		PublicOrigin: "https://portal.example.test", DynamoDB: base,
	}
	unrelated, err := messaging.NewWithClient(t.Context(), &messaging.Config{Name: "unrelated-mail", DynamoDB: base}, client)
	if err != nil {
		t.Fatal("open separate outbox", err)
	}
	t.Cleanup(func() { _ = unrelated.Close() })
	if flow, err := NewWithClient(t.Context(), cfg, client, store, unrelated); flow != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("DynamoDB registration accepted an outbox from a different logical queue", err)
	}

	w, err := NewWithClient(t.Context(), cfg, client, store, outbox)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	openOther := func() *Workflow {
		t.Helper()
		other, err := NewWithClient(t.Context(), cfg, client, store, outbox)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = other.Close() })
		return other
	}
	newPending := func(id, user string) {
		t.Helper()
		err := w.AddRegistrationEntry(id, map[string]string{
			"realm_name": "staff", "username": user, "email": user + "@example.test",
			"registration_code": testCode, "password": testPassword,
		})
		if err != nil {
			t.Fatal("add registration", err)
		}
	}

	recoveryID := strings.Repeat("a", 64)
	newPending(recoveryID, "alice")
	claimed, err := w.claim(t.Context(), w.key(recoveryID), recoveryID, testCode)
	if err != nil {
		t.Fatal("durable claim", err)
	}
	created, err := store.CreateEnrollment(t.Context(), claimed.Enrollment, &identitystore.Account{
		Username: claimed.Username, Email: claimed.Email, Roles: []string{"authp/user"},
	}, claimed.Password)
	if err != nil {
		t.Fatal("account-side phase", err)
	}
	// The account committed while the pending record still contains its durable claim.
	other := openOther()
	if err := other.DeleteRegistrationEntry(recoveryID); err != nil {
		t.Fatal("cancel pending recovery", err)
	}
	results := make(chan error, 2)
	go func() { results <- w.ConfirmRegistration(t.Context(), recoveryID, testCode) }()
	go func() { results <- other.ConfirmRegistration(t.Context(), recoveryID, testCode) }()
	successes := 0
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			successes++
		} else if !errors.Is(err, ErrDenied) {
			t.Fatal("concurrent confirmation", err)
		}
	}
	if successes != 1 {
		t.Fatalf("expected one completion, got %d", successes)
	}
	if _, err := w.db.Get(t.Context(), proofKey(w.key(recoveryID)), &registrationProof{}); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("completed registration retained its persistent proof", err)
	}
	current, err := store.FetchUserData(claimed.Username, claimed.Email)
	if err != nil || current["id"] != created["id"] {
		t.Fatal("recovery lost immutable account identity", err)
	}

	budgetID := strings.Repeat("b", 64)
	newPending(budgetID, "bob")
	var group sync.WaitGroup
	group.Add(maxAttempts)
	for i := 0; i < maxAttempts; i++ {
		go func() {
			defer group.Done()
			if err := other.ConfirmRegistration(t.Context(), budgetID, "wrongXX"); !errors.Is(err, ErrDenied) {
				t.Error("incorrect code was accepted or misclassified", err)
			}
		}()
	}
	group.Wait()
	if err := w.ConfirmRegistration(t.Context(), budgetID, testCode); !errors.Is(err, ErrDenied) {
		t.Fatal("concurrency discarded an attempt from the durable budget", err)
	}
	if _, err := w.db.Get(t.Context(), proofKey(w.key(budgetID)), &registrationProof{}); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("attempt exhaustion retained its persistent proof", err)
	}
	if _, err := store.FetchUserData("bob", "bob@example.test"); !errors.Is(err, identitystore.ErrDenied) {
		t.Fatal("exhausted registration created an account", err)
	}

	expiredID := strings.Repeat("c", 64)
	newPending(expiredID, "carol")
	key := w.key(expiredID)
	entry, version, err := w.read(t.Context(), key)
	if err != nil {
		t.Fatal("expiry fixture read", err)
	}
	entry.Expires = time.Now().Add(-time.Second)
	if err := w.db.Commit(t.Context(),
		dynamo.Mutation{Key: key, Version: version, Value: entry.ledger()},
		dynamo.Mutation{Key: proofKey(key), Version: entry.proofVersion, Delete: true},
	); err != nil {
		t.Fatal("simulate expiration and asynchronous proof cleanup", err)
	}
	if err := other.ConfirmRegistration(t.Context(), expiredID, testCode); !errors.Is(err, ErrDenied) {
		t.Fatal("expired registration accepted", err)
	}
	_, err = other.GetRegistrationEntry(expiredID)
	expectError(t, err, ErrDenied)
	expectError(t, other.AddRegistrationEntry(expiredID, dataFor("carol")), ErrConflict)
	if err := other.DeleteRegistrationEntry(expiredID); err != nil {
		t.Fatal("expired registration could not be cancelled after TTL cleanup", err)
	}
	canceled, _, err := other.read(t.Context(), key)
	if err != nil || canceled.State != cancelledState || canceled.SeparateProof {
		t.Fatal("expiry cleanup did not leave a durable terminal registration", err)
	}
	var count pendingCount
	_, err = w.db.Get(t.Context(), w.countKey(), &count)
	if err != nil || count.Total != 3 {
		t.Fatal("expiry or cancellation lost lifetime history", err)
	}

	t.Run("terminal proof race", func(t *testing.T) {
		destination, err := url.Parse(base.Endpoint)
		if err != nil {
			t.Fatal(err)
		}
		proxy := httputil.NewSingleHostReverseProxy(destination)
		checkKnownPeerCompletion(t, w, func(key dynamo.Key, complete func() error) *Workflow {
			server := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".GetItem") {
					var input struct {
						Key map[string]map[string]string
					}
					raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
					_ = r.Body.Close()
					if err != nil || json.Unmarshal(raw, &input) != nil {
						t.Error("cannot decode synthetic proof read")
						http.Error(out, "fixture read failure", http.StatusBadRequest)
						return
					}
					r.Body = io.NopCloser(bytes.NewReader(raw))
					if input.Key["sk"]["S"] == key.ID {
						if err := complete(); err != nil {
							http.Error(out, "fixture completion failure", http.StatusInternalServerError)
							return
						}
					}
				}
				proxy.ServeHTTP(out, r)
			}))
			t.Cleanup(server.Close)
			candidate := *cfg
			candidate.DynamoDB.Endpoint = server.URL
			contender, err := New(t.Context(), &candidate, store, outbox)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = contender.Close() })
			return contender
		})
	})
	t.Run("proof cleanup during claim", func(t *testing.T) {
		destination, err := url.Parse(base.Endpoint)
		if err != nil {
			t.Fatal(err)
		}
		proxy := httputil.NewSingleHostReverseProxy(destination)
		checkClaimRejectsRemovedProof(t, w, func(remove func() error) *Workflow {
			server := httptest.NewServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".TransactWriteItems") {
					if err := remove(); err != nil {
						http.Error(out, "fixture proof cleanup failed", http.StatusInternalServerError)
						return
					}
				}
				proxy.ServeHTTP(out, r)
			}))
			t.Cleanup(server.Close)
			candidate := *cfg
			candidate.DynamoDB.Endpoint = server.URL
			contender, err := New(t.Context(), &candidate, store, outbox)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = contender.Close() })
			return contender
		})
	})

}
