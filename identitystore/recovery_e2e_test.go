package identitystore

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
)

func TestE2ERecoverAbandonedAccountLock(t *testing.T) {
	ctx := t.Context()
	client := testdynamo.Open(t)
	cfg := &Config{Name: "accounts", Realm: "staff", DynamoDB: client.Config()}
	store, err := NewWithClient(ctx, cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	const username, email = "alice", "alice@example.test"
	account, err := store.Create(ctx, &Account{
		Username: username, Email: email, Roles: []string{"authp/user"},
	}, "Synthetic-only recovery password!")
	if err != nil {
		t.Fatal("create account", err)
	}
	id := account["id"].(string)
	current, version, err := store.lookupID(ctx, id)
	if err != nil {
		t.Fatal("read account", err)
	}
	key := store.key("account/" + id)
	locked := current
	locked.Lock = uuid.NewString()
	if err := store.db.Commit(ctx, dynamo.Mutation{Key: key, Version: version, Value: locked}); err != nil {
		t.Fatal("place synthetic abandoned lock", err)
	}
	if err := store.RecoverAbandonedLock(ctx, username, "wrong@example.test"); !errors.Is(err, ErrDenied) {
		t.Fatal("incorrect account selector was accepted", err)
	}
	afterMismatch, lockVersion, err := store.lookupID(ctx, id)
	if err != nil || !reflect.DeepEqual(afterMismatch, locked) {
		t.Fatal("incorrect selector changed the account", err)
	}

	// Install a replacement lock after the recovery call read the old version,
	// immediately before DynamoDB applies the conditional write.
	destination, err := url.Parse(cfg.DynamoDB.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(destination)
	var writes atomic.Int32
	replacement := locked
	replacement.Lock = uuid.NewString()
	injected := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".TransactWriteItems") && writes.Add(1) == 1 {
			err := store.db.Commit(r.Context(), dynamo.Mutation{Key: key, Version: lockVersion, Value: replacement})
			injected <- err
			if err != nil {
				http.Error(w, "change fixture lock", http.StatusInternalServerError)
				return
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	throughProxy := *cfg
	throughProxy.DynamoDB.Endpoint = server.URL
	recovering, err := New(ctx, &throughProxy)
	if err != nil {
		t.Fatal("open independent recovery handle", err)
	}
	t.Cleanup(func() { _ = recovering.Close() })
	if err := recovering.RecoverAbandonedLock(ctx, username, email); !errors.Is(err, dynamo.ErrConflict) {
		t.Fatal("stale lock recovery did not fail conditionally", err)
	}
	select {
	case err := <-injected:
		if err != nil || writes.Load() != 1 {
			t.Fatal("recovery did not attempt precisely one conditional write", err)
		}
	default:
		t.Fatal("recovery did not reach the DynamoDB conditional write")
	}
	got, _, err := store.lookupID(ctx, id)
	if err != nil || !reflect.DeepEqual(got, replacement) {
		t.Fatal("stale recovery disturbed the replacement lock or account", err)
	}

	if err := store.RecoverAbandonedLock(ctx, username, email); err != nil {
		t.Fatal("recover after runtimes are fenced", err)
	}
	recovered, recoveredVersion, err := store.lookupID(ctx, id)
	if err != nil || !reflect.DeepEqual(recovered, current) {
		t.Fatal("clearing the lock changed another account field", err)
	}
	if err := store.RecoverAbandonedLock(ctx, username, email); err != nil {
		t.Fatal("recovery of unlocked account", err)
	}
	_, afterNoop, err := store.lookupID(ctx, id)
	if err != nil || afterNoop != recoveredVersion {
		t.Fatal("recovery wrote to an already unlocked account", err)
	}
	if err := store.DisableUser(username, email); err != nil {
		t.Fatal("normal account operations did not resume after recovery", err)
	}
}

func TestE2EManagementRetryDoesNotRebindRecreatedAccount(t *testing.T) {
	for _, tc := range staleManagementCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			client := testdynamo.Open(t)
			cfg := &Config{Name: "accounts", Realm: "staff", DynamoDB: client.Config()}
			direct, err := NewWithClient(ctx, cfg, client)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = direct.Close() })
			destination, err := url.Parse(cfg.DynamoDB.Endpoint)
			if err != nil {
				t.Fatal(err)
			}
			proxy := httputil.NewSingleHostReverseProxy(destination)
			checkManagementTarget(t, direct, func(replace func() error) *Store {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".TransactWriteItems") {
						if err := replace(); err != nil {
							http.Error(w, "could not replace test account", http.StatusInternalServerError)
							return
						}
					}
					proxy.ServeHTTP(w, r)
				}))
				t.Cleanup(server.Close)
				throughProxy := *cfg
				throughProxy.DynamoDB.Endpoint = server.URL
				candidate, err := New(ctx, &throughProxy)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = candidate.Close() })
				return candidate
			}, tc.apply)
		})
	}
}
