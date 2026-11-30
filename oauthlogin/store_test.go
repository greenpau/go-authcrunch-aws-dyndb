package oauthlogin

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/ephemeral"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/idp/oauth"
)

type transactionFixture struct {
	record                      oauth.LoginTransaction
	expires                     int64
	createErr, getErr, readyErr error
	updateErr, deleteErr        error
	onUpdate, onDelete          func()
	onStorage                   func(context.Context)
	gets, updates, deletes      int
}

func (f *transactionFixture) CheckReady(context.Context) error { return f.readyErr }
func (f *transactionFixture) Create(_ context.Context, _ string, expires int64, value any) error {
	if f.createErr == nil {
		f.record, f.expires = value.(oauth.LoginTransaction), expires
	}
	return f.createErr
}

func (f *transactionFixture) Get(ctx context.Context, _ string, dst any) (string, int64, error) {
	if f.onStorage != nil {
		f.onStorage(ctx)
	}
	f.gets++
	if f.getErr != nil {
		return "", 0, f.getErr
	}
	*dst.(*oauth.LoginTransaction) = f.record
	return "version", f.expires, nil
}

func (f *transactionFixture) Update(ctx context.Context, _ string, _ string, _ int64, value any) error {
	if f.onStorage != nil {
		f.onStorage(ctx)
	}
	f.updates++
	if f.onUpdate != nil {
		f.onUpdate()
	}
	if f.updateErr == nil {
		f.record = value.(oauth.LoginTransaction)
	}
	return f.updateErr
}

func (f *transactionFixture) Delete(ctx context.Context, _ string, _ string, _ int64) error {
	if f.onStorage != nil {
		f.onStorage(ctx)
	}
	f.deletes++
	if f.onDelete != nil {
		f.onDelete()
	}
	if f.deleteErr == nil {
		f.getErr = dynamo.ErrNotFound
	}
	return f.deleteErr
}

func transaction(now time.Time) oauth.LoginTransaction {
	return oauth.LoginTransaction{
		State: "state", CreatedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(),
		Binding: oauth.LoginBinding{Callback: "https://portal.test/auth/callback", Browser: sha256.Sum256([]byte("browser"))},
	}
}

func assertError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error %v, want %v", got, want)
	}
}

func TestOAuthCompletionRequiresExpiryIndex(t *testing.T) {
	verifyOAuthCompletionRequiresExpiryIndex(t, testunit.Open(t))
}

func TestDynamoLocalOAuthCompletionRequiresExpiryIndex(t *testing.T) {
	verifyOAuthCompletionRequiresExpiryIndex(t, testdynamo.Open(t))
}

func verifyOAuthCompletionRequiresExpiryIndex(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	config := &Config{Name: "completion-metadata", DynamoDB: client.Config()}
	store, err := NewWithClient(ctx, config, client)
	assertError(t, err, nil)
	defer store.Close()
	const namespace, claim = "deployment", "callback-claim"
	value := transaction(time.Now())
	assertError(t, store.Create(ctx, namespace, value), nil)
	_, err = store.Claim(ctx, namespace, value.State, value.Binding, claim)
	assertError(t, err, nil)
	db, err := client.Scope("oauth-login", config.Name)
	assertError(t, err, nil)
	rows, _, err := db.Query(ctx, "expiry", "", "", 1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected one expiry index, got %d, %v", len(rows), err)
	}
	index := rows[0]
	var saved json.RawMessage
	assertError(t, index.Decode(&saved), nil)
	assertError(t, db.Commit(ctx, dynamo.Mutation{Key: index.Key, Version: index.Version, Delete: true}), nil)
	if err := store.Complete(ctx, namespace, value.State, claim); !errors.Is(err, oauth.ErrLoginUnavailable) {
		t.Errorf("completion returned %v for damaged storage", err)
	}
	if canceled, err := store.Cancel(ctx, namespace, value.State, value.Binding); canceled || !errors.Is(err, oauth.ErrLoginUnavailable) {
		t.Errorf("cancel returned %t, %v for damaged storage", canceled, err)
	}
	if live, err := store.Get(ctx, namespace, value.State); err != nil || live.Claim != claim {
		t.Fatal("the failed operations changed the live login", err)
	}
	assertError(t, db.Commit(ctx, dynamo.Mutation{Key: index.Key, Value: saved}), nil)
	assertError(t, store.Complete(ctx, namespace, value.State, claim), nil)
	if canceled, err := store.Cancel(ctx, namespace, value.State, value.Binding); canceled || err != nil {
		t.Fatal("normal retirement did not make subsequent cancellation a no-op", err)
	}
}

func TestOAuthStoreConstructorsAndReadiness(t *testing.T) {
	ctx := t.Context()
	assertError(t, (*Config)(nil).Validate(), dynamo.ErrConfig)
	client := testunit.Open(t)
	config := Config{Name: "logins", Capacity: 1, DynamoDB: client.Config()}
	defaults := config
	defaults.Capacity = 0
	if err := defaults.Validate(); err != nil || defaults.Capacity != 10000 {
		t.Fatal("invalid default capacity", err)
	}
	bad := config
	bad.Capacity = -1
	if result, err := New(ctx, nil); result != nil || !errors.Is(err, dynamo.ErrConfig) {
		t.Fatal("nil configuration constructed an OAuth store", err)
	}
	if result, err := New(ctx, &bad); result != nil || !errors.Is(err, dynamo.ErrConfig) {
		t.Fatal("negative capacity constructed an OAuth store", err)
	}
	if result, err := NewWithClient(ctx, &config, nil); result != nil || !errors.Is(err, dynamo.ErrConfig) {
		t.Fatal("nil client constructed an OAuth store", err)
	}
	if result, err := NewWithClient(ctx, &bad, client); result != nil || !errors.Is(err, dynamo.ErrConfig) {
		t.Fatal("negative capacity constructed an OAuth store", err)
	}
	bad = config
	bad.DynamoDB.Namespace = "wrong"
	if result, err := NewWithClient(ctx, &bad, client); result != nil || !errors.Is(err, dynamo.ErrConfig) {
		t.Fatal("mismatched client constructed an OAuth store", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if result, err := New(canceled, &config); result != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("startup ignored cancellation", err)
	}
	store, err := New(ctx, &config)
	assertError(t, err, nil)
	assertError(t, store.CheckReady(ctx), nil)
	bad = config
	bad.Capacity++
	if result, err := NewWithClient(ctx, &bad, client); result != nil || !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("startup adopted incompatible persisted capacity", err)
	}
	assertError(t, store.Close(), nil)
	assertError(t, (*Store)(nil).Close(), nil)
	assertError(t, store.CheckReady(ctx), oauth.ErrLoginUnavailable)
	assertError(t, store.Create(ctx, "namespace", transaction(time.Now())), oauth.ErrLoginUnavailable)
	if result, err := store.Claim(ctx, "namespace", "state", oauth.LoginBinding{}, "claim"); result.Claim != "" || !errors.Is(err, oauth.ErrLoginUnavailable) {
		t.Fatal("closed store published a claim", err)
	}
	assertError(t, store.Complete(ctx, "namespace", "state", "claim"), oauth.ErrLoginUnavailable)
	if _, err := store.Get(ctx, "namespace", "state"); !errors.Is(err, oauth.ErrLoginUnavailable) {
		t.Fatal("closed store retrieved state", err)
	}
	if _, err := store.Cancel(ctx, "namespace", "state", oauth.LoginBinding{}); !errors.Is(err, oauth.ErrLoginUnavailable) {
		t.Fatal("closed store canceled state", err)
	}
}

func TestOAuthStoreCreateAndLoad(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	initial := transaction(now)
	backend := &transactionFixture{}
	store := &Store{db: backend, timeout: time.Second, now: func() time.Time { return now }}
	assertError(t, store.Create(ctx, "cluster", initial), nil)
	got, err := store.Get(ctx, "cluster", "state")
	if err != nil || got != initial {
		t.Fatalf("wrong transaction round trip: %#v, %v", got, err)
	}
	for name, change := range map[string]func(*oauth.LoginTransaction){
		"whitespace state": func(value *oauth.LoginTransaction) { value.State = " bad" },
		"staged claim":     func(value *oauth.LoginTransaction) { value.Claim = "untrusted" },
		"expired":          func(value *oauth.LoginTransaction) { value.ExpiresAt = now.Unix() },
		"encoded limit": func(value *oauth.LoginTransaction) {
			value.ReturnURL = strings.Repeat("&", 16000)
		},
	} {
		t.Run(name, func(t *testing.T) {
			value := initial
			change(&value)
			assertError(t, store.Create(ctx, "cluster", value), oauth.ErrLoginInvalid)
		})
	}
	for source, want := range map[error]error{
		dynamo.ErrConflict: oauth.ErrLoginInvalid, dynamo.ErrNotFound: oauth.ErrLoginInvalid,
		dynamo.ErrInvalid: oauth.ErrLoginInvalid, ephemeral.ErrFull: oauth.ErrLoginCapacity,
		dynamo.ErrUncertain: oauth.ErrLoginUnavailable,
	} {
		backend.createErr = source
		assertError(t, store.Create(ctx, "cluster", initial), want)
	}
	_, err = store.Get(ctx, "invalid\x00namespace", "state")
	assertError(t, err, oauth.ErrLoginInvalid)
	backend.record.State = "different"
	_, err = store.Get(ctx, "", "state")
	assertError(t, err, oauth.ErrLoginUnavailable)
	backend.record = initial
	backend.record.ExpiresAt--
	_, err = store.Get(ctx, "", "state")
	assertError(t, err, oauth.ErrLoginUnavailable)
	backend.record = initial
	backend.record.Binding.Callback = ""
	_, err = store.Get(ctx, "", "state")
	assertError(t, err, oauth.ErrLoginInvalid)
	backend.getErr = dynamo.ErrNotFound
	_, err = store.Get(ctx, "", "state")
	assertError(t, err, oauth.ErrLoginInvalid)
}

func TestOAuthStoreClaimCompletionAndCancellation(t *testing.T) {
	ctx := t.Context()
	for _, scenario := range []struct {
		name, action                 string
		state, claim                 string
		otherBinding, alreadyClaimed bool
		missing, late                bool
		updateErr, deleteErr         error
		want                         error
		wantClaimed, wantCanceled    bool
	}{
		{name: "claim pending", action: "claim", wantClaimed: true},
		{name: "claim needs an identifier", action: "claim", claim: " ", want: oauth.ErrLoginInvalid},
		{name: "claim missing", action: "claim", missing: true, want: oauth.ErrLoginInvalid},
		{name: "claim exact binding", action: "claim", otherBinding: true, want: oauth.ErrLoginInvalid},
		{name: "claim once", action: "claim", alreadyClaimed: true, want: oauth.ErrLoginInvalid},
		{name: "lost claim race", action: "claim", updateErr: dynamo.ErrConflict, want: oauth.ErrLoginInvalid},
		{name: "uncertain claim", action: "claim", updateErr: dynamo.ErrUncertain, want: oauth.ErrLoginUnavailable},
		{name: "expired after claim ACK", action: "claim", late: true, want: oauth.ErrLoginInvalid},
		{name: "complete exact claim", action: "complete", alreadyClaimed: true},
		{name: "invalid completion ID", action: "complete", claim: " ", want: oauth.ErrLoginInvalid},
		{name: "complete missing", action: "complete", missing: true, want: oauth.ErrLoginInvalid},
		{name: "complete needs a claim", action: "complete", want: oauth.ErrLoginInvalid},
		{name: "lost completion race", action: "complete", alreadyClaimed: true, deleteErr: dynamo.ErrConflict, want: oauth.ErrLoginInvalid},
		{name: "late completion ACK", action: "complete", alreadyClaimed: true, late: true, want: oauth.ErrLoginInvalid},
		{name: "cancel exact pending", action: "cancel", wantCanceled: true},
		{name: "cancel exact claimed", action: "cancel", alreadyClaimed: true, wantCanceled: true},
		{name: "cancel malformed", action: "cancel", state: " "},
		{name: "cancel missing", action: "cancel", missing: true},
		{name: "cancel different browser", action: "cancel", otherBinding: true},
		{name: "cancel concurrently removed", action: "cancel", deleteErr: dynamo.ErrNotFound},
		{name: "cancel uncertain", action: "cancel", deleteErr: dynamo.ErrUncertain, want: oauth.ErrLoginUnavailable},
		{name: "cancel conflict twice", action: "cancel", deleteErr: dynamo.ErrConflict, want: oauth.ErrLoginUnavailable},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			now := time.Now()
			initial := transaction(now)
			binding := initial.Binding
			if scenario.otherBinding {
				binding.Browser = sha256.Sum256([]byte("unrelated"))
			}
			claim := scenario.claim
			if claim == "" {
				claim = "claim"
			}
			if scenario.alreadyClaimed {
				initial.Claim = "claim"
			}
			state := scenario.state
			if state == "" {
				state = initial.State
			}
			f := &transactionFixture{record: initial, expires: initial.ExpiresAt, updateErr: scenario.updateErr, deleteErr: scenario.deleteErr}
			if scenario.missing {
				f.getErr = dynamo.ErrNotFound
			}
			if scenario.late {
				advance := func() { now = now.Add(time.Minute) }
				f.onUpdate, f.onDelete = advance, advance
			}
			s := &Store{db: f, timeout: time.Second, now: func() time.Time { return now }}
			switch scenario.action {
			case "claim":
				result, err := s.Claim(ctx, "cluster", state, binding, claim)
				assertError(t, err, scenario.want)
				if (result.Claim == claim) != scenario.wantClaimed {
					t.Fatal("claim publication did not match acknowledged live authority")
				}
			case "complete":
				assertError(t, s.Complete(ctx, "cluster", state, claim), scenario.want)
			case "cancel":
				result, err := s.Cancel(ctx, "cluster", state, binding)
				assertError(t, err, scenario.want)
				if result != scenario.wantCanceled {
					t.Fatalf("canceled=%v", result)
				}
			}
		})
	}
}

func TestCancelReloadsAfterAConcurrentClaim(t *testing.T) {
	now := time.Now()
	value := transaction(now)
	backend := &transactionFixture{record: value, expires: value.ExpiresAt, deleteErr: dynamo.ErrConflict}
	backend.onDelete = func() {
		if backend.deletes == 1 {
			backend.record.Claim = "concurrent"
		} else {
			backend.deleteErr = nil
		}
	}
	store := &Store{db: backend, timeout: time.Second, now: func() time.Time { return now }}
	canceled, err := store.Cancel(t.Context(), "cluster", value.State, value.Binding)
	if !canceled || err != nil || backend.gets != 2 {
		t.Fatalf("exact binding did not cancel after claim transition: %v, %v", canceled, err)
	}
	backend.getErr = dynamo.ErrUncertain
	if canceled, err := store.Cancel(t.Context(), "cluster", value.State, value.Binding); canceled || !errors.Is(err, oauth.ErrLoginUnavailable) {
		t.Fatal("outage during load published cancellation authority", err)
	}
}

func TestOAuthClaimWritesConsistentPersistenceKey(t *testing.T) {
	client := testunit.Open(t)
	cfg := Config{Name: "isolation", Capacity: 1, DynamoDB: client.Config()}
	store, err := NewWithClient(t.Context(), &cfg, client)
	assertError(t, err, nil)
	value := transaction(time.Now())
	assertError(t, store.Create(t.Context(), "cluster", value), nil)
	_, err = store.Get(t.Context(), "other", value.State)
	assertError(t, err, oauth.ErrLoginInvalid)
	scope, err := client.Scope("oauth-login", cfg.Name)
	assertError(t, err, nil)
	if _, err := scope.Get(t.Context(), dynamo.Key{Partition: "record", ID: key("cluster", value.State)}, new(json.RawMessage)); err != nil {
		t.Fatal("wrong named-store or operation key:", err)
	}
	assertError(t, store.Create(t.Context(), "cluster", value), oauth.ErrLoginInvalid)
	another := value
	another.State = "another"
	assertError(t, store.Create(t.Context(), "cluster", another), oauth.ErrLoginCapacity)
}

func TestReadinessDoesNotClassifyMissingStorageAsAnInvalidLogin(t *testing.T) {
	s := &Store{db: &transactionFixture{readyErr: dynamo.ErrNotFound}}
	err := s.CheckReady(t.Context())
	if !errors.Is(err, oauth.ErrLoginUnavailable) || errors.Is(err, oauth.ErrLoginInvalid) {
		t.Fatal("missing capacity metadata did not report unavailable storage", err)
	}
}

func TestOAuthReadAndWriteObserveOneBudget(t *testing.T) {
	for _, operation := range []string{"claim", "complete", "cancel"} {
		t.Run(operation, func(t *testing.T) {
			for _, enforceCaller := range []bool{false, true} {
				testOAuthOperationBudget(t, operation, enforceCaller)
			}
		})
	}
}

func testOAuthOperationBudget(t *testing.T, operation string, enforceCaller bool) {
	t.Helper()
	const timeout = time.Second
	ctx := t.Context()
	if enforceCaller {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout/2)
		defer cancel()
	}
	parentDeadline, _ := ctx.Deadline()
	now := time.Now()
	value := transaction(now)
	if operation == "complete" {
		value.Claim = "claim"
	}
	var deadlines []time.Time
	backend := &transactionFixture{record: value, expires: value.ExpiresAt, onStorage: func(ctx context.Context) {
		deadline, _ := ctx.Deadline()
		deadlines = append(deadlines, deadline)
	}}
	s := &Store{db: backend, timeout: timeout, now: func() time.Time { return now }}
	switch operation {
	case "claim":
		_, err := s.Claim(ctx, "", value.State, value.Binding, "claim")
		assertError(t, err, nil)
	case "complete":
		assertError(t, s.Complete(ctx, "", value.State, "claim"), nil)
	case "cancel":
		canceled, err := s.Cancel(ctx, "", value.State, value.Binding)
		assertError(t, err, nil)
		if !canceled {
			t.Fatal("the matching pending OAuth transaction was not canceled")
		}
	}
	if len(deadlines) != 2 || deadlines[0] != deadlines[1] {
		t.Fatal("the read and write did not preserve one deadline")
	}
	if enforceCaller {
		if deadlines[0] != parentDeadline {
			t.Fatal("the operation extended the caller's earlier deadline")
		}
	} else if deadlines[0].Before(now.Add(timeout)) || deadlines[0].After(time.Now().Add(timeout)) {
		t.Fatal("the operation did not impose its configured deadline")
	}
}

func TestOAuthOperationsWithholdAcknowledgementsAfterCancellation(t *testing.T) {
	for _, operation := range []string{"claim", "complete", "cancel"} {
		t.Run(operation, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := time.Now()
			value := transaction(now)
			if operation == "complete" {
				value.Claim = "claim"
			}
			backend := &transactionFixture{record: value, expires: value.ExpiresAt, onUpdate: cancel, onDelete: cancel}
			s := &Store{db: backend, timeout: time.Second, now: func() time.Time { return now }}
			var err error
			switch operation {
			case "claim":
				var result oauth.LoginTransaction
				result, err = s.Claim(ctx, "cluster", value.State, value.Binding, "claim")
				if result.Claim != "" {
					t.Fatal("canceled transaction published a claim")
				}
			case "complete":
				err = s.Complete(ctx, "cluster", value.State, "claim")
			case "cancel":
				var canceled bool
				canceled, err = s.Cancel(ctx, "cluster", value.State, value.Binding)
				if canceled {
					t.Fatal("canceled request reported successful OAuth cancellation")
				}
			}
			assertError(t, err, oauth.ErrLoginUnavailable)
			assertError(t, err, context.Canceled)
		})
	}
}
