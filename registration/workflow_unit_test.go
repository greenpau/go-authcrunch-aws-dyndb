package registration

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"mime/quotedprintable"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/credentials"
	"github.com/greenpau/go-authcrunch/pkg/messaging"
	"go.uber.org/zap"
)

type unitOutbox struct {
	validateErr, readyErr, sendErr error
	sends                          int
	name, kind                     string
	input                          *messaging.SendInput
}

func (o *unitOutbox) Validate() error { return o.validateErr }
func (o *unitOutbox) Kind() string    { return o.kind }
func (o *unitOutbox) AsMap() map[string]any {
	return map[string]any{"name": o.name, "kind": o.kind}
}
func (o *unitOutbox) CheckReady(context.Context) error { return o.readyErr }
func (o *unitOutbox) Send(input *messaging.SendInput) error {
	o.sends++
	o.input = input
	return o.sendErr
}

func expectError(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got error %v, want %v", err, target)
	}
}

func openUnitWorkflow(t *testing.T) (*Workflow, *testunit.Fixture, *unitOutbox) {
	t.Helper()
	f := testunit.New(t)
	store, err := identitystore.NewWithClient(t.Context(), &identitystore.Config{Name: "accounts", Realm: "staff", DynamoDB: f.Config}, f.Client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	out := &unitOutbox{name: "mail", kind: "unit-mail"}
	cfg := &Config{
		Name: "signup", IdentityStore: "accounts", Realm: "staff", EmailProvider: "mail",
		PublicOrigin: "https://portal.example.test:8443", BasePath: "/tenant/auth", DynamoDB: f.Config,
	}
	w, err := NewWithClient(t.Context(), cfg, f.Client, store, out)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w, f, out
}

func dataFor(username string) map[string]string {
	return map[string]string{
		"username": username, "email": strings.ToUpper(username) + "@EXAMPLE.TEST",
		"realm_name": "staff", "return_url": "https://destination.example.test/after",
		"registration_code": testCode, "password": testPassword,
	}
}

func putEntry(t *testing.T, w *Workflow, id string, edit func(*pending)) pending {
	t.Helper()
	item, version, err := w.read(t.Context(), w.key(id))
	if err != nil {
		t.Fatal(err)
	}
	edit(&item)
	if err := w.db.Commit(t.Context(), dynamo.Mutation{Key: w.key(id), Version: version, Value: item.ledger()}); err != nil {
		t.Fatal(err)
	}
	return item
}

func TestWorkflowConfigurationAndOwnership(t *testing.T) {
	w, f, out := openUnitWorkflow(t)
	ctx := t.Context()
	cfg := w.config
	if err := w.Activate(zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	defaults := cfg
	defaults.BasePath = ""
	if err := defaults.Validate(); err != nil || defaults.BasePath != "/auth" {
		t.Fatal("invalid default registration mount", err)
	}
	for _, origin := range []string{"https://portal.example.test/path", "https://portal.example.test:65536"} {
		invalid := cfg
		invalid.PublicOrigin = origin
		expectError(t, invalid.Validate(), ErrInvalid)
	}
	invalidMount := cfg
	invalidMount.BasePath = "/tenant/connected-accounts"
	expectError(t, invalidMount.Validate(), ErrInvalid)
	if validEmail("") || validEmail("UPPER@example.test") {
		t.Fatal("malformed noncanonical stored address accepted")
	}
	descriptor, err := w.ExternalConfig()
	if err != nil || descriptor.Name != w.GetName() || descriptor.IdentityStore != w.GetIdentityStoreName() ||
		descriptor.EmailProvider != w.GetEmailProvider() || descriptor.Kind != "dynamodb" {
		t.Fatal("external configuration lost a declared binding", err)
	}
	w.SetRealmName("ignored")
	if w.GetRealmName() != cfg.Realm || w.AsMap()["identity_store"] != cfg.IdentityStore ||
		w.AsMap()["public_origin"] != nil || w.AsMap()["dynamodb"] != nil {
		t.Fatal("workflow changed realm or disclosed database routing")
	}
	if w.GetTitle() == "" || w.GetCode() != "" || w.GetRequireAcceptTerms() || w.GetTermsConditionsLink() != "" ||
		w.GetPrivacyPolicyLink() != "" || w.GetRequireDomainMX() || len(w.GetDomainRestrictions()) != 0 ||
		len(w.GetAdminEmails()) != 0 || w.GetUsernamePolicyRegex() == "" || w.GetUsernamePolicySummary() == "" ||
		w.GetPasswordPolicyRegex() == "" || w.GetPasswordPolicySummary() == "" {
		t.Fatal("workflow advertised incorrect portal policy")
	}
	expectError(t, w.AddUser(nil), ErrUnsupported)
	expectError(t, w.SetCredentials(&credentials.Config{}), ErrUnsupported)
	if err := w.SetCredentials(nil); err != nil {
		t.Fatal(err)
	}
	expectError(t, w.SetMessaging(nil), ErrInvalid)
	expectError(t, w.SetMessaging(&messaging.Config{}), ErrInvalid)
	other := &messaging.Config{}
	if err := other.AddProvider(w.GetEmailProvider(), &unitOutbox{name: "mail", kind: "different"}); err != nil {
		t.Fatal(err)
	}
	expectError(t, w.SetMessaging(other), ErrInvalid)
	bound := &messaging.Config{}
	if err := bound.AddProvider(w.GetEmailProvider(), out); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMessaging(bound); err != nil {
		t.Fatal(err)
	}
	viaAWS, err := New(ctx, &cfg, w.store, out)
	if err != nil {
		t.Fatal(err)
	}
	_ = viaAWS.Close()
	invalid := cfg
	invalid.Realm = "invalid realm"
	for _, config := range []*Config{nil, &invalid} {
		if got, err := New(ctx, config, w.store, out); got != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid configuration passed", err)
		}
		if got, err := NewWithClient(ctx, config, f.Client, w.store, out); got != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid configuration accepted an available client", err)
		}
	}
	mismatch := cfg
	mismatch.IdentityStore = "foreign"
	if got, err := NewWithClient(ctx, &mismatch, f.Client, w.store, out); got != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("foreign account store passed", err)
	}
	mismatch = cfg
	mismatch.DynamoDB.Namespace = "foreign"
	if got, err := NewWithClient(ctx, &mismatch, f.Client, w.store, out); got != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("foreign Dynamo configuration passed", err)
	}
	for _, invalidOutbox := range []Outbox{nil, (*unitOutbox)(nil), &unitOutbox{name: "mail", kind: "other", validateErr: errors.New("unavailable")}} {
		if got, err := NewWithClient(ctx, &cfg, f.Client, w.store, invalidOutbox); got != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid outbox passed", err)
		}
	}
	f.Before(func(operation string, _ []byte) (int, any) {
		if operation == "DescribeTable" {
			return testunit.Failure(http.StatusBadRequest, "AccessDeniedException")
		}
		return 0, nil
	})
	if got, err := New(ctx, &cfg, w.store, out); got != nil || !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("storage outage did not stop constructor", err)
	}
	f.Before(nil)
	out.readyErr = errors.New("outbox unavailable")
	expectError(t, w.CheckReady(ctx), ErrUnavailable)
	if got, err := NewWithClient(ctx, &cfg, f.Client, w.store, out); got != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("unready outbox allowed workflow startup", err)
	}
	out.readyErr = nil
	expectError(t, w.CheckReady(nil), ErrInvalid)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	expectError(t, w.CheckReady(canceled), context.Canceled)
	if err := w.Close(); err != nil || !w.store.Configured() || out.CheckReady(ctx) != nil {
		t.Fatal("workflow incorrectly owns its dependencies", err)
	}
	expectError(t, w.Validate(), ErrUnavailable)
	id := strings.Repeat("w", 64)
	expectError(t, w.AddRegistrationEntry(id, dataFor("alice")), ErrUnavailable)
	_, err = w.GetRegistrationEntry(id)
	expectError(t, err, ErrUnavailable)
	expectError(t, w.DeleteRegistrationEntry(id), ErrUnavailable)
	expectError(t, w.ConfirmRegistration(ctx, id, testCode), ErrUnavailable)
	expectError(t, w.Notify(map[string]string{"template": "registration_confirmation", "registration_id": id, "registration_code": testCode}), ErrUnavailable)
}

func TestWorkflowRejectsWrongOutboxBeforeOpeningDynamoDB(t *testing.T) {
	w, f, _ := openUnitWorkflow(t)
	f.Before(func(operation string, _ []byte) (int, any) {
		t.Errorf("invalid workflow issued a %s request", operation)
		return testunit.Failure(http.StatusBadRequest, "AccessDeniedException")
	})
	cfg := w.config
	for _, name := range []string{"unrelated-mail", ""} {
		outbox := &unitOutbox{name: name, kind: "unit-mail"}
		if flow, err := New(t.Context(), &cfg, w.store, outbox); flow != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("public constructor accepted an outbox with a different or missing name", err)
		}
		if flow, err := NewWithClient(t.Context(), &cfg, f.Client, w.store, outbox); flow != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("injected constructor accepted an outbox with a different or missing name", err)
		}
	}
}

func TestWorkflowBoundNotificationAndConfirmation(t *testing.T) {
	w, f, out := openUnitWorkflow(t)
	ctx := t.Context()
	id := strings.Repeat("a", 64)
	src := dataFor("alice")
	for name, value := range map[string]string{
		"realm_name": "other", "username": "nobody", "email": "invalid", "registration_code": "bad",
		"return_url": "https://example.test/" + strings.Repeat("x", 16384), "password": "bad",
	} {
		invalid := maps.Clone(src)
		invalid[name] = value
		expectError(t, w.AddRegistrationEntry(id, invalid), ErrInvalid)
	}
	_, err := w.GetRegistrationEntry("invalid")
	expectError(t, err, ErrDenied)
	expectError(t, w.DeleteRegistrationEntry("invalid"), ErrDenied)
	expectError(t, w.ConfirmRegistration(ctx, id, strings.Repeat("x", 129)), ErrDenied)
	expectError(t, w.Notify(nil), ErrUnsupported)

	if err := w.AddRegistrationEntry(id, src); err != nil {
		t.Fatal(err)
	}
	expectError(t, w.AddRegistrationEntry(id, src), ErrConflict)
	public, err := w.GetRegistrationEntry(id)
	if err != nil || public["username"] != "alice" || public["email"] != "alice@example.test" ||
		public["return_url"] != src["return_url"] || public["password"] != "" || public["registration_code"] != "" {
		t.Fatal("registration returned incorrect or private metadata", err)
	}
	notice := map[string]string{
		"session_id": "session", "request_id": "request", "timestamp": "unit", "template": "registration_confirmation",
		"registration_id": id, "registration_code": "wrong99", "username": "imposter",
		"email": "imposter@example.test", "registration_url": "https://imposter.example.test", "src_ip": "127.0.0.1", "src_conn_ip": "127.0.0.1",
	}
	expectError(t, w.Notify(notice), ErrDenied)
	notice["registration_code"] = testCode
	out.sendErr = errors.New("synthetic send outage")
	expectError(t, w.Notify(notice), ErrUnavailable)
	out.sendErr = nil
	if err := w.Notify(notice); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(out.input.Body)))
	if err != nil || out.sends != 2 || len(out.input.Recipients) != 1 || out.input.Recipients[0] != "alice@example.test" ||
		!strings.Contains(string(body), w.config.PublicOrigin+w.config.BasePath+"/register/staff/ack/"+id) ||
		strings.Contains(string(body), "imposter") || notice["username"] != "imposter" {
		t.Fatal("notification was not isolated to the original recipient and portal", err)
	}

	var transactions atomic.Int32
	f.Before(func(op string, _ []byte) (int, any) {
		if op != "TransactWriteItems" {
			return 0, nil
		}
		transactions.Add(1)
		if transactions.Load() == 1 || transactions.Load() == 4 {
			return testunit.Failure(http.StatusBadRequest, "TransactionConflictException")
		}
		return 0, nil
	})
	if err := w.ConfirmRegistration(ctx, id, testCode); err != nil {
		t.Fatal("transient claim/finalization conflict broke confirmation", err)
	}
	f.Before(nil)
	if transactions.Load() != 5 {
		t.Fatalf("registration made %d transactions, want 5", transactions.Load())
	}
	created, err := w.store.FetchUserData("alice", "alice@example.test")
	if err != nil || created["id"] == "" {
		t.Fatal("confirmation did not provision an account", err)
	}
	expectError(t, w.ConfirmRegistration(ctx, id, testCode), ErrDenied)
	_, err = w.GetRegistrationEntry(id)
	expectError(t, err, ErrDenied)
	if err := w.DeleteRegistrationEntry(id); err != nil {
		t.Fatal("deleting confirmed registration should be a no-op", err)
	}
}

func TestRegistrationProofTTLLeavesLifetimeHistory(t *testing.T) {
	w, f, _ := openUnitWorkflow(t)
	id := strings.Repeat("t", 64)
	key := w.key(id)
	writes := make(chan testunit.Item, 3)
	f.Before(func(operation string, request []byte) (int, any) {
		if operation != "TransactWriteItems" {
			return 0, nil
		}
		var tx struct {
			TransactItems []struct {
				Put struct{ Item testunit.Item }
			}
		}
		if err := json.Unmarshal(request, &tx); err != nil {
			t.Error("read synthetic transaction", err)
			return http.StatusBadRequest, nil
		}
		for _, item := range tx.TransactItems {
			select {
			case writes <- item.Put.Item:
			default:
				t.Error("admission wrote more than three items")
			}
		}
		return 0, nil
	})
	if err := w.AddRegistrationEntry(id, dataFor("alice")); err != nil {
		t.Fatal(err)
	}
	f.Before(nil)
	close(writes)
	var expiry int64
	for item := range writes {
		if item["sk"]["S"] == proofKey(key).ID {
			var err error
			expiry, err = strconv.ParseInt(item[dynamo.TTLAttribute]["N"], 10, 64)
			if err != nil {
				t.Fatal("proof write omitted TTL", err)
			}
		} else if item[dynamo.TTLAttribute] != nil {
			t.Fatal("registration ledger or capacity record would be deleted by TTL")
		}
	}
	var ledger pending
	_, err := w.db.Get(t.Context(), key, &ledger)
	if err != nil || !ledger.SeparateProof || len(ledger.Password) != 0 || len(ledger.Code) != 0 {
		t.Fatal("durable ledger included credential material", err)
	}
	if delta := time.Unix(expiry, 0).Sub(ledger.Expires); delta < 0 || delta > time.Second {
		t.Fatal("proof TTL must follow its logical expiry by no more than one second")
	}
	var proof registrationProof
	revision, err := w.db.Get(t.Context(), proofKey(key), &proof)
	if err != nil || !proof.valid() {
		t.Fatal("new admission did not retain a live proof", err)
	}
	proof.Code = nil
	if err := w.db.Commit(t.Context(), dynamo.Mutation{Key: proofKey(key), Version: revision, Value: proof}); err != nil {
		t.Fatal("write malformed synthetic proof", err)
	}
	expectError(t, w.ConfirmRegistration(t.Context(), id, testCode), ErrUnavailable)
	revision, err = w.db.Get(t.Context(), proofKey(key), &proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.db.Commit(t.Context(), dynamo.Mutation{Key: proofKey(key), Version: revision, Delete: true}); err != nil {
		t.Fatal("simulate TTL cleanup", err)
	}
	expectError(t, w.ConfirmRegistration(t.Context(), id, testCode), ErrDenied)
	expectError(t, w.AddRegistrationEntry(id, dataFor("alice")), ErrConflict)
	var count pendingCount
	_, err = w.db.Get(t.Context(), w.countKey(), &count)
	if err != nil || count.Total != 1 {
		t.Fatal("physical proof cleanup changed the lifetime count", err)
	}
	if err := w.DeleteRegistrationEntry(id); err != nil {
		t.Fatal("pending ledger could not be cancelled without its proof", err)
	}
	retired, _, err := w.read(t.Context(), key)
	if err != nil || retired.State != cancelledState || retired.Username != "" || retired.Email != "" {
		t.Fatal("cancellation did not retire the ledger whose proof was already absent", err)
	}
}

func TestLegacyRegistrationProofCanStillConfirm(t *testing.T) {
	w, _, _ := openUnitWorkflow(t)
	id := strings.Repeat("l", 64)
	key := w.key(id)
	pwd, err := identitystore.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	digest := codeDigest(id, testCode)
	entry := pending{
		Binding: w.binding, State: pendingState, Expires: time.Now().Add(time.Minute),
		Username: "legacy", Email: "legacy@example.test", Enrollment: uuid.NewString(),
		Password: pwd, Code: digest[:],
	}
	if err := w.db.Commit(t.Context(), dynamo.Mutation{Key: key, Value: entry}); err != nil {
		t.Fatal("seed legacy pending row", err)
	}
	if err := w.ConfirmRegistration(t.Context(), id, testCode); err != nil {
		t.Fatal("existing inline proof could not finish registration", err)
	}
	confirmed, _, err := w.read(t.Context(), key)
	if err != nil || confirmed.State != confirmedState || len(confirmed.Password) != 0 || len(confirmed.Code) != 0 {
		t.Fatal("legacy confirmation did not erase its credential fields", err)
	}
}

func TestWorkflowDenialAndTerminalRecords(t *testing.T) {
	w, _, _ := openUnitWorkflow(t)
	ctx := t.Context()
	cases := []struct {
		id       string
		username string
		modify   func(*pending)
		want     error
	}{
		{strings.Repeat("b", 64), "bob", func(p *pending) { p.Expires = time.Now().Add(-time.Hour) }, ErrDenied},
		{strings.Repeat("c", 64), "carol", func(p *pending) { p.Binding[0] ^= 1 }, ErrDenied},
		{strings.Repeat("d", 64), "dave", func(p *pending) { p.State = "corrupt" }, ErrUnavailable},
	}
	for _, tc := range cases {
		if err := w.AddRegistrationEntry(tc.id, dataFor(tc.username)); err != nil {
			t.Fatal(err)
		}
		putEntry(t, w, tc.id, tc.modify)
		_, err := w.GetRegistrationEntry(tc.id)
		expectError(t, err, tc.want)
		expectError(t, w.ConfirmRegistration(ctx, tc.id, testCode), tc.want)
	}

	id := strings.Repeat("e", 64)
	if err := w.AddRegistrationEntry(id, dataFor("edith")); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < maxAttempts; n++ {
		expectError(t, w.ConfirmRegistration(ctx, id, "wrong99"), ErrDenied)
	}
	entry, _, err := w.read(ctx, w.key(id))
	if err != nil || entry.State != exhaustedState || entry.Attempts != maxAttempts || len(entry.Code) != 0 {
		t.Fatal("failed confirmations did not durably exhaust pending credentials", err)
	}
	expectError(t, w.ConfirmRegistration(ctx, id, testCode), ErrDenied)

	id = strings.Repeat("f", 64)
	if err := w.AddRegistrationEntry(id, dataFor("frank")); err != nil {
		t.Fatal(err)
	}
	if err := w.DeleteRegistrationEntry(id); err != nil {
		t.Fatal(err)
	}
	expectError(t, w.ConfirmRegistration(ctx, id, testCode), ErrDenied)
	expectError(t, w.AddRegistrationEntry(id, dataFor("frank")), ErrConflict)
}

func TestRegistrationRejectsAnIncompleteLifetimeCounter(t *testing.T) {
	for _, variant := range []struct{ name, raw string }{{"missing field", `{}`}, {"null field", `{"total":null}`}, {"null item", `null`}} {
		t.Run(variant.name, func(t *testing.T) {
			w, _, _ := openUnitWorkflow(t)
			if err := w.db.Commit(t.Context(), dynamo.Mutation{Key: w.countKey(), Value: json.RawMessage(variant.raw)}); err != nil {
				t.Fatal(err)
			}
			expectError(t, w.CheckReady(t.Context()), ErrUnavailable)
			expectError(t, w.AddRegistrationEntry(strings.Repeat("u", 64), dataFor("user")), ErrUnavailable)
		})
	}
}

func TestRegistrationStorageFaultsKeepProofsPrivate(t *testing.T) {
	w, f, _ := openUnitWorkflow(t)
	ctx := t.Context()
	id := strings.Repeat("h", 64)
	src := dataFor("hannah")
	fault := func(op, key string) {
		t.Helper()
		f.Before(func(operation string, request []byte) (int, any) {
			if operation == op && strings.Contains(string(request), key) {
				return testunit.Failure(http.StatusBadRequest, "AccessDeniedException")
			}
			return 0, nil
		})
	}
	_, err := w.GetRegistrationEntry(id)
	expectError(t, err, ErrDenied)
	notice := map[string]string{"template": "registration_confirmation", "registration_id": id, "registration_code": testCode}
	expectError(t, w.Notify(notice), ErrDenied)
	for _, key := range []string{"registration/", w.countKey().ID} {
		fault("GetItem", key)
		expectError(t, w.AddRegistrationEntry(id, src), ErrUnavailable)
	}
	fault("GetItem", w.countKey().ID)
	expectError(t, w.CheckReady(ctx), ErrUnavailable)
	f.Before(nil)

	if err := w.db.Commit(ctx, dynamo.Mutation{Key: w.countKey(), Value: pendingCount{Total: -1}}); err != nil {
		t.Fatal(err)
	}
	expectError(t, w.CheckReady(ctx), ErrUnavailable)
	expectError(t, w.AddRegistrationEntry(id, src), ErrUnavailable)
	version, err := w.db.Get(ctx, w.countKey(), &pendingCount{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.db.Commit(ctx, dynamo.Mutation{Key: w.countKey(), Version: version, Value: pendingCount{Total: maxPending}}); err != nil {
		t.Fatal(err)
	}
	expectError(t, w.AddRegistrationEntry(id, src), ErrFull)
	version, err = w.db.Get(ctx, w.countKey(), &pendingCount{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.db.Commit(ctx, dynamo.Mutation{Key: w.countKey(), Version: version, Delete: true}); err != nil {
		t.Fatal(err)
	}

	var transactions atomic.Int32
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "TransactWriteItems" {
			transactions.Add(1)
			if transactions.Load() == 1 || transactions.Load() == 3 {
				return testunit.Failure(http.StatusBadRequest, "TransactionConflictException")
			}
		}
		return 0, nil
	})
	if err := w.AddRegistrationEntry(id, src); err != nil {
		t.Fatal("transient insert conflict prevented registration", err)
	}
	if err := w.DeleteRegistrationEntry(id); err != nil || transactions.Load() != 4 {
		t.Fatal("transient delete conflict prevented cancellation", err)
	}
	f.Before(nil)

	fault("GetItem", w.key(id).ID)
	expectError(t, w.DeleteRegistrationEntry(id), ErrUnavailable)
	_, err = w.GetRegistrationEntry(id)
	expectError(t, err, ErrUnavailable)
	f.Before(nil)
	var describes atomic.Int32
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "DescribeTable" {
			describes.Add(1)
			if describes.Load() == 2 {
				return testunit.Failure(http.StatusBadRequest, "AccessDeniedException")
			}
		}
		return 0, nil
	})
	expectError(t, w.CheckReady(ctx), ErrUnavailable)
	f.Before(nil)
	if err := w.store.Close(); err != nil {
		t.Fatal(err)
	}
	expectError(t, w.CheckReady(ctx), ErrUnavailable)
}

func TestRegistrationSeparatesFailedAndUncertainConfirmation(t *testing.T) {
	tests := []struct {
		name           string
		fault          int32
		code           string
		want           error
		accountCreated bool
	}{
		{"claim write denied", 1, "AccessDeniedException", ErrUnavailable, false},
		{"account write denied", 2, "AccessDeniedException", ErrUnavailable, false},
		{"final write denied", 3, "AccessDeniedException", ErrCommitUncertain, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w, f, _ := openUnitWorkflow(t)
			ctx := t.Context()
			id := strings.Repeat("i", 64)
			if err := w.AddRegistrationEntry(id, dataFor("isabel")); err != nil {
				t.Fatal(err)
			}
			var count atomic.Int32
			f.Before(func(op string, _ []byte) (int, any) {
				if op == "TransactWriteItems" {
					count.Add(1)
					if count.Load() == tc.fault {
						return testunit.Failure(http.StatusBadRequest, tc.code)
					}
				}
				return 0, nil
			})
			expectError(t, w.ConfirmRegistration(ctx, id, testCode), tc.want)
			f.Before(nil)
			initial, err := w.store.FetchUserData("isabel", "isabel@example.test")
			if tc.accountCreated && err != nil || !tc.accountCreated && !errors.Is(err, identitystore.ErrDenied) {
				t.Fatal("incorrect account state after failed confirmation", err)
			}
			if err := w.ConfirmRegistration(ctx, id, "wrong99"); !errors.Is(err, ErrDenied) {
				t.Fatal("incorrect proof recovered pending enrollment", err)
			}
			if err := w.ConfirmRegistration(ctx, id, testCode); err != nil {
				t.Fatal("original proof could not recover", err)
			}
			if tc.accountCreated {
				after, err := w.store.FetchUserData("isabel", "isabel@example.test")
				if err != nil || after["id"] != initial["id"] {
					t.Fatal("recovery replaced previously committed account", err)
				}
			}
		})
	}
}

func TestRegistrationRejectsChangedProofAfterAccountCommit(t *testing.T) {
	for _, kind := range []string{"read failure", "concurrent confirmation", "replacement proof", "deadline before final retry"} {
		t.Run(kind, func(t *testing.T) {
			w, f, _ := openUnitWorkflow(t)
			id := strings.Repeat("j", 64)
			if err := w.AddRegistrationEntry(id, dataFor("jane")); err != nil {
				t.Fatal(err)
			}
			claimed, err := w.claim(t.Context(), w.key(id), id, testCode)
			if err != nil {
				t.Fatal("claim registration", err)
			}
			_, err = w.store.CreateEnrollment(t.Context(), claimed.Enrollment, &identitystore.Account{
				Username: claimed.Username, Email: claimed.Email, Roles: []string{"authp/user"},
			}, claimed.Password)
			if err != nil {
				t.Fatal("seed committed enrollment", err)
			}
			_, version, err := w.read(t.Context(), w.key(id))
			if err != nil {
				t.Fatal(err)
			}
			var reads atomic.Int32
			faultResult := make(chan error, 1)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.Before(func(operation string, request []byte) (int, any) {
				if operation == "GetItem" && strings.Contains(string(request), w.key(id).ID) {
					reads.Add(1)
					if reads.Load() == 2 {
						switch kind {
						case "read failure":
							return testunit.Failure(http.StatusBadRequest, "AccessDeniedException")
						case "concurrent confirmation":
							faultResult <- w.db.Commit(t.Context(), dynamo.Mutation{Key: w.key(id), Version: version, Value: claimed.terminal(confirmedState)})
						case "replacement proof":
							faultResult <- w.db.Commit(t.Context(), dynamo.Mutation{Key: w.key(id), Version: version, Value: claimed.terminal(cancelledState)})
						}
					}
				}
				if kind == "deadline before final retry" && operation == "TransactWriteItems" {
					cancel()
					return testunit.Failure(http.StatusBadRequest, "TransactionConflictException")
				}
				return 0, nil
			})
			err = w.ConfirmRegistration(ctx, id, testCode)
			f.Before(nil)
			if kind == "concurrent confirmation" {
				expectError(t, err, ErrDenied)
				if errors.Is(err, ErrCommitUncertain) {
					t.Fatal("known concurrent success was misclassified as uncertain")
				}
			} else {
				expectError(t, err, ErrCommitUncertain)
			}
			if kind == "concurrent confirmation" || kind == "replacement proof" {
				select {
				case err := <-faultResult:
					if err != nil {
						t.Fatal("fixture could not alter pending proof", err)
					}
				default:
					t.Fatal("confirmation did not read the pending proof after account commit")
				}
			}
		})
	}
}
