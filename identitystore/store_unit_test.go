package identitystore

import (
	"context"
	"errors"
	"fmt"

	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/authn/enums/operator"
	"github.com/greenpau/go-authcrunch/pkg/identity"
	"github.com/greenpau/go-authcrunch/pkg/requests"
)

const unitPassword = "Synthetic-only identity password"

var unitAccount = Account{Username: "alice", Email: "alice@example.test", Name: "Alice Example", Roles: []string{"authp/user", "auditor", "/raw"}}

func openUnitStore(t *testing.T) (*Store, *testunit.Fixture) {
	t.Helper()
	f := testunit.New(t)
	s, err := NewWithClient(t.Context(), &Config{Name: "users", Realm: "staff", DynamoDB: f.Client.Config()}, f.Client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, f
}

func expectError(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got error %v, want %v", err, target)
	}
}

func seedUnitAccount(t *testing.T, s *Store) (accountRecord, string) {
	t.Helper()
	row, err := s.Create(t.Context(), &unitAccount, unitPassword)
	if err != nil {
		t.Fatal(err)
	}
	a, version, err := s.lookupID(t.Context(), row["id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return a, version
}

func unitAuthRequest(s *Store, a accountRecord) *requests.Request {
	r := requests.NewRequest()
	r.User.Username = a.Username
	r.User.Email = a.Email
	r.Authentication = requests.AuthenticationEvidence{UserID: a.ID, CredentialVersion: a.Generation, BackendVersion: s.epoch}
	return r
}

func TestStoreConfigurationAndReadiness(t *testing.T) {
	s, f := openUnitStore(t)
	cfg := s.config
	descriptor, err := s.ExternalConfig()
	if err != nil || descriptor.Name != cfg.Name || descriptor.Realm != cfg.Realm || descriptor.Kind != "dynamodb" ||
		descriptor.ConfigDigest == "" {
		t.Fatal("invalid normalized descriptor", err)
	}
	if got := s.GetConfig(); !reflect.DeepEqual(got, map[string]any{"name": "users", "realm": "staff", "kind": "dynamodb"}) {
		t.Fatal("runtime configuration disclosed storage settings or lost selection names")
	}
	if icon, again := s.GetLoginIcon(), s.GetLoginIcon(); icon == again || icon.Text != "DynamoDB" {
		t.Fatal("login icon must be detached")
	}
	metadata, err := s.GetMetadata("")
	if err != nil || metadata["password_only"] != true || metadata["max_users"] != maxAccounts {
		t.Fatal("incorrect advertised capabilities", err)
	}
	if err := s.Reload(); err != nil || !s.Configured() {
		t.Fatal("healthy store did not reload", err)
	}
	if list, err := s.GetUsersMetadata("all"); err != nil || list == nil || len(list) != 0 {
		t.Fatal("empty collection is not a detached nonnil list", err)
	}
	if list, err := s.GetUsersMetadata("anything"); list != nil || !errors.Is(err, ErrUnsupported) {
		t.Fatal("unsupported list query accepted", err)
	}

	if got, err := New(t.Context(), &cfg); err != nil {
		t.Fatal("public constructor", err)
	} else {
		_ = got.Close()
	}
	for _, invalid := range []*Config{nil, {Name: "users", Realm: "", DynamoDB: f.Client.Config()}} {
		if got, err := New(t.Context(), invalid); got != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid declaration opened storage", err)
		}
		if got, err := NewWithClient(t.Context(), invalid, f.Client); got != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid declaration bound to supplied storage", err)
		}
	}
	mismatched := cfg
	mismatched.DynamoDB.Namespace = "different"
	if got, err := NewWithClient(t.Context(), &mismatched, f.Client); got != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("mismatched storage scope accepted", err)
	}
	if got, err := NewWithClient(t.Context(), &cfg, nil); got != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("nil client accepted", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := NewWithClient(ctx, &cfg, f.Client); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled context accepted", err)
	}
	rejectReads := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) }))
	t.Cleanup(rejectReads.Close)
	unreachable := cfg
	unreachable.DynamoDB.Endpoint = rejectReads.URL
	if got, err := New(t.Context(), &unreachable); got != nil || !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("AWS service fault did not stop constructor", err)
	}
	if err := s.Close(); err != nil || s.Configured() {
		t.Fatal("closed handle reports ready", err)
	}
	if got, err := s.GetMetadata(""); got != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed handle returned metadata", err)
	}
	if err := (*Store)(nil).Close(); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityStoreManagement(t *testing.T) {
	s, _ := openUnitStore(t)
	a, _ := seedUnitAccount(t, s)
	ctx := t.Context()
	malformed := unitAccount
	malformed.Email = "User <alice@example.test>"
	for _, candidate := range []*Account{nil, &malformed, {Username: "nobody", Email: unitAccount.Email, Roles: unitAccount.Roles}, {Username: unitAccount.Username, Email: unitAccount.Email, Roles: []string{""}}} {
		_, err := s.Create(ctx, candidate, unitPassword)
		expectError(t, err, ErrInvalid)
	}
	_, err := s.Create(nil, &unitAccount, unitPassword)
	expectError(t, err, ErrInvalid)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = s.Create(canceled, &unitAccount, unitPassword)
	expectError(t, err, context.Canceled)
	_, err = s.Create(ctx, &unitAccount, "short")
	expectError(t, err, ErrInvalid)
	_, err = s.Create(ctx, &unitAccount, unitPassword)
	expectError(t, err, ErrConflict)
	if err := s.DisableUser(a.Username, "near@example.test"); !errors.Is(err, ErrDenied) {
		t.Fatal("wrong selector disabled real account", err)
	}
	before, err := s.FetchUserData("ALICE", "ALICE@EXAMPLE.TEST")
	if err != nil || before["id"] != a.ID || before["name"].(*identity.Name).Last != a.Name ||
		before["email_address"].(*identity.EmailAddress).Address != a.Email ||
		before["roles"].([]*identity.Role)[0].String() != unitAccount.Roles[0] ||
		before["roles"].([]*identity.Role)[2].String() != unitAccount.Roles[2] || before["password"] != nil {
		t.Fatal("management metadata included incorrect or private data", err)
	}
	added, err := s.AddUser("bob", "bob@example.test", "", []string{"authp/user"})
	if err != nil || len(added["password"].(string)) < 24 {
		t.Fatal("generated password missing", err)
	}
	_, err = s.AddUser("bob", "bob@example.test", "", []string{"authp/user"})
	expectError(t, err, ErrConflict)
	fetched, err := s.FetchUserData("bob", "bob@example.test")
	if err != nil || fetched["name"] != nil || fetched["password"] != nil {
		t.Fatal("empty identity alias or private password exposed", err)
	}
	reset, err := s.ResetUserPassword("bob", "bob@example.test")
	if err != nil || reset["password"] == added["password"] {
		t.Fatal("password rotation did not issue a new password", err)
	}
	if _, err := s.ResetUserPassword("bob", "wrong@example.test"); !errors.Is(err, ErrDenied) {
		t.Fatal("near-match password reset accepted", err)
	}
	expectError(t, s.SetPassword(nil, a.Username, a.Email, unitPassword), ErrInvalid)
	expectError(t, s.SetPassword(canceled, a.Username, a.Email, unitPassword), context.Canceled)
	expectError(t, s.SetPassword(ctx, a.Username, a.Email, "short"), ErrInvalid)
	if err := s.DisableUser(a.Username, a.Email); err != nil {
		t.Fatal(err)
	}
	if got, err := s.FetchUserData(a.Username, a.Email); err != nil || got["disabled"] != true {
		t.Fatal("disable did not take effect", err)
	}
	if err := s.EnableUser(a.Username, a.Email); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OverwriteUserRoles(a.Username, a.Email, []string{"authp/viewer"}); err != nil {
		t.Fatal(err)
	}
	if roles, err := s.AddUserRoles(a.Username, a.Email, []string{"authp/viewer", "authp/editor"}); err != nil || len(roles["roles"].([]string)) != 2 {
		t.Fatal("role merge failed", err)
	}
	list, err := s.GetUsersMetadata("")
	if err != nil || len(list) != 2 || list[0]["username"] != "alice" || list[1]["username"] != "bob" {
		t.Fatal("account listing did not sort by username", err)
	}
	current, version, err := s.lookupID(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddUserRoles(a.Username, a.Email, []string{"authp/viewer"}); err != nil {
		t.Fatal(err)
	}
	_, afterNoop, err := s.lookupID(ctx, a.ID)
	if err != nil || version != afterNoop {
		t.Fatal("no-op grants rotated security state", err)
	}
	_, err = s.AddUserRoles(a.Username, a.Email, nil)
	expectError(t, err, ErrInvalid)
	_, err = s.OverwriteUserRoles(a.Username, a.Email, nil)
	expectError(t, err, ErrInvalid)
	_, err = s.OverwriteUserAuthChallengeRules(a.Username, a.Email, nil)
	expectError(t, err, ErrUnsupported)
	if err := s.RecoverAbandonedLock(ctx, a.Username, a.Email); err != nil {
		t.Fatal(err)
	}
	current.Lock = uuid.NewString()
	if err := s.db.Commit(ctx, dynamo.Mutation{Key: s.key("account/" + a.ID), Version: version, Value: current}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecoverAbandonedLock(ctx, a.Username, a.Email); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(a.Username, a.Email); err != nil {
		t.Fatal(err)
	}
	_, err = s.FetchUserData(a.Username, a.Email)
	expectError(t, err, ErrDenied)
	if err := s.DeleteUser(a.Username, a.Email); !errors.Is(err, ErrDenied) {
		t.Fatal("missing account unexpectedly deleted", err)
	}
}

func TestIdentityStoreEnrollmentSemantics(t *testing.T) {
	s, _ := openUnitStore(t)
	ctx := t.Context()
	enrollment := uuid.NewString()
	_, err := s.CreateEnrollment(ctx, enrollment, &unitAccount, []byte("invalid hash"))
	expectError(t, err, ErrInvalid)
	a, err := s.CreateEnrollment(ctx, enrollment, &unitAccount, []byte(dummyHash))
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateEnrollment(ctx, enrollment, &unitAccount, []byte(dummyHash))
	if err != nil || a["id"] != b["id"] {
		t.Fatal("idempotent enrollment created a second account", err)
	}
	changed := unitAccount
	changed.Name = "Attempted rewrite"
	_, err = s.CreateEnrollment(ctx, enrollment, &changed, []byte(dummyHash))
	expectError(t, err, ErrConflict)
	if err := s.DeleteUser(unitAccount.Username, unitAccount.Email); err != nil {
		t.Fatal(err)
	}
	_, err = s.CreateEnrollment(ctx, enrollment, &unitAccount, []byte(dummyHash))
	expectError(t, err, ErrDenied)
	version, err := s.db.Get(ctx, s.enrollmentsKey(), &enrollmentCount{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Commit(ctx, dynamo.Mutation{Key: s.enrollmentsKey(), Version: version, Value: enrollmentCount{Total: maxAccounts}}); err != nil {
		t.Fatal(err)
	}
	_, err = s.CreateEnrollment(ctx, uuid.NewString(), &unitAccount, []byte(dummyHash))
	expectError(t, err, ErrInvalid)
}

func TestIdentityStoreAuthenticationAndProfile(t *testing.T) {
	s, _ := openUnitStore(t)
	a, _ := seedUnitAccount(t, s)
	expectError(t, s.Request(operator.Authenticate, nil), ErrInvalid)
	expectError(t, s.RequestWithIdentity(operator.GetUser, nil), identity.ErrIdentityRequestDenied)
	badRealm := unitAuthRequest(s, a)
	badRealm.Upstream.Realm = "wrong"
	expectError(t, s.Request(operator.IdentifyUser, badRealm), ErrDenied)
	expectError(t, s.RequestWithIdentity(operator.GetUser, badRealm), identity.ErrIdentityRequestDenied)
	provision := requests.NewRequest()
	provision.User.Username = "test-account"
	provision.User.Email = "test-account@example.test"
	provision.User.Password = unitPassword
	provision.User.Roles = []string{"authp/user"}
	if err := s.Request(operator.AddUser, provision); err != nil || provision.Response.Payload == nil {
		t.Fatal("trusted provisioning failed", err)
	}
	expectError(t, s.Request(operator.AddUser, provision), ErrConflict)
	expectError(t, s.Request(operator.GetUser, provision), ErrUnsupported)
	missing := requests.NewRequest()
	missing.User.Username = "does-not-exist"
	if err := s.Request(operator.IdentifyUser, missing); err != nil || missing.User.Username != "nobody" || missing.Response.Authenticated {
		t.Fatal("missing account did not use the dummy identity checkpoint")
	}
	missing.User.Password = unitPassword
	expectError(t, s.Request(operator.Authenticate, missing), ErrDenied)
	r := requests.NewRequest()
	r.User.Username = "ALICE@EXAMPLE.TEST"
	if err := s.Request(operator.IdentifyUser, r); err != nil || r.User.Username != a.Username || r.Authentication.UserID != a.ID {
		t.Fatal("account identification failed", err)
	}
	r.User.Password = unitPassword
	if err := s.Request(operator.Authenticate, r); err != nil || !r.Response.Authenticated || r.Authentication.Method != "pwd" {
		t.Fatal("password verification did not establish evidence", err)
	}
	stale := unitAuthRequest(s, a)
	stale.Authentication.CredentialVersion++
	stale.User.Password = unitPassword
	expectError(t, s.Request(operator.Authenticate, stale), ErrDenied)
	expectError(t, s.WithRefreshIdentity(t.Context(), r.Authentication, nil), identity.ErrRefreshIdentityDenied)
	wrongVersion := r.Authentication
	wrongVersion.CredentialVersion++
	expectError(t, s.WithRefreshIdentity(t.Context(), wrongVersion, func(identity.RefreshIdentity) error {
		t.Fatal("stale proof reached a callback")
		return nil
	}), identity.ErrRefreshIdentityDenied)
	wrongVersion.BackendVersion = "different"
	expectError(t, s.WithRefreshIdentity(t.Context(), wrongVersion, func(identity.RefreshIdentity) error {
		t.Fatal("foreign proof reached a callback")
		return nil
	}), identity.ErrRefreshIdentityDenied)
	callbackErr := errors.New("policy denied issuance")
	expectError(t, s.WithRefreshIdentity(t.Context(), r.Authentication, func(snapshot identity.RefreshIdentity) error {
		if snapshot.Username != a.Username || snapshot.Email != a.Email || snapshot.Name != a.Name {
			t.Fatal("callback received wrong account")
		}
		return callbackErr
	}), callbackErr)
	p := unitAuthRequest(s, a)
	p.User.Email = "wrong@example.test"
	expectError(t, s.RequestWithIdentity(operator.GetUser, p), identity.ErrIdentityRequestDenied)
	p.User.Email = a.Email
	p.ValidateIdentity = func() error { return callbackErr }
	expectError(t, s.RequestWithIdentity(operator.GetUser, p), callbackErr)
	p.ValidateIdentity = func() error { return nil }
	if err := s.RequestWithIdentity(operator.GetUser, p); err != nil || p.Response.Payload.(*identity.User).ID != a.ID {
		t.Fatal("current profile request failed", err)
	}
	expectError(t, s.RequestWithIdentity(operator.AddUser, p), ErrUnsupported)
	p.User.Password = "Synthetic updated password!"
	p.User.OldPassword = ""
	expectError(t, s.RequestWithIdentity(operator.ChangePassword, p), ErrInvalid)
	p.User.OldPassword = "wrong password"
	expectError(t, s.RequestWithIdentity(operator.ChangePassword, p), ErrInvalid)
	p.User.OldPassword = unitPassword
	p.User.Password = "short"
	expectError(t, s.RequestWithIdentity(operator.ChangePassword, p), ErrInvalid)
	p.User.Password = "Synthetic updated password!"
	if err := s.RequestWithIdentity(operator.ChangePassword, p); err != nil || p.Response.Code != 200 {
		t.Fatal("current proof could not change password", err)
	}
	expectError(t, s.RequestWithIdentity(operator.GetUser, p), identity.ErrIdentityRequestDenied)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://example.test", nil)
	r.Upstream.Request = req
	expectError(t, s.Request(operator.Authenticate, r), context.Canceled)
}

func unitError(code string) (int, any) {
	return http.StatusBadRequest, map[string]any{"__type": code, "message": "synthetic fixture failure"}
}

func identityFault(t *testing.T, f *testunit.Fixture, op, match, code string) {
	t.Helper()
	f.Before(func(operation string, request []byte) (int, any) {
		if operation == op && (match == "" || strings.Contains(string(request), match)) {
			return unitError(code)
		}
		return 0, nil
	})
	t.Cleanup(func() { f.Before(nil) })
}

func TestIdentityStoreRejectsCorruptRecords(t *testing.T) {
	s, f := openUnitStore(t)
	ctx := t.Context()
	a, _ := seedUnitAccount(t, s)
	_, _, err := s.lookupID(ctx, "not-a-valid-id")
	expectError(t, err, ErrDenied)
	_, _, err = s.lookup(ctx, " ")
	expectError(t, err, ErrDenied)
	for _, tc := range []struct {
		name string
		key  dynamo.Key
		data any
	}{
		{"noncanonical account record", s.key("account/" + a.ID), accountRecord{Account: a.Account, ID: a.ID, Generation: 0}},
		{"invalid selector ID", s.key(selectorKey("username/", "alias")), accountIndex{ID: "invalid"}},
		{"selector points to wrong account", s.key(selectorKey("username/", "alias")), accountIndex{ID: a.ID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var old any
			version, err := s.db.Get(ctx, tc.key, &old)
			if err != nil && !errors.Is(err, dynamo.ErrNotFound) {
				t.Fatal(err)
			}
			if err := s.db.Commit(ctx, dynamo.Mutation{Key: tc.key, Version: version, Value: tc.data}); err != nil {
				t.Fatal(err)
			}
			selector := "alias"
			if tc.key.ID == "account/"+a.ID {
				selector = a.Username
			}
			_, _, err = s.lookup(ctx, selector)
			expectError(t, err, ErrUnavailable)
			if selector == a.Username {
				_, err := s.GetUsersMetadata("all")
				expectError(t, err, ErrUnavailable)
				err = s.WithRefreshIdentity(ctx, unitAuthRequest(s, a).Authentication, func(identity.RefreshIdentity) error {
					t.Error("malformed persisted account reached callback")
					return nil
				})
				expectError(t, err, ErrUnavailable)
			}
			var now any
			written, err := s.db.Get(ctx, tc.key, &now)
			if err != nil {
				t.Fatal(err)
			}
			change := dynamo.Mutation{Key: tc.key, Version: written, Value: old}
			if old == nil {
				change.Delete = true
			}
			if err := s.db.Commit(ctx, change); err != nil {
				t.Fatal(err)
			}
		})
	}
	count, version, err := s.enrollments(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Commit(ctx, dynamo.Mutation{Key: s.enrollmentsKey(), Version: version, Value: enrollmentCount{Total: -1}}); err != nil {
		t.Fatal(err)
	}
	expectError(t, s.CheckReady(ctx), ErrUnavailable)
	_, err = s.CreateEnrollment(ctx, uuid.NewString(), &Account{Username: "bob", Email: "bob@example.test", Roles: []string{"authp/user"}}, []byte(dummyHash))
	expectError(t, err, ErrUnavailable)
	version, err = s.db.Get(ctx, s.enrollmentsKey(), &enrollmentCount{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Commit(ctx, dynamo.Mutation{Key: s.enrollmentsKey(), Version: version, Delete: true}); err != nil {
		t.Fatal(err)
	}
	_, err = s.AddUserRoles(a.Username, a.Email, []string{"authp/editor"})
	expectError(t, err, ErrUnavailable)
	if err := s.db.Commit(ctx, dynamo.Mutation{Key: s.enrollmentsKey(), Value: count}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		op, match string
		call      func() error
	}{
		{"GetItem", "account/" + a.ID, func() error {
			r := unitAuthRequest(s, a)
			r.User.Password = unitPassword
			return s.Request(operator.Authenticate, r)
		}},
		{"GetItem", "username/", func() error {
			r := unitAuthRequest(s, a)
			return s.Request(operator.IdentifyUser, r)
		}},
		{"GetItem", "enrollment/", func() error {
			_, err := s.CreateEnrollment(ctx, uuid.NewString(), &unitAccount, []byte(dummyHash))
			return err
		}},
		{"GetItem", "username/", func() error {
			_, err := s.CreateEnrollment(ctx, uuid.NewString(), &unitAccount, []byte(dummyHash))
			return err
		}},
		{"GetItem", "email/", func() error { return s.DeleteUser(a.Username, a.Email) }},
		{"GetItem", "meta/enrollments", func() error {
			_, err := s.AddUserRoles(a.Username, a.Email, []string{"authp/editor"})
			return err
		}},
		{"GetItem", "meta/enrollments", func() error {
			_, err := s.GetUsersMetadata("all")
			return err
		}},
		{"Query", "", func() error {
			_, err := s.GetUsersMetadata("")
			return err
		}},
		{"DescribeTable", "", func() error {
			_, err := NewWithClient(ctx, &s.config, f.Client)
			return err
		}},
	} {
		identityFault(t, f, tc.op, tc.match, "AccessDeniedException")
		expectError(t, tc.call(), ErrUnavailable)
		f.Before(nil)
	}
}

func TestIdentityStoreConflictsRemainBounded(t *testing.T) {
	s, f := openUnitStore(t)
	ctx := t.Context()
	a, version := seedUnitAccount(t, s)
	var attempts atomic.Int32
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "TransactWriteItems" {
			attempts.Add(1)
			if attempts.Load() == 1 || attempts.Load() == 3 || attempts.Load() == 5 {
				return unitError("TransactionConflictException")
			}
		}
		return 0, nil
	})
	other := Account{Username: "bob", Email: "bob@example.test", Roles: []string{"authp/user"}}
	if _, err := s.CreateEnrollment(ctx, uuid.NewString(), &other, []byte(dummyHash)); err != nil {
		t.Fatal("duplicate-free enrollment did not retry its conflict", err)
	}
	if err := s.DisableUser(a.Username, a.Email); err != nil {
		t.Fatal("account mutation did not retry its conflict", err)
	}
	if err := s.DeleteUser(other.Username, other.Email); err != nil {
		t.Fatal("account deletion did not retry its conflict", err)
	}
	if attempts.Load() != 6 {
		t.Fatalf("unexpected writes after conflict retries: %d", attempts.Load())
	}
	f.Before(nil)
	identityFault(t, f, "TransactWriteItems", "", "AccessDeniedException")
	_, err := s.CreateEnrollment(ctx, uuid.NewString(), &other, []byte(dummyHash))
	expectError(t, err, ErrUnavailable)
	expectError(t, s.EnableUser(a.Username, a.Email), ErrUnavailable)
	f.Before(nil)

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = s.CreateEnrollment(canceled, uuid.NewString(), &other, []byte(dummyHash))
	expectError(t, err, context.Canceled)
	expectError(t, s.RecoverAbandonedLock(nil, a.Username, a.Email), ErrInvalid)
	expectError(t, s.WithRefreshIdentity(canceled, unitAuthRequest(s, a).Authentication, func(identity.RefreshIdentity) error { return nil }), context.Canceled)

	a, version, err = s.lookupID(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	a.Lock = uuid.NewString()
	if err := s.db.Commit(ctx, dynamo.Mutation{Key: s.key("account/" + a.ID), Version: version, Value: a}); err != nil {
		t.Fatal(err)
	}
	identityFault(t, f, "TransactWriteItems", "", "TransactionConflictException")
	expectError(t, s.RecoverAbandonedLock(ctx, a.Username, a.Email), dynamo.ErrConflict)
	f.Before(nil)
	s.config.DynamoDB.Timeout = 40 * time.Millisecond
	expectError(t, s.DeleteUser(a.Username, a.Email), context.DeadlineExceeded)
	expectError(t, s.EnableUser(a.Username, a.Email), context.DeadlineExceeded)
	if err := s.RecoverAbandonedLock(ctx, a.Username, a.Email); err != nil {
		t.Fatal(err)
	}
	a, version, err = s.lookupID(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	a.Generation = ^uint64(0)
	if err := s.db.Commit(ctx, dynamo.Mutation{Key: s.key("account/" + a.ID), Version: version, Value: a}); err != nil {
		t.Fatal(err)
	}
	expectError(t, s.EnableUser(a.Username, a.Email), ErrUnavailable)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	expectError(t, s.EnableUser(a.Username, a.Email), ErrUnavailable)
	expectError(t, s.DeleteUser(a.Username, a.Email), ErrUnavailable)
	_, err = s.GetUsersMetadata("")
	expectError(t, err, ErrUnavailable)
	_, err = s.FetchUserData(a.Username, a.Email)
	expectError(t, err, ErrUnavailable)
}

func TestIdentityStoreListingRetriesChangedSnapshot(t *testing.T) {
	s, f := openUnitStore(t)
	ctx := t.Context()
	a, _ := seedUnitAccount(t, s)
	// The synthetic records have deterministic, distinct usernames and IDs.
	// Seed the records directly to avoid bcrypt work in a paging test.
	var changes []dynamo.Mutation
	for n := 0; n < 100; n++ {
		row := a
		row.ID = uuid.NewString()
		row.Username = fmt.Sprintf("user%03d", n)
		row.Email = row.Username + "@example.test"
		changes = append(changes, dynamo.Mutation{Key: s.key("account/" + row.ID), Value: row})
	}
	if err := s.db.Commit(ctx, changes...); err != nil {
		t.Fatal(err)
	}
	var queries atomic.Int32
	fixtureResult := make(chan error, 1)
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "Query" && queries.Add(1) == 2 {
			fixtureResult <- s.DisableUser(a.Username, a.Email)
		}
		return 0, nil
	})
	list, err := s.GetUsersMetadata("")
	f.Before(nil)
	select {
	case err := <-fixtureResult:
		if err != nil {
			t.Fatal("could not mutate account during pagination", err)
		}
	default:
		t.Fatal("list did not paginate")
	}
	if err != nil || len(list) != 101 || queries.Load() != 4 || list[0]["username"] != "alice" ||
		list[0]["disabled"] != true || list[100]["username"] != "user099" {
		t.Fatal("list did not retry a changing snapshot or retain all pages", err)
	}
}
