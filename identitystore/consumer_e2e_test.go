package identitystore_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore/parser"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch/pkg/authclient"
	"github.com/greenpau/go-authcrunch/pkg/authn"
	"github.com/greenpau/go-authcrunch/pkg/authn/enums/operator"
	"github.com/greenpau/go-authcrunch/pkg/identity"
	"github.com/greenpau/go-authcrunch/pkg/ids"
	"github.com/greenpau/go-authcrunch/pkg/requests"
	"go.uber.org/zap"
)

const (
	accountPassword     = "Synthetic account password 26!"
	replacementPassword = "Synthetic replacement password 26!"
	signingKey          = "synthetic-dynamodb-identity-signing-secret-0123456789"
)

func openStore(t *testing.T, client *dynamo.Client) *identitystore.Store {
	t.Helper()
	base := client.Config()
	cfg, err := parser.NewDynamoDBIdentityStoreConfigFromDirectives([]string{
		"name accounts", "realm staff", "table " + base.Table, "region " + base.Region, "endpoint " + base.Endpoint,
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := identitystore.NewWithClient(t.Context(), cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestE2EDynamoDBIdentityPortal(t *testing.T) {
	client := testdynamo.Open(t)
	store := openStore(t, client)
	other := openStore(t, client)
	created, err := store.Create(t.Context(), &identitystore.Account{
		Username: "ALICE", Email: "Alice@example.test", Roles: []string{"authp/user"},
	}, accountPassword)
	if err != nil {
		t.Fatal("provisioning", err)
	}
	if _, err := other.Create(t.Context(), &identitystore.Account{
		Username: "duplicate", Email: "alice@example.test", Roles: []string{"authp/user"},
	}, accountPassword); !errors.Is(err, identitystore.ErrConflict) {
		t.Fatal("cross-handle email uniqueness", err)
	}
	p, err := authn.NewPortal(authn.PortalParameters{
		Config: &authn.PortalConfig{
			Name: "dynamodb", IdentityStores: []string{"accounts"},
			RawCryptoKeyStoreConfig: []string{"crypto key sign-verify " + signingKey},
		},
		Logger: zap.NewNop(), IdentityStores: []ids.IdentityStore{store},
	})
	if err != nil {
		t.Fatal("portal construction", err)
	}
	t.Cleanup(p.Close)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := p.ServeHTTP(r.Context(), w, r, requests.NewRequest()); err != nil {
			t.Error("portal request", err)
		}
	}))
	t.Cleanup(server.Close)

	login := func(password string, allow bool) {
		t.Helper()
		native, err := authclient.NewClient(&authclient.Config{
			BaseURL: server.URL + "/auth", Realm: "staff", Username: "alice@example.test", Password: password,
		}, authclient.Options{HTTPClient: server.Client()})
		if err != nil {
			t.Fatal("native client", err)
		}
		result, err := native.Authenticate(t.Context())
		if !allow {
			if err == nil {
				t.Fatal("revoked password authenticated")
			}
			return
		}
		if err != nil {
			t.Fatal("native login", err)
		}
		verify, err := jwt.Parse(result.AccessToken, func(*jwt.Token) (any, error) { return []byte(signingKey), nil },
			jwt.WithValidMethods([]string{"HS512"}))
		if err != nil || !verify.Valid {
			t.Fatal("portal token signature", err)
		}
		claims := verify.Claims.(jwt.MapClaims)
		if claims["sub"] != "alice" || claims["origin"] != "staff" || claims["id"] != created["id"] {
			t.Fatal("claims did not bind to canonical immutable identity")
		}
		methods, ok := claims["amr"].([]any)
		if !ok || !slices.Equal(methods, []any{"pwd"}) {
			t.Fatal("portal token omitted authenticated password evidence")
		}
	}

	login(accountPassword, true)
	if err := other.DisableUser("alice", "alice@example.test"); err != nil {
		t.Fatal("disable", err)
	}
	login(accountPassword, false)
	if err := other.EnableUser("alice", "alice@example.test"); err != nil {
		t.Fatal("enable", err)
	}
	proof := authenticate(t, store, accountPassword)
	if err := other.SetPassword(t.Context(), "alice", "alice@example.test", replacementPassword); err != nil {
		t.Fatal("password change", err)
	}
	if err := store.WithRefreshIdentity(t.Context(), proof, func(identity.RefreshIdentity) error {
		t.Error("revoked proof reached the token issuer")
		return nil
	}); !errors.Is(err, identity.ErrRefreshIdentityDenied) {
		t.Fatal("revoked proof was accepted", err)
	}
	login(accountPassword, false)
	login(replacementPassword, true)
	if err := other.WithRefreshIdentity(t.Context(), authenticate(t, store, replacementPassword), func(identity.RefreshIdentity) error {
		t.Error("proof from another instance reached the issuer")
		return nil
	}); !errors.Is(err, identity.ErrRefreshIdentityDenied) {
		t.Fatal("proof survived a backend restart", err)
	}
}

func authenticate(t *testing.T, store *identitystore.Store, password string) requests.AuthenticationEvidence {
	t.Helper()
	r := requests.NewRequest()
	r.User.Username = "alice"
	r.User.Password = password
	if err := store.Request(operator.Authenticate, r); err != nil || !r.Response.Authenticated {
		t.Fatal("password checkpoint failed", err)
	}
	return r.Authentication
}

func TestE2EDynamoDBIdentityTransactions(t *testing.T) {
	client := testdynamo.Open(t)
	store := openStore(t, client)
	other := openStore(t, client)
	account := &identitystore.Account{Username: "alice", Email: "alice@example.test", Roles: []string{"authp/user"}}
	hash, err := identitystore.HashPassword(accountPassword)
	if err != nil {
		t.Fatal(err)
	}
	enrollment := uuid.NewString()
	first, err := store.CreateEnrollment(t.Context(), enrollment, account, hash)
	if err != nil {
		t.Fatal("initial enrollment", err)
	}
	second, err := other.CreateEnrollment(t.Context(), enrollment, account, hash)
	if err != nil || first["id"] != second["id"] {
		t.Fatal("enrollment replay changed account ID", err)
	}

	proof := authenticate(t, store, accountPassword)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	readDone := make(chan error, 1)
	go func() {
		readDone <- store.WithRefreshIdentity(ctx, proof, func(identity.RefreshIdentity) error {
			close(entered)
			<-release
			return nil
		})
	}()
	select {
	case <-entered:
	case err := <-readDone:
		t.Fatal("identity lock was not acquired", err)
	case <-time.After(5 * time.Second):
		t.Fatal("identity lock acquisition timed out")
	}

	cancel()
	writeDone := make(chan error, 1)
	go func() { writeDone <- other.DisableUser(account.Username, account.Email) }()
	select {
	case err := <-writeDone:
		t.Fatal("mutation raced a still-running callback", err)
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	if err := <-readDone; !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled operation reported success", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal("mutation could not proceed after callback", err)
	}

	if err := store.DeleteUser(account.Username, account.Email); err != nil {
		t.Fatal("account deletion", err)
	}
	if _, err := other.CreateEnrollment(t.Context(), enrollment, account, hash); !errors.Is(err, identitystore.ErrDenied) {
		t.Fatal("deleted enrollment could be recreated", err)
	}
	recreated, err := other.Create(t.Context(), account, accountPassword)
	if err != nil || recreated["id"] == first["id"] {
		t.Fatal("a new account reused the old ID", err)
	}
	current := authenticate(t, other, accountPassword)
	profile := requests.NewRequest()
	profile.Authentication = current
	profile.User.Username, profile.User.Email = account.Username, account.Email
	profile.ValidateIdentity = func() error { return identity.ErrIdentityRequestDenied }
	if err := other.RequestWithIdentity(operator.GetUser, profile); !errors.Is(err, identity.ErrIdentityRequestDenied) || profile.Response.Payload != nil {
		t.Fatal("replaced login released profile data", err)
	}
	profile.ValidateIdentity = nil
	if err := other.RequestWithIdentity(operator.GetUser, profile); err != nil {
		t.Fatal("current profile", err)
	}
	user, ok := profile.Response.Payload.(*identity.User)
	if !ok || user.ID != recreated["id"] || len(user.Roles) != 1 || user.Roles[0].String() != "authp/user" {
		t.Fatal("profile lost the immutable ID or role")
	}
	profile.User.OldPassword, profile.User.Password = accountPassword, replacementPassword
	if err := other.RequestWithIdentity(operator.ChangePassword, profile); err != nil || profile.Response.Code != 200 {
		t.Fatal("identity-bound password change", err)
	}
	if err := other.RequestWithIdentity(operator.GetUser, profile); !errors.Is(err, identity.ErrIdentityRequestDenied) || profile.Response.Payload != nil {
		t.Fatal("old evidence authorized profile after password change", err)
	}
	if updated := authenticate(t, other, replacementPassword); updated.UserID != current.UserID || updated.CredentialVersion <= current.CredentialVersion {
		t.Fatal("password change did not retain immutable identity and advance generation")
	}
	roleUpdates := make(chan error, 2)
	for _, option := range []struct {
		store *identitystore.Store
		role  string
	}{{store, "feature/first"}, {other, "feature/second"}} {
		go func() {
			_, err := option.store.AddUserRoles(account.Username, account.Email, []string{option.role})
			roleUpdates <- err
		}()
	}
	for i := 0; i < 2; i++ {
		if err := <-roleUpdates; err != nil {
			t.Fatal("add concurrent role", err)
		}
	}
	list, err := other.GetUsersMetadata("all")
	if err != nil || len(list) != 1 || list[0]["id"] != recreated["id"] {
		t.Fatal("list exact account", err)
	}
	roles, ok := list[0]["roles"].([]string)
	if !ok || len(roles) != 3 || !slices.Contains(roles, "feature/first") || !slices.Contains(roles, "feature/second") {
		t.Fatal("concurrent role updates lost an assignment")
	}
}
