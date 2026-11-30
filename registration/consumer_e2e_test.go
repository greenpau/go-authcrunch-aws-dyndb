package registration_test

import (
	"errors"
	"io"
	"mime/quotedprintable"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/messaging"
	"github.com/greenpau/go-authcrunch-aws-dyndb/registration"
	"github.com/greenpau/go-authcrunch-aws-dyndb/registration/parser"
	"github.com/greenpau/go-authcrunch/pkg/authclient"
	"github.com/greenpau/go-authcrunch/pkg/authn"
	"github.com/greenpau/go-authcrunch/pkg/identity"
	"github.com/greenpau/go-authcrunch/pkg/ids"
	"github.com/greenpau/go-authcrunch/pkg/redirects"
	"github.com/greenpau/go-authcrunch/pkg/requests"
	"go.uber.org/zap"
)

func TestE2EDynamoDBRegistrationPortal(t *testing.T) {
	const password = "Synthetic registration password 26!"
	const signingKey = "synthetic-dynamodb-registration-signing-secret-0123456789"
	const mount = "/tenant/auth"
	const destination = "https://trusted.example.test/registered?x=one%26two"
	db := testdynamo.Open(t)
	base := db.Config()
	store, err := identitystore.NewWithClient(t.Context(), &identitystore.Config{Name: "accounts", Realm: "staff", DynamoDB: base}, db)
	if err != nil {
		t.Fatal("account store", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	outbox, err := messaging.NewWithClient(t.Context(), &messaging.Config{Name: "mail", DynamoDB: base}, db)
	if err != nil {
		t.Fatal("outbox", err)
	}
	t.Cleanup(func() { _ = outbox.Close() })

	var active atomic.Pointer[authn.Portal]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := active.Load().ServeHTTP(r.Context(), w, r, requests.NewRequest()); err != nil {
			t.Error("portal request", err)
		}
	}))
	t.Cleanup(func() {
		server.Close()
		if p := active.Load(); p != nil {
			p.Close()
		}
	})
	config, err := parser.NewDynamoDBRegistrationConfigFromDirectives([]string{
		"name signup", "realm staff", "identity_store accounts", "email_provider mail",
		"public_origin " + server.URL, "base_path " + mount,
		"table " + base.Table, "region " + base.Region, "endpoint " + base.Endpoint,
	})
	if err != nil {
		t.Fatal("workflow configuration", err)
	}
	trusted, err := redirects.NewRedirectURIMatchConfig("exact", "trusted.example.test", "prefix", "/")
	if err != nil {
		t.Fatal("redirect fixture", err)
	}
	install := func() *registration.Workflow {
		t.Helper()
		flow, err := registration.NewWithClient(t.Context(), config, db, store, outbox)
		if err != nil {
			t.Fatal("open registration", err)
		}
		t.Cleanup(func() { _ = flow.Close() })
		p, err := authn.NewPortal(authn.PortalParameters{
			Config: &authn.PortalConfig{
				Name: "registration", IdentityStores: []string{"accounts"}, UserRegistries: []string{"signup"},
				TrustedLoginRedirectURIConfigs: []*redirects.RedirectURIMatchConfig{trusted},
				RawCryptoKeyStoreConfig:        []string{"crypto key sign-verify " + signingKey},
			},
			Logger: zap.NewNop(), IdentityStores: []ids.IdentityStore{store},
		})
		if err != nil {
			t.Fatal("open portal", err)
		}
		if err := p.AddUserRegistry(flow); err != nil {
			p.Close()
			t.Fatal("attach registration", err)
		}
		if previous := active.Swap(p); previous != nil {
			previous.Close()
		}
		return flow
	}
	workflow := install()

	browser := server.Client()
	browser.Timeout = 10 * time.Second
	browser.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, target string, form url.Values, host string) (int, string, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", server.URL)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal("request", err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			t.Fatal("read response", err)
		}
		return resp.StatusCode, resp.Header.Get("Location"), string(data)
	}

	start := server.URL + mount + "/register/staff"
	if status, _, _ := request(http.MethodGet, start, nil, ""); status != http.StatusOK {
		t.Fatal("registration form status", status)
	}
	if status, _, _ := request(http.MethodPost, start+"?redirect_url="+url.QueryEscape(destination), url.Values{
		"registrant": {"alice"}, "registrant_password": {password}, "registrant_email": {"alice@example.test"},
	}, "attacker.example.test"); status != http.StatusOK {
		t.Fatal("registration submission status", status)
	}
	if _, err := store.FetchUserData("alice", "alice@example.test"); !errors.Is(err, identitystore.ErrDenied) {
		t.Fatal("identity existed before mailbox confirmation", err)
	}

	message, err := outbox.Claim(t.Context())
	if err != nil {
		t.Fatal("confirmation was not queued", err)
	}
	if !slices.Equal(message.Recipients, []string{"alice@example.test"}) {
		t.Fatal("notification used the wrong recipient")
	}
	body, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(message.Body)))
	if err != nil {
		t.Fatal("decode mail", err)
	}
	if strings.Contains(string(body), "attacker.example.test") || strings.Contains(string(body), password) {
		t.Fatal("notification used the request host or leaked the password")
	}
	linkMatch := regexp.MustCompile(`href="([^"]+)"`).FindStringSubmatch(string(body))
	codeMatch := regexp.MustCompile(`<code>([A-Za-z0-9]{6,8})</code>`).FindStringSubmatch(string(body))
	if len(linkMatch) != 2 || len(codeMatch) != 2 || !strings.HasPrefix(linkMatch[1], start+"/ack/") {
		t.Fatal("confirmation lacked the canonical link or code")
	}
	link, code := linkMatch[1], codeMatch[1]
	if err := outbox.Acknowledge(t.Context(), message.ID, message.Lease); err != nil {
		t.Fatal("acknowledge mail", err)
	}
	id := link[strings.LastIndex(link, "/")+1:]
	pending, err := workflow.GetRegistrationEntry(id)
	if err != nil || pending["password"] != "" || pending["registration_code"] != "" || pending["return_url"] != destination {
		t.Fatal("pending metadata disclosed credentials or lost navigation", err)
	}

	if err := workflow.Close(); err != nil {
		t.Fatal("stop registration", err)
	}
	install()
	if status, _, _ := request(http.MethodGet, link, nil, ""); status != http.StatusOK {
		t.Fatal("confirmation page after restart", status)
	}
	if status, _, body := request(http.MethodPost, link, url.Values{"registration_code": {code, code}}, ""); status != http.StatusOK || !strings.Contains(body, "Registration confirmation denied") {
		t.Fatal("duplicate confirmation codes were accepted", status)
	}
	status, location, _ := request(http.MethodPost, link+"?redirect_url=https%3A%2F%2Ftrusted.example.test%2Fother", url.Values{"registration_code": {code}}, "")
	if status != http.StatusSeeOther || location != server.URL+mount+"/login?redirect_url="+url.QueryEscape(destination) {
		t.Fatal("confirmation did not release the captured destination", status)
	}
	if status, _, body := request(http.MethodPost, link, url.Values{"registration_code": {code}}, ""); status != http.StatusOK || !strings.Contains(body, "Registration confirmation denied") {
		t.Fatal("confirmation replay was accepted", status)
	}

	created, err := store.FetchUserData("alice", "alice@example.test")
	if err != nil {
		t.Fatal("confirmed account", err)
	}
	roles, ok := created["roles"].([]*identity.Role)
	if !ok || len(roles) != 1 || roles[0].String() != "authp/user" {
		t.Fatal("registration granted unexpected management roles")
	}
	native, err := authclient.NewClient(&authclient.Config{
		BaseURL: server.URL + mount, Realm: "staff", Username: "alice", Password: password,
	}, authclient.Options{HTTPClient: server.Client()})
	if err != nil {
		t.Fatal("native login client", err)
	}
	result, err := native.Authenticate(t.Context())
	if err != nil {
		t.Fatal("confirmed password login", err)
	}
	token, err := jwt.Parse(result.AccessToken, func(*jwt.Token) (any, error) { return []byte(signingKey), nil },
		jwt.WithValidMethods([]string{"HS512"}))
	if err != nil || !token.Valid {
		t.Fatal("confirmed login token signature", err)
	}
	claims := token.Claims.(jwt.MapClaims)
	if claims["sub"] != "alice" || claims["id"] != created["id"] || claims["origin"] != "staff" {
		t.Fatal("confirmed login minted claims for a different identity")
	}
}
