package ticket

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/identity"
	"github.com/greenpau/go-authcrunch/pkg/identity/attachment"
	"github.com/greenpau/go-authcrunch/pkg/idp"
	"github.com/greenpau/go-authcrunch/pkg/requests"
)

func ticketConfig() Config {
	return Config{Name: "tickets", Realm: "staff", PublicOrigin: "https://portal.test",
		IssuerURL: "https://issuer.test/login", DynamoDB: dynamo.Config{Table: "tickets"}}
}

func TestTicketConfig(t *testing.T) {
	if err := (*Config)(nil).Validate(); err == nil {
		t.Fatal("nil config validated")
	}
	for label, change := range map[string]func(*Config){
		"provider name": func(cfg *Config) { cfg.Name = " ticket" },
		"realm":         func(cfg *Config) { cfg.Realm = "staff/users" },
		"attachment":    func(cfg *Config) { cfg.Attachment = &attachment.Config{LocalIdentityStore: " space"} },
		"wrong scheme":  func(cfg *Config) { cfg.PublicOrigin = "http://portal.test" },
		"origin path":   func(cfg *Config) { cfg.PublicOrigin = "https://portal.test/login" },
		"empty port":    func(cfg *Config) { cfg.PublicOrigin = "https://portal.test:" },
		"invalid port":  func(cfg *Config) { cfg.PublicOrigin = "https://portal.test:65536" },
		"issuer path":   func(cfg *Config) { cfg.IssuerURL = "https://issuer.test" },
		"wrong base":    func(cfg *Config) { cfg.BasePath = "/bad%2fpath" },
		"reserved base": func(cfg *Config) { cfg.BasePath = "/oauth2" },
		"own callback":  func(cfg *Config) { cfg.IssuerURL = "https://portal.test/auth/provider/staff" },
		"cookie name":   func(cfg *Config) { cfg.CookieName = "__Host-invalid" },
		"missing table": func(cfg *Config) { cfg.DynamoDB.Table = "" },
	} {
		t.Run(label, func(t *testing.T) {
			cfg := ticketConfig()
			change(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("malformed ticket config validated")
			}
			if result, err := cfg.ExternalConfig(); result != nil || err == nil {
				t.Fatal("malformed ticket config got an external descriptor")
			}
		})
	}
	cfg := ticketConfig()
	cfg.PublicOrigin = "https://portal.test:8443"
	cfg.BasePath = "/"
	cfg.CookieName = "__Secure-bind"
	cfg.Attachment = &attachment.Config{LocalIdentityStore: "accounts"}
	descriptor, err := cfg.ExternalConfig()
	if err != nil || descriptor.Kind != Kind || descriptor.Name != cfg.Name || descriptor.ConfigDigest == "" {
		t.Fatal("valid explicit configuration did not produce a descriptor", err)
	}
}

func TestTicketConstructorAndHostMetadata(t *testing.T) {
	ctx := t.Context()
	client := testunit.Open(t)
	cfg := ticketConfig()
	cfg.DynamoDB = client.Config()
	cfg.Attachment = &attachment.Config{LocalIdentityStore: "accounts"}
	for _, tc := range []struct {
		config *Config
		client *dynamo.Client
	}{
		{nil, client}, {&Config{}, client}, {&cfg, nil}, {&Config{Name: "p", Realm: "staff"}, client},
	} {
		if runtime, err := NewWithClient(ctx, tc.config, tc.client); runtime != nil || err == nil {
			t.Fatal("invalid inputs built a ticket provider")
		}
	}
	bad := cfg
	bad.DynamoDB.Namespace = "different"
	if runtime, err := NewWithClient(ctx, &bad, client); runtime != nil || err == nil {
		t.Fatal("mismatched connection built a ticket provider")
	}
	for _, input := range []*Config{nil, {}} {
		if runtime, err := New(ctx, input); runtime != nil || err == nil {
			t.Fatal("invalid inputs opened ticket storage")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if runtime, err := New(canceled, &cfg); runtime != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("constructor ignored cancellation", err)
	}
	if runtime, err := NewWithClient(canceled, &cfg, client); runtime != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("shared-client constructor ignored cancellation", err)
	}
	provider, err := New(ctx, &cfg)
	if err != nil || !provider.Configured() {
		t.Fatal("ready ticket provider was not constructed", err)
	}
	cfg.Attachment.LocalIdentityStore = "changed"
	if provider.IdentityAttachment().StoreName() != "accounts" || provider.GetName() != cfg.Name ||
		provider.GetRealm() != cfg.Realm || provider.GetKind() != Kind || provider.GetDriver() != "ticket" ||
		provider.GetConfig()["name"] != cfg.Name || provider.GetLogoutURL() != "" ||
		provider.GetIdentityTokenCookieName() != "" || provider.GetLoginCookieName() != "AUTHP_PROVIDER_SESSION_ID" {
		t.Fatal("host metadata or detached attachment configuration is incorrect")
	}
	if icon := provider.GetLoginIcon(); icon == nil || icon.Text != "Application sign-in" {
		t.Fatal("ticket provider did not expose a login control")
	}
	if !errors.Is(provider.Request(0, requests.NewRequest()), ErrDenied) {
		t.Fatal("ticket login was available outside its HTTP protocol")
	}
	if err := provider.Close(); err != nil || provider.Configured() {
		t.Fatal("ticket provider remained ready after close", err)
	}
	if err := (*Provider)(nil).Close(); err != nil {
		t.Fatal(err)
	}
}

type ticketFixture struct {
	value                     record
	expires                   int64
	createErr, getErr         error
	updateErr, deleteErr      error
	onWrite                   func()
	created, updated, deleted int
}

func (*ticketFixture) CheckReady(context.Context) error { return nil }

func (f *ticketFixture) Create(_ context.Context, _ string, expiry int64, v any) error {
	f.created++
	if f.createErr == nil {
		f.value, f.expires = v.(record), expiry
	}
	return f.createErr
}

func (f *ticketFixture) Get(_ context.Context, _ string, dst any) (string, int64, error) {
	*dst.(*record) = f.value
	return "version", f.expires, f.getErr
}

func (f *ticketFixture) Update(_ context.Context, _ string, _ string, _ int64, v any) error {
	f.updated++
	if f.updateErr == nil {
		f.value = v.(record)
	}
	if f.onWrite != nil {
		f.onWrite()
	}
	return f.updateErr
}

func (f *ticketFixture) Delete(context.Context, string, string, int64) error {
	f.deleted++
	if f.onWrite != nil {
		f.onWrite()
	}
	if f.deleteErr == nil {
		f.getErr = dynamo.ErrNotFound
	}
	return f.deleteErr
}

func testIdentity() *idp.LoginIdentity {
	return &idp.LoginIdentity{Subject: "example", Name: "Example", Email: "person@example.test", Roles: []string{"authp/user"}}
}

func fakeProvider(t *testing.T, backend *ticketFixture, now *time.Time, attachedStore string) *Provider {
	t.Helper()
	cfg := ticketConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	attach, err := attachment.New(attachment.Config{LocalIdentityStore: attachedStore})
	if err != nil {
		t.Fatal(err)
	}
	return &Provider{db: backend, config: cfg, now: func() time.Time { return *now }, attachment: attach,
		host: "portal.test", callbackPath: "/auth/provider/staff"}
}

func TestTicketBrowserBoundLifecycle(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	backend := &ticketFixture{}
	provider := fakeProvider(t, backend, &now, "")
	start := httptest.NewRequest(http.MethodGet, provider.CallbackURL(), nil)
	begin, err := provider.Login(ctx, start)
	if err != nil {
		t.Fatal(err)
	}
	next, err := url.Parse(begin.RedirectURL)
	if err != nil || next.Host != "issuer.test" || next.Path != "/login" || next.Query().Get("callback") != provider.CallbackURL() ||
		begin.Cookie == nil || !begin.Cookie.HttpOnly || !begin.Cookie.Secure || begin.Cookie.Path != provider.callbackPath {
		t.Fatal("invalid trusted issuer redirect or browser-binding cookie", err)
	}
	request := next.Query().Get("request")
	if backend.value.Browser != sha256.Sum256([]byte(begin.Cookie.Value)) {
		t.Fatal("browser binding was not hashed")
	}
	ticket, err := provider.Issue(ctx, request, testIdentity())
	if err != nil || !validToken(ticket) || backend.value.Ticket != sha256.Sum256([]byte(ticket)) {
		t.Fatal("pending request did not receive one hashed ticket", err)
	}
	if grant, err := provider.Issue(ctx, request, testIdentity()); grant != "" || !errors.Is(err, ErrDenied) {
		t.Fatal("same request produced a second ticket", err)
	}
	callback := httptest.NewRequest(http.MethodGet, provider.CallbackURL()+"?"+url.Values{"state": {request}, "ticket": {ticket}}.Encode(), nil)
	callback.AddCookie(begin.Cookie)
	result, err := provider.Login(ctx, callback)
	if err != nil || result.Identity.Subject != "example" || result.Cookie.MaxAge >= 0 ||
		result.ExternalIdentity.Subject != "example" || backend.deleted != 1 {
		t.Fatal("valid browser-bound ticket did not authenticate once", err)
	}
	if result, err := provider.Login(ctx, callback); result != nil || !errors.Is(err, ErrDenied) {
		t.Fatal("spent ticket authenticated again", err)
	}
}

func TestTicketFailureBoundaries(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	backend := &ticketFixture{createErr: dynamo.ErrUnavailable}
	provider := fakeProvider(t, backend, &now, "")
	callback := provider.CallbackURL()
	for label, request := range map[string]*http.Request{
		"nil request":     nil,
		"nil URL":         {},
		"wrong verb":      httptest.NewRequest(http.MethodPost, callback, nil),
		"cleartext":       httptest.NewRequest(http.MethodGet, "http://portal.test/auth/provider/staff", nil),
		"wrong host":      httptest.NewRequest(http.MethodGet, "https://other.test/auth/provider/staff", nil),
		"wrong path":      httptest.NewRequest(http.MethodGet, callback+"/other", nil),
		"malformed query": httptest.NewRequest(http.MethodGet, callback+"?state=%aa&ticket=;", nil),
		"wrong query":     httptest.NewRequest(http.MethodGet, callback+"?state=bad&ticket=bad", nil),
		"missing cookie":  httptest.NewRequest(http.MethodGet, callback+"?state="+randomToken()+"&ticket="+randomToken(), nil),
	} {
		t.Run(label, func(t *testing.T) {
			if result, err := provider.Login(ctx, request); result != nil || !errors.Is(err, ErrDenied) {
				t.Fatal("malformed request received ticket login authority", err)
			}
		})
	}
	if result, err := provider.Login(ctx, httptest.NewRequest(http.MethodGet, callback, nil)); result != nil || !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("failed begin issued a redirect", err)
	}
	state, issued, browser := randomToken(), randomToken(), randomToken()
	if grant, err := provider.Issue(ctx, state, nil); grant != "" || !errors.Is(err, ErrInvalid) {
		t.Fatal("nil trusted identity became a ticket", err)
	}
	large := testIdentity()
	for range 32 {
		large.Roles = append(large.Roles, strings.Repeat("&", 128))
	}
	large.Roles = large.Roles[1:]
	if grant, err := provider.Issue(ctx, state, large); grant != "" || !errors.Is(err, ErrInvalid) {
		t.Fatal("oversized identity became a ticket", err)
	}
	backend.getErr = dynamo.ErrNotFound
	if grant, err := provider.Issue(ctx, state, testIdentity()); grant != "" || !errors.Is(err, ErrDenied) {
		t.Fatal("missing request became a ticket", err)
	}
	backend.getErr, backend.updateErr = nil, dynamo.ErrConflict
	backend.expires = now.Add(time.Minute).Unix()
	if grant, err := provider.Issue(ctx, state, testIdentity()); grant != "" || !errors.Is(err, ErrDenied) {
		t.Fatal("losing issuer got a ticket", err)
	}
	backend.updateErr = nil
	backend.onWrite = func() { now = now.Add(time.Minute) }
	if grant, err := provider.Issue(ctx, state, testIdentity()); grant != "" || !errors.Is(err, ErrDenied) {
		t.Fatal("late write published an expired ticket", err)
	}

	request := httptest.NewRequest(http.MethodGet, callback+"?state="+state+"&ticket="+issued, nil)
	request.AddCookie(&http.Cookie{Name: provider.GetLoginCookieName(), Value: browser})
	for _, tc := range []struct {
		name          string
		change        func(*ticketFixture)
		late, unbound bool
		want          error
	}{
		{name: "lookup unavailable", change: func(f *ticketFixture) { f.getErr = dynamo.ErrUnavailable }, want: dynamo.ErrUnavailable},
		{name: "ticket expired", change: func(f *ticketFixture) { f.value.TicketExpires = 1 }, want: ErrDenied},
		{name: "wrong browser hash", change: func(f *ticketFixture) { f.value.Browser = [32]byte{} }, want: ErrDenied},
		{name: "corrupt identity", change: func(f *ticketFixture) { f.value.Identity = nil }, want: ErrUnavailable},
		{name: "consumption conflict", change: func(f *ticketFixture) { f.deleteErr = dynamo.ErrConflict }, want: ErrDenied},
		{name: "consumption uncertain", change: func(f *ticketFixture) { f.deleteErr = dynamo.ErrUncertain }, want: dynamo.ErrUncertain},
		{name: "late consumption", late: true, want: ErrDenied},
		{name: "explicit attachment unbound", unbound: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			f := &ticketFixture{expires: now.Add(time.Minute).Unix(), value: record{
				Browser: sha256.Sum256([]byte(browser)), Ticket: sha256.Sum256([]byte(issued)), Identity: testIdentity(),
				TicketExpires: now.Add(time.Second).Unix(),
			}}
			if tc.change != nil {
				tc.change(f)
			}
			if tc.late {
				f.onWrite = func() { now = now.Add(time.Second) }
			}
			var attached string
			if tc.unbound {
				attached = "unbound"
			}
			p := fakeProvider(t, f, &now, attached)
			got, err := p.Login(ctx, request)
			if got != nil || err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatal("failed callback published identity", err)
			}
		})
	}
	_ = provider.Close()
	if got, err := provider.Login(ctx, httptest.NewRequest(http.MethodGet, callback, nil)); got != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed provider began a login", err)
	}
	if got, err := provider.Issue(ctx, state, testIdentity()); got != "" || !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed provider issued a ticket", err)
	}
}

type attachmentFixture struct {
	resolve func(context.Context, identity.ExternalAccount, bool) (*identity.ExternalAccountIdentity, error)
}

func (f *attachmentFixture) ResolveExternalAccount(ctx context.Context, account identity.ExternalAccount, create bool) (*identity.ExternalAccountIdentity, error) {
	return f.resolve(ctx, account, create)
}
func (*attachmentFixture) ConnectExternalAccount(context.Context, identity.ExternalAccount, requests.AuthenticationEvidence, requests.AuthenticationEvidence) (*identity.ExternalAccountIdentity, error) {
	return nil, errors.New("ticket attachment fixture does not connect accounts")
}
func (*attachmentFixture) WithRefreshIdentity(context.Context, requests.AuthenticationEvidence, func(identity.RefreshIdentity) error) error {
	return errors.New("ticket attachment fixture does not perform refresh")
}

func TestTicketAttachmentCompletionIsBoundedByCallback(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		label := "expires while checking attached account"
		if canceled {
			label = "request canceled while checking attached account"
		}
		t.Run(label, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := time.Now()
			state, issued, browser := randomToken(), randomToken(), randomToken()
			expires := now.Add(time.Minute).Unix()
			backend := &ticketFixture{
				expires: expires,
				value: record{
					Browser: sha256.Sum256([]byte(browser)), Ticket: sha256.Sum256([]byte(issued)),
					Identity: testIdentity(), TicketExpires: expires,
				},
			}
			p := fakeProvider(t, backend, &now, "attached")
			f := &attachmentFixture{resolve: func(attachmentCtx context.Context, account identity.ExternalAccount, create bool) (*identity.ExternalAccountIdentity, error) {
				deadline, ok := attachmentCtx.Deadline()
				if !ok || deadline.Unix() != expires || !create || account.Subject != backend.value.Identity.Subject {
					t.Fatal("attachment received the wrong proof or deadline")
				}
				if canceled {
					cancel()
				} else {
					now = time.Unix(expires, 0)
				}
				return &identity.ExternalAccountIdentity{}, nil
			}}
			if err := attachment.BindStore(p.IdentityAttachment(), f); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodGet, p.CallbackURL()+"?state="+state+"&ticket="+issued, nil)
			request.AddCookie(&http.Cookie{Name: p.GetLoginCookieName(), Value: browser})
			want := ErrDenied
			if canceled {
				want = context.Canceled
			}
			if grant, err := p.Login(ctx, request); grant != nil || !errors.Is(err, want) || backend.deleted != 1 {
				t.Fatal("late ticket completion published a login", err)
			}
		})
	}
}

func TestE2ETicketExpiresDuringAttachment(t *testing.T) {
	client := testdynamo.Open(t)
	cfg := ticketConfig()
	cfg.DynamoDB = client.Config()
	cfg.Attachment = &attachment.Config{LocalIdentityStore: "accounts"}
	p, err := NewWithClient(t.Context(), &cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	now := time.Now()
	p.now = func() time.Time { return now }
	begin, err := p.Login(t.Context(), httptest.NewRequest(http.MethodGet, p.CallbackURL(), nil))
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := url.Parse(begin.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	state := redirect.Query().Get("request")
	ticket, err := p.Issue(t.Context(), state, testIdentity())
	if err != nil {
		t.Fatal(err)
	}
	var checked bool
	f := &attachmentFixture{resolve: func(ctx context.Context, _ identity.ExternalAccount, _ bool) (*identity.ExternalAccountIdentity, error) {
		checked = true
		deadline, ok := ctx.Deadline()
		if !ok || deadline.Unix() != now.Add(ticketLifetime).Unix() {
			t.Fatal("attachment received the wrong ticket deadline")
		}
		if _, _, err := p.db.Get(ctx, digestKey(state), new(record)); !errors.Is(err, dynamo.ErrNotFound) {
			t.Fatal("ticket was still available during attachment", err)
		}
		now = deadline
		return &identity.ExternalAccountIdentity{}, nil
	}}
	if err := attachment.BindStore(p.IdentityAttachment(), f); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, p.CallbackURL()+"?state="+state+"&ticket="+ticket, nil)
	request.AddCookie(begin.Cookie)
	if grant, err := p.Login(t.Context(), request); grant != nil || !errors.Is(err, ErrDenied) || !checked {
		t.Fatal("expired ticket granted login after attachment", err)
	}
}

func TestTicketCanonicalAuthorities(t *testing.T) {
	for _, host := range []string{
		"portal.test", "portal.test:8443", "portal.test.", "localhost",
		"xn--bcher-kva.example", "127.0.0.1:8443", "[::1]:8443", "[2001:db8::1]", "[::ffff:7f00:1]",
	} {
		t.Run(host, func(t *testing.T) {
			cfg := ticketConfig()
			cfg.PublicOrigin = "https://" + host
			cfg.IssuerURL = cfg.PublicOrigin + "/trusted/login"
			if err := cfg.Validate(); err != nil {
				t.Fatal("canonical browser authority was rejected", err)
			}
		})
	}
	for _, host := range []string{
		"portal.test:443", "portal.test:0443", "portal.test:08443", "portal.test:",
		"127.1", "2130706433", "0x7f000001", "127.0.0.01", "127.0.0.1.", "portal.123",
		"[2001:0db8:0:0::1]", "[::ffff:127.0.0.1]", "[fe80::1%25en0]", "[not-an-ip]",
		"xn--a.example", "a..example", "PORTAL.test", strings.Repeat("x", 64) + ".test",
	} {
		t.Run(host, func(t *testing.T) {
			for _, issuer := range []bool{false, true} {
				cfg := ticketConfig()
				value := "https://" + host
				if issuer {
					cfg.IssuerURL = value + "/trusted/login"
				} else {
					cfg.PublicOrigin = value
				}
				if err := cfg.Validate(); !errors.Is(err, ErrInvalid) {
					t.Fatal("an authority that a browser rewrites or rejects passed validation", err)
				}
			}
		})
	}
}

func TestTicketDoesNotPublishAfterDynamoDBContextIsCanceled(t *testing.T) {
	for _, operation := range []string{"issue", "callback"} {
		t.Run(operation, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := time.Now()
			state, issued, browser := randomToken(), randomToken(), randomToken()
			f := &ticketFixture{expires: now.Add(time.Minute).Unix(), onWrite: cancel}
			provider := fakeProvider(t, f, &now, "")
			switch operation {
			case "issue":
				if grant, err := provider.Issue(ctx, state, testIdentity()); grant != "" || !errors.Is(err, context.Canceled) {
					t.Fatal("canceled DynamoDB write published a ticket", err)
				}
			case "callback":
				f.value = record{Browser: sha256.Sum256([]byte(browser)), Ticket: sha256.Sum256([]byte(issued)),
					TicketExpires: f.expires, Identity: testIdentity()}
				callback := httptest.NewRequest(http.MethodGet, provider.CallbackURL()+"?state="+state+"&ticket="+issued, nil)
				callback.AddCookie(&http.Cookie{Name: provider.GetLoginCookieName(), Value: browser})
				if grant, err := provider.Login(ctx, callback); grant != nil || !errors.Is(err, context.Canceled) {
					t.Fatal("canceled DynamoDB write published an attached identity", err)
				}
			}
		})
	}
}
