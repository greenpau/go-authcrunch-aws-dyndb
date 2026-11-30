package ticket

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/ephemeral"
	"github.com/greenpau/go-authcrunch/pkg/authn/enums/operator"
	"github.com/greenpau/go-authcrunch/pkg/authn/icons"
	"github.com/greenpau/go-authcrunch/pkg/identity/attachment"
	"github.com/greenpau/go-authcrunch/pkg/idp"
	"github.com/greenpau/go-authcrunch/pkg/requests"
)

const Kind = "dynamodb-ticket"

var (
	ErrInvalid     = errors.New("invalid DynamoDB ticket input")
	ErrDenied      = errors.New("DynamoDB ticket authentication denied")
	ErrUnavailable = dynamo.ErrUnavailable
)

const (
	requestLifetime = 5 * time.Minute
	ticketLifetime  = 2 * time.Minute
)

type ticketStore interface {
	CheckReady(context.Context) error
	Create(context.Context, string, int64, any) error
	Get(context.Context, string, any) (string, int64, error)
	Update(context.Context, string, string, int64, any) error
	Delete(context.Context, string, string, int64) error
}

type Provider struct {
	config       Config
	attachment   *attachment.Attachment
	db           ticketStore
	now          func() time.Time
	callbackPath string
	host         string
	closed       atomic.Bool
}

type record struct {
	Browser       [32]byte           `json:"browser"`
	Ticket        [32]byte           `json:"ticket"`
	TicketExpires int64              `json:"ticket_expires,omitempty"`
	Identity      *idp.LoginIdentity `json:"identity,omitempty"`
}

func New(ctx context.Context, config *Config) (*Provider, error) {
	if config == nil {
		return nil, ErrInvalid
	}
	cfg := *config
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	client, err := dynamo.Open(ctx, cfg.DynamoDB)
	if err != nil {
		return nil, err
	}
	return NewWithClient(ctx, &cfg, client)
}

func NewWithClient(ctx context.Context, config *Config, client *dynamo.Client) (*Provider, error) {
	if config == nil || client == nil {
		return nil, ErrInvalid
	}
	cfg := *config
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.DynamoDB != client.Config() {
		return nil, ErrInvalid
	}
	var attachmentConfig attachment.Config
	if cfg.Attachment != nil {
		attachmentConfig = *cfg.Attachment
		cfg.Attachment = &attachmentConfig
	}
	binding, err := attachment.New(attachmentConfig)
	if err != nil {
		return nil, err
	}
	configKey := strings.Join([]string{cfg.Name, cfg.Realm, cfg.PublicOrigin, cfg.BasePath, cfg.IssuerURL, cfg.CookieName}, "\x00")
	scope, err := client.Scope("ticket", digestKey(configKey))
	if err != nil {
		return nil, err
	}
	db, err := ephemeral.New(ctx, scope, 1024, cfg.DynamoDB.Timeout)
	if err != nil {
		return nil, err
	}
	public, _ := url.Parse(cfg.PublicOrigin)
	return &Provider{
		config: cfg, attachment: binding, db: db, now: time.Now, host: public.Host,
		callbackPath: strings.TrimSuffix(cfg.BasePath, "/") + "/provider/" + cfg.Realm,
	}, nil
}

func (p *Provider) available() bool { return p != nil && p.db != nil && !p.closed.Load() }

func (p *Provider) CheckReady(ctx context.Context) error {
	if !p.available() {
		return ErrUnavailable
	}
	return p.db.CheckReady(ctx)
}

func (p *Provider) Configure() error { return p.CheckReady(context.Background()) }

func (p *Provider) Configured() bool { return p.Configure() == nil }

func (p *Provider) GetName() string { return p.config.Name }

func (p *Provider) GetRealm() string { return p.config.Realm }

func (p *Provider) GetKind() string { return Kind }

func (p *Provider) GetDriver() string { return "ticket" }

func (p *Provider) GetConfig() map[string]any {
	return map[string]any{"name": p.config.Name, "realm": p.config.Realm, "kind": Kind}
}

func (p *Provider) GetLoginIcon() *icons.LoginIcon {
	icon := icons.NewLoginIcon("ticket")
	icon.SetRealm(p.config.Realm)
	icon.SetEndpoint("provider/" + p.config.Realm)
	icon.Text = "Application sign-in"
	return icon
}

func (p *Provider) GetLogoutURL() string { return "" }

func (p *Provider) GetLoginCookieName() string { return p.config.CookieName }

func (p *Provider) GetIdentityTokenCookieName() string { return "" }

func (p *Provider) IdentityAttachment() *attachment.Attachment { return p.attachment }

func (p *Provider) Request(operator.Type, *requests.Request) error { return ErrDenied }

func (p *Provider) Close() error {
	if p != nil {
		p.closed.Store(true)
	}
	return nil
}

// CallbackURL is the fixed target for the trusted issuer's browser redirect.
func (p *Provider) CallbackURL() string { return p.config.PublicOrigin + p.callbackPath }

func randomToken() string {
	var data [32]byte
	_, _ = rand.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:])
}

func validToken(value string) bool {
	if len(value) != 43 {
		return false
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(data) == 32
}

func digestKey(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func (p *Provider) cookie(value string, expired bool) *http.Cookie {
	c := &http.Cookie{
		Name: p.config.CookieName, Value: value, Path: p.callbackPath,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(requestLifetime / time.Second),
	}
	if expired {
		c.MaxAge, c.Expires = -1, time.Unix(1, 0).UTC()
	}
	return c
}

func (p *Provider) begin(ctx context.Context) (*idp.HTTPLoginResult, error) {
	request, browser := randomToken(), randomToken()
	deadline := p.now().Add(requestLifetime).Unix()
	if err := p.db.Create(ctx, digestKey(request), deadline, record{Browser: sha256.Sum256([]byte(browser))}); err != nil {
		return nil, err
	}
	issuer, _ := url.Parse(p.config.IssuerURL)
	issuer.RawQuery = url.Values{"request": {request}, "callback": {p.CallbackURL()}}.Encode()
	return &idp.HTTPLoginResult{RedirectURL: issuer.String(), Cookie: p.cookie(browser, false)}, nil
}

func denied(err error) error {
	if errors.Is(err, dynamo.ErrNotFound) || errors.Is(err, dynamo.ErrConflict) {
		return ErrDenied
	}
	return err
}

// Issue creates one ticket for a pending browser request. The caller supplies
// trusted identity claims after independently authenticating its user.
func (p *Provider) Issue(ctx context.Context, request string, identity *idp.LoginIdentity) (string, error) {
	if !p.available() {
		return "", ErrUnavailable
	}
	if !validToken(request) || identity.Validate() != nil {
		return "", ErrInvalid
	}
	payload, err := json.Marshal(identity)
	if err != nil || len(payload) > 8192 {
		return "", ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, p.config.DynamoDB.Timeout)
	defer cancel()
	ticket := randomToken()
	id := digestKey(request)
	var value record
	version, expires, err := p.db.Get(ctx, id, &value)
	if err != nil {
		return "", denied(err)
	}
	if value.Identity != nil || value.TicketExpires != 0 || value.Ticket != [32]byte{} {
		return "", ErrDenied
	}
	value.Identity = identity
	value.Ticket = sha256.Sum256([]byte(ticket))
	value.TicketExpires = min(expires, p.now().Add(ticketLifetime).Unix())
	if err := p.db.Update(ctx, id, version, expires, value); err != nil {
		return "", denied(err)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if value.TicketExpires <= p.now().Unix() {
		return "", ErrDenied
	}
	return ticket, nil
}

// Login begins or consumes a browser-bound login using the core HTTP capability.
func (p *Provider) Login(ctx context.Context, r *http.Request) (*idp.HTTPLoginResult, error) {
	if !p.available() {
		return nil, ErrUnavailable
	}
	if r == nil || r.URL == nil || r.Method != http.MethodGet || r.TLS == nil ||
		r.Host != p.host || r.URL.Path != p.callbackPath || r.URL.EscapedPath() != p.callbackPath ||
		(r.URL.Scheme != "" && r.URL.Scheme != "https") || r.URL.Fragment != "" || len(r.URL.RawQuery) > 1024 {
		return nil, ErrDenied
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, ErrDenied
	}
	if r.URL.RawQuery == "" && !r.URL.ForceQuery {
		return p.begin(ctx)
	}
	if len(values) != 2 || len(values["state"]) != 1 || len(values["ticket"]) != 1 ||
		!validToken(values.Get("state")) || !validToken(values.Get("ticket")) {
		return nil, ErrDenied
	}
	browser := r.CookiesNamed(p.config.CookieName)
	if len(browser) != 1 || !validToken(browser[0].Value) {
		return nil, ErrDenied
	}
	dbContext, stop := context.WithTimeout(ctx, p.config.DynamoDB.Timeout)
	defer stop()
	id := digestKey(values.Get("state"))
	var value record
	version, expires, err := p.db.Get(dbContext, id, &value)
	if err != nil {
		return nil, denied(err)
	}
	browserDigest := sha256.Sum256([]byte(browser[0].Value))
	ticketDigest := sha256.Sum256([]byte(values.Get("ticket")))
	if value.TicketExpires <= p.now().Unix() ||
		subtle.ConstantTimeCompare(value.Browser[:], browserDigest[:]) != 1 ||
		subtle.ConstantTimeCompare(value.Ticket[:], ticketDigest[:]) != 1 {
		return nil, ErrDenied
	}
	if value.Identity.Validate() != nil || value.TicketExpires > expires {
		return nil, ErrUnavailable
	}
	if err := p.db.Delete(dbContext, id, version, expires); err != nil {
		return nil, denied(err)
	}
	if err := dbContext.Err(); err != nil {
		return nil, err
	}
	if value.TicketExpires <= p.now().Unix() {
		return nil, ErrDenied
	}
	rr := requests.NewRequest()
	rr.ExternalIdentity = requests.ExternalIdentity{Issuer: p.config.IssuerURL, Subject: value.Identity.Subject}
	rr.Response.Payload = map[string]any{"email": value.Identity.Email, "name": value.Identity.Name}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(value.TicketExpires, 0))
	defer cancel()
	if err := p.attachment.Authenticate(ctx, rr, p.GetName(), p.GetKind()); err != nil {
		return nil, err
	}
	// Attachment can do independent storage work after ticket consumption.
	// An expired or canceled callback must not publish the resulting identity.
	if value.TicketExpires <= p.now().Unix() {
		return nil, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &idp.HTTPLoginResult{Identity: value.Identity, ExternalIdentity: rr.ExternalIdentity, Cookie: p.cookie("", true)}, nil
}

var (
	_ idp.IdentityProvider  = (*Provider)(nil)
	_ idp.HTTPLoginProvider = (*Provider)(nil)
	_ attachment.Consumer   = (*Provider)(nil)
)
