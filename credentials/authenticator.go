// Package credentials provides fresh, realm-bound API-key authentication.
package credentials

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/mail"
	"sync/atomic"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/ephemeral"
	"github.com/greenpau/go-authcrunch/pkg/authproxy"
)

var (
	ErrInvalid     = errors.New("invalid DynamoDB API-key input")
	ErrDenied      = errors.New("DynamoDB API-key authentication denied")
	ErrUnavailable = dynamo.ErrUnavailable
)

type Config struct {
	DynamoDB dynamo.Config `json:"dynamodb" yaml:"dynamodb" xml:"dynamodb"`
	Name     string        `json:"name" yaml:"name" xml:"name"`
	Realm    string        `json:"realm" yaml:"realm" xml:"realm"`
}

func (c *Config) Validate() error {
	if c == nil || !dynamo.ValidText(c.Name, 128) || !dynamo.ValidText(c.Realm, 128) {
		return ErrInvalid
	}
	return c.DynamoDB.Validate()
}

type Authenticator struct {
	config Config
	db     *ephemeral.Store
	closed atomic.Bool
}

type record struct {
	Subject string   `json:"subject"`
	Email   string   `json:"email"`
	Roles   []string `json:"roles"`
}

func (r record) valid() bool {
	if !dynamo.ValidText(r.Subject, 256) || !dynamo.ValidText(r.Email, 320) || len(r.Roles) == 0 || len(r.Roles) > 32 {
		return false
	}
	address, err := mail.ParseAddress(r.Email)
	if err != nil || address.Address != r.Email {
		return false
	}
	for _, role := range r.Roles {
		if !dynamo.ValidText(role, 128) {
			return false
		}
	}
	return true
}

func New(ctx context.Context, config *Config) (*Authenticator, error) {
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

func NewWithClient(ctx context.Context, config *Config, client *dynamo.Client) (*Authenticator, error) {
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
	digest := sha256.Sum256([]byte(cfg.Name + "\x00" + cfg.Realm))
	scope, err := client.Scope("credentials", hex.EncodeToString(digest[:]))
	if err != nil {
		return nil, err
	}
	db, err := ephemeral.New(ctx, scope, 10000, cfg.DynamoDB.Timeout)
	if err != nil {
		return nil, err
	}
	return &Authenticator{config: cfg, db: db}, nil
}

func (a *Authenticator) available() bool { return a != nil && a.db != nil && !a.closed.Load() }

func (a *Authenticator) CheckReady(ctx context.Context) error {
	if !a.available() {
		return ErrUnavailable
	}
	return a.db.CheckReady(ctx)
}

func (a *Authenticator) GetName() string { return a.config.Name }

func (a *Authenticator) RequireFreshAuthentication() bool { return true }

func (a *Authenticator) GetConfig() map[string]any {
	return map[string]any{"kind": "dynamodb", "name": a.config.Name, "realm": a.config.Realm}
}

// Issue returns a new 256-bit key only after acknowledged persistence.
func (a *Authenticator) Issue(ctx context.Context, subject, email string, roles []string, expires time.Time) (string, error) {
	if !a.available() {
		return "", ErrUnavailable
	}
	r := record{Subject: subject, Email: email, Roles: roles}
	now := time.Now()
	if !r.valid() || expires.Unix() <= now.Unix() || expires.After(now.Add(30*24*time.Hour)) {
		return "", ErrInvalid
	}
	var data [32]byte
	_, _ = rand.Read(data[:])
	key := base64.RawURLEncoding.EncodeToString(data[:])
	err := a.db.Create(ctx, digestKey(key), expires.Unix(), r)
	if err != nil {
		return "", err
	}
	return key, nil
}

func validKey(key string) bool {
	if len(key) != 43 {
		return false
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(key)
	return err == nil && len(data) == 32
}

func digestKey(key string) string {
	digest := sha256.Sum256([]byte(key))
	return hex.EncodeToString(digest[:])
}

// Revoke idempotently removes an unexpired key from this realm.
func (a *Authenticator) Revoke(ctx context.Context, key string) error {
	if !a.available() {
		return ErrUnavailable
	}
	if !validKey(key) {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, a.config.DynamoDB.Timeout)
	defer cancel()
	id := digestKey(key)
	version, expiry, err := a.db.Get(ctx, id, new(record))
	if err == nil {
		err = a.db.Delete(ctx, id, version, expiry)
	}
	if errors.Is(err, dynamo.ErrNotFound) {
		return nil
	}
	return err
}

func (a *Authenticator) BasicAuth(req *authproxy.Request) error {
	return a.BasicAuthContext(context.Background(), req)
}

func (a *Authenticator) BasicAuthContext(_ context.Context, req *authproxy.Request) error {
	if req != nil {
		req.Response = authproxy.Response{}
	}
	return ErrDenied
}

func (a *Authenticator) APIKeyAuth(req *authproxy.Request) error {
	return a.APIKeyAuthContext(context.Background(), req)
}

func (a *Authenticator) APIKeyAuthContext(ctx context.Context, req *authproxy.Request) error {
	if req == nil {
		return ErrDenied
	}
	req.Response = authproxy.Response{}
	if !a.available() {
		return ErrUnavailable
	}
	if req.Realm != a.config.Realm || !validKey(req.Secret) {
		return ErrDenied
	}
	var value record
	_, expires, err := a.db.Get(ctx, digestKey(req.Secret), &value)
	if errors.Is(err, dynamo.ErrNotFound) {
		return ErrDenied
	}
	if err != nil {
		return err
	}
	if !value.valid() {
		return ErrUnavailable
	}
	now := time.Now()
	if expires <= now.Unix() {
		return ErrDenied
	}
	payload, err := json.Marshal(map[string]any{
		"sub": value.Subject, "email": value.Email, "roles": value.Roles, "origin": a.config.Realm,
		"iat": now.Unix(), "exp": min(expires, now.Add(time.Minute).Unix()), "amr": []string{"api_key"},
	})
	if err != nil {
		return ErrUnavailable
	}
	req.Response = authproxy.Response{Name: "access_token", Payload: string(payload), IsPlainPayload: true}
	return nil
}

func (a *Authenticator) Close() error {
	if a != nil {
		a.closed.Store(true)
	}
	return nil
}

var (
	_ authproxy.Authenticator        = (*Authenticator)(nil)
	_ authproxy.ContextAuthenticator = (*Authenticator)(nil)
	_ authproxy.FreshAuthenticator   = (*Authenticator)(nil)
)
