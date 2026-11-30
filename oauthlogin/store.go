// Package oauthlogin persists upstream OAuth login transactions across replicas.
package oauthlogin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/ephemeral"
	"github.com/greenpau/go-authcrunch/pkg/idp/oauth"
)

type Config struct {
	DynamoDB dynamo.Config `json:"dynamodb" yaml:"dynamodb" xml:"dynamodb"`
	Name     string        `json:"name" yaml:"name" xml:"name"`
	Capacity int           `json:"capacity,omitempty" yaml:"capacity,omitempty" xml:"capacity,omitempty"`
}

func (c *Config) Validate() error {
	if c == nil || !dynamo.ValidText(c.Name, 128) {
		return dynamo.ErrConfig
	}
	if c.Capacity == 0 {
		c.Capacity = 10000
	}
	if c.Capacity < 1 || c.Capacity > 100000 {
		return dynamo.ErrConfig
	}
	return c.DynamoDB.Validate()
}

type transactionStore interface {
	CheckReady(context.Context) error
	Create(context.Context, string, int64, any) error
	Get(context.Context, string, any) (string, int64, error)
	Update(context.Context, string, string, int64, any) error
	Delete(context.Context, string, string, int64) error
}

type Store struct {
	db      transactionStore
	timeout time.Duration
	now     func() time.Time
	closed  atomic.Bool
}

func New(ctx context.Context, config *Config) (*Store, error) {
	if config == nil {
		return nil, dynamo.ErrConfig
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

func NewWithClient(ctx context.Context, config *Config, client *dynamo.Client) (*Store, error) {
	if config == nil || client == nil {
		return nil, dynamo.ErrConfig
	}
	cfg := *config
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.DynamoDB != client.Config() {
		return nil, dynamo.ErrConfig
	}
	scope, err := client.Scope("oauth-login", cfg.Name)
	if err != nil {
		return nil, err
	}
	db, err := ephemeral.New(ctx, scope, cfg.Capacity, cfg.DynamoDB.Timeout)
	if err != nil {
		return nil, err
	}
	return &Store{db: db, timeout: cfg.DynamoDB.Timeout, now: time.Now}, nil
}

func (s *Store) available() bool { return s != nil && s.db != nil && !s.closed.Load() }

func (s *Store) CheckReady(ctx context.Context) error {
	if !s.available() {
		return oauth.ErrLoginUnavailable
	}
	if err := s.db.CheckReady(ctx); err != nil {
		return errors.Join(oauth.ErrLoginUnavailable, err)
	}
	return nil
}

func (s *Store) Close() error {
	if s != nil {
		s.closed.Store(true)
	}
	return nil
}

func validKey(namespace, state string) bool {
	return (namespace == "" || dynamo.ValidText(namespace, 512)) && dynamo.ValidText(state, 128)
}

func key(namespace, state string) string {
	hash := sha256.Sum256([]byte(namespace + "\x00" + state))
	return hex.EncodeToString(hash[:])
}

func classify(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, dynamo.ErrNotFound):
		return oauth.ErrLoginInvalid
	case errors.Is(err, ephemeral.ErrFull):
		return oauth.ErrLoginCapacity
	default:
		return errors.Join(oauth.ErrLoginUnavailable, err)
	}
}

func (s *Store) Create(ctx context.Context, namespace string, value oauth.LoginTransaction) error {
	if !s.available() {
		return oauth.ErrLoginUnavailable
	}
	if !validKey(namespace, value.State) || value.Claim != "" || value.Validate(s.now()) != nil {
		return oauth.ErrLoginInvalid
	}
	data, err := json.Marshal(value)
	const maxClaimGrowth = len(`,"claim":""`) + 128*6
	if err != nil || len(data) > 65536-maxClaimGrowth {
		return oauth.ErrLoginInvalid
	}
	err = s.db.Create(ctx, key(namespace, value.State), value.ExpiresAt, value)
	if errors.Is(err, dynamo.ErrConflict) || errors.Is(err, dynamo.ErrNotFound) || errors.Is(err, dynamo.ErrInvalid) {
		return oauth.ErrLoginInvalid
	}
	return classify(err)
}

func (s *Store) load(ctx context.Context, namespace, state string) (oauth.LoginTransaction, string, error) {
	if !s.available() {
		return oauth.LoginTransaction{}, "", oauth.ErrLoginUnavailable
	}
	if !validKey(namespace, state) {
		return oauth.LoginTransaction{}, "", oauth.ErrLoginInvalid
	}
	var value oauth.LoginTransaction
	version, expiry, err := s.db.Get(ctx, key(namespace, state), &value)
	if err != nil {
		return oauth.LoginTransaction{}, "", classify(err)
	}
	if value.State != state || value.ExpiresAt != expiry {
		return oauth.LoginTransaction{}, "", oauth.ErrLoginUnavailable
	}
	if err := value.Validate(s.now()); err != nil {
		return oauth.LoginTransaction{}, "", err
	}
	return value, version, nil
}

func (s *Store) Get(ctx context.Context, namespace, state string) (oauth.LoginTransaction, error) {
	value, _, err := s.load(ctx, namespace, state)
	return value, err
}

func (s *Store) Claim(ctx context.Context, namespace, state string, binding oauth.LoginBinding, claim string) (oauth.LoginTransaction, error) {
	if !dynamo.ValidText(claim, 128) {
		return oauth.LoginTransaction{}, oauth.ErrLoginInvalid
	}
	if !s.available() {
		return oauth.LoginTransaction{}, oauth.ErrLoginUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	value, version, err := s.load(ctx, namespace, state)
	if err != nil {
		return oauth.LoginTransaction{}, err
	}
	if value.Claim != "" || !value.Binding.Matches(binding) {
		return oauth.LoginTransaction{}, oauth.ErrLoginInvalid
	}
	value.Claim = claim
	err = s.db.Update(ctx, key(namespace, state), version, value.ExpiresAt, value)
	if errors.Is(err, dynamo.ErrConflict) {
		return oauth.LoginTransaction{}, oauth.ErrLoginInvalid
	}
	if err != nil {
		return oauth.LoginTransaction{}, classify(err)
	}
	if err := ctx.Err(); err != nil {
		return oauth.LoginTransaction{}, classify(err)
	}
	if value.ExpiresAt <= s.now().Unix() {
		return oauth.LoginTransaction{}, oauth.ErrLoginInvalid
	}
	return value, nil
}

func (s *Store) Complete(ctx context.Context, namespace, state, claim string) error {
	if !dynamo.ValidText(claim, 128) {
		return oauth.ErrLoginInvalid
	}
	if !s.available() {
		return oauth.ErrLoginUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	value, version, err := s.load(ctx, namespace, state)
	if err != nil {
		return err
	}
	if value.Claim != claim {
		return oauth.ErrLoginInvalid
	}
	err = s.db.Delete(ctx, key(namespace, state), version, value.ExpiresAt)
	if errors.Is(err, dynamo.ErrConflict) {
		return oauth.ErrLoginInvalid
	}
	if err != nil {
		return classify(err)
	}
	if err := ctx.Err(); err != nil {
		return classify(err)
	}
	if value.ExpiresAt <= s.now().Unix() {
		return oauth.ErrLoginInvalid
	}
	return nil
}

func (s *Store) Cancel(ctx context.Context, namespace, state string, binding oauth.LoginBinding) (bool, error) {
	if !s.available() {
		return false, oauth.ErrLoginUnavailable
	}
	if !validKey(namespace, state) {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	// The record can have only one claim transition, so a concurrent claim
	// needs at most one additional load before its exact binding is cancelled.
	for range 2 {
		value, version, err := s.load(ctx, namespace, state)
		if errors.Is(err, oauth.ErrLoginInvalid) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !value.Binding.Matches(binding) {
			return false, nil
		}
		err = s.db.Delete(ctx, key(namespace, state), version, value.ExpiresAt)
		if errors.Is(err, dynamo.ErrNotFound) {
			return false, nil
		}
		if !errors.Is(err, dynamo.ErrConflict) {
			if err == nil {
				err = ctx.Err()
			}
			return err == nil, classify(err)
		}
	}
	return false, oauth.ErrLoginUnavailable
}

var _ oauth.LoginStore = (*Store)(nil)
