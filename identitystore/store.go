package identitystore

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authn/icons"
	"github.com/greenpau/go-authcrunch/pkg/ids"
)

var (
	// ErrInvalid rejects malformed identity or password input.
	ErrInvalid = errors.New("invalid DynamoDB identity input")
	// ErrDenied hides missing, disabled and invalid login credentials.
	ErrDenied = errors.New("DynamoDB identity authentication denied")
	// ErrConflict indicates duplicate identity or conflicting enrollment.
	ErrConflict = errors.New("DynamoDB identity already exists")
	// ErrUnsupported rejects operations outside password identity.
	ErrUnsupported = errors.New("DynamoDB identity operation unsupported")
	// ErrUnavailable indicates account storage cannot establish current state.
	ErrUnavailable = errors.New("DynamoDB identity storage unavailable")
	// ErrCommitUncertain requires reconciliation before retrying a mutation.
	ErrCommitUncertain = dynamo.ErrUncertain
)

// Store is a named password backend with immutable, per-instance authentication evidence.
type Store struct {
	config Config
	db     *dynamo.Store
	epoch  string
	closed atomic.Bool
}

// New opens the configured store. It does not create a default or administrative user.
func New(ctx context.Context, config *Config) (*Store, error) {
	if config == nil || ctx == nil {
		return nil, ErrInvalid
	}
	c := *config
	if err := c.Validate(); err != nil {
		return nil, err
	}
	client, err := dynamo.Open(ctx, c.DynamoDB)
	if err != nil {
		return nil, err
	}
	return NewWithClient(ctx, &c, client)
}

// NewWithClient opens account storage using the supplied, matching DynamoDB client.
func NewWithClient(ctx context.Context, config *Config, client *dynamo.Client) (*Store, error) {
	if config == nil || client == nil || ctx == nil {
		return nil, ErrInvalid
	}
	c := *config
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	connected := client.Config()
	if !sameClient(c.DynamoDB, connected) {
		return nil, ErrInvalid
	}
	c.DynamoDB.Region = connected.Region
	db, err := client.Scope("identity", c.Name)
	if err != nil {
		return nil, err
	}
	s := &Store{config: c, db: db, epoch: uuid.NewString()}
	if err := s.CheckReady(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func sameClient(config, connected dynamo.Config) bool {
	return config.Table == connected.Table && config.Namespace == connected.Namespace &&
		config.Endpoint == connected.Endpoint && (config.Region == "" || config.Region == connected.Region)
}

// ExternalConfig returns the descriptor used for explicit AuthCrunch server injection.
func (s *Store) ExternalConfig() (*ids.ExternalIdentityStoreConfig, error) {
	return ids.NewExternalIdentityStoreConfig(s.GetName(), s.GetKind(), s.GetRealm(), s.config)
}

func (s *Store) key(id string) dynamo.Key {
	return dynamo.Key{Partition: s.config.Realm, ID: id}
}

func (s *Store) operation(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if s == nil || s.db == nil || s.closed.Load() {
		return nil, nil, ErrUnavailable
	}
	if ctx == nil {
		return nil, nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.DynamoDB.Timeout)
	return bounded, cancel, nil
}

func unavailable(err error) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return errors.Join(ErrUnavailable, err)
}

func waitRetry(ctx context.Context) error {
	timer := time.NewTimer(15 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (s *Store) lookupID(ctx context.Context, id string) (accountRecord, string, error) {
	if !canonicalID(id) {
		return accountRecord{}, "", ErrDenied
	}
	var a accountRecord
	version, err := s.db.Get(ctx, s.key("account/"+id), &a)
	if errors.Is(err, dynamo.ErrNotFound) {
		return accountRecord{}, "", ErrDenied
	}
	if err != nil {
		return accountRecord{}, "", unavailable(err)
	}
	return a, version, validateRecord(a, id)
}

func selectorKey(prefix, value string) string {
	digest := sha256.Sum256([]byte(value))
	return prefix + hex.EncodeToString(digest[:])
}

func (s *Store) lookup(ctx context.Context, selector string) (accountRecord, string, error) {
	selector = strings.ToLower(selector)
	if !dynamo.ValidText(selector, 320) {
		return accountRecord{}, "", ErrDenied
	}
	prefix := "username/"
	if strings.Contains(selector, "@") {
		prefix = "email/"
	}
	var index accountIndex
	_, err := s.db.Get(ctx, s.key(selectorKey(prefix, selector)), &index)
	if errors.Is(err, dynamo.ErrNotFound) {
		return accountRecord{}, "", ErrDenied
	}
	if err != nil {
		return accountRecord{}, "", unavailable(err)
	}
	if !canonicalID(index.ID) {
		return accountRecord{}, "", ErrUnavailable
	}
	a, version, err := s.lookupID(ctx, index.ID)
	if err == nil && a.Username != selector && a.Email != selector {
		return accountRecord{}, "", ErrUnavailable
	}
	return a, version, err
}

// Create provisions a password account with an immutable ID.
func (s *Store) Create(ctx context.Context, account *Account, password string) (map[string]any, error) {
	if _, err := normalizeAccount(account); err != nil {
		return nil, err
	}
	if ctx == nil {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	return s.CreateEnrollment(ctx, uuid.NewString(), account, hash)
}

// CreateEnrollment idempotently creates one account for a trusted enrollment UUID.
// Retained tombstones prevent the same enrollment from recreating a deleted account.
func (s *Store) CreateEnrollment(ctx context.Context, enrollment string, account *Account, hash []byte) (map[string]any, error) {
	ctx, cancel, err := s.operation(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	a, err := normalizeAccount(account)
	if err != nil || !canonicalID(enrollment) || !validVerifier(string(hash)) {
		return nil, ErrInvalid
	}
	value := accountRecord{Account: a, ID: uuid.NewString(), Hash: string(hash), Generation: 1, Enabled: true}
	marker := enrollmentRecord{ID: value.ID, Fingerprint: fingerprint(a, hash)}
	enrollmentKey := s.key("enrollment/" + enrollment)
attempt:
	for {
		var previous enrollmentRecord
		if _, err := s.db.Get(ctx, enrollmentKey, &previous); err == nil {
			if subtle.ConstantTimeCompare(previous.Fingerprint[:], marker.Fingerprint[:]) != 1 {
				return nil, ErrConflict
			}
			existing, _, err := s.lookupID(ctx, previous.ID)
			if err != nil {
				return nil, err
			}
			return accountMap(existing), nil
		} else if !errors.Is(err, dynamo.ErrNotFound) {
			return nil, unavailable(err)
		}
		for _, name := range []string{selectorKey("username/", a.Username), selectorKey("email/", a.Email)} {
			var index accountIndex
			_, err := s.db.Get(ctx, s.key(name), &index)
			if err == nil {
				if _, markerErr := s.db.Get(ctx, enrollmentKey, &previous); markerErr == nil {
					continue attempt
				} else if !errors.Is(markerErr, dynamo.ErrNotFound) {
					return nil, unavailable(markerErr)
				}
				return nil, ErrConflict
			}
			if !errors.Is(err, dynamo.ErrNotFound) {
				return nil, unavailable(err)
			}
		}

		count, countVersion, err := s.enrollments(ctx)
		if err != nil {
			return nil, err
		}
		if count.Total == maxAccounts {
			if _, err := s.db.Get(ctx, enrollmentKey, &previous); err == nil {
				continue
			} else if !errors.Is(err, dynamo.ErrNotFound) {
				return nil, unavailable(err)
			}
			return nil, ErrInvalid
		}
		count.Total++
		index := accountIndex{ID: value.ID}
		err = s.db.Commit(ctx,
			dynamo.Mutation{Key: s.key("account/" + value.ID), Value: value},
			dynamo.Mutation{Key: s.key(selectorKey("username/", a.Username)), Value: index},
			dynamo.Mutation{Key: s.key(selectorKey("email/", a.Email)), Value: index},
			dynamo.Mutation{Key: enrollmentKey, Value: marker},
			dynamo.Mutation{Key: s.enrollmentsKey(), Version: countVersion, Value: count},
		)
		if err == nil {
			return accountMap(value), nil
		}
		if !errors.Is(err, dynamo.ErrConflict) {
			return nil, unavailable(err)
		}
		if err := waitRetry(ctx); err != nil {
			return nil, err
		}
	}
}

func (s *Store) enrollmentsKey() dynamo.Key {
	return s.key("meta/enrollments")
}

// The enrollment counter's revision also tracks every change visible to list
// readers. Credential-only writes and lock updates leave that revision intact.
func (s *Store) enrollments(ctx context.Context) (enrollmentCount, string, error) {
	var count enrollmentCount
	version, err := s.db.Get(ctx, s.enrollmentsKey(), &count)
	if errors.Is(err, dynamo.ErrNotFound) {
		return count, "", nil
	}
	if err != nil {
		return count, "", unavailable(err)
	}
	if count.Total < 1 || count.Total > maxAccounts {
		return count, "", ErrUnavailable
	}
	return count, version, nil
}

func (s *Store) touchList(ctx context.Context, changes []dynamo.Mutation) ([]dynamo.Mutation, error) {
	count, version, err := s.enrollments(ctx)
	if err != nil {
		return nil, err
	}
	if version == "" {
		return nil, ErrUnavailable
	}
	return append(changes, dynamo.Mutation{Key: s.enrollmentsKey(), Version: version, Value: count}), nil
}

// CheckReady verifies that the configured namespace can be queried.
func (s *Store) CheckReady(ctx context.Context) error {
	ctx, cancel, err := s.operation(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	if err := s.db.CheckReady(ctx); err != nil {
		return unavailable(err)
	}
	_, _, err = s.enrollments(ctx)
	return err
}

// Configure checks current readiness without changing the configuration.
func (s *Store) Configure() error { return s.CheckReady(context.Background()) }

// Configured reports whether the backend currently responds to reads.
func (s *Store) Configured() bool { return s.Configure() == nil }

// Reload checks readiness, preserving the instance's evidence epoch.
func (s *Store) Reload() error { return s.Configure() }

// GetName returns the configured store selection name.
func (s *Store) GetName() string { return s.config.Name }

// GetRealm returns the store's immutable realm.
func (s *Store) GetRealm() string { return s.config.Realm }

// GetKind identifies the backend for AuthCrunch dispatch.
func (s *Store) GetKind() string { return "dynamodb" }

// GetConfig reports only safe identity store identifiers.
func (s *Store) GetConfig() map[string]any {
	return map[string]any{"name": s.GetName(), "realm": s.GetRealm(), "kind": s.GetKind()}
}

// GetLoginIcon returns a detached password-login icon.
func (s *Store) GetLoginIcon() *icons.LoginIcon {
	icon := icons.NewLoginIcon("local")
	icon.SetRealm(s.GetRealm())
	icon.Text = "DynamoDB"
	return icon
}

// Close rejects new work. The hosting process drains requests before closing.
func (s *Store) Close() error {
	if s != nil {
		s.closed.Store(true)
	}
	return nil
}

func (s *Store) exactAccount(ctx context.Context, username, email string) (accountRecord, string, error) {
	a, version, err := s.lookup(ctx, username)
	if err == nil && (a.Username != strings.ToLower(username) || a.Email != strings.ToLower(email)) {
		err = ErrDenied
	}
	return a, version, err
}

// GetUsersMetadata returns a complete bounded presentation ordered by username.
func (s *Store) GetUsersMetadata(query string) ([]map[string]any, error) {
	if query != "" && query != "all" {
		return nil, ErrUnsupported
	}
	ctx, cancel, err := s.operation(context.Background())
	if err != nil {
		return nil, err
	}
	defer cancel()
	// A single Query is strongly consistent. Protect multi-page lists from
	// displaying a combination of account states that never existed together.
	for {
		_, before, err := s.enrollments(ctx)
		if err != nil {
			return nil, err
		}
		list, err := s.collectUsersMetadata(ctx)
		if err != nil {
			return nil, err
		}
		_, after, err := s.enrollments(ctx)
		if err != nil {
			return nil, err
		}
		if before == after {
			return list, nil
		}
		if err := waitRetry(ctx); err != nil {
			return nil, err
		}
	}
}

func (s *Store) collectUsersMetadata(ctx context.Context) ([]map[string]any, error) {
	list := make([]map[string]any, 0)
	cursor := ""
	for {
		records, next, err := s.db.Query(ctx, s.config.Realm, "account/", cursor, 100)
		if err != nil {
			return nil, unavailable(err)
		}
		for _, row := range records {
			var a accountRecord
			if row.Decode(&a) != nil || validateRecord(a, strings.TrimPrefix(row.Key.ID, "account/")) != nil {
				return nil, ErrUnavailable
			}
			value := accountMap(a)
			value["disabled"] = !a.Enabled
			list = append(list, value)
			if len(list) > maxAccounts {
				return nil, ErrUnavailable
			}
		}
		if next == "" {
			break
		}
		if next == cursor {
			return nil, fmt.Errorf("%w: repeated account page", ErrUnavailable)
		}
		cursor = next
	}
	slices.SortFunc(list, func(a, b map[string]any) int {
		return strings.Compare(a["username"].(string), b["username"].(string))
	})
	return list, nil
}

// GetMetadata exposes supported management features without account credentials.
func (s *Store) GetMetadata(string) (map[string]any, error) {
	if err := s.Configure(); err != nil {
		return nil, err
	}
	return map[string]any{"kind": s.GetKind(), "realm": s.GetRealm(), "password_only": true,
		"capabilities": s.GetCapabilities(), "max_users": maxAccounts, "query_supported": false}, nil
}

var _ ids.IdentityStore = (*Store)(nil)
