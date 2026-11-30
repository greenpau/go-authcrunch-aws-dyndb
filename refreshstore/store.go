package refreshstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
)

const (
	schemaVersion = 1
	maxPrevious   = 128
	cleanupBatch  = 24
)

var (
	settingsKey = dynamo.Key{Partition: "settings", ID: "capacity"}
	errClean    = errors.New("refresh retirement pending cleanup")
)

type storage interface {
	CheckReady(context.Context) error
	Get(context.Context, dynamo.Key, any) (string, error)
	Query(context.Context, string, string, string, int) ([]dynamo.Record, string, error)
	Commit(context.Context, ...dynamo.Mutation) error
}

// Store is a configured refresh backend. An initialized handle may be shared
// by multiple concurrent callers, including independently configured replicas.
type Store struct {
	db     storage
	config Config
	now    func() time.Time
	closed atomic.Bool
}

// The settings version serializes authority changes. Only live, counted
// families contribute to Count. Retired contains old families retired
// logically in the same transaction as a large replacement.
type settings struct {
	Schema       int
	MaxSessions  int
	MaxRotations int
	Count        int
	Retired      map[string]string
}

type generation struct {
	ID       string
	Instance string
	Count    int
}

// Control counters are mandatory in the existing wire format. A missing or
// null count cannot be read as zero while families still exist.
func (value *settings) UnmarshalJSON(data []byte) error {
	type fields settings
	var decoded struct {
		fields
		Count   *int
		Retired json.RawMessage
	}
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.Count == nil || decoded.Retired == nil {
		return dynamo.ErrUnavailable
	}
	// Null is the normal encoding of an empty retirement ledger. Omitting
	// the ledger entirely would make logical retirements disappear.
	if err := json.Unmarshal(decoded.Retired, &decoded.fields.Retired); err != nil {
		return dynamo.ErrUnavailable
	}
	*value = settings(decoded.fields)
	value.Count = *decoded.Count
	return nil
}

func (value *generation) UnmarshalJSON(data []byte) error {
	type fields generation
	var decoded struct {
		fields
		Count *int
	}
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.Count == nil {
		return dynamo.ErrUnavailable
	}
	*value = generation(decoded.fields)
	value.Count = *decoded.Count
	return nil
}

type family struct {
	Instance   string
	Activation string
	Payload    []byte
}

type digestIndex struct {
	Family   string
	Instance string
}

type expiryIndex struct {
	Family   string
	Instance string
}

type snapshot struct {
	settings          settings
	version           string
	generation        generation
	generationKey     dynamo.Key
	generationVersion string
	changes           []dynamo.Mutation
	deadline          time.Time
	late              error
}

func validIdentity(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validGeneration(value tokenrefresh.Generation) bool {
	return validIdentity(value.Namespace) && validIdentity(value.ID)
}

func validScope(value tokenrefresh.Generation) bool {
	return value == (tokenrefresh.Generation{}) || validGeneration(value)
}

func bindingScope(b tokenrefresh.Binding) tokenrefresh.Generation {
	return tokenrefresh.Generation{Namespace: b.Namespace, ID: b.Generation}
}

func familyID(id string) string {
	hash := sha256.Sum256([]byte(id))
	return hex.EncodeToString(hash[:])
}

func familyKey(id string) dynamo.Key { return dynamo.Key{Partition: "family", ID: id} }

func digestKey(digest [32]byte) dynamo.Key {
	return dynamo.Key{Partition: "digest", ID: hex.EncodeToString(digest[:])}
}

func expiryKey(id string, expiry int64) dynamo.Key {
	return dynamo.Key{Partition: "expiry", ID: fmt.Sprintf("%019d-%s", expiry, id)}
}

func markerKey(namespace string) dynamo.Key {
	return dynamo.Key{Partition: "generation", ID: namespace}
}

func safeError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return tokenrefresh.ErrUnavailable
	}
}

// New constructs a client and opens a named refresh store.
func New(ctx context.Context, input *Config) (*Store, error) {
	if input == nil || ctx == nil {
		return nil, tokenrefresh.ErrInvalid
	}
	config := *input
	if err := config.Validate(); err != nil {
		return nil, err
	}
	client, err := dynamo.Open(ctx, config.DynamoDB)
	if err != nil {
		return nil, safeError(err)
	}
	return NewWithClient(ctx, &config, client)
}

// NewWithClient reuses a client whose connection config matches the declaration.
func NewWithClient(ctx context.Context, input *Config, client *dynamo.Client) (*Store, error) {
	if input == nil || client == nil || ctx == nil {
		return nil, tokenrefresh.ErrInvalid
	}
	config := *input
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if client.Config() != config.DynamoDB {
		return nil, fmt.Errorf("DynamoDB refresh store client does not match configuration")
	}
	db, err := client.Scope("refresh", config.Name)
	if err != nil {
		return nil, safeError(err)
	}
	store := &Store{db: db, config: config, now: time.Now}
	ctx, cancel := context.WithTimeout(ctx, config.DynamoDB.Timeout)
	defer cancel()
	if err := db.CheckReady(ctx); err != nil {
		return nil, safeError(err)
	}
	for ctx.Err() == nil {
		var stored settings
		if _, err := db.Get(ctx, settingsKey, &stored); !errors.Is(err, dynamo.ErrNotFound) {
			if err != nil {
				return nil, safeError(err)
			}
			if !store.validSettings(stored) {
				return nil, tokenrefresh.ErrUnavailable
			}
			return store, nil
		}
		occupied, err := store.hasPersistedState(ctx)
		if err != nil {
			return nil, safeError(err)
		}
		if occupied {
			// A peer may have initialized the settings and admitted state
			// after the first read. Require its valid control record.
			if _, _, err := store.readSettings(ctx); err != nil {
				return nil, err
			}
			return store, nil
		}
		initial := settings{Schema: schemaVersion, MaxSessions: config.MaxSessions, MaxRotations: config.MaxRotations}
		err = db.Commit(ctx, dynamo.Mutation{Key: settingsKey, Value: initial})
		switch {
		case err == nil:
			return store, nil
		case errors.Is(err, dynamo.ErrUncertain):
			return nil, tokenrefresh.ErrCommitUncertain
		case errors.Is(err, dynamo.ErrConflict):
			waitForConflict(ctx)
		default:
			return nil, safeError(err)
		}
	}
	return nil, ctx.Err()
}

func (s *Store) hasPersistedState(ctx context.Context) (bool, error) {
	for _, partition := range []string{"family", "generation", "digest", "expiry"} {
		rows, cursor, err := s.db.Query(ctx, partition, "", "", 1)
		if err != nil {
			return false, err
		}
		if len(rows) != 0 || cursor != "" {
			return true, nil
		}
	}
	return false, nil
}

func waitForConflict(ctx context.Context) {
	select {
	case <-time.After(4 * time.Millisecond):
	case <-ctx.Done():
	}
}

func (s *Store) usable() bool { return s != nil && s.db != nil && !s.closed.Load() }

func (s *Store) readSettings(ctx context.Context) (settings, string, error) {
	var value settings
	version, err := s.db.Get(ctx, settingsKey, &value)
	if err != nil {
		return settings{}, "", safeError(err)
	}
	if !s.validSettings(value) {
		return settings{}, "", tokenrefresh.ErrUnavailable
	}
	return value, version, nil
}

func (s *Store) validSettings(value settings) bool {
	return value.Schema == schemaVersion && value.MaxSessions == s.config.MaxSessions &&
		value.MaxRotations == s.config.MaxRotations && value.Count >= 0 &&
		value.Count <= s.config.MaxSessions && len(value.Retired) <= maxPrevious
}

func (s *Store) readGeneration(ctx context.Context, key dynamo.Key) (generation, string, error) {
	var value generation
	version, err := s.db.Get(ctx, key, &value)
	if errors.Is(err, dynamo.ErrNotFound) {
		return generation{}, "", nil
	}
	if err != nil {
		return generation{}, "", safeError(err)
	}
	if !validIdentity(value.ID) || !validIdentity(value.Instance) || value.Count < 0 || value.Count > s.config.MaxSessions {
		return generation{}, "", tokenrefresh.ErrUnavailable
	}
	return value, version, nil
}

// CheckReady verifies table connectivity and the persisted scope configuration.
func (s *Store) CheckReady(ctx context.Context) error {
	if !s.usable() || ctx == nil {
		return tokenrefresh.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.DynamoDB.Timeout)
	defer cancel()
	if err := s.db.CheckReady(ctx); err != nil {
		return safeError(err)
	}
	_, _, err := s.readSettings(ctx)
	return err
}

// Metadata attests the immutable configuration presented to the root.
func (s *Store) Metadata() (tokenrefresh.StoreMetadata, error) {
	if !s.usable() {
		return tokenrefresh.StoreMetadata{}, tokenrefresh.ErrUnavailable
	}
	c, err := s.config.ExternalConfig()
	if err != nil {
		return tokenrefresh.StoreMetadata{}, tokenrefresh.ErrUnavailable
	}
	return tokenrefresh.StoreMetadata{Kind: c.Kind, ConfigDigest: c.ConfigDigest, MaxSessions: c.MaxSessions, MaxRotations: c.MaxRotations}, nil
}

// Close invalidates this store and every activated view of it. Shared clients
// are borrowed and can continue serving other stores.
func (s *Store) Close() error {
	if s != nil {
		s.closed.Store(true)
	}
	return nil
}

// run checks the global settings version on every successful read and compares
// it inside every write. All mutations of refresh authority change that version,
// so matching versions bracket a consistent state and generation snapshot.
func (s *Store) run(ctx context.Context, view *activeStore, action func(context.Context, *snapshot) error) error {
	if !s.usable() || ctx == nil {
		return tokenrefresh.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.DynamoDB.Timeout)
	defer cancel()
	for ctx.Err() == nil && s.usable() {
		value, version, err := s.readSettings(ctx)
		if err != nil {
			return err
		}
		data := &snapshot{settings: value, version: version}
		if view != nil && view.instance != "" {
			data.generationKey = markerKey(view.generation.Namespace)
			data.generation, data.generationVersion, err = s.readGeneration(ctx, data.generationKey)
			if err != nil {
				return err
			}
			if data.generation.ID != view.generation.ID || data.generation.Instance != view.instance {
				return tokenrefresh.ErrInvalid
			}
		}
		result := action(ctx, data)
		if len(data.changes) == 0 || (result != nil && !errors.Is(result, tokenrefresh.ErrInvalid)) {
			_, last, err := s.readSettings(ctx)
			if err != nil {
				return err
			}
			if last == version {
				if err := ctx.Err(); err != nil {
					return err
				}
				if !s.usable() {
					return tokenrefresh.ErrUnavailable
				}
				if result == nil && expired(s.now(), data.deadline) {
					return data.late
				}
				return result
			}
			continue
		}
		err = s.commit(ctx, data)
		if !errors.Is(err, dynamo.ErrConflict) {
			if err != nil {
				return err
			}
			return result
		}
		waitForConflict(ctx)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return tokenrefresh.ErrUnavailable
}

func expired(now, deadline time.Time) bool { return !deadline.IsZero() && !now.Before(deadline) }

func (s *Store) commit(ctx context.Context, data *snapshot) error {
	if !s.usable() {
		return tokenrefresh.ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if expired(s.now(), data.deadline) {
		return data.late
	}
	clientCtx := ctx
	if !data.deadline.IsZero() {
		var cancel context.CancelFunc
		clientCtx, cancel = context.WithDeadline(ctx, data.deadline)
		defer cancel()
	}
	data.changes = append(data.changes, dynamo.Mutation{Key: settingsKey, Version: data.version, Value: data.settings})
	err := s.db.Commit(clientCtx, data.changes...)
	switch {
	case errors.Is(err, dynamo.ErrUncertain):
		s.closed.Store(true)
		return tokenrefresh.ErrCommitUncertain
	case errors.Is(err, dynamo.ErrConflict):
		return dynamo.ErrConflict
	case err != nil:
		return safeError(err)
	case ctx.Err() != nil || expired(s.now(), data.deadline) || !s.usable():
		return tokenrefresh.ErrCommitUncertain
	default:
		return nil
	}
}
