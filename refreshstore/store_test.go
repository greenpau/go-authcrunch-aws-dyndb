package refreshstore

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
)

func requireError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error %v, want %v", err, want)
	}
}

func testDigest(value string) [32]byte { return sha256.Sum256([]byte(value)) }
func generationFixture() tokenrefresh.Generation {
	return tokenrefresh.Generation{Namespace: strings.Repeat("a", 64), ID: strings.Repeat("b", 64)}
}

func makeSession(id string, now time.Time, scope tokenrefresh.Generation) tokenrefresh.Session {
	return tokenrefresh.Session{
		ID: id, Current: testDigest(id),
		Principal: tokenrefresh.Principal{Backend: "accounts", Realm: "staff", UserID: "immutable-id", Subject: "person",
			AuthTime: now.Unix(), Methods: []string{"password"}},
		Binding: tokenrefresh.Binding{
			Portal: "auth", Origin: "https://auth.example.test", BasePath: "/auth", Transport: tokenrefresh.CookieTransport,
			Namespace: scope.Namespace, Generation: scope.ID,
		},
		IdleExpiresAt: now.Add(2 * time.Minute).Unix(), AbsoluteExpiresAt: now.Add(10 * time.Minute).Unix(),
	}
}

func newFixture(t *testing.T, maxSessions, maxRotations int) (*Store, *time.Time) {
	t.Helper()
	client := testunit.Open(t)
	cfg := &Config{Name: "refresh", DynamoDB: client.Config(), MaxSessions: maxSessions, MaxRotations: maxRotations}
	store, err := NewWithClient(t.Context(), cfg, client)
	requireError(t, err, nil)
	now := time.Now()
	store.now = func() time.Time { return now }
	return store, &now
}

func activateFixture(t *testing.T, s *Store, scope tokenrefresh.Generation) *activeStore {
	t.Helper()
	view, err := s.ActivateGeneration(t.Context(), scope)
	requireError(t, err, nil)
	if view.Generation() != scope {
		t.Fatal("activation changed the configured generation")
	}
	return view.(*activeStore)
}

func TestRefreshConfigAndOpening(t *testing.T) {
	ctx := t.Context()
	for _, cfg := range []*Config{nil, {}, {Name: "refresh"}, {Name: "refresh", DynamoDB: dynamo.Config{Table: "refresh"}, MaxSessions: -1}} {
		if err := cfg.Validate(); err == nil {
			t.Fatal("invalid configuration passed validation")
		}
	}
	cfg := Config{Name: "refresh", DynamoDB: testunit.Open(t).Config()}
	if err := cfg.Validate(); err != nil || cfg.MaxSessions != 10000 || cfg.MaxRotations != 1024 {
		t.Fatal("invalid defaults", err)
	}
	bad := cfg
	bad.MaxRotations = 100001
	if descriptor, err := bad.ExternalConfig(); descriptor != nil || err == nil {
		t.Fatal("invalid limits published a descriptor")
	}
	if s, err := New(ctx, &bad); s != nil || err == nil {
		t.Fatal("invalid limits opened storage")
	}
	if s, err := New(ctx, nil); s != nil || !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("nil config opened storage", err)
	}
	client, err := dynamo.Open(ctx, cfg.DynamoDB)
	requireError(t, err, nil)
	if s, err := NewWithClient(ctx, &cfg, nil); s != nil || !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("nil client opened storage", err)
	}
	if s, err := NewWithClient(ctx, &bad, client); s != nil || err == nil {
		t.Fatal("invalid limits opened shared storage")
	}
	bad = cfg
	bad.DynamoDB.Namespace = "other"
	if s, err := NewWithClient(ctx, &bad, client); s != nil || err == nil {
		t.Fatal("mismatched connection opened storage")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if s, err := New(canceled, &cfg); s != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("open ignored cancellation", err)
	}
	if s, err := NewWithClient(canceled, &cfg, client); s != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("shared open ignored cancellation", err)
	}
	store, err := New(ctx, &cfg)
	requireError(t, err, nil)
	requireError(t, store.CheckReady(ctx), nil)
	metadata, err := store.Metadata()
	requireError(t, err, nil)
	descriptor, err := cfg.ExternalConfig()
	requireError(t, err, nil)
	if metadata.Kind != descriptor.Kind || metadata.ConfigDigest != descriptor.ConfigDigest ||
		metadata.MaxSessions != descriptor.MaxSessions || metadata.MaxRotations != descriptor.MaxRotations {
		t.Fatal("declaration does not match store metadata")
	}
	bad = cfg
	bad.MaxSessions++
	if s, err := NewWithClient(ctx, &bad, client); s != nil || !errors.Is(err, tokenrefresh.ErrUnavailable) {
		t.Fatal("opened with conflicting persisted limits", err)
	}
	peer, err := NewWithClient(ctx, &cfg, client)
	requireError(t, err, nil)
	requireError(t, peer.CheckReady(ctx), nil)
	requireError(t, store.Close(), nil)
	requireError(t, (*Store)(nil).Close(), nil)
	requireError(t, store.CheckReady(ctx), tokenrefresh.ErrUnavailable)
	if _, err := store.Metadata(); !errors.Is(err, tokenrefresh.ErrUnavailable) {
		t.Fatal("closed refresh store attested metadata", err)
	}
}

func TestStandaloneRefreshTransitions(t *testing.T) {
	store, at := newFixture(t, 2, 2)
	ctx := t.Context()
	empty := tokenrefresh.Generation{}
	first := makeSession("first", *at, empty)
	second := makeSession("second", *at, empty)
	access := at.Add(time.Minute).Unix()
	requireError(t, store.Create(ctx, first, access), nil)
	requireError(t, store.Create(ctx, second, access), nil)
	wrong := first.Binding
	wrong.Transport = tokenrefresh.BodyTransport
	if _, err := store.Lookup(ctx, first.Current, wrong); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("wrong transport found a family", err)
	}
	requireError(t, store.Revoke(ctx, first.Current, wrong), nil)
	requireError(t, store.ValidateSession(ctx, first.ID, first.Binding), nil)
	next := testDigest("first-next")
	requireError(t, store.Rotate(ctx, first, next, first.IdleExpiresAt, access), nil)
	got, err := store.Lookup(ctx, next, first.Binding)
	requireError(t, err, nil)
	if got.ID != first.ID || got.Revision != 1 || got.Principal.Subject != first.Principal.Subject {
		t.Fatal("rotation changed family authority")
	}
	if _, err := store.Lookup(ctx, first.Current, first.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("spent credential was accepted", err)
	}
	requireError(t, store.ValidateSession(ctx, first.ID, first.Binding), tokenrefresh.ErrInvalid)
	third := makeSession("third", *at, empty)
	requireError(t, store.Create(ctx, third, access), nil)
	fourth := makeSession("fourth", *at, empty)
	requireError(t, store.Create(ctx, fourth, access), tokenrefresh.ErrUnavailable)
	wirePrev := [][32]byte{second.Current, second.Current, third.Current, testDigest("not-known")}
	requireError(t, store.CreateReplacing(ctx, fourth, access, wirePrev), nil)
	requireError(t, store.ValidateSession(ctx, second.ID, second.Binding), tokenrefresh.ErrInvalid)
	requireError(t, store.ValidateSession(ctx, third.ID, third.Binding), tokenrefresh.ErrInvalid)
	*at = at.Add(2 * time.Minute)
	if _, err := store.Lookup(ctx, fourth.Current, fourth.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("idle-expired current token retained authority", err)
	}
	requireError(t, store.Create(ctx, makeSession("fresh", *at, empty), at.Add(time.Minute).Unix()), nil)
}

func TestManagedRefreshAuthorityAndExpiry(t *testing.T) {
	store, now := newFixture(t, 4, 1)
	ctx := t.Context()
	scope := generationFixture()
	if view, err := store.ActivateGeneration(ctx, tokenrefresh.Generation{Namespace: scope.Namespace, ID: "invalid"}); view != nil || !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("invalid generation was activated", err)
	}
	if ((*activeStore)(nil)).Generation() != (tokenrefresh.Generation{}) {
		t.Fatal("nil view claimed a generation")
	}
	past := activateFixture(t, store, scope)
	peer := activateFixture(t, store, scope)
	old, older := makeSession("old", *now, scope), makeSession("older", *now, scope)
	access := now.Add(time.Minute).Unix()
	requireError(t, past.Create(ctx, old, access), nil)
	requireError(t, past.Create(ctx, older, access), nil)
	if _, err := peer.Lookup(ctx, old.Current, old.Binding); err != nil {
		t.Fatal("activated peer could not read the same generation", err)
	}
	wrong := old.Binding
	wrong.Generation = strings.Repeat("f", 64)
	wrongSession := old
	wrongSession.Binding = wrong
	requireError(t, past.CreateReplacing(ctx, wrongSession, access, nil), tokenrefresh.ErrInvalid)
	requireError(t, peer.Rotate(ctx, wrongSession, testDigest("next"), old.IdleExpiresAt, access), tokenrefresh.ErrInvalid)
	requireError(t, peer.Revoke(ctx, old.Current, wrong), tokenrefresh.ErrInvalid)
	requireError(t, peer.ValidateSession(ctx, old.ID, wrong), tokenrefresh.ErrInvalid)
	if _, err := peer.Lookup(ctx, old.Current, wrong); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("wrong generation passed active lookup", err)
	}
	if _, err := peer.Lookup(ctx, [32]byte{}, old.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("empty token digest was accepted", err)
	}
	requireError(t, peer.ValidateSession(ctx, "", old.Binding), tokenrefresh.ErrInvalid)

	scope.ID = strings.Repeat("c", 64)
	active := activateFixture(t, store, scope)
	requireError(t, peer.ValidateSession(ctx, old.ID, old.Binding), tokenrefresh.ErrInvalid)
	current, other := makeSession("current", *now, scope), makeSession("other", *now, scope)
	requireError(t, active.Create(ctx, current, access), nil)
	requireError(t, active.Create(ctx, other, access), nil)
	requireError(t, active.Rotate(ctx, current, testDigest("rotated"), current.IdleExpiresAt+1, access), nil)
	rotated, err := active.Lookup(ctx, testDigest("rotated"), current.Binding)
	requireError(t, err, nil)
	requireError(t, active.Rotate(ctx, rotated, testDigest("exhausted"), current.IdleExpiresAt, access), tokenrefresh.ErrInvalid)
	requireError(t, active.ValidateSession(ctx, current.ID, current.Binding), tokenrefresh.ErrInvalid)
	*now = now.Add(3 * time.Minute)
	fresh := makeSession("fresh managed", *now, scope)
	requireError(t, active.Create(ctx, fresh, now.Add(time.Minute).Unix()), nil)
	requireError(t, active.ValidateSession(ctx, other.ID, other.Binding), tokenrefresh.ErrInvalid)
	requireError(t, active.Revoke(ctx, fresh.Current, fresh.Binding), nil)
	requireError(t, active.Revoke(ctx, fresh.Current, fresh.Binding), nil)
	// Admission performs both retired-record cleanup and expired-index sweeping.
	requireError(t, active.Create(ctx, makeSession("cleanup", *now, scope), now.Add(time.Minute).Unix()), nil)
	requireError(t, store.Close(), nil)
	requireError(t, active.ValidateSession(ctx, fresh.ID, fresh.Binding), tokenrefresh.ErrUnavailable)
}

func TestRefreshStagedInputAndLifecycleFailures(t *testing.T) {
	s, now := newFixture(t, 2, 2)
	ctx := t.Context()
	base := makeSession("family", *now, tokenrefresh.Generation{})
	deadline := now.Add(time.Minute).Unix()
	for name, tc := range map[string]struct {
		mutate func(*tokenrefresh.Session)
		access int64
	}{
		"earlier revision":                 {func(v *tokenrefresh.Session) { v.Revision++ }, deadline},
		"missing session ID":               {func(v *tokenrefresh.Session) { v.ID = "" }, deadline},
		"invalid deadlines":                {func(v *tokenrefresh.Session) { v.IdleExpiresAt = v.AbsoluteExpiresAt + 1 }, deadline},
		"authentication not yet performed": {func(v *tokenrefresh.Session) { v.Principal.AuthTime++ }, deadline},
		"staged access expired":            {func(*tokenrefresh.Session) {}, now.Unix()},
		"access outlives family":           {func(*tokenrefresh.Session) {}, base.AbsoluteExpiresAt + 1},
	} {
		t.Run(name, func(t *testing.T) {
			changed := base
			tc.mutate(&changed)
			requireError(t, s.Create(ctx, changed, tc.access), tokenrefresh.ErrInvalid)
		})
	}
	requireError(t, s.CreateReplacing(ctx, base, deadline, make([][32]byte, maxPrevious+1)), tokenrefresh.ErrInvalid)
	requireError(t, s.Create(ctx, base, deadline), nil)
	requireError(t, s.Create(ctx, base, deadline), tokenrefresh.ErrUnavailable)
	another := makeSession("same-digest", *now, tokenrefresh.Generation{})
	another.Current = base.Current
	requireError(t, s.Create(ctx, another, deadline), tokenrefresh.ErrUnavailable)
	requireError(t, s.CreateReplacing(ctx, base, deadline, [][32]byte{base.Current}), tokenrefresh.ErrUnavailable)
	requireError(t, s.Rotate(ctx, base, [32]byte{}, base.IdleExpiresAt, deadline), tokenrefresh.ErrInvalid)
	different := base
	different.ID = "different"
	requireError(t, s.Rotate(ctx, different, testDigest("unused"), base.IdleExpiresAt, deadline), tokenrefresh.ErrInvalid)
	different = base
	different.Revision++
	requireError(t, s.Rotate(ctx, different, testDigest("unused"), base.IdleExpiresAt, deadline), tokenrefresh.ErrInvalid)
	requireError(t, s.Rotate(ctx, base, testDigest("unused"), base.IdleExpiresAt, now.Unix()), tokenrefresh.ErrUnavailable)
	requireError(t, s.Rotate(ctx, base, testDigest("unused"), base.AbsoluteExpiresAt+1, deadline), tokenrefresh.ErrInvalid)
	requireError(t, s.Rotate(ctx, base, base.Current, base.IdleExpiresAt, deadline), tokenrefresh.ErrUnavailable)
	requireError(t, s.ValidateSession(ctx, base.ID, base.Binding), nil)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	requireError(t, s.ValidateSession(canceled, base.ID, base.Binding), context.Canceled)
}

type faultStorage struct {
	storage
	get    func(dynamo.Key) error
	query  func(string) error
	commit func(...dynamo.Mutation) error
	ready  error
}

func (s faultStorage) CheckReady(ctx context.Context) error {
	if s.ready != nil {
		return s.ready
	}
	return s.storage.CheckReady(ctx)
}
func (s faultStorage) Get(ctx context.Context, key dynamo.Key, dst any) (string, error) {
	if s.get != nil {
		if err := s.get(key); err != nil {
			return "", err
		}
	}
	return s.storage.Get(ctx, key, dst)
}
func (s faultStorage) Query(ctx context.Context, partition, prefix, cursor string, limit int) ([]dynamo.Record, string, error) {
	if s.query != nil {
		if err := s.query(partition); err != nil {
			return nil, "", err
		}
	}
	return s.storage.Query(ctx, partition, prefix, cursor, limit)
}
func (s faultStorage) Commit(ctx context.Context, changes ...dynamo.Mutation) error {
	if s.commit != nil {
		if err := s.commit(changes...); err != nil {
			return err
		}
	}
	return s.storage.Commit(ctx, changes...)
}

func overwrite(t *testing.T, s storage, key dynamo.Key, value any) {
	t.Helper()
	var old json.RawMessage
	version, err := s.Get(t.Context(), key, &old)
	if err != nil && !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("read fixture record:", err)
	}
	requireError(t, s.Commit(t.Context(), dynamo.Mutation{Key: key, Version: version, Value: value}), nil)
}

func TestRefreshConflictDeadlineAndOutage(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault func(s *Store, at *time.Time, token tokenrefresh.Session) faultStorage
		want  error
	}{
		{"confirmed conflict retries", func(s *Store, _ *time.Time, _ tokenrefresh.Session) faultStorage {
			count := 0
			return faultStorage{storage: s.db, commit: func(...dynamo.Mutation) error {
				count++
				if count == 1 {
					return dynamo.ErrConflict
				}
				return nil
			}}
		}, nil},
		{"unknown write closes handle", func(s *Store, _ *time.Time, _ tokenrefresh.Session) faultStorage {
			return faultStorage{storage: s.db, commit: func(...dynamo.Mutation) error { return dynamo.ErrUncertain }}
		}, tokenrefresh.ErrCommitUncertain},
		{"backend write acknowledged rejection", func(s *Store, _ *time.Time, _ tokenrefresh.Session) faultStorage {
			return faultStorage{storage: s.db, commit: func(...dynamo.Mutation) error { return dynamo.ErrUnavailable }}
		}, tokenrefresh.ErrUnavailable},
		{"family lookup outage", func(s *Store, _ *time.Time, _ tokenrefresh.Session) faultStorage {
			return faultStorage{storage: s.db, get: func(key dynamo.Key) error {
				if key.Partition == "family" {
					return dynamo.ErrUnavailable
				}
				return nil
			}}
		}, tokenrefresh.ErrUnavailable},
		{"expiry index unavailable", func(s *Store, _ *time.Time, _ tokenrefresh.Session) faultStorage {
			return faultStorage{storage: s.db, get: func(key dynamo.Key) error {
				if key.Partition == "expiry" {
					return dynamo.ErrUnavailable
				}
				return nil
			}}
		}, tokenrefresh.ErrUnavailable},
		{"expired while awaiting acknowledgement", func(s *Store, at *time.Time, token tokenrefresh.Session) faultStorage {
			return faultStorage{storage: s.db, commit: func(...dynamo.Mutation) error {
				*at = time.Unix(token.IdleExpiresAt, 0).Add(time.Second)
				return nil
			}}
		}, tokenrefresh.ErrCommitUncertain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, at := newFixture(t, 2, 2)
			token := makeSession("family", *at, tokenrefresh.Generation{})
			access := at.Add(time.Minute).Unix()
			requireError(t, s.Create(t.Context(), token, access), nil)
			s.db = tc.fault(s, at, token)
			requireError(t, s.Rotate(t.Context(), token, testDigest("successor"), token.IdleExpiresAt+1, access), tc.want)
			if tc.name == "unknown write closes handle" {
				requireError(t, s.CheckReady(t.Context()), tokenrefresh.ErrUnavailable)
			}
		})
	}
}

func TestRefreshReadsFailClosedAcrossSnapshotChanges(t *testing.T) {
	s, at := newFixture(t, 2, 2)
	ctx := t.Context()
	value := makeSession("family", *at, tokenrefresh.Generation{})
	requireError(t, s.Create(ctx, value, at.Add(time.Minute).Unix()), nil)
	real := s.db
	reads := 0
	s.db = faultStorage{storage: real, get: func(key dynamo.Key) error {
		if key == settingsKey {
			reads++
			if reads == 2 {
				data, _, err := (&Store{db: real, config: s.config}).readSettings(ctx)
				requireError(t, err, nil)
				overwrite(t, real, settingsKey, data)
			}
		}
		return nil
	}}
	if _, err := s.Lookup(ctx, value.Current, value.Binding); err != nil || reads != 4 {
		t.Fatalf("changed snapshot was not reloaded: reads=%d err=%v", reads, err)
	}
	reads = 0
	s.db = faultStorage{storage: real, get: func(key dynamo.Key) error {
		if key == settingsKey {
			reads++
			if reads == 2 {
				*at = time.Unix(value.IdleExpiresAt, 0)
			}
		}
		return nil
	}}
	if _, err := s.Lookup(ctx, value.Current, value.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("read published a grant after its deadline", err)
	}
	s.db = faultStorage{storage: real, ready: dynamo.ErrUnavailable}
	requireError(t, s.CheckReady(ctx), tokenrefresh.ErrUnavailable)
	s.db = faultStorage{storage: real, get: func(key dynamo.Key) error {
		if key == settingsKey {
			return dynamo.ErrUnavailable
		}
		return nil
	}}
	requireError(t, s.ValidateSession(ctx, value.ID, value.Binding), tokenrefresh.ErrUnavailable)
	// Query failure during admission must never admit the new family.
	s.db = faultStorage{storage: real, query: func(string) error { return dynamo.ErrUnavailable }}
	fresh := makeSession("other", *at, tokenrefresh.Generation{})
	requireError(t, s.Create(ctx, fresh, at.Add(time.Minute).Unix()), tokenrefresh.ErrUnavailable)
}

func TestRefreshFullRetirementCleansInBoundedBatches(t *testing.T) {
	verifyFullRetirementCleansInBoundedBatches(t, testunit.NewRetrying(t).Client)
}

func TestDynamoLocalRefreshFullRetirementCleansInBoundedBatches(t *testing.T) {
	verifyFullRetirementCleansInBoundedBatches(t, testdynamo.Open(t))
}

func verifyFullRetirementCleansInBoundedBatches(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	config := &Config{Name: "full-retirement", DynamoDB: client.Config(), MaxSessions: maxPrevious + 1, MaxRotations: 1}
	s, err := NewWithClient(ctx, config, client)
	requireError(t, err, nil)
	t.Cleanup(func() { _ = s.Close() })
	now := time.Now()
	access := now.Add(time.Minute).Unix()
	sessions := make([]tokenrefresh.Session, maxPrevious+1)
	digests := make([][32]byte, maxPrevious)
	for i := range sessions {
		sessions[i] = makeSession(fmt.Sprint("family", i), now, tokenrefresh.Generation{})
		if err := s.Create(ctx, sessions[i], access); err != nil {
			t.Fatalf("create initial family %d: %v", i, err)
		}
		if i < maxPrevious {
			digests[i] = sessions[i].Current
		}
	}
	large := makeSession("replacement", now, tokenrefresh.Generation{})
	requireError(t, s.CreateReplacing(ctx, large, access, digests), nil)
	requireError(t, s.Revoke(ctx, large.Current, large.Binding), nil)
	for _, value := range sessions[:maxPrevious] {
		requireError(t, s.ValidateSession(ctx, value.ID, value.Binding), tokenrefresh.ErrInvalid)
	}
	requireError(t, s.Create(ctx, makeSession("further", now, tokenrefresh.Generation{}), access), nil)
}

func TestRefreshOpeningFaults(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name, operation string
		status          int
		code            string
		want            error
	}{
		{"readiness", "DescribeTable", 400, "AccessDeniedException", tokenrefresh.ErrUnavailable},
		{"persistent metadata read", "GetItem", 400, "AccessDeniedException", tokenrefresh.ErrUnavailable},
		{"scope inspection denied", "Query", 400, "AccessDeniedException", tokenrefresh.ErrUnavailable},
		{"initialization denied", "TransactWriteItems", 400, "AccessDeniedException", tokenrefresh.ErrUnavailable},
		{"initialization uncertain", "TransactWriteItems", 500, "InternalServerError", tokenrefresh.ErrCommitUncertain},
		{"initialization conflict", "TransactWriteItems", 400, "TransactionConflictException", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testunit.New(t)
			cfg := &Config{Name: "refresh", DynamoDB: f.Config}
			var attempts atomic.Int32
			f.Before(func(op string, input []byte) (int, any) {
				if op != tc.operation || (op == "GetItem" && !strings.Contains(string(input), "capacity")) {
					return 0, nil
				}
				if attempt := attempts.Add(1); tc.want == nil && attempt != 1 {
					return 0, nil
				}
				return testunit.Failure(tc.status, tc.code)
			})
			s, err := NewWithClient(ctx, cfg, f.Client)
			requireError(t, err, tc.want)
			if tc.want == nil {
				if s == nil || attempts.Load() != 2 {
					t.Fatal("known conflict did not retry initialization")
				}
			} else if s != nil {
				t.Fatal("failed initialization published a handle")
			}
		})
	}
	t.Run("canceled confirmed conflict", func(t *testing.T) {
		f := testunit.New(t)
		canceled, cancel := context.WithCancel(ctx)
		defer cancel()
		f.Before(func(op string, _ []byte) (int, any) {
			if op == "TransactWriteItems" {
				cancel()
				return testunit.Failure(400, "TransactionConflictException")
			}
			return 0, nil
		})
		if s, err := NewWithClient(canceled, &Config{Name: "refresh", DynamoDB: f.Config}, f.Client); s != nil || err == nil {
			t.Fatal("cancellation published a handle")
		}
	})
}

func TestRefreshSweepReclaimsActiveAndRetiredGenerations(t *testing.T) {
	s, at := newFixture(t, 2, 2)
	ctx := t.Context()
	scope := generationFixture()
	old := activateFixture(t, s, scope)
	access := at.Add(time.Minute).Unix()
	for _, id := range []string{"old-a", "old-b"} {
		requireError(t, old.Create(ctx, makeSession(id, *at, scope), access), nil)
	}
	scope.ID = strings.Repeat("d", 64)
	current := activateFixture(t, s, scope)
	for _, id := range []string{"live-a", "live-b"} {
		requireError(t, current.Create(ctx, makeSession(id, *at, scope), access), nil)
	}
	*at = at.Add(3 * time.Minute)
	next := makeSession("fresh", *at, scope)
	requireError(t, current.Create(ctx, next, at.Add(time.Minute).Unix()), nil)
	value, version, err := s.readSettings(ctx)
	requireError(t, err, nil)
	marker, _, err := s.readGeneration(ctx, markerKey(scope.Namespace))
	requireError(t, err, nil)
	if value.Count != 1 || version == "" || marker.Count != 1 {
		t.Fatal("old-generation sweeping altered active capacity", value.Count, marker.Count)
	}
	// A managed family can share the physical expiry queue with an older
	// standalone family. Its expiry releases only the appropriate counter.
	*at = at.Add(3 * time.Minute)
	standalone := makeSession("standalone", *at, tokenrefresh.Generation{})
	requireError(t, s.Create(ctx, standalone, at.Add(time.Minute).Unix()), nil)
	*at = at.Add(3 * time.Minute)
	requireError(t, s.Create(ctx, makeSession("later standalone", *at, tokenrefresh.Generation{}), at.Add(time.Minute).Unix()), nil)
}

func TestRefreshCorruptIndicesAndGenerations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		managed bool
		mutate  func(t *testing.T, s *Store, value tokenrefresh.Session, v *activeStore)
		run     func(*Store, *activeStore, tokenrefresh.Session, *time.Time, context.Context) error
	}{
		{"invalid family payload", false, func(t *testing.T, s *Store, v tokenrefresh.Session, _ *activeStore) {
			overwrite(t, s.db, familyKey(familyID(v.ID)), family{Instance: newInstance(), Payload: []byte("corrupt")})
		}, validateFixtureSession},
		{"standalone carrying a generation instance", false, func(t *testing.T, s *Store, v tokenrefresh.Session, _ *activeStore) {
			id := familyID(v.ID)
			entry := readFixtureEntry(t, s, id)
			entry.value.Activation = newInstance()
			overwrite(t, s.db, familyKey(id), entry.value)
		}, validateFixtureSession},
		{"managed carrying no activation", true, func(t *testing.T, s *Store, v tokenrefresh.Session, _ *activeStore) {
			id := familyID(v.ID)
			entry := readFixtureEntry(t, s, id)
			entry.value.Activation = ""
			overwrite(t, s.db, familyKey(id), entry.value)
		}, validateFixtureSession},
		{"digest index target is malformed", false, func(t *testing.T, s *Store, v tokenrefresh.Session, _ *activeStore) {
			overwrite(t, s.db, digestKey(v.Current), digestIndex{Family: "bad", Instance: "bad"})
		}, revokeFixtureSession},
		{"expiry index is malformed", false, func(t *testing.T, s *Store, v tokenrefresh.Session, _ *activeStore) {
			overwrite(t, s.db, expiryKey(familyID(v.ID), v.IdleExpiresAt), []string{"corrupt"})
		}, sweepFixtureSession},
		{"expiry index has no family", false, func(t *testing.T, s *Store, v tokenrefresh.Session, _ *activeStore) {
			id := familyID(v.ID)
			entry := readFixtureEntry(t, s, id)
			requireError(t, s.db.Commit(t.Context(), dynamo.Mutation{Key: familyKey(id), Version: entry.version, Delete: true}), nil)
		}, sweepFixtureSession},
		{"expiry index family read failed", false, func(t *testing.T, s *Store, _ tokenrefresh.Session, _ *activeStore) {
			s.db = faultStorage{storage: s.db, get: func(k dynamo.Key) error {
				if k.Partition == "family" {
					return dynamo.ErrUnavailable
				}
				return nil
			}}
		}, sweepFixtureSession},
		{"expiry index has wrong generation", true, func(t *testing.T, s *Store, value tokenrefresh.Session, v *activeStore) {
			overwrite(t, s.db, markerKey(value.Binding.Namespace), generation{ID: strings.Repeat("c", 64), Instance: v.instance, Count: 1})
		}, sweepFixtureSession},
		{"expiry index has no generation record", true, func(t *testing.T, s *Store, value tokenrefresh.Session, _ *activeStore) {
			key := markerKey(value.Binding.Namespace)
			_, version, err := s.readGeneration(t.Context(), key)
			requireError(t, err, nil)
			requireError(t, s.db.Commit(t.Context(), dynamo.Mutation{Key: key, Version: version, Delete: true}), nil)
		}, sweepFixtureSession},
		{"expiry index inconsistent capacity", false, func(t *testing.T, s *Store, _ tokenrefresh.Session, _ *activeStore) {
			snapshot, _, err := s.readSettings(t.Context())
			requireError(t, err, nil)
			snapshot.Count = 0
			overwrite(t, s.db, settingsKey, snapshot)
		}, sweepFixtureSession},
		{"generation metadata is corrupt", true, func(t *testing.T, s *Store, value tokenrefresh.Session, _ *activeStore) {
			overwrite(t, s.db, markerKey(value.Binding.Namespace), generation{})
		}, validateFixtureSession},
		{"activation cannot reclaim more than global count", true, func(t *testing.T, s *Store, value tokenrefresh.Session, v *activeStore) {
			overwrite(t, s.db, markerKey(value.Binding.Namespace), generation{ID: value.Binding.Generation, Instance: v.instance, Count: 2})
		}, func(s *Store, _ *activeStore, v tokenrefresh.Session, _ *time.Time, ctx context.Context) error {
			_, err := s.ActivateGeneration(ctx, tokenrefresh.Generation{Namespace: v.Binding.Namespace, ID: strings.Repeat("d", 64)})
			return err
		}},
		{"settings schema is corrupt", false, func(t *testing.T, s *Store, _ tokenrefresh.Session, _ *activeStore) {
			data, _, err := s.readSettings(t.Context())
			requireError(t, err, nil)
			data.Schema++
			overwrite(t, s.db, settingsKey, data)
		}, validateFixtureSession},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, at := newFixture(t, 3, 2)
			scope := tokenrefresh.Generation{}
			view := &activeStore{store: s}
			if tc.managed {
				scope = generationFixture()
				view = activateFixture(t, s, scope)
			}
			value := makeSession("family", *at, scope)
			requireError(t, view.Create(t.Context(), value, at.Add(time.Minute).Unix()), nil)
			tc.mutate(t, s, value, view)
			requireError(t, tc.run(s, view, value, at, t.Context()), tokenrefresh.ErrUnavailable)
		})
	}
}

func readFixtureEntry(t *testing.T, s *Store, id string) *familyEntry {
	t.Helper()
	entry, err := s.readStoredFamily(t.Context(), id)
	requireError(t, err, nil)
	if entry == nil {
		t.Fatal("fixture family missing")
	}
	return entry
}
func validateFixtureSession(_ *Store, v *activeStore, value tokenrefresh.Session, _ *time.Time, ctx context.Context) error {
	return v.ValidateSession(ctx, value.ID, value.Binding)
}
func revokeFixtureSession(_ *Store, v *activeStore, value tokenrefresh.Session, _ *time.Time, ctx context.Context) error {
	return v.Revoke(ctx, value.Current, value.Binding)
}
func sweepFixtureSession(s *Store, _ *activeStore, _ tokenrefresh.Session, at *time.Time, ctx context.Context) error {
	*at = at.Add(3 * time.Minute)
	return s.Create(ctx, makeSession("fresh", *at, tokenrefresh.Generation{}), at.Add(time.Minute).Unix())
}

func TestRefreshCommitAndReadGuards(t *testing.T) {
	t.Run("refuse to commit after staged deadline", func(t *testing.T) {
		s, at := newFixture(t, 2, 2)
		want := errors.New("staged authorization expired")
		err := s.run(t.Context(), nil, func(_ context.Context, data *snapshot) error {
			data.deadline, data.late = *at, want
			data.changes = []dynamo.Mutation{{Key: markerKey("absent"), Check: true}}
			return nil
		})
		requireError(t, err, want)
	})
	t.Run("refuse to commit after cancellation", func(t *testing.T) {
		s, _ := newFixture(t, 2, 2)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		err := s.run(ctx, nil, func(_ context.Context, data *snapshot) error {
			data.changes = []dynamo.Mutation{{Key: markerKey("absent"), Check: true}}
			cancel()
			return nil
		})
		requireError(t, err, context.Canceled)
	})
	t.Run("refuse to commit after close", func(t *testing.T) {
		s, _ := newFixture(t, 2, 2)
		err := s.run(t.Context(), nil, func(_ context.Context, data *snapshot) error {
			data.changes = []dynamo.Mutation{{Key: markerKey("absent"), Check: true}}
			return s.Close()
		})
		requireError(t, err, tokenrefresh.ErrUnavailable)
	})
	t.Run("read only loses its final metadata read", func(t *testing.T) {
		s, at := newFixture(t, 2, 2)
		value := makeSession("family", *at, tokenrefresh.Generation{})
		requireError(t, s.Create(t.Context(), value, at.Add(time.Minute).Unix()), nil)
		var reads int
		s.db = faultStorage{storage: s.db, get: func(k dynamo.Key) error {
			if k == settingsKey {
				reads++
				if reads == 2 {
					return dynamo.ErrUnavailable
				}
			}
			return nil
		}}
		requireError(t, s.ValidateSession(t.Context(), value.ID, value.Binding), tokenrefresh.ErrUnavailable)
	})
	t.Run("refuse to publish a read after close", func(t *testing.T) {
		s, _ := newFixture(t, 2, 2)
		err := s.run(t.Context(), nil, func(_ context.Context, _ *snapshot) error { return s.Close() })
		requireError(t, err, tokenrefresh.ErrUnavailable)
	})
}

func TestRefreshSweepPagesPastRetiredGenerationsAtCapacity(t *testing.T) {
	s, now := newFixture(t, cleanupBatch+1, 2)
	ctx := t.Context()
	scope := generationFixture()
	retired := activateFixture(t, s, scope)
	for i := range cleanupBatch {
		id := fmt.Sprintf("retired-%02d", i)
		requireError(t, retired.Create(ctx, makeSession(id, *now, scope), now.Add(time.Minute).Unix()), nil)
	}
	*now = now.Add(time.Second)
	scope.ID = strings.Repeat("f", 64)
	current := activateFixture(t, s, scope)
	expiring := makeSession("current-expiring", *now, scope)
	requireError(t, current.Create(ctx, expiring, now.Add(time.Minute).Unix()), nil)
	for i := range cleanupBatch {
		id := fmt.Sprintf("current-live-%02d", i)
		live := makeSession(id, *now, scope)
		live.IdleExpiresAt += 60
		requireError(t, current.Create(ctx, live, now.Add(time.Minute).Unix()), nil)
	}
	*now = time.Unix(expiring.IdleExpiresAt, 0)
	fresh := makeSession("fresh-current", *now, scope)
	requireError(t, current.Create(ctx, fresh, now.Add(time.Minute).Unix()), nil)
	requireError(t, current.ValidateSession(ctx, fresh.ID, fresh.Binding), nil)
	requireError(t, current.ValidateSession(ctx, expiring.ID, expiring.Binding), tokenrefresh.ErrInvalid)
	settings, _, err := s.readSettings(ctx)
	requireError(t, err, nil)
	if settings.Count != cleanupBatch+1 {
		t.Fatal("expired rows from a retired generation changed live capacity")
	}
}

func TestRefreshCleanupFailurePreservesNewFamily(t *testing.T) {
	for _, fault := range []string{"family read", "missing family", "expiry read"} {
		t.Run(fault, func(t *testing.T) {
			s, at := newFixture(t, 2, 2)
			ctx := t.Context()
			old := makeSession("old", *at, tokenrefresh.Generation{})
			peer := makeSession("peer", *at, tokenrefresh.Generation{})
			requireError(t, s.Create(ctx, old, at.Add(time.Minute).Unix()), nil)
			requireError(t, s.Create(ctx, peer, at.Add(time.Minute).Unix()), nil)
			// Recreate the state left by a larger replacement without relying
			// on operation count or map order when injecting one corrupt item.
			retired := readFixtureEntry(t, s, familyID(old.ID))
			control, _, err := s.readSettings(ctx)
			requireError(t, err, nil)
			control.Count--
			control.Retired = map[string]string{retired.id: retired.expiry().ID}
			overwrite(t, s.db, settingsKey, control)
			if fault == "missing family" {
				requireError(t, s.db.Commit(ctx, dynamo.Mutation{Key: familyKey(retired.id), Version: retired.version, Delete: true}), nil)
			} else {
				s.db = faultStorage{storage: s.db, get: func(k dynamo.Key) error {
					if (fault == "family read" && k == familyKey(retired.id)) || (fault == "expiry read" && k == retired.expiry()) {
						return dynamo.ErrUnavailable
					}
					return nil
				}}
			}
			next := makeSession("next", *at, tokenrefresh.Generation{})
			requireError(t, s.Create(ctx, next, at.Add(time.Minute).Unix()), tokenrefresh.ErrUnavailable)
			requireError(t, s.ValidateSession(ctx, next.ID, next.Binding), tokenrefresh.ErrInvalid)
			requireError(t, s.ValidateSession(ctx, old.ID, old.Binding), tokenrefresh.ErrInvalid)
			requireError(t, s.ValidateSession(ctx, peer.ID, peer.Binding), nil)
			requireError(t, s.Revoke(ctx, peer.Current, peer.Binding), nil)
			requireError(t, s.ValidateSession(ctx, peer.ID, peer.Binding), tokenrefresh.ErrInvalid)
		})
	}
}

func TestRefreshDigestGenerationAndFamilyLookupUncertainty(t *testing.T) {
	s, at := newFixture(t, 2, 2)
	ctx := t.Context()
	scope := generationFixture()
	view := activateFixture(t, s, scope)
	session := makeSession("family", *at, scope)
	requireError(t, view.Create(ctx, session, at.Add(time.Minute).Unix()), nil)
	backend := s.db
	for _, part := range []string{"digest", "family", "generation"} {
		s.db = faultStorage{storage: backend, get: func(key dynamo.Key) error {
			if key.Partition == part {
				return dynamo.ErrUnavailable
			}
			return nil
		}}
		if _, err := view.Lookup(ctx, session.Current, session.Binding); !errors.Is(err, tokenrefresh.ErrUnavailable) {
			t.Fatalf("lookup published authority after %s outage", part)
		}
		if part == "generation" {
			if v, err := s.ActivateGeneration(ctx, scope); v != nil || !errors.Is(err, tokenrefresh.ErrUnavailable) {
				t.Fatal("generation marker outage allowed activation")
			}
		}
	}
	s.db = backend
	requireError(t, view.ValidateSession(ctx, session.ID, session.Binding), nil)
	requireError(t, s.Close(), nil)
	requireError(t, s.Create(ctx, makeSession("fresh", *at, tokenrefresh.Generation{}), at.Add(time.Minute).Unix()), tokenrefresh.ErrUnavailable)
}

func TestRefreshTerminalOperationsRemovePrivateRecords(t *testing.T) {
	for _, outcome := range []string{"logout", "replay", "replacement", "rotation limit"} {
		t.Run(outcome, func(t *testing.T) {
			s, now := newFixture(t, 2, 1)
			ctx := t.Context()
			value := makeSession("retired", *now, tokenrefresh.Generation{})
			peer := makeSession("peer", *now, tokenrefresh.Generation{})
			access := now.Add(time.Minute).Unix()
			requireError(t, s.Create(ctx, value, access), nil)
			requireError(t, s.Create(ctx, peer, access), nil)
			digest := value.Current
			if outcome == "replay" || outcome == "rotation limit" {
				digest = testDigest("successor")
				requireError(t, s.Rotate(ctx, value, digest, value.IdleExpiresAt, access), nil)
			}
			switch outcome {
			case "logout":
				requireError(t, s.Revoke(ctx, value.Current, value.Binding), nil)
			case "replay":
				if _, err := s.Lookup(ctx, value.Current, value.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
					t.Fatal("spent digest was not denied:", err)
				}
			case "replacement":
				fresh := makeSession("replacement", *now, tokenrefresh.Generation{})
				requireError(t, s.CreateReplacing(ctx, fresh, access, [][32]byte{value.Current}), nil)
				requireError(t, s.ValidateSession(ctx, fresh.ID, fresh.Binding), nil)
			case "rotation limit":
				current, err := s.Lookup(ctx, digest, value.Binding)
				requireError(t, err, nil)
				requireError(t, s.Rotate(ctx, current, testDigest("unused"), value.IdleExpiresAt, access), tokenrefresh.ErrInvalid)
			}
			for _, key := range []dynamo.Key{familyKey(familyID(value.ID)), expiryKey(familyID(value.ID), value.IdleExpiresAt)} {
				_, err := s.db.Get(ctx, key, new(json.RawMessage))
				requireError(t, err, dynamo.ErrNotFound)
			}
			// The digest index remains fenced and cannot be reused to authorize
			// claims just because its actual family has been deleted.
			var index digestIndex
			_, err := s.db.Get(ctx, digestKey(digest), &index)
			requireError(t, err, nil)
			if _, err := s.Lookup(ctx, digest, value.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
				t.Fatal("terminal digest still resolved a family:", err)
			}
			requireError(t, s.ValidateSession(ctx, peer.ID, peer.Binding), nil)
		})
	}
}
