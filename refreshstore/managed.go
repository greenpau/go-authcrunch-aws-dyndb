package refreshstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
)

type activeStore struct {
	store      *Store
	generation tokenrefresh.Generation
	instance   string
}

var (
	_ tokenrefresh.ManagedStore     = (*Store)(nil)
	_ tokenrefresh.ReplacementStore = (*Store)(nil)
	_ tokenrefresh.SessionValidator = (*Store)(nil)
	_ tokenrefresh.ActiveStore      = (*activeStore)(nil)
)

func newInstance() string {
	var data [32]byte
	rand.Read(data[:])
	return hex.EncodeToString(data[:])
}

// ActivateGeneration returns a view permanently tied to one activation of the
// named generation. Changing a namespace marker retires its previous families
// atomically and immediately releases their share of capacity.
func (s *Store) ActivateGeneration(ctx context.Context, requested tokenrefresh.Generation) (tokenrefresh.ActiveStore, error) {
	if !validGeneration(requested) {
		return nil, tokenrefresh.ErrInvalid
	}
	key := markerKey(requested.Namespace)
	instance := newInstance()
	view := &activeStore{store: s, generation: requested}
	err := s.run(ctx, nil, func(ctx context.Context, data *snapshot) error {
		current, version, err := s.readGeneration(ctx, key)
		if err != nil {
			return err
		}
		if current.ID == requested.ID {
			view.instance = current.Instance
			return nil
		}
		if current.Count > data.settings.Count {
			return tokenrefresh.ErrUnavailable
		}
		view.instance = instance
		data.settings.Count -= current.Count
		current = generation{ID: requested.ID, Instance: instance}
		data.changes = append(data.changes, dynamo.Mutation{Key: key, Version: version, Value: current})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return view, nil
}

// Generation returns the immutable namespace and generation of this view.
func (v *activeStore) Generation() tokenrefresh.Generation {
	if v == nil {
		return tokenrefresh.Generation{}
	}
	return v.generation
}

func (v *activeStore) matches(binding tokenrefresh.Binding) bool {
	return v != nil && v.store != nil && bindingScope(binding) == v.generation
}

func (data *snapshot) adjustCount(delta int) error {
	data.settings.Count += delta
	if data.settings.Count < 0 || data.settings.Count > data.settings.MaxSessions {
		return tokenrefresh.ErrUnavailable
	}
	if data.generationVersion != "" {
		data.generation.Count += delta
		if data.generation.Count < 0 || data.generation.Count > data.settings.Count {
			return tokenrefresh.ErrUnavailable
		}
		if delta != 0 {
			data.changes = append(data.changes, dynamo.Mutation{
				Key: data.generationKey, Version: data.generationVersion, Value: data.generation,
			})
		}
	}
	return nil
}

func (v *activeStore) Create(ctx context.Context, value tokenrefresh.Session, accessExpiry int64) error {
	return v.CreateReplacing(ctx, value, accessExpiry, nil)
}

func (v *activeStore) CreateReplacing(ctx context.Context, value tokenrefresh.Session, accessExpiry int64, previous [][32]byte) error {
	if !v.matches(value.Binding) {
		return tokenrefresh.ErrInvalid
	}
	return v.create(ctx, value, accessExpiry, previous)
}

func (v *activeStore) Lookup(ctx context.Context, digest [32]byte, binding tokenrefresh.Binding) (tokenrefresh.Session, error) {
	if !v.matches(binding) {
		return tokenrefresh.Session{}, tokenrefresh.ErrInvalid
	}
	if digest == ([32]byte{}) {
		return tokenrefresh.Session{}, tokenrefresh.ErrInvalid
	}
	var result tokenrefresh.Session
	err := v.store.run(ctx, v, func(ctx context.Context, data *snapshot) error {
		found, err := v.lookup(ctx, data, digest, binding)
		if err != nil {
			return err
		}
		result = found.session
		data.deadline = time.Unix(found.session.IdleExpiresAt, 0)
		data.late = tokenrefresh.ErrInvalid
		return nil
	})
	if err != nil {
		return tokenrefresh.Session{}, err
	}
	return result, nil
}

func (v *activeStore) Rotate(ctx context.Context, previous tokenrefresh.Session, next [32]byte, idle, access int64) error {
	if !v.matches(previous.Binding) {
		return tokenrefresh.ErrInvalid
	}
	return v.rotate(ctx, previous, next, idle, access)
}

func (v *activeStore) Revoke(ctx context.Context, digest [32]byte, binding tokenrefresh.Binding) error {
	if !v.matches(binding) {
		return tokenrefresh.ErrInvalid
	}
	return v.store.run(ctx, v, func(ctx context.Context, data *snapshot) error {
		found, err := v.store.byDigest(ctx, data, digest)
		if err != nil {
			return err
		}
		if !v.authoritative(found, binding) {
			return nil
		}
		return v.retire(ctx, data, found)
	})
}

func (v *activeStore) ValidateSession(ctx context.Context, id string, binding tokenrefresh.Binding) error {
	if !v.matches(binding) || !dynamo.ValidText(id, 256) {
		return tokenrefresh.ErrInvalid
	}
	return v.store.run(ctx, v, func(ctx context.Context, data *snapshot) error {
		found, err := v.store.readFamily(ctx, data, familyID(id))
		if err != nil {
			return err
		}
		if !v.authoritative(found, binding) || found.session.ID != id {
			return tokenrefresh.ErrInvalid
		}
		data.deadline = time.Unix(found.session.IdleExpiresAt, 0)
		data.late = tokenrefresh.ErrInvalid
		return nil
	})
}

// Create admits a session in the standalone scope.
func (s *Store) Create(ctx context.Context, value tokenrefresh.Session, accessExpiry int64) error {
	return s.CreateReplacing(ctx, value, accessExpiry, nil)
}

// CreateReplacing atomically replaces previous sessions in the standalone scope.
func (s *Store) CreateReplacing(ctx context.Context, value tokenrefresh.Session, accessExpiry int64, previous [][32]byte) error {
	return (&activeStore{store: s}).CreateReplacing(ctx, value, accessExpiry, previous)
}

// Lookup retrieves a live session or revokes a family on matching replay.
func (s *Store) Lookup(ctx context.Context, digest [32]byte, binding tokenrefresh.Binding) (tokenrefresh.Session, error) {
	return (&activeStore{store: s}).Lookup(ctx, digest, binding)
}

// Rotate advances a standalone session while preserving its replay history.
func (s *Store) Rotate(ctx context.Context, previous tokenrefresh.Session, next [32]byte, idle, access int64) error {
	return (&activeStore{store: s}).Rotate(ctx, previous, next, idle, access)
}

// Revoke removes authority for the family owning a matching digest.
func (s *Store) Revoke(ctx context.Context, digest [32]byte, binding tokenrefresh.Binding) error {
	return (&activeStore{store: s}).Revoke(ctx, digest, binding)
}

// ValidateSession checks a standalone session reference without mutating it.
func (s *Store) ValidateSession(ctx context.Context, id string, binding tokenrefresh.Binding) error {
	return (&activeStore{store: s}).ValidateSession(ctx, id, binding)
}
