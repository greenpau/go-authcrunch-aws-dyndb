package refreshstore

import (
	"context"
	"errors"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
)

type familyEntry struct {
	id      string
	value   family
	session tokenrefresh.Session
	version string
}

func (s *Store) readFamily(ctx context.Context, data *snapshot, id string) (*familyEntry, error) {
	if _, retired := data.settings.Retired[id]; retired {
		return nil, nil
	}
	return s.readStoredFamily(ctx, id)
}

func (s *Store) readStoredFamily(ctx context.Context, id string) (*familyEntry, error) {
	entry := &familyEntry{id: id}
	version, err := s.db.Get(ctx, familyKey(id), &entry.value)
	if errors.Is(err, dynamo.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, safeError(err)
	}
	entry.version = version
	entry.session, err = decodeSession(entry.value.Payload)
	if err != nil || !validIdentity(entry.value.Instance) || familyID(entry.session.ID) != id {
		return nil, tokenrefresh.ErrUnavailable
	}
	if entry.session.Binding.Namespace == "" {
		if entry.value.Activation != "" {
			return nil, tokenrefresh.ErrUnavailable
		}
	} else if !validIdentity(entry.value.Activation) {
		return nil, tokenrefresh.ErrUnavailable
	}
	return entry, nil
}

func (s *Store) byDigest(ctx context.Context, data *snapshot, digest [32]byte) (*familyEntry, error) {
	var index digestIndex
	_, err := s.db.Get(ctx, digestKey(digest), &index)
	if errors.Is(err, dynamo.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, safeError(err)
	}
	if !validIdentity(index.Family) || !validIdentity(index.Instance) {
		return nil, tokenrefresh.ErrUnavailable
	}
	entry, err := s.readFamily(ctx, data, index.Family)
	if err != nil || entry == nil || entry.value.Instance != index.Instance {
		return nil, err
	}
	return entry, nil
}

func (v *activeStore) authoritative(entry *familyEntry, binding tokenrefresh.Binding) bool {
	return entry != nil && entry.session.Binding == binding && entry.value.Activation == v.instance
}

func (entry *familyEntry) expiry() dynamo.Key {
	return expiryKey(entry.id, entry.session.IdleExpiresAt)
}

func (entry *familyEntry) index() expiryIndex {
	return expiryIndex{Family: entry.id, Instance: entry.value.Instance}
}

func (entry *familyEntry) digest(digest [32]byte) dynamo.Mutation {
	return dynamo.Mutation{
		Key: digestKey(digest), Value: digestIndex{Family: entry.id, Instance: entry.value.Instance},
		ExpiresAt: time.Unix(entry.session.AbsoluteExpiresAt, 0),
	}
}

func (s *Store) expiryVersion(ctx context.Context, entry *familyEntry) (string, error) {
	var index expiryIndex
	version, err := s.db.Get(ctx, entry.expiry(), &index)
	if err != nil || index != entry.index() {
		return "", tokenrefresh.ErrUnavailable
	}
	return version, nil
}

func removeFamily(data *snapshot, entry *familyEntry, indexVersion string) {
	data.changes = append(data.changes,
		dynamo.Mutation{Key: familyKey(entry.id), Version: entry.version, Delete: true},
		dynamo.Mutation{Key: entry.expiry(), Version: indexVersion, Delete: true},
	)
}

func (v *activeStore) retire(ctx context.Context, data *snapshot, entry *familyEntry) error {
	// A single-family retirement fits in one transaction. Remove its authority
	// and private payload with its expiry index and capacity reservation. The
	// digest records can expire independently because they fence the old family
	// instance. Logical retirement is only needed for bulk replacement.
	version, err := v.store.expiryVersion(ctx, entry)
	if err != nil {
		return err
	}
	if err := data.adjustCount(-1); err != nil {
		return err
	}
	removeFamily(data, entry, version)
	return nil
}

func (v *activeStore) lookup(ctx context.Context, data *snapshot, digest [32]byte, binding tokenrefresh.Binding) (*familyEntry, error) {
	entry, err := v.store.byDigest(ctx, data, digest)
	if err != nil {
		return nil, err
	}
	if !v.authoritative(entry, binding) {
		return nil, tokenrefresh.ErrInvalid
	}
	if entry.session.Current != digest || v.store.now().Unix() >= entry.session.IdleExpiresAt {
		if err := v.retire(ctx, data, entry); err != nil {
			return nil, err
		}
		return nil, tokenrefresh.ErrInvalid
	}
	return entry, nil
}

func (v *activeStore) create(ctx context.Context, value tokenrefresh.Session, accessExpiry int64, previous [][32]byte) error {
	s := v.store
	if !s.usable() || ctx == nil {
		return tokenrefresh.ErrUnavailable
	}
	if value.Revision != 0 || len(previous) > maxPrevious {
		return tokenrefresh.ErrInvalid
	}
	payload, err := encodeSession(value)
	if err != nil {
		return err
	}
	deadline := time.Unix(min(accessExpiry, value.IdleExpiresAt), 0)
	now := s.now()
	if expired(now, deadline) || value.Principal.AuthTime > now.Unix() || accessExpiry > value.AbsoluteExpiresAt {
		return tokenrefresh.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.DynamoDB.Timeout)
	defer cancel()
	entry := &familyEntry{id: familyID(value.ID), session: value, value: family{
		Instance: newInstance(), Activation: v.instance, Payload: payload,
	}}
	// Reclaim idle-expired capacity before admission. This also retires expired
	// physical records from old generations without changing their counters.
	if err := v.sweep(ctx); err != nil {
		return err
	}
	for {
		err := s.run(ctx, v, func(ctx context.Context, data *snapshot) error {
			if len(data.settings.Retired) > 0 {
				return errClean
			}
			toRetire := make(map[string]*familyEntry)
			seen := make(map[[32]byte]bool)
			for _, digest := range previous {
				if seen[digest] {
					continue
				}
				seen[digest] = true
				old, err := s.byDigest(ctx, data, digest)
				if err != nil {
					return err
				}
				if v.authoritative(old, value.Binding) {
					if entry.id == old.id {
						return tokenrefresh.ErrUnavailable
					}
					toRetire[old.id] = old
				}
			}
			if err := data.adjustCount(1 - len(toRetire)); err != nil {
				return err
			}
			if err := s.ensureAbsent(ctx, familyKey(entry.id)); err != nil {
				return err
			}
			if err := s.ensureAbsent(ctx, digestKey(value.Current)); err != nil {
				return err
			}
			if err := s.retireReplacements(ctx, data, toRetire); err != nil {
				return err
			}
			data.deadline, data.late = deadline, tokenrefresh.ErrInvalid
			data.changes = append(data.changes,
				dynamo.Mutation{Key: familyKey(entry.id), Value: entry.value},
				dynamo.Mutation{Key: entry.expiry(), Value: entry.index()},
				entry.digest(value.Current),
			)
			return nil
		})
		if !errors.Is(err, errClean) {
			return err
		}
		if err := s.run(ctx, v, s.cleanRetired); err != nil {
			return err
		}
	}
}

// Bounded replacements delete the private payloads in the admission
// transaction. Larger batches require a logical retirement marker because
// DynamoDB bounds both the action count and aggregate item size.
func (s *Store) retireReplacements(ctx context.Context, data *snapshot, entries map[string]*familyEntry) error {
	if len(entries) > cleanupBatch {
		data.settings.Retired = make(map[string]string, len(entries))
		for id, entry := range entries {
			data.settings.Retired[id] = entry.expiry().ID
		}
		return nil
	}
	for _, entry := range entries {
		version, err := s.expiryVersion(ctx, entry)
		if err != nil {
			return err
		}
		removeFamily(data, entry, version)
	}
	return nil
}

func (s *Store) ensureAbsent(ctx context.Context, key dynamo.Key) error {
	var unused any
	_, err := s.db.Get(ctx, key, &unused)
	if errors.Is(err, dynamo.ErrNotFound) {
		return nil
	}
	if err != nil {
		return safeError(err)
	}
	return tokenrefresh.ErrUnavailable
}

func (v *activeStore) rotate(ctx context.Context, previous tokenrefresh.Session, next [32]byte, idle, access int64) error {
	if previous.Current == ([32]byte{}) || next == ([32]byte{}) {
		return tokenrefresh.ErrInvalid
	}
	s := v.store
	return s.run(ctx, v, func(ctx context.Context, data *snapshot) error {
		entry, err := v.lookup(ctx, data, previous.Current, previous.Binding)
		if err != nil {
			return err
		}
		current := entry.session
		if previous.ID != current.ID || previous.Revision != current.Revision {
			return tokenrefresh.ErrInvalid
		}
		now := s.now().Unix()
		if access <= now {
			return tokenrefresh.ErrUnavailable
		}
		if idle <= now || idle > current.AbsoluteExpiresAt || access > current.AbsoluteExpiresAt {
			return tokenrefresh.ErrInvalid
		}
		if current.Revision >= uint64(s.config.MaxRotations) {
			if err := v.retire(ctx, data, entry); err != nil {
				return err
			}
			return tokenrefresh.ErrInvalid
		}
		if err := s.ensureAbsent(ctx, digestKey(next)); err != nil {
			return err
		}
		oldExpiry := entry.expiry()
		oldIdle := current.IdleExpiresAt
		current.Current, current.IdleExpiresAt = next, idle
		current.Revision++
		entry.value.Payload, err = encodeSession(current)
		if err != nil {
			return err
		}
		if idle != entry.session.IdleExpiresAt {
			version, err := s.expiryVersion(ctx, entry)
			if err != nil {
				return err
			}
			entry.session = current
			data.changes = append(data.changes,
				dynamo.Mutation{Key: oldExpiry, Version: version, Delete: true},
				dynamo.Mutation{Key: entry.expiry(), Value: entry.index()},
			)
		}
		data.deadline, data.late = time.Unix(min(oldIdle, idle, access), 0), tokenrefresh.ErrInvalid
		if access < oldIdle && access <= idle {
			data.late = tokenrefresh.ErrUnavailable
		}
		data.changes = append(data.changes,
			dynamo.Mutation{Key: familyKey(entry.id), Version: entry.version, Value: entry.value},
			entry.digest(next),
		)
		return nil
	})
}

func (s *Store) cleanRetired(ctx context.Context, data *snapshot) error {
	var count int
	for id, expiry := range data.settings.Retired {
		entry, err := s.readStoredFamily(ctx, id)
		if err != nil {
			return err
		}
		if entry == nil || entry.expiry().ID != expiry {
			return tokenrefresh.ErrUnavailable
		}
		version, err := s.expiryVersion(ctx, entry)
		if err != nil {
			return err
		}
		removeFamily(data, entry, version)
		delete(data.settings.Retired, id)
		count++
		if count >= cleanupBatch {
			break
		}
	}
	return nil
}

// sweep removes expired records and releases their live generation capacity.
// It uses the ordered primary-key index, so no full-table scans are needed.
func (v *activeStore) sweep(ctx context.Context) error {
	s := v.store
	for {
		var again bool
		err := s.run(ctx, v, func(ctx context.Context, data *snapshot) error {
			again = false
			if len(data.settings.Retired) > 0 {
				return s.cleanRetired(ctx, data)
			}
			deleted, err := s.sweepBatch(ctx, data)
			again = deleted == cleanupBatch && data.settings.Count == s.config.MaxSessions
			return err
		})
		if err != nil || !again {
			return err
		}
	}
}

func (s *Store) sweepBatch(ctx context.Context, data *snapshot) (int, error) {
	results, _, err := s.db.Query(ctx, "expiry", "", "", cleanupBatch)
	if err != nil {
		return 0, safeError(err)
	}
	now := s.now().Unix()
	cutoff := expiryKey("", now+1).ID
	type readMarker struct {
		value   generation
		version string
		changed bool
	}
	markers := make(map[dynamo.Key]readMarker)
	var deleted int
	for _, result := range results {
		if result.Key.ID >= cutoff {
			break
		}
		var index expiryIndex
		if result.Decode(&index) != nil || !validIdentity(index.Family) || !validIdentity(index.Instance) {
			return 0, tokenrefresh.ErrUnavailable
		}
		entry, err := s.readStoredFamily(ctx, index.Family)
		if err != nil {
			return 0, err
		}
		if entry == nil || entry.index() != index || entry.expiry() != result.Key || entry.session.IdleExpiresAt > now {
			return 0, tokenrefresh.ErrUnavailable
		}
		// A superseded generation's count was reclaimed on activation.
		if entry.session.Binding.Namespace == "" {
			data.settings.Count--
		} else {
			key := markerKey(entry.session.Binding.Namespace)
			marker, ok := markers[key]
			if !ok {
				marker.value, marker.version, err = s.readGeneration(ctx, key)
				if err != nil || marker.version == "" {
					return 0, tokenrefresh.ErrUnavailable
				}
			}
			if marker.value.Instance == entry.value.Activation {
				if marker.value.ID != entry.session.Binding.Generation || marker.value.Count <= 0 {
					return 0, tokenrefresh.ErrUnavailable
				}
				marker.value.Count--
				marker.changed = true
				data.settings.Count--
			}
			markers[key] = marker
		}
		removeFamily(data, entry, result.Version)
		deleted++
	}
	if data.settings.Count < 0 {
		return 0, tokenrefresh.ErrUnavailable
	}
	for key, marker := range markers {
		if marker.changed {
			data.changes = append(data.changes, dynamo.Mutation{Key: key, Version: marker.version, Value: marker.value})
		}
	}
	return deleted, nil
}
