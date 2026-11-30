// Package ephemeral maintains a bounded set of short-lived, single-use records.
package ephemeral

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
)

var ErrFull = errors.New("DynamoDB transient storage is full")

const (
	attempts = 24
	batch    = 16
)

var counterKey = dynamo.Key{Partition: "control", ID: "capacity"}

type counter struct {
	Limit int `json:"limit"`
	Count int `json:"count"`
}

type record struct {
	Expires int64           `json:"expires"`
	Payload json.RawMessage `json:"payload"`
}

type index struct {
	ID      string `json:"id"`
	Expires int64  `json:"expires"`
}

type Store struct {
	db       *dynamo.Store
	capacity int
	timeout  time.Duration
}

func New(ctx context.Context, db *dynamo.Store, capacity int, timeout time.Duration) (*Store, error) {
	s := &Store{db: db, capacity: capacity, timeout: timeout}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for range attempts {
		count, version, err := s.counter(ctx)
		if err != nil && !errors.Is(err, dynamo.ErrNotFound) {
			return nil, err
		}
		if count.Count == 0 {
			check := s.verifyEmpty(ctx, version)
			if errors.Is(check, dynamo.ErrConflict) {
				continue
			}
			if check != nil {
				return nil, check
			}
		}
		if err == nil {
			return s, nil
		}
		err = db.Commit(ctx, dynamo.Mutation{Key: counterKey, Value: counter{Limit: capacity}})
		if !errors.Is(err, dynamo.ErrConflict) {
			return s, err
		}
	}
	return nil, dynamo.ErrUnavailable
}

// verifyEmpty rejects a missing or zero counter when records or indexes remain.
// A counter revision change means admission may have raced the queries.
func (s *Store) verifyEmpty(ctx context.Context, version string) error {
	occupied, err := s.hasRecords(ctx)
	if err != nil || !occupied {
		return err
	}
	_, current, err := s.counter(ctx)
	if err != nil && !errors.Is(err, dynamo.ErrNotFound) {
		return err
	}
	if current != version {
		return dynamo.ErrConflict
	}
	return dynamo.ErrUnavailable
}

func (s *Store) hasRecords(ctx context.Context) (bool, error) {
	for _, partition := range []string{"record", "expiry"} {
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

func (s *Store) CheckReady(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	for range attempts {
		count, version, err := s.counter(ctx)
		if err != nil || count.Count > 0 {
			return err
		}
		if err := s.verifyEmpty(ctx, version); !errors.Is(err, dynamo.ErrConflict) {
			return err
		}
	}
	return dynamo.ErrUnavailable
}

func (s *Store) counter(ctx context.Context) (counter, string, error) {
	var fields struct {
		Limit *int `json:"limit"`
		Count *int `json:"count"`
	}
	version, err := s.db.Get(ctx, counterKey, &fields)
	if err != nil {
		return counter{}, "", err
	}
	if fields.Limit == nil || fields.Count == nil || *fields.Limit != s.capacity || *fields.Count < 0 || *fields.Count > *fields.Limit {
		return counter{}, "", dynamo.ErrUnavailable
	}
	return counter{Limit: *fields.Limit, Count: *fields.Count}, version, nil
}

func recordKey(id string) dynamo.Key { return dynamo.Key{Partition: "record", ID: id} }

func indexKey(id string, expires int64) dynamo.Key {
	return dynamo.Key{Partition: "expiry", ID: fmt.Sprintf("%019d#%s", expires, id)}
}

// Create admits the record and updates the bounded occupancy atomically.
func (s *Store) Create(ctx context.Context, id string, expires int64, value any) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	data, err := json.Marshal(value)
	if err != nil || expires <= time.Now().Unix() {
		return dynamo.ErrInvalid
	}
	pruned := false
	for i := range attempts {
		count, version, err := s.counter(ctx)
		if err != nil {
			return err
		}
		var existing record
		key := recordKey(id)
		revision, err := s.db.Get(ctx, key, &existing)
		switch {
		case err == nil:
			if existing.Expires > time.Now().Unix() {
				return dynamo.ErrConflict
			}
			err = s.retireExpired(ctx, id, existing.Expires, revision, count, version)
			if err == nil {
				continue
			}
		case !errors.Is(err, dynamo.ErrNotFound):
			return err
		case !pruned || count.Count == count.Limit || count.Count == 0:
			var removed bool
			removed, err = s.prune(ctx, count, version)
			if err == nil && removed {
				pruned = true
				continue
			}
		default:
			err = nil
		}
		if errors.Is(err, dynamo.ErrConflict) {
			if err := wait(ctx, i); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if count.Count == count.Limit {
			return ErrFull
		}
		if expires <= time.Now().Unix() {
			return dynamo.ErrInvalid
		}
		count.Count++
		err = s.db.Commit(ctx,
			dynamo.Mutation{Key: counterKey, Version: version, Value: count},
			dynamo.Mutation{Key: key, Value: record{Expires: expires, Payload: data}, ExpiresAt: time.Unix(expires, 0)},
			dynamo.Mutation{Key: indexKey(id, expires), Value: index{ID: id, Expires: expires}},
		)
		if !errors.Is(err, dynamo.ErrConflict) {
			if err == nil && expires <= time.Now().Unix() {
				return dynamo.ErrNotFound
			}
			return err
		}
		if err := wait(ctx, i); err != nil {
			return err
		}
	}
	return dynamo.ErrUnavailable
}

func (s *Store) retireExpired(ctx context.Context, id string, expires int64, revision string, count counter, counterVersion string) error {
	if expires <= 0 || count.Count < 1 {
		return dynamo.ErrConflict
	}
	key := indexKey(id, expires)
	var entry index
	version, err := s.db.Get(ctx, key, &entry)
	if errors.Is(err, dynamo.ErrNotFound) {
		return dynamo.ErrConflict
	}
	if err != nil {
		return err
	}
	if entry.ID != id || entry.Expires != expires {
		return dynamo.ErrUnavailable
	}
	count.Count--
	return s.db.Commit(ctx,
		dynamo.Mutation{Key: counterKey, Version: counterVersion, Value: count},
		dynamo.Mutation{Key: key, Version: version, Delete: true},
		dynamo.Mutation{Key: recordKey(id), Version: revision, Delete: true},
	)
}

// prune uses the first expiry page to retire the oldest rows in one transaction.
// TTL can remove the sensitive record first. The separate index remains until
// the same conditional transaction which releases its unit of capacity.
func (s *Store) prune(ctx context.Context, count counter, version string) (bool, error) {
	if count.Count == 0 {
		return false, s.verifyEmpty(ctx, version)
	}
	rows, _, err := s.db.Query(ctx, "expiry", "", "", batch)
	if err != nil {
		return false, err
	}
	now := time.Now().Unix()
	changes := make([]dynamo.Mutation, 0, 2*len(rows)+1)
	checkedAbsence := make(map[dynamo.Key]bool)
	for _, row := range rows {
		var entry index
		if row.Decode(&entry) != nil || entry.Expires <= 0 || entry.ID == "" || row.Key != indexKey(entry.ID, entry.Expires) {
			return false, dynamo.ErrUnavailable
		}
		if entry.Expires > now {
			break
		}
		var value record
		key := recordKey(entry.ID)
		revision, err := s.db.Get(ctx, key, &value)
		switch {
		case errors.Is(err, dynamo.ErrNotFound):
			if !checkedAbsence[key] {
				changes = append(changes, dynamo.Mutation{Key: key, Check: true})
				checkedAbsence[key] = true
			}
		case err != nil:
			return false, err
		case value.Expires == entry.Expires:
			changes = append(changes, dynamo.Mutation{Key: key, Version: revision, Delete: true})
		default:
			// This ID was reused after TTL removed its previous record.
		}
		changes = append(changes, dynamo.Mutation{Key: row.Key, Version: row.Version, Delete: true})
		count.Count--
	}
	if len(changes) == 0 {
		return false, nil
	}
	if count.Count < 0 {
		// Another replica might have changed the collection while it was read.
		return false, dynamo.ErrConflict
	}
	changes = append(changes, dynamo.Mutation{Key: counterKey, Version: version, Value: count})
	return true, s.db.Commit(ctx, changes...)
}

// Get reads an unexpired record and returns its version and deadline.
func (s *Store) Get(ctx context.Context, id string, dst any) (string, int64, error) {
	var value record
	version, err := s.db.Get(ctx, recordKey(id), &value)
	if err != nil {
		return "", 0, err
	}
	if value.Expires <= time.Now().Unix() {
		return "", 0, dynamo.ErrNotFound
	}
	if json.Unmarshal(value.Payload, dst) != nil {
		return "", 0, dynamo.ErrUnavailable
	}
	return version, value.Expires, nil
}

// Update replaces the record once if its version and lifetime still match.
func (s *Store) Update(ctx context.Context, id, version string, expires int64, value any) error {
	if expires <= time.Now().Unix() || version == "" {
		return dynamo.ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	data, err := json.Marshal(value)
	if err != nil {
		return dynamo.ErrInvalid
	}
	key := recordKey(id)
	var current record
	revision, err := s.db.Get(ctx, key, &current)
	if err != nil && !errors.Is(err, dynamo.ErrNotFound) {
		return err
	}
	// The expiry index belongs to the lifetime assigned at admission. Verify
	// that lifetime and fence the read with the same version in the write.
	if revision != version || current.Expires != expires {
		return dynamo.ErrConflict
	}
	if expires <= time.Now().Unix() {
		return dynamo.ErrNotFound
	}
	return s.db.Commit(ctx, dynamo.Mutation{Key: key, Version: version,
		Value: record{Expires: expires, Payload: data}, ExpiresAt: time.Unix(expires, 0)})
}

// Delete retires a record and its index in one transaction. A stale version
// cannot delete a record refreshed by another process.
func (s *Store) Delete(ctx context.Context, id, version string, expires int64) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	for i := range attempts {
		if expires <= time.Now().Unix() || version == "" {
			return dynamo.ErrNotFound
		}
		count, counterVersion, err := s.counter(ctx)
		if errors.Is(err, dynamo.ErrNotFound) {
			return dynamo.ErrUnavailable
		}
		if err != nil {
			return err
		}
		var entry index
		key := indexKey(id, expires)
		indexVersion, err := s.db.Get(ctx, key, &entry)
		if errors.Is(err, dynamo.ErrNotFound) {
			// A concurrent retirement can remove both rows after the
			// caller's read. The same live revision with no index is
			// damaged storage and must not acknowledge revocation.
			current, err := s.db.Get(ctx, recordKey(id), new(record))
			switch {
			case err != nil:
				return err
			case current != version:
				return dynamo.ErrConflict
			default:
				return dynamo.ErrUnavailable
			}
		}
		if err != nil {
			return err
		}
		if entry.ID != id || entry.Expires != expires || count.Count <= 0 {
			return dynamo.ErrUnavailable
		}
		count.Count--
		err = s.db.Commit(ctx,
			dynamo.Mutation{Key: counterKey, Version: counterVersion, Value: count},
			dynamo.Mutation{Key: key, Version: indexVersion, Delete: true},
			dynamo.Mutation{Key: recordKey(id), Version: version, Delete: true},
		)
		if !errors.Is(err, dynamo.ErrConflict) {
			return err
		}
		current, err := s.db.Get(ctx, recordKey(id), new(record))
		if err != nil {
			return err
		}
		if current != version {
			return dynamo.ErrConflict
		}
		if err := wait(ctx, i); err != nil {
			return err
		}
	}
	return dynamo.ErrUnavailable
}

func wait(ctx context.Context, attempt int) error {
	timer := time.NewTimer(time.Duration(min(attempt+1, 12)) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
