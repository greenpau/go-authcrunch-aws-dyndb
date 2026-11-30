package identitystore

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"math"
	"slices"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
)

func advanceGeneration(a *accountRecord) error {
	if a.Generation == math.MaxUint64 {
		return ErrUnavailable
	}
	a.Generation++
	return nil
}

// update retries a pure account transformation on contention. Identity-bound
// operations and refresh callbacks hold the account lock across side effects.
func (s *Store) update(ctx context.Context, username, email string, apply func(*accountRecord) (bool, error)) (map[string]any, error) {
	ctx, cancel, err := s.operation(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	// Resolve the human-readable selectors once. A replacement account with
	// the same selectors must never inherit an in-flight management operation.
	a, version, err := s.exactAccount(ctx, username, email)
	for {
		if err != nil {
			return nil, err
		}
		if a.Lock == "" {
			previousRoles, previouslyEnabled := slices.Clone(a.Roles), a.Enabled
			changed, err := apply(&a)
			if err != nil {
				return nil, err
			}
			if !changed {
				return accountMap(a), nil
			}
			if err := advanceGeneration(&a); err != nil {
				return nil, err
			}
			changes := []dynamo.Mutation{{Key: s.key("account/" + a.ID), Version: version, Value: a}}
			if previouslyEnabled != a.Enabled || !slices.Equal(previousRoles, a.Roles) {
				changes, err = s.touchList(ctx, changes)
				if err != nil {
					return nil, err
				}
			}
			err = s.db.Commit(ctx, changes...)
			if err == nil {
				return accountMap(a), nil
			}
			if !errors.Is(err, dynamo.ErrConflict) {
				return nil, unavailable(err)
			}
		}
		if err := waitRetry(ctx); err != nil {
			return nil, err
		}
		a, version, err = s.lookupID(ctx, a.ID)
	}
}

func (s *Store) deleteChanges(ctx context.Context, a accountRecord, version string) ([]dynamo.Mutation, error) {
	changes := []dynamo.Mutation{{Key: s.key("account/" + a.ID), Version: version, Delete: true}}
	for _, id := range []string{selectorKey("username/", a.Username), selectorKey("email/", a.Email)} {
		key := s.key(id)
		var index accountIndex
		version, err := s.db.Get(ctx, key, &index)
		if errors.Is(err, dynamo.ErrNotFound) || (err == nil && index.ID != a.ID) {
			return nil, dynamo.ErrConflict
		}
		if err != nil {
			return nil, unavailable(err)
		}
		changes = append(changes, dynamo.Mutation{Key: key, Version: version, Delete: true})
	}
	return s.touchList(ctx, changes)
}

// RecoverAbandonedLock clears a persisted callback lock for an exact account.
// This is a trusted offline operation. Before calling, drain or fence every
// account runtime that uses this table, namespace, store and realm. A timed-out
// request alone does not prove its callback stopped. Check for an uncertain
// conditional write while runtimes are still fenced before resuming service.
// An unlocked account needs no change. Contention returns without rereading or
// clearing a different lock, and every other account field remains unchanged.
func (s *Store) RecoverAbandonedLock(ctx context.Context, username, email string) error {
	ctx, cancel, err := s.operation(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	a, version, err := s.exactAccount(ctx, username, email)
	if err != nil || a.Lock == "" {
		return err
	}
	a.Lock = ""
	err = s.db.Commit(ctx, dynamo.Mutation{Key: s.key("account/" + a.ID), Version: version, Value: a})
	if errors.Is(err, dynamo.ErrConflict) {
		return err
	}
	return unavailable(err)
}

// DeleteUser atomically removes an exact identity and both unique selectors.
func (s *Store) DeleteUser(username, email string) error {
	ctx, cancel, err := s.operation(context.Background())
	if err != nil {
		return err
	}
	defer cancel()
	a, version, err := s.exactAccount(ctx, username, email)
	for {
		if err != nil {
			return err
		}
		if a.Lock == "" {
			changes, err := s.deleteChanges(ctx, a, version)
			if err == nil {
				err = s.db.Commit(ctx, changes...)
			}
			if !errors.Is(err, dynamo.ErrConflict) {
				return unavailable(err)
			}
		}
		if err := waitRetry(ctx); err != nil {
			return err
		}
		a, version, err = s.lookupID(ctx, a.ID)
	}
}

// SetPassword replaces the exact account's password and revokes old evidence.
func (s *Store) SetPassword(ctx context.Context, username, email, password string) error {
	if ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	_, err = s.update(ctx, username, email, func(a *accountRecord) (bool, error) {
		a.Hash = string(hash)
		return true, nil
	})
	return err
}

// DisableUser changes enabled state and revokes existing evidence.
func (s *Store) DisableUser(username, email string) error {
	return s.setEnabled(username, email, false)
}

// EnableUser reenables an account and requires a fresh login.
func (s *Store) EnableUser(username, email string) error {
	return s.setEnabled(username, email, true)
}

func (s *Store) setEnabled(username, email string, enabled bool) error {
	_, err := s.update(context.Background(), username, email, func(a *accountRecord) (bool, error) {
		a.Enabled = enabled
		return true, nil
	})
	return err
}

func randomPassword() string {
	password := make([]byte, 24)
	rand.Read(password)
	return base64.RawURLEncoding.EncodeToString(password)
}

// AddUser provisions an account and returns a generated password once.
func (s *Store) AddUser(username, email, name string, roles []string) (map[string]any, error) {
	password := randomPassword()
	data, err := s.Create(context.Background(), &Account{Username: username, Email: email, Name: name, Roles: roles}, password)
	if err != nil {
		return nil, err
	}
	data["password"] = password
	return data, nil
}

// ResetUserPassword changes an exact account's password to a new random value.
func (s *Store) ResetUserPassword(username, email string) (map[string]any, error) {
	password := randomPassword()
	if err := s.SetPassword(context.Background(), username, email, password); err != nil {
		return nil, err
	}
	return map[string]any{"username": username, "password": password}, nil
}

// OverwriteUserRoles replaces all role assignments and revokes prior evidence.
func (s *Store) OverwriteUserRoles(username, email string, roles []string) (map[string]any, error) {
	return s.update(context.Background(), username, email, func(a *accountRecord) (bool, error) {
		a.Roles = roles
		normalized, err := normalizeAccount(&a.Account)
		a.Account = normalized
		return true, err
	})
}

// AddUserRoles atomically merges distinct assignments with the current set.
func (s *Store) AddUserRoles(username, email string, roles []string) (map[string]any, error) {
	if len(roles) == 0 || len(roles) > 32 {
		return nil, ErrInvalid
	}
	return s.update(context.Background(), username, email, func(a *accountRecord) (bool, error) {
		initialLength := len(a.Roles)
		for _, role := range roles {
			if !slices.Contains(a.Roles, role) {
				a.Roles = append(a.Roles, role)
			}
		}
		normalized, err := normalizeAccount(&a.Account)
		a.Account = normalized
		return len(a.Roles) != initialLength, err
	})
}

// FetchUserData returns the detached administrative projection of an account.
func (s *Store) FetchUserData(username, email string) (map[string]any, error) {
	ctx, cancel, err := s.operation(context.Background())
	if err != nil {
		return nil, err
	}
	defer cancel()
	a, _, err := s.exactAccount(ctx, username, email)
	if err != nil {
		return nil, err
	}
	u := profileUser(a)
	out := map[string]any{"id": u.ID, "username": u.Username, "email_address": u.EmailAddress,
		"roles": u.Roles, "disabled": u.Disabled, "credential_version": u.CredentialVersion,
		"kind": s.GetKind(), "credential_counts": map[string]int{"password": 1}, "capabilities": s.GetCapabilities()}
	if u.Name != nil {
		out["name"] = u.Name
	}
	return out, nil
}

// OverwriteUserAuthChallengeRules rejects account-specific factor rules.
func (s *Store) OverwriteUserAuthChallengeRules(string, string, []string) (map[string]any, error) {
	return nil, ErrUnsupported
}
