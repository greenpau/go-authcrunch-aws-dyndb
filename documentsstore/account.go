package documentsstore

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

func (s *Store) account(ctx context.Context, userID string) (accountRecord, string, error) {
	if !documents.ValidUserID(userID) {
		return accountRecord{}, "", documents.ErrInvalid
	}
	var stored struct {
		Backend, Realm string
		Epoch          *string
		Key            json.RawMessage
		Usage          *usage
	}
	revision, err := s.db.Get(ctx, accountKey(userID), &stored)
	if errors.Is(err, dynamo.ErrNotFound) {
		return accountRecord{}, "", documents.ErrNotFound
	}
	if err != nil {
		return accountRecord{}, "", metadataError(ctx, err)
	}
	if !dynamo.ValidText(stored.Backend, 128) || !dynamo.ValidText(stored.Realm, 128) ||
		stored.Epoch == nil || stored.Key == nil || stored.Usage == nil ||
		stored.Usage.Files > 100000 || stored.Usage.Bytes > 1<<40 {
		return accountRecord{}, "", errUnavailable
	}
	account := accountRecord{Backend: stored.Backend, Realm: stored.Realm, Epoch: *stored.Epoch, Usage: *stored.Usage}
	if err := json.Unmarshal(stored.Key, &account.Key); err != nil {
		return accountRecord{}, "", errUnavailable
	}
	if account.Key == nil {
		if account.Epoch != "" || account.Usage != (usage{}) {
			return accountRecord{}, "", errUnavailable
		}
	} else if !documents.ValidID(account.Epoch) || documents.ValidateKey(userID, *account.Key) != nil {
		return accountRecord{}, "", errUnavailable
	}
	return account, revision, nil
}

// BindIdentity reserves the immutable account ID for its verified identity
// store and realm. A key reset preserves this source reservation.
func (s *Store) BindIdentity(ctx context.Context, userID, backend, realm string) error {
	if !documents.ValidUserID(userID) || !dynamo.ValidText(backend, 128) || !dynamo.ValidText(realm, 128) {
		return documents.ErrInvalid
	}
	return s.metadata.run(ctx, func(ctx context.Context, view *snapshot) error {
		account, _, err := s.account(ctx, userID)
		if err == nil {
			if account.Backend != backend || account.Realm != realm {
				return documents.ErrIdentityConflict
			}
			if view.control.Sources == 0 {
				return errUnavailable
			}
			return nil
		}
		if !errors.Is(err, documents.ErrNotFound) {
			return err
		}
		if view.control.Sources >= s.limits.MaxKeys {
			return documents.ErrQuota
		}
		if view.control.Sources == 0 {
			rows, cursor, err := s.db.Query(ctx, "accounts", "", "", 1)
			if err != nil {
				return metadataError(ctx, err)
			}
			if len(rows) != 0 || cursor != "" {
				return errUnavailable
			}
		}
		view.control.Sources++
		view.mutations = append(view.mutations, dynamo.Mutation{
			Key: accountKey(userID), Value: accountRecord{Backend: backend, Realm: realm},
		})
		return nil
	})
}

// RegisterKey installs the bound user's immutable key and starts a fresh
// registration epoch. An identical retry preserves the current registration.
func (s *Store) RegisterKey(ctx context.Context, userID string, key documents.Key) error {
	if key.Vault != nil {
		vault := *key.Vault
		key.Vault = &vault
	}
	if err := documents.ValidateKey(userID, key); err != nil {
		return err
	}
	return s.metadata.run(ctx, func(ctx context.Context, view *snapshot) error {
		account, revision, err := s.account(ctx, userID)
		if err != nil {
			return err
		}
		if view.control.Sources == 0 {
			return errUnavailable
		}
		if account.Key != nil {
			if account.Key.KeyID != key.KeyID || account.Key.PublicKey != key.PublicKey || *account.Key.Vault != *key.Vault {
				return documents.ErrConflict
			}
			return nil
		}
		if view.control.Keys >= s.limits.MaxKeys {
			return documents.ErrQuota
		}
		account.Key = &key
		account.Epoch = newDocumentID()
		view.control.Keys++
		view.mutations = append(view.mutations, dynamo.Mutation{Key: accountKey(userID), Version: revision, Value: account})
		return nil
	})
}

// GetKey returns a registered key. Only the owner receives its encrypted vault.
func (s *Store) GetKey(ctx context.Context, requester, userID string) (documents.Key, error) {
	if !documents.ValidUserID(requester) || !documents.ValidUserID(userID) {
		return documents.Key{}, documents.ErrInvalid
	}
	var result documents.Key
	err := s.metadata.run(ctx, func(ctx context.Context, _ *snapshot) error {
		account, _, err := s.account(ctx, userID)
		if err != nil {
			return err
		}
		if account.Key == nil {
			return documents.ErrNotFound
		}
		result = *account.Key
		if requester != userID {
			result.Vault = nil
		}
		return nil
	})
	if err != nil {
		return documents.Key{}, err
	}
	return result, nil
}

// ResetKey retires the confirmed registration and its access in one
// transaction. The cleanup job removes objects and indexes after retirement.
func (s *Store) ResetKey(ctx context.Context, userID, expectedKeyID string) error {
	if !documents.ValidUserID(userID) || !documents.ValidID(expectedKeyID) {
		return documents.ErrInvalid
	}
	return s.metadata.run(ctx, func(ctx context.Context, view *snapshot) error {
		account, revision, err := s.account(ctx, userID)
		if errors.Is(err, documents.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if account.Key == nil {
			return nil
		}
		if account.Key.KeyID != expectedKeyID {
			return documents.ErrConflict
		}
		remaining := usage{
			Files: view.control.Usage.Files - account.Usage.Files,
			Bytes: view.control.Usage.Bytes - account.Usage.Bytes,
		}
		if view.control.Keys == 0 || remaining.Files < 0 || remaining.Bytes < int64(remaining.Files)*16 ||
			(remaining.Files == 0 && remaining.Bytes != 0) {
			return errUnavailable
		}
		retired := account.Epoch
		account.Key, account.Epoch, account.Usage = nil, "", usage{}
		view.control.Keys--
		view.control.Usage = remaining
		view.mutations = append(view.mutations,
			dynamo.Mutation{Key: accountKey(userID), Version: revision, Value: account},
			dynamo.Mutation{Key: retiredEpochKey(userID, retired), Value: cleanupRecord{Owner: userID, Epoch: retired}},
		)
		return nil
	})
}
