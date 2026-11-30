package documentsstore

import (
	"context"
	"errors"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

const documentPageSize = 100

type storedGrant struct {
	key      dynamo.Key
	revision string
	grant    grantRecord
}

// readFile validates durable metadata without resolving current authority or
// upload expiry. Cleanup needs the file even after its owner or upload retires.
func (s *Store) readFile(ctx context.Context, id string) (fileRecord, string, error) {
	if !documents.ValidID(id) {
		return fileRecord{}, "", documents.ErrInvalid
	}
	var stored struct {
		File           documents.File
		OwnerEpoch     string
		UploadedChunks *int
		UploadedBytes  *int64
		Retired        *bool
	}
	version, err := s.db.Get(ctx, fileKey(id), &stored)
	if errors.Is(err, dynamo.ErrNotFound) {
		return fileRecord{}, "", documents.ErrNotFound
	}
	if err != nil {
		return fileRecord{}, "", metadataError(ctx, err)
	}
	if stored.UploadedChunks == nil || stored.UploadedBytes == nil || stored.Retired == nil {
		return fileRecord{}, "", errUnavailable
	}
	record := fileRecord{
		File: stored.File, OwnerEpoch: stored.OwnerEpoch, UploadedChunks: *stored.UploadedChunks,
		UploadedBytes: *stored.UploadedBytes, Retired: *stored.Retired,
	}
	file := record.File
	if file.ID != id || !documents.ValidUserID(file.Owner) || !documents.ValidID(record.OwnerEpoch) ||
		file.CreatedAt <= 0 || !validAllocation(file.Size, file.Chunks, 4<<30) ||
		record.UploadedChunks < 0 || record.UploadedChunks > file.Chunks || record.UploadedBytes < 0 {
		return fileRecord{}, "", errUnavailable
	}
	longest := int64(record.UploadedChunks) * (documents.ChunkSize + 16)
	shortest := longest
	if record.UploadedChunks > 0 {
		shortest -= int64(documents.ChunkSize + 16 - expectedChunkSize(file.Size, file.Chunks, file.Chunks-1))
	}
	if record.UploadedBytes != longest && record.UploadedBytes != shortest {
		return fileRecord{}, "", errUnavailable
	}
	if record.UploadedChunks == file.Chunks && record.UploadedBytes != file.Size {
		return fileRecord{}, "", errUnavailable
	}
	if file.Metadata != "" || file.Envelope != nil {
		if file.Envelope == nil ||
			documents.ValidateManifest(documents.Manifest{Metadata: file.Metadata, Envelope: *file.Envelope}) != nil {
			return fileRecord{}, "", errUnavailable
		}
	}
	switch file.State {
	case "uploading":
		if file.ExpiresAt <= file.CreatedAt {
			return fileRecord{}, "", errUnavailable
		}
	case "ready":
		if file.ExpiresAt != 0 || file.Envelope == nil || record.UploadedChunks != file.Chunks {
			return fileRecord{}, "", errUnavailable
		}
	default:
		return fileRecord{}, "", errUnavailable
	}
	return record, version, nil
}

func (s *Store) fileFor(ctx context.Context, userID, id string, ownerOnly bool) (fileRecord, string, error) {
	return s.fileForAccount(ctx, userID, id, ownerOnly, nil)
}

// A list already resolved the same caller under its control revision. Reuse
// that account to avoid loading it separately for every visible file.
func (s *Store) fileForAccount(ctx context.Context, userID, id string, ownerOnly bool, caller *accountRecord) (fileRecord, string, error) {
	if !documents.ValidUserID(userID) {
		return fileRecord{}, "", documents.ErrInvalid
	}
	record, version, err := s.readFile(ctx, id)
	if err != nil {
		return fileRecord{}, "", err
	}
	file := &record.File
	if record.Retired || (file.State == "uploading" && (file.Owner != userID || s.now().Unix() >= file.ExpiresAt)) ||
		(ownerOnly && file.Owner != userID) {
		return fileRecord{}, "", documents.ErrNotFound
	}

	var owner accountRecord
	if caller != nil && file.Owner == userID {
		owner = *caller
	} else {
		owner, _, err = s.account(ctx, file.Owner)
		if err != nil {
			return fileRecord{}, "", err
		}
	}
	if owner.Key == nil || owner.Epoch != record.OwnerEpoch {
		return fileRecord{}, "", documents.ErrNotFound
	}
	if file.Envelope != nil && file.Envelope.KeyID != owner.Key.KeyID {
		return fileRecord{}, "", errUnavailable
	}
	if file.Owner == userID {
		return record, version, nil
	}

	grant, err := s.readGrant(ctx, id, userID)
	if err != nil {
		return fileRecord{}, "", err
	}
	if caller == nil {
		found, _, err := s.account(ctx, userID)
		if err != nil {
			return fileRecord{}, "", err
		}
		caller = &found
	}
	live, err := validGrantFor(grant.grant, *caller)
	if err != nil {
		return fileRecord{}, "", err
	}
	if !live {
		return fileRecord{}, "", documents.ErrNotFound
	}
	file.Envelope = &grant.grant.Envelope
	return record, version, nil
}

// GetFile returns the authorized descriptor and only the caller's envelope.
func (s *Store) GetFile(ctx context.Context, userID, id string) (documents.File, error) {
	if s == nil {
		return documents.File{}, errUnavailable
	}
	var file documents.File
	err := s.run(ctx, func(ctx context.Context, _ *snapshot) error {
		value, _, err := s.fileFor(ctx, userID, id, false)
		file = value.File
		return err
	})
	if err != nil {
		return documents.File{}, err
	}
	return file, nil
}

// ListFiles returns at most 100 authorized descriptors in identifier order.
func (s *Store) ListFiles(ctx context.Context, userID, after string) (documents.Page, error) {
	if s == nil {
		return documents.Page{}, errUnavailable
	}
	if !documents.ValidUserID(userID) || (after != "" && !documents.ValidID(after)) {
		return documents.Page{}, documents.ErrInvalid
	}
	var page documents.Page
	err := s.run(ctx, func(ctx context.Context, _ *snapshot) error {
		account, _, err := s.account(ctx, userID)
		page = documents.Page{Files: []documents.File{}}
		if errors.Is(err, documents.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if account.Key == nil {
			return nil
		}
		page, err = s.visibleFiles(ctx, userID, account, after)
		return err
	})
	if err != nil {
		return documents.Page{}, err
	}
	return page, nil
}

func (s *Store) visibleFiles(ctx context.Context, userID string, account accountRecord, start string) (documents.Page, error) {
	page := documents.Page{Files: make([]documents.File, 0, documentPageSize)}
	for cursor := start; ; {
		records, next, err := s.db.Query(ctx, visiblePartition(userID, account.Epoch), "", cursor, documentPageSize+1-len(page.Files))
		if err != nil {
			return documents.Page{}, metadataError(ctx, err)
		}
		for _, row := range records {
			var visibility visibleRecord
			if !documents.ValidID(row.Key.ID) || row.Decode(&visibility) != nil {
				return documents.Page{}, errUnavailable
			}
			record, _, err := s.fileForAccount(ctx, userID, row.Key.ID, false, &account)
			if errors.Is(err, documents.ErrNotFound) {
				continue
			}
			if err != nil {
				return documents.Page{}, err
			}
			if visibility.Owned != (record.File.Owner == userID) {
				return documents.Page{}, errUnavailable
			}
			if len(page.Files) == documentPageSize {
				page.Next = page.Files[documentPageSize-1].ID
				return page, nil
			}
			record.File.Metadata, record.File.Envelope = "", nil
			page.Files = append(page.Files, record.File)
		}
		if next == "" {
			return page, nil
		}
		cursor = next
	}
}

func (s *Store) readGrant(ctx context.Context, id, recipient string) (storedGrant, error) {
	grant := storedGrant{key: grantKey(id, recipient)}
	version, err := s.db.Get(ctx, grant.key, &grant.grant)
	if errors.Is(err, dynamo.ErrNotFound) {
		return storedGrant{}, documents.ErrNotFound
	}
	if err != nil {
		return storedGrant{}, metadataError(ctx, err)
	}
	if !validStoredGrant(grant.grant) {
		return storedGrant{}, errUnavailable
	}
	grant.revision = version
	return grant, nil
}

func validStoredGrant(grant grantRecord) bool {
	return documents.ValidID(grant.Epoch) && documents.ValidateEnvelope(grant.Envelope) == nil
}

func validGrantFor(grant grantRecord, account accountRecord) (bool, error) {
	if account.Key == nil || grant.Epoch != account.Epoch {
		return false, nil
	}
	if grant.Envelope.KeyID != account.Key.KeyID {
		return false, errUnavailable
	}
	return true, nil
}

func (s *Store) grantLive(ctx context.Context, row storedGrant) (bool, error) {
	account, _, err := s.account(ctx, row.key.ID)
	if errors.Is(err, documents.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return validGrantFor(row.grant, account)
}

func (s *Store) readGrants(ctx context.Context, file documents.File) ([]storedGrant, error) {
	var grants []storedGrant
	for cursor := ""; ; {
		records, next, err := s.db.Query(ctx, grantKey(file.ID, file.Owner).Partition, "", cursor, min(1000, s.limits.MaxRecipients+1-len(grants)))
		if err != nil {
			return nil, metadataError(ctx, err)
		}
		for _, record := range records {
			var grant grantRecord
			if len(grants) == s.limits.MaxRecipients || record.Key.ID == file.Owner || !documents.ValidUserID(record.Key.ID) ||
				record.Decode(&grant) != nil || !validStoredGrant(grant) {
				return nil, errUnavailable
			}
			grants = append(grants, storedGrant{key: record.Key, revision: record.Version, grant: grant})
		}
		if next == "" {
			return grants, nil
		}
		cursor = next
	}
}

func (s *Store) visibilityVersion(ctx context.Context, key dynamo.Key) (string, error) {
	var visibility visibleRecord
	version, err := s.db.Get(ctx, key, &visibility)
	if errors.Is(err, dynamo.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", metadataError(ctx, err)
	}
	if visibility.Owned {
		return "", errUnavailable
	}
	return version, nil
}

func (s *Store) clearGrantVisibility(ctx context.Context, view *snapshot, fileID string, previous storedGrant) error {
	key := visibleKey(previous.key.ID, previous.grant.Epoch, fileID)
	version, err := s.visibilityVersion(ctx, key)
	if err != nil {
		return err
	}
	if version != "" {
		view.mutations = append(view.mutations, dynamo.Mutation{Key: key, Version: version, Delete: true})
	}
	return nil
}

func (s *Store) makeGrantRoom(ctx context.Context, view *snapshot, file documents.File) error {
	grants, err := s.readGrants(ctx, file)
	if err != nil {
		return err
	}
	if len(grants) < s.limits.MaxRecipients {
		return nil
	}
	for _, grant := range grants {
		live, err := s.grantLive(ctx, grant)
		if err != nil {
			return err
		}
		if live {
			continue
		}
		if err := s.clearGrantVisibility(ctx, view, file.ID, grant); err != nil {
			return err
		}
		view.mutations = append(view.mutations, dynamo.Mutation{Key: grant.key, Version: grant.revision, Delete: true})
		return nil
	}
	return documents.ErrQuota
}

// Share adds an immutable read-only grant for the recipient's current
// registered key. Only the owner can publish a grant for a committed file.
func (s *Store) Share(ctx context.Context, userID, id, recipient string, envelope documents.Envelope) error {
	if s == nil {
		return errUnavailable
	}
	if !documents.ValidUserID(recipient) || recipient == userID || documents.ValidateEnvelope(envelope) != nil {
		return documents.ErrInvalid
	}
	return s.run(ctx, func(ctx context.Context, view *snapshot) error {
		file, _, err := s.fileFor(ctx, userID, id, true)
		if err != nil {
			return err
		}
		if file.File.State != "ready" {
			return documents.ErrConflict
		}
		account, _, err := s.account(ctx, recipient)
		if err != nil {
			return err
		}
		if account.Key == nil {
			return documents.ErrNotFound
		}
		if account.Key.KeyID != envelope.KeyID {
			return documents.ErrConflict
		}
		key := visibleKey(recipient, account.Epoch, id)
		visible, err := s.visibilityVersion(ctx, key)
		if err != nil {
			return err
		}
		previous, err := s.readGrant(ctx, id, recipient)
		switch {
		case errors.Is(err, documents.ErrNotFound):
			if err := s.makeGrantRoom(ctx, view, file.File); err != nil {
				return err
			}
		case err != nil:
			return err
		case previous.grant.Epoch == account.Epoch:
			if previous.grant.Envelope != envelope {
				return documents.ErrConflict
			}
			if visible == "" {
				return errUnavailable
			}
			return nil
		default:
			if err := s.clearGrantVisibility(ctx, view, id, previous); err != nil {
				return err
			}
		}
		if visible != "" {
			return errUnavailable
		}
		view.mutations = append(view.mutations,
			dynamo.Mutation{Key: grantKey(id, recipient), Version: previous.revision, Value: grantRecord{Epoch: account.Epoch, Envelope: envelope}},
			dynamo.Mutation{Key: key, Value: visibleRecord{Owned: false}},
		)
		return nil
	})
}

// Recipients returns the active grantee IDs in order, excluding the owner.
func (s *Store) Recipients(ctx context.Context, userID, id string) ([]string, error) {
	if s == nil {
		return nil, errUnavailable
	}
	var recipients []string
	err := s.run(ctx, func(ctx context.Context, _ *snapshot) error {
		recipients = []string{}
		file, _, err := s.fileFor(ctx, userID, id, true)
		if err != nil || file.File.State != "ready" {
			return err
		}
		grants, err := s.readGrants(ctx, file.File)
		if err != nil {
			return err
		}
		for _, grant := range grants {
			live, err := s.grantLive(ctx, grant)
			if err != nil {
				return err
			}
			if live {
				recipients = append(recipients, grant.key.ID)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return recipients, nil
}

// Revoke removes the named grant and its visibility index in one transaction.
func (s *Store) Revoke(ctx context.Context, userID, id, recipient string) error {
	if s == nil {
		return errUnavailable
	}
	if !documents.ValidUserID(recipient) || recipient == userID {
		return documents.ErrInvalid
	}
	return s.run(ctx, func(ctx context.Context, view *snapshot) error {
		if _, _, err := s.fileFor(ctx, userID, id, true); err != nil {
			return err
		}
		previous, err := s.readGrant(ctx, id, recipient)
		if errors.Is(err, documents.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := s.clearGrantVisibility(ctx, view, id, previous); err != nil {
			return err
		}
		view.mutations = append(view.mutations, dynamo.Mutation{
			Key: previous.key, Version: previous.revision, Delete: true,
		})
		return nil
	})
}
