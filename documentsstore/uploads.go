package documentsstore

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

const maxCiphertextChunk = documents.ChunkSize + 16

func validAllocation(size int64, chunks int, maxBytes int64) bool {
	if size < 16 || size > maxBytes || chunks < 1 || chunks > 4096 {
		return false
	}
	last := size - int64(chunks-1)*maxCiphertextChunk
	return last >= 16 && last <= maxCiphertextChunk && (chunks == 1 || last != 16)
}

func expectedChunkSize(size int64, chunks, number int) int {
	if number < 0 || number >= chunks {
		return 0
	}
	if number == chunks-1 {
		return int(size - int64(chunks-1)*maxCiphertextChunk)
	}
	return maxCiphertextChunk
}

// Allocate reserves the encrypted size and makes an immutable file ID available
// to the client before encryption. Expired unfinished uploads release quotas.
func (s *Store) Allocate(ctx context.Context, userID string, size int64, chunks int) (documents.File, error) {
	if !documents.ValidUserID(userID) || !validAllocation(size, chunks, s.limits.MaxFileBytes) {
		return documents.File{}, documents.ErrInvalid
	}
	if ctx == nil {
		return documents.File{}, errUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	if err := s.retireExpired(ctx); err != nil {
		return documents.File{}, err
	}
	var file documents.File
	err := s.run(ctx, func(ctx context.Context, view *snapshot) error {
		owner, version, err := s.account(ctx, userID)
		if err != nil {
			return err
		}
		if owner.Key == nil {
			return documents.ErrNotFound
		}
		if owner.Usage.Files >= s.limits.MaxUserFiles || view.control.Usage.Files >= s.limits.MaxTotalFiles ||
			owner.Usage.Bytes+size > s.limits.MaxUserBytes || view.control.Usage.Bytes+size > s.limits.MaxTotalBytes {
			return documents.ErrQuota
		}
		now := s.now().Unix()
		file = documents.File{
			ID: newDocumentID(), Owner: userID, Size: size, Chunks: chunks,
			State: "uploading", CreatedAt: now, ExpiresAt: now + s.limits.UploadTTLSeconds,
		}
		owner.Usage.Files++
		owner.Usage.Bytes += size
		view.control.Usage.Files++
		view.control.Usage.Bytes += size
		view.mutations = append(view.mutations,
			dynamo.Mutation{Key: accountKey(userID), Version: version, Value: owner},
			dynamo.Mutation{Key: fileKey(file.ID), Value: fileRecord{File: file, OwnerEpoch: owner.Epoch}},
			dynamo.Mutation{Key: visibleKey(userID, owner.Epoch, file.ID), Value: visibleRecord{Owned: true}},
			dynamo.Mutation{Key: expiryKey(file.ID, file.ExpiresAt), Value: expiryRecord{File: file.ID}},
		)
		return nil
	})
	if err != nil {
		return documents.File{}, err
	}
	return file, nil
}

// PutManifest sets the owner's encrypted descriptor and envelope once.
func (s *Store) PutManifest(ctx context.Context, userID, id string, manifest documents.Manifest) error {
	if err := documents.ValidateManifest(manifest); err != nil {
		return err
	}
	return s.run(ctx, func(ctx context.Context, view *snapshot) error {
		record, version, err := s.fileFor(ctx, userID, id, true)
		if err != nil {
			return err
		}
		f := &record.File
		if f.Metadata != "" {
			if f.Metadata == manifest.Metadata && f.Envelope != nil && *f.Envelope == manifest.Envelope {
				return nil
			}
			return documents.ErrConflict
		}
		if f.State != "uploading" {
			return documents.ErrConflict
		}
		owner, _, err := s.account(ctx, userID)
		if err != nil {
			return err
		}
		if owner.Key == nil || owner.Key.KeyID != manifest.Envelope.KeyID {
			return documents.ErrConflict
		}
		f.Metadata = manifest.Metadata
		f.Envelope = &manifest.Envelope
		view.mutations = append(view.mutations, dynamo.Mutation{Key: fileKey(id), Version: version, Value: record})
		return nil
	})
}

func (s *Store) readChunk(ctx context.Context, file documents.File, number int) (chunkRecord, string, error) {
	var chunk chunkRecord
	revision, err := s.db.Get(ctx, chunkKey(file.ID, number), &chunk)
	if errors.Is(err, dynamo.ErrNotFound) {
		return chunkRecord{}, "", documents.ErrNotFound
	}
	if err != nil {
		return chunkRecord{}, "", metadataError(ctx, err)
	}
	if !documents.ValidID(chunk.Object) || chunk.Size != expectedChunkSize(file.Size, file.Chunks, number) ||
		chunk.Size < 16 || chunk.Digest == ([32]byte{}) || (!chunk.Uploaded && chunk.Version != "") {
		return chunkRecord{}, "", errUnavailable
	}
	return chunk, revision, nil
}

func (s *Store) objectKey(fileID string, number int, token string) string {
	return "vault/" + s.portal + "/files/" + fileID + "/chunks/" + strconv.Itoa(number) + "-" + token
}

// PutChunk records an upload intent before contacting S3. A completed upload
// is counted only by the transaction that publishes its verified object version.
func (s *Store) PutChunk(ctx context.Context, userID, id string, number int, ciphertext []byte) error {
	if number < 0 || len(ciphertext) < 16 || len(ciphertext) > maxCiphertextChunk {
		return documents.ErrInvalid
	}
	if ctx == nil {
		return errUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	digest := sha256.Sum256(ciphertext)
	var intent chunkRecord
	err := s.run(ctx, func(ctx context.Context, view *snapshot) error {
		record, _, err := s.fileFor(ctx, userID, id, true)
		if err != nil {
			return err
		}
		f := record.File
		want := expectedChunkSize(f.Size, f.Chunks, number)
		if want != len(ciphertext) {
			return documents.ErrInvalid
		}
		chunk, _, err := s.readChunk(ctx, f, number)
		if err == nil {
			if chunk.Digest != digest {
				return documents.ErrConflict
			}
			intent = chunk
			return nil
		}
		if !errors.Is(err, documents.ErrNotFound) {
			return err
		}
		if f.State != "uploading" {
			return documents.ErrConflict
		}
		intent = chunkRecord{Object: newDocumentID(), Digest: digest, Size: want}
		view.mutations = append(view.mutations, dynamo.Mutation{Key: chunkKey(id, number), Value: intent})
		return nil
	})
	if err != nil || intent.Uploaded {
		return err
	}
	key := s.objectKey(id, number, intent.Object)
	version, err := s.blob.put(ctx, key, ciphertext)
	if errors.Is(err, errBlobConflict) || errors.Is(err, errBlobUncertain) {
		version, err = s.blob.reconcile(ctx, key, intent.Size, digest)
	}
	if err != nil {
		return metadataError(ctx, err)
	}
	return s.run(ctx, func(ctx context.Context, view *snapshot) error {
		record, fileVersion, err := s.fileFor(ctx, userID, id, true)
		if err != nil {
			return err
		}
		chunk, chunkVersion, err := s.readChunk(ctx, record.File, number)
		if err != nil {
			return err
		}
		if chunk.Object != intent.Object || chunk.Digest != digest {
			return errUnavailable
		}
		if chunk.Uploaded {
			if chunk.Version != version {
				return errUnavailable
			}
			return nil
		}
		if record.File.State != "uploading" || record.UploadedChunks >= record.File.Chunks ||
			record.UploadedBytes+int64(chunk.Size) > record.File.Size {
			return errUnavailable
		}
		chunk.Uploaded, chunk.Version = true, version
		record.UploadedChunks++
		record.UploadedBytes += int64(chunk.Size)
		view.mutations = append(view.mutations,
			dynamo.Mutation{Key: chunkKey(id, number), Version: chunkVersion, Value: chunk},
			dynamo.Mutation{Key: fileKey(id), Version: fileVersion, Value: record},
		)
		return nil
	})
}

// Commit publishes a complete encrypted file. A staged chunk counts toward
// completion once DynamoDB records its verified S3 object version.
func (s *Store) Commit(ctx context.Context, userID, id string) error {
	return s.run(ctx, func(ctx context.Context, view *snapshot) error {
		record, version, err := s.fileFor(ctx, userID, id, true)
		if err != nil {
			return err
		}
		f := &record.File
		if f.State == "ready" {
			return nil
		}
		if f.Metadata == "" || f.Envelope == nil || record.UploadedChunks != f.Chunks || record.UploadedBytes != f.Size {
			return documents.ErrConflict
		}
		if err := s.removeExpiry(ctx, view, *f); err != nil {
			return err
		}
		f.State, f.ExpiresAt = "ready", 0
		view.mutations = append(view.mutations, dynamo.Mutation{Key: fileKey(id), Version: version, Value: record})
		return nil
	})
}

// GetChunk reads the private ciphertext object. The metadata revision is
// checked again after S3 reads before releasing bytes to the caller.
func (s *Store) GetChunk(ctx context.Context, userID, id string, number int) ([]byte, error) {
	if number < 0 {
		return nil, documents.ErrInvalid
	}
	var ciphertext []byte
	err := s.run(ctx, func(ctx context.Context, _ *snapshot) error {
		record, _, err := s.fileFor(ctx, userID, id, false)
		if err != nil {
			return err
		}
		if record.File.State != "ready" || number >= record.File.Chunks {
			return documents.ErrNotFound
		}
		chunk, _, err := s.readChunk(ctx, record.File, number)
		if err != nil || !chunk.Uploaded {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errUnavailable
		}
		ciphertext, err = s.blob.get(ctx, s.objectKey(id, number, chunk.Object), chunk.Version, chunk.Size, chunk.Digest)
		if err != nil {
			return metadataError(ctx, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ciphertext, nil
}
