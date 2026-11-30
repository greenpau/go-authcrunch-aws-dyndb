package documentsstore

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

type expiryRecord struct {
	File string
}

func (s *Store) removeExpiry(ctx context.Context, view *snapshot, file documents.File) error {
	key := expiryKey(file.ID, file.ExpiresAt)
	var index expiryRecord
	revision, err := s.db.Get(ctx, key, &index)
	if err != nil {
		return metadataError(ctx, err)
	}
	if index.File != file.ID {
		return errUnavailable
	}
	view.mutations = append(view.mutations, dynamo.Mutation{Key: key, Version: revision, Delete: true})
	return nil
}

// Delete revokes access and releases quota atomically. A durable cleanup job
// fences each S3 object and removes physical ciphertext after retirement.
func (s *Store) Delete(ctx context.Context, userID, id string) error {
	return s.run(ctx, func(ctx context.Context, view *snapshot) error {
		record, revision, err := s.fileFor(ctx, userID, id, true)
		if err != nil {
			return err
		}
		return s.retire(ctx, view, record, revision)
	})
}

func (s *Store) retire(ctx context.Context, view *snapshot, record fileRecord, revision string) error {
	f := record.File
	owner, ownerVersion, err := s.account(ctx, f.Owner)
	if err != nil {
		return errUnavailable
	}
	if owner.Epoch == record.OwnerEpoch {
		if owner.Usage.Files < 1 || owner.Usage.Bytes < f.Size ||
			view.control.Usage.Files < 1 || view.control.Usage.Bytes < f.Size {
			return errUnavailable
		}
		owner.Usage.Files--
		owner.Usage.Bytes -= f.Size
		view.control.Usage.Files--
		view.control.Usage.Bytes -= f.Size
		if !owner.Usage.valid() || !view.control.Usage.valid() {
			return errUnavailable
		}
		view.mutations = append(view.mutations, dynamo.Mutation{Key: accountKey(f.Owner), Version: ownerVersion, Value: owner})
	}
	if f.State == "uploading" {
		if err := s.removeExpiry(ctx, view, f); err != nil {
			return err
		}
	}
	if err := s.removeVisibility(ctx, view, f.Owner, record.OwnerEpoch, f.ID, true, true); err != nil {
		return err
	}
	record.Retired = true
	view.mutations = append(view.mutations,
		dynamo.Mutation{Key: fileKey(f.ID), Version: revision, Value: record},
		dynamo.Mutation{Key: retiredFileKey(f.ID), Value: cleanupRecord{File: f.ID, Owner: f.Owner, Epoch: record.OwnerEpoch}},
	)
	return nil
}

func (s *Store) removeVisibility(ctx context.Context, view *snapshot, user, epoch, id string, owned, required bool) error {
	key := visibleKey(user, epoch, id)
	var visible visibleRecord
	revision, err := s.db.Get(ctx, key, &visible)
	if !required && errors.Is(err, dynamo.ErrNotFound) {
		return nil
	}
	if err != nil {
		return metadataError(ctx, err)
	}
	if visible.Owned != owned {
		return errUnavailable
	}
	view.mutations = append(view.mutations, dynamo.Mutation{Key: key, Version: revision, Delete: true})
	return nil
}

func (s *Store) retireExpired(ctx context.Context) error {
	for {
		var retired bool
		err := s.run(ctx, func(ctx context.Context, view *snapshot) error {
			var err error
			retired, err = s.pruneOne(ctx, view)
			return err
		})
		if err != nil || !retired {
			return err
		}
	}
}

func (s *Store) pruneOne(ctx context.Context, view *snapshot) (bool, error) {
	rows, _, err := s.db.Query(ctx, "expiry", "", "", 1)
	if err != nil {
		return false, metadataError(ctx, err)
	}
	now := s.now().Unix()
	if len(rows) == 0 || rows[0].Key.ID >= expiryKey("", now+1).ID {
		return false, nil
	}
	var index expiryRecord
	if rows[0].Decode(&index) != nil || !documents.ValidID(index.File) {
		return false, errUnavailable
	}
	f, revision, err := s.readFile(ctx, index.File)
	if err != nil || f.Retired || f.File.State != "uploading" || f.File.ExpiresAt > now ||
		expiryKey(index.File, f.File.ExpiresAt) != rows[0].Key {
		return false, errUnavailable
	}
	return true, s.retire(ctx, view, f, revision)
}

type retiredChunk struct {
	row    dynamo.Key
	key    string
	record chunkRecord
}

type cleanupProgress struct {
	found bool
	job   string
	chunk *retiredChunk
}

// Sweep performs at most steps retirement operations. Repeated calls resume
// interrupted cleanup. A completed logical deletion does not depend on S3
// availability. The worker never deletes a live upload or grant.
func (s *Store) Sweep(ctx context.Context, steps int) error {
	if steps < 1 || steps > 128 {
		return documents.ErrInvalid
	}
	if ctx == nil {
		return errUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var fileAfter, epochAfter string
	var failures error
	for range steps {
		var work cleanupProgress
		err := s.run(ctx, func(ctx context.Context, view *snapshot) error {
			var err error
			work, err = s.cleanupStep(ctx, view, fileAfter, epochAfter)
			return err
		})
		if err == nil && work.chunk != nil {
			err = s.reapChunk(ctx, *work.chunk)
		}
		if err != nil {
			failures = errors.Join(failures, err)
			if work.job == "" || ctx.Err() != nil {
				return failures
			}
			// Keep the failed job durable and let independent work advance
			// before this job is retried on the next sweep.
			if strings.HasPrefix(work.job, "file/") {
				fileAfter = work.job
			} else {
				epochAfter = work.job
			}
			continue
		}
		if !work.found {
			return failures
		}
	}
	return failures
}

func (s *Store) cleanupStep(ctx context.Context, view *snapshot, fileAfter, epochAfter string) (cleanupProgress, error) {
	rows, _, err := s.db.Query(ctx, "retired", "file/", fileAfter, 1)
	if err != nil {
		return cleanupProgress{}, metadataError(ctx, err)
	}
	if len(rows) != 0 {
		chunk, err := s.cleanupFile(ctx, view, rows[0])
		return cleanupProgress{found: true, job: rows[0].Key.ID, chunk: chunk}, err
	}
	rows, _, err = s.db.Query(ctx, "retired", "epoch/", epochAfter, 1)
	if err != nil {
		return cleanupProgress{}, metadataError(ctx, err)
	}
	if len(rows) != 0 {
		return cleanupProgress{found: true, job: rows[0].Key.ID}, s.cleanupEpoch(ctx, view, rows[0])
	}
	found, err := s.pruneOne(ctx, view)
	return cleanupProgress{found: found}, err
}

func (s *Store) cleanupFile(ctx context.Context, view *snapshot, job dynamo.Record) (*retiredChunk, error) {
	var retired cleanupRecord
	if job.Decode(&retired) != nil || !documents.ValidID(retired.File) || !documents.ValidUserID(retired.Owner) ||
		!documents.ValidID(retired.Epoch) || job.Key != retiredFileKey(retired.File) {
		return nil, errUnavailable
	}
	record, revision, err := s.readFile(ctx, retired.File)
	if err != nil || !record.Retired || record.File.Owner != retired.Owner || record.OwnerEpoch != retired.Epoch {
		return nil, errUnavailable
	}
	rows, _, err := s.db.Query(ctx, chunkKey(retired.File, 0).Partition, "", "", 1)
	if err != nil {
		return nil, metadataError(ctx, err)
	}
	if len(rows) != 0 {
		number, err := strconv.Atoi(rows[0].Key.ID)
		if err != nil || number < 0 || number >= record.File.Chunks || chunkKey(retired.File, number) != rows[0].Key {
			return nil, errUnavailable
		}
		chunk, _, err := s.readChunk(ctx, record.File, number)
		if err != nil {
			return nil, err
		}
		return &retiredChunk{row: rows[0].Key, key: s.objectKey(retired.File, number, chunk.Object), record: chunk}, nil
	}
	rows, _, err = s.db.Query(ctx, grantKey(retired.File, "").Partition, "", "", 1)
	if err != nil {
		return nil, metadataError(ctx, err)
	}
	if len(rows) != 0 {
		row := rows[0]
		var grant grantRecord
		if row.Decode(&grant) != nil || !documents.ValidUserID(row.Key.ID) || !documents.ValidID(grant.Epoch) {
			return nil, errUnavailable
		}
		if err := s.removeVisibility(ctx, view, row.Key.ID, grant.Epoch, retired.File, false, false); err != nil {
			return nil, err
		}
		view.mutations = append(view.mutations, dynamo.Mutation{Key: row.Key, Version: row.Version, Delete: true})
		return nil, nil
	}
	view.mutations = append(view.mutations,
		dynamo.Mutation{Key: fileKey(retired.File), Version: revision, Delete: true},
		dynamo.Mutation{Key: job.Key, Version: job.Version, Delete: true},
	)
	return nil, nil
}

func (s *Store) reapChunk(ctx context.Context, work retiredChunk) error {
	if err := s.blob.retire(ctx, work.key); err != nil {
		return metadataError(ctx, err)
	}
	return s.run(ctx, func(ctx context.Context, view *snapshot) error {
		var current chunkRecord
		revision, err := s.db.Get(ctx, work.row, &current)
		if errors.Is(err, dynamo.ErrNotFound) {
			return nil
		}
		if err != nil {
			return metadataError(ctx, err)
		}
		if current != work.record {
			return errUnavailable
		}
		view.mutations = append(view.mutations, dynamo.Mutation{Key: work.row, Version: revision, Delete: true})
		return nil
	})
}

func (s *Store) cleanupEpoch(ctx context.Context, view *snapshot, job dynamo.Record) error {
	var retired cleanupRecord
	if job.Decode(&retired) != nil || retired.File != "" || !documents.ValidUserID(retired.Owner) ||
		!documents.ValidID(retired.Epoch) || job.Key != retiredEpochKey(retired.Owner, retired.Epoch) {
		return errUnavailable
	}
	owner, _, err := s.account(ctx, retired.Owner)
	if err != nil || owner.Epoch == retired.Epoch {
		return errUnavailable
	}
	rows, _, err := s.db.Query(ctx, visiblePartition(retired.Owner, retired.Epoch), "", "", 1)
	if err != nil {
		return metadataError(ctx, err)
	}
	if len(rows) == 0 {
		view.mutations = append(view.mutations, dynamo.Mutation{Key: job.Key, Version: job.Version, Delete: true})
		return nil
	}
	row := rows[0]
	var visible visibleRecord
	if row.Decode(&visible) != nil || !documents.ValidID(row.Key.ID) {
		return errUnavailable
	}
	id := row.Key.ID
	if visible.Owned {
		file, revision, err := s.readFile(ctx, id)
		if err != nil || file.Retired || file.File.Owner != retired.Owner || file.OwnerEpoch != retired.Epoch {
			return errUnavailable
		}
		return s.retire(ctx, view, file, revision)
	}
	// The same recipient can already have a grant for their new key. Delete
	// only the retired epoch's grant and the old reverse index.
	key := grantKey(id, retired.Owner)
	var grant grantRecord
	revision, err := s.db.Get(ctx, key, &grant)
	if err != nil && !errors.Is(err, dynamo.ErrNotFound) {
		return metadataError(ctx, err)
	}
	if err == nil && grant.Epoch == retired.Epoch {
		view.mutations = append(view.mutations, dynamo.Mutation{Key: key, Version: revision, Delete: true})
	}
	view.mutations = append(view.mutations, dynamo.Mutation{Key: row.Key, Version: row.Version, Delete: true})
	return nil
}
