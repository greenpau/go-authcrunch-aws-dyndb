// Package documentsstore persists encrypted File Vault metadata in DynamoDB
// and immutable ciphertext chunks in private S3 objects.
package documentsstore

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

type ciphertextStore interface {
	put(ctx context.Context, key string, ciphertext []byte) (string, error)
	reconcile(ctx context.Context, key string, size int, digest [32]byte) (string, error)
	get(ctx context.Context, key, version string, size int, digest [32]byte) ([]byte, error)
	retire(ctx context.Context, key string) error
}

// Store implements File Vault storage for an authenticated consumer. It
// accepts ciphertext and key envelopes only. The consumer must transactionally
// revalidate the caller's identity and bind it before invoking operations.
type Store struct {
	*metadata
	limits        documents.Config
	blob          ciphertextStore
	now           func() time.Time
	cancelCleanup context.CancelFunc
	cleanupDone   <-chan struct{}
}

type accountRecord struct {
	Backend string
	Realm   string
	Epoch   string
	Key     *documents.Key
	Usage   usage
}

type fileRecord struct {
	File           documents.File
	OwnerEpoch     string
	UploadedChunks int
	UploadedBytes  int64
	Retired        bool
}

type chunkRecord struct {
	Object   string
	Version  string
	Digest   [32]byte
	Size     int
	Uploaded bool
}

func (c *chunkRecord) UnmarshalJSON(data []byte) error {
	type fields chunkRecord
	var value struct {
		fields
		Uploaded *bool
	}
	if err := json.Unmarshal(data, &value); err != nil || value.Uploaded == nil {
		return errUnavailable
	}
	*c = chunkRecord(value.fields)
	c.Uploaded = *value.Uploaded
	return nil
}

type grantRecord struct {
	Epoch    string
	Envelope documents.Envelope
}

type visibleRecord struct {
	Owned bool
}

func (v *visibleRecord) UnmarshalJSON(data []byte) error {
	var fields struct{ Owned *bool }
	if err := json.Unmarshal(data, &fields); err != nil || fields.Owned == nil {
		return errUnavailable
	}
	v.Owned = *fields.Owned
	return nil
}

type cleanupRecord struct {
	File  string
	Owner string
	Epoch string
}

func accountKey(userID string) dynamo.Key {
	return dynamo.Key{Partition: "accounts", ID: userID}
}

func fileKey(id string) dynamo.Key {
	return dynamo.Key{Partition: "files", ID: id}
}

func expiryKey(id string, expires int64) dynamo.Key {
	return dynamo.Key{Partition: "expiry", ID: fmt.Sprintf("%019d-%s", expires, id)}
}

func visiblePartition(userID, epoch string) string {
	return "visible/" + userID + "/" + epoch
}

func visibleKey(userID, epoch, id string) dynamo.Key {
	return dynamo.Key{Partition: visiblePartition(userID, epoch), ID: id}
}

func grantKey(id, recipient string) dynamo.Key {
	return dynamo.Key{Partition: "grants/" + id, ID: recipient}
}

func chunkKey(id string, number int) dynamo.Key {
	return dynamo.Key{Partition: "chunks/" + id, ID: fmt.Sprintf("%04d", number)}
}

func retiredFileKey(id string) dynamo.Key {
	return dynamo.Key{Partition: "retired", ID: "file/" + id}
}

func retiredEpochKey(userID, epoch string) dynamo.Key {
	return dynamo.Key{Partition: "retired", ID: "epoch/" + userID + "/" + epoch}
}

// PortalID returns the stable identifier used by the File Vault crypto
// protocol. A different store binding cannot adopt this identifier.
func (s *Store) PortalID() string {
	if s == nil || s.metadata == nil {
		return ""
	}
	return s.portal
}

// Close invalidates this handle and waits for its cleanup worker. Drain HTTP
// requests before closing. Concurrent calls wait for the same worker.
func (s *Store) Close() error {
	if s != nil && s.metadata != nil {
		s.closed.Store(true)
		if s.cancelCleanup != nil {
			s.cancelCleanup()
			<-s.cleanupDone
		}
	}
	return nil
}

func (s *Store) startCleanup(interval time.Duration) {
	// The portal's startup context is independent of the store lifetime.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.cancelCleanup, s.cleanupDone = cancel, done
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				// Durable jobs survive errors and are retried by any replica.
				_ = s.Sweep(ctx, cleanupBatch)
			case <-ctx.Done():
				return
			}
		}
	}()
}
