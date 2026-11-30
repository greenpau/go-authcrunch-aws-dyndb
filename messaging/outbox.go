package messaging

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	authmessaging "github.com/greenpau/go-authcrunch/pkg/messaging"
)

const (
	Kind          = "dynamodb"
	maxMessages   = 1000
	maxPayload    = 65536
	leaseDuration = 60 * time.Second
)

var (
	ErrInvalid         = errors.New("invalid DynamoDB outbox input")
	ErrFull            = errors.New("DynamoDB outbox is full")
	ErrEmpty           = errors.New("DynamoDB outbox has no available message")
	ErrLease           = errors.New("DynamoDB outbox lease invalid")
	ErrUnavailable     = dynamo.ErrUnavailable
	ErrCommitUncertain = dynamo.ErrUncertain
)

// Message is a detached worker snapshot. Lease and LeaseExpiresAt are private
// acknowledgement material. Lease expiry is committed in Unix seconds.
type Message struct {
	ID             int64    `json:"id" xml:"id" yaml:"id"`
	Subject        string   `json:"subject" xml:"subject" yaml:"subject"`
	Body           string   `json:"body" xml:"body" yaml:"body"`
	Recipients     []string `json:"recipients" xml:"recipients" yaml:"recipients"`
	CreatedAt      int64    `json:"created_at" xml:"created_at" yaml:"created_at"`
	Lease          string   `json:"-" xml:"-" yaml:"-"`
	LeaseExpiresAt int64    `json:"-" xml:"-" yaml:"-"`
}

type messageRecord struct {
	Message     Message  `json:"message"`
	LeaseDigest [32]byte `json:"lease_digest"`
	LeaseUntil  int64    `json:"lease_until"`
}

type queueState struct {
	Count  int   `json:"count"`
	LastID int64 `json:"last_id"`
}

var stateKey = dynamo.Key{Partition: "metadata", ID: "queue_state"}

// Outbox provides durable queue acceptance. The caller manages delivery workers
// and drains them before closing the handle.
type Outbox struct {
	config    Config
	store     *dynamo.Store
	partition string
	closed    atomic.Bool
}

// New opens a named outbox from an existing DynamoDB table.
func New(ctx context.Context, config *Config) (*Outbox, error) {
	normalized, err := validated(config)
	if err != nil {
		return nil, err
	}
	client, err := dynamo.Open(ctx, normalized.DynamoDB)
	if err != nil {
		return nil, err
	}
	return NewWithClient(ctx, &normalized, client)
}

// NewWithClient opens a named outbox using a client for the same settings.
func NewWithClient(ctx context.Context, config *Config, client *dynamo.Client) (*Outbox, error) {
	normalized, err := validated(config)
	if err != nil {
		return nil, err
	}
	if client == nil || client.Config() != normalized.DynamoDB {
		return nil, ErrInvalid
	}
	store, err := client.Scope("messaging", "outbox")
	if err != nil {
		return nil, err
	}
	if err := store.CheckReady(ctx); err != nil {
		return nil, translateError(err)
	}
	outbox := &Outbox{config: normalized, store: store, partition: "queue/" + normalized.Name}
	if err := outbox.CheckReady(ctx); err != nil {
		return nil, err
	}
	return outbox, nil
}

func validated(config *Config) (Config, error) {
	if config == nil {
		return Config{}, ErrInvalid
	}
	value := *config
	if err := value.Validate(); err != nil {
		return Config{}, err
	}
	return value, nil
}

// Validate checks immutable settings without storage I/O.
func (o *Outbox) Validate() error {
	if o == nil || o.store == nil || o.closed.Load() {
		return ErrUnavailable
	}
	value := o.config
	return value.Validate()
}

// CheckReady checks DynamoDB without changing messages or leases.
func (o *Outbox) CheckReady(ctx context.Context) error {
	if err := o.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, o.config.DynamoDB.Timeout)
	defer cancel()
	return retryConflicts(ctx, func() error {
		_, _, err := o.readState(ctx)
		return err
	})
}

// Kind identifies the durable queue backend.
func (o *Outbox) Kind() string { return Kind }

// AsMap returns detached metadata without table locators or payloads.
func (o *Outbox) AsMap() map[string]any {
	if o == nil {
		return nil
	}
	return map[string]any{"name": o.config.Name, "kind": Kind}
}

// Send accepts work through AuthCrunch's messaging.Provider interface.
func (o *Outbox) Send(input *authmessaging.SendInput) error {
	return o.SendContext(context.Background(), input)
}

// SendContext succeeds after durable acceptance. Reconcile uncertain writes
// before repeating submission, since a caller retry can duplicate work.
func (o *Outbox) SendContext(ctx context.Context, input *authmessaging.SendInput) error {
	if err := o.Validate(); err != nil {
		return err
	}
	if input == nil || input.Credentials != nil {
		return ErrInvalid
	}
	value := messageRecord{Message: Message{
		Subject: input.Subject, Body: input.Body, Recipients: slices.Clone(input.Recipients),
	}}
	if err := validateMessage(value.Message); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, o.config.DynamoDB.Timeout)
	defer cancel()
	return retryConflicts(ctx, func() error {
		state, version, err := o.readState(ctx)
		if err != nil {
			return err
		}
		if state.Count == maxMessages || state.LastID == math.MaxInt64 {
			return ErrFull
		}
		state.Count++
		state.LastID++
		value.Message.ID = state.LastID
		value.Message.CreatedAt = time.Now().Unix()
		return o.store.Commit(ctx,
			dynamo.Mutation{Key: stateKey, Version: version, Value: state},
			dynamo.Mutation{Key: o.messageKey(state.LastID), Value: value},
		)
	})
}

// Claim leases the first available message in committed queue order. A worker
// must finish within the returned deadline. Expiry makes work available again.
func (o *Outbox) Claim(ctx context.Context) (*Message, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, o.config.DynamoDB.Timeout)
	defer cancel()
	var message *Message
	err := retryConflicts(ctx, func() error {
		var err error
		message, err = o.claimOnce(ctx)
		return err
	})
	return message, err
}

func (o *Outbox) claimOnce(ctx context.Context) (*Message, error) {
	state, stateVersion, err := o.readState(ctx)
	if err != nil {
		return nil, err
	}
	if state.Count == 0 {
		return nil, ErrEmpty
	}
	now := time.Now()
	for cursor := ""; ; {
		records, next, err := o.store.Query(ctx, o.partition, "", cursor, 32)
		if err != nil {
			return nil, err
		}
		for _, row := range records {
			var record messageRecord
			if err := row.Decode(&record); err != nil || !o.validRecord(row.Key, record) {
				return nil, ErrUnavailable
			}
			if record.LeaseUntil > now.Unix() {
				continue
			}
			lease := rand.Text()
			record.LeaseDigest = sha256.Sum256([]byte(lease))
			record.LeaseUntil = time.Now().Add(leaseDuration).Unix()
			// Admission and release can make earlier work visible while pages
			// are being read. Recheck the queue state before publishing a claim.
			if err := o.store.Commit(ctx,
				dynamo.Mutation{Key: stateKey, Version: stateVersion, Check: true},
				dynamo.Mutation{Key: row.Key, Version: row.Version, Value: record},
			); err != nil {
				return nil, err
			}
			if time.Now().Unix() >= record.LeaseUntil {
				return nil, ErrLease
			}
			record.Message.Lease = lease
			record.Message.LeaseExpiresAt = record.LeaseUntil
			return &record.Message, nil
		}
		if next == "" {
			return nil, ErrEmpty
		}
		cursor = next
	}
}

// Acknowledge deletes a delivered message only if the current lease matches.
func (o *Outbox) Acknowledge(ctx context.Context, id int64, lease string) error {
	return o.finish(ctx, id, lease, true)
}

// Release immediately clears the current matching lease.
func (o *Outbox) Release(ctx context.Context, id int64, lease string) error {
	return o.finish(ctx, id, lease, false)
}

func (o *Outbox) finish(ctx context.Context, id int64, lease string, remove bool) error {
	if err := o.Validate(); err != nil {
		return err
	}
	if id <= 0 || !dynamo.ValidText(lease, 128) || len(lease) < 26 {
		return ErrLease
	}
	ctx, cancel := context.WithTimeout(ctx, o.config.DynamoDB.Timeout)
	defer cancel()
	key := o.messageKey(id)
	hash := sha256.Sum256([]byte(lease))
	return retryConflicts(ctx, func() error {
		var record messageRecord
		version, err := o.store.Get(ctx, key, &record)
		if errors.Is(err, dynamo.ErrNotFound) {
			return ErrLease
		}
		if err != nil {
			return err
		}
		if !o.validRecord(key, record) {
			return ErrUnavailable
		}
		expires := time.Unix(record.LeaseUntil, 0)
		if !time.Now().Before(expires) || subtle.ConstantTimeCompare(record.LeaseDigest[:], hash[:]) != 1 {
			return ErrLease
		}
		leaseCtx, cancel := context.WithDeadline(ctx, expires)
		defer cancel()
		state, stateVersion, err := o.readState(leaseCtx)
		if err != nil {
			return err
		}
		if state.Count == 0 || id > state.LastID {
			// The state read may have overtaken another acknowledgement.
			// Retry from the message to distinguish a stale lease.
			return dynamo.ErrConflict
		}
		change := dynamo.Mutation{Key: key, Version: version, Delete: remove}
		if remove {
			state.Count--
		} else {
			record.LeaseDigest = [32]byte{}
			record.LeaseUntil = 0
			change.Value = record
		}
		err = o.store.Commit(leaseCtx, change, dynamo.Mutation{Key: stateKey, Version: stateVersion, Value: state})
		if err == nil && !time.Now().Before(expires) {
			return errors.Join(ErrCommitUncertain, ErrLease)
		}
		return err
	})
}

func (o *Outbox) validRecord(key dynamo.Key, record messageRecord) bool {
	return key == o.messageKey(record.Message.ID) && record.Message.ID > 0 && record.Message.CreatedAt > 0 &&
		validateMessage(record.Message) == nil &&
		((record.LeaseUntil == 0 && record.LeaseDigest == [32]byte{}) || (record.LeaseUntil > 0 && record.LeaseDigest != [32]byte{}))
}

func (o *Outbox) messageKey(id int64) dynamo.Key {
	return dynamo.Key{Partition: o.partition, ID: fmt.Sprintf("%020d", id)}
}

func (o *Outbox) readState(ctx context.Context) (queueState, string, error) {
	// Use pointer fields to distinguish a present zero from null or omitted
	// metadata. Only a missing row can use first-use defaults.
	var stored struct {
		Count  *int   `json:"count"`
		LastID *int64 `json:"last_id"`
	}
	version, err := o.store.Get(ctx, stateKey, &stored)
	if errors.Is(err, dynamo.ErrNotFound) {
		return queueState{}, "", o.checkEmptyPartition(ctx, "")
	}
	if err != nil {
		return queueState{}, "", err
	}
	if stored.Count == nil || stored.LastID == nil {
		return queueState{}, "", ErrUnavailable
	}
	state := queueState{Count: *stored.Count, LastID: *stored.LastID}
	if state.Count < 0 || state.Count > maxMessages || state.LastID < int64(state.Count) {
		return queueState{}, "", ErrUnavailable
	}
	if state.Count == 0 {
		if err := o.checkEmptyPartition(ctx, version); err != nil {
			return queueState{}, "", err
		}
	}
	return state, version, nil
}

func (o *Outbox) checkEmptyPartition(ctx context.Context, version string) error {
	rows, cursor, err := o.store.Query(ctx, o.partition, "", "", 1)
	if err != nil || len(rows) == 0 && cursor == "" {
		return err
	}
	// A producer may have admitted a message since we read the counter.
	current, err := o.store.Get(ctx, stateKey, new(json.RawMessage))
	if err != nil && !errors.Is(err, dynamo.ErrNotFound) {
		return err
	}
	if current != version {
		return dynamo.ErrConflict
	}
	return ErrUnavailable
}

func validateMessage(m Message) error {
	if !dynamo.ValidText(m.Subject, 512) || m.Body == "" || len(m.Body) > 60000 ||
		!utf8.ValidString(m.Body) || strings.ContainsRune(m.Body, 0) || len(m.Recipients) == 0 || len(m.Recipients) > 16 {
		return ErrInvalid
	}
	for _, recipient := range m.Recipients {
		if !validMailAddress(recipient) {
			return ErrInvalid
		}
	}
	m.ID, m.CreatedAt = 0, 0
	payload, err := json.Marshal(m)
	if err != nil || len(payload) > maxPayload {
		return ErrInvalid
	}
	return nil
}

func retryConflicts(ctx context.Context, attempt func() error) error {
	for {
		err := attempt()
		if !errors.Is(err, dynamo.ErrConflict) {
			return translateError(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func translateError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrFull), errors.Is(err, ErrEmpty), errors.Is(err, ErrLease),
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), errors.Is(err, ErrCommitUncertain):
		return err
	default:
		return ErrUnavailable
	}
}

// Close retires this handle without deleting messages or changing leases.
func (o *Outbox) Close() error {
	if o != nil {
		o.closed.Store(true)
	}
	return nil
}

var _ authmessaging.Provider = (*Outbox)(nil)
