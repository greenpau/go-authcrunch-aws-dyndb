package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
)

const (
	Kind       = "dynamodb"
	maxPayload = 65536
	maxKeys    = 128
	maxRecords = 1024
)

var (
	ErrInvalid         = errors.New("invalid DynamoDB secret record")
	ErrNotFound        = errors.New("secret not found")
	ErrUnavailable     = dynamo.ErrUnavailable
	ErrCommitUncertain = dynamo.ErrUncertain
)

// Client reads and provisions one bound JSON object.
type Client struct {
	config Config
	store  *dynamo.Store
	key    dynamo.Key
	closed atomic.Bool
}

var countKey = dynamo.Key{Partition: "metadata", ID: "count"}

// New binds to an existing DynamoDB table. The record can be provisioned later.
func New(ctx context.Context, config *Config) (*Client, error) {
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

// NewWithClient binds a record using an existing client for the same settings.
func NewWithClient(ctx context.Context, config *Config, client *dynamo.Client) (*Client, error) {
	normalized, err := validated(config)
	if err != nil {
		return nil, err
	}
	if client == nil || client.Config() != normalized.DynamoDB {
		return nil, ErrInvalid
	}
	store, err := client.Scope("secrets", "records")
	if err != nil {
		return nil, err
	}
	if err := store.CheckReady(ctx); err != nil {
		return nil, storageError(err)
	}
	return &Client{config: normalized, store: store, key: dynamo.Key{Partition: "records", ID: normalized.Record}}, nil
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

// GetConfig returns consumer metadata without the table locator or values.
func (c *Client) GetConfig() map[string]any {
	if c == nil {
		return nil
	}
	return map[string]any{"name": c.config.Name, "kind": Kind, "record": c.config.Record}
}

// GetSecrets returns a detached coherent snapshot. JSON numbers retain their
// original representation through json.Number.
func (c *Client) GetSecrets(ctx context.Context) (map[string]any, error) {
	if c == nil || c.store == nil || c.closed.Load() {
		return nil, ErrUnavailable
	}
	var data json.RawMessage
	_, err := c.store.Get(ctx, c.key, &data)
	if errors.Is(err, dynamo.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, storageError(err)
	}

	values, err := DecodeRecord(data)
	if err != nil {
		return nil, ErrUnavailable
	}
	return values, nil
}

// GetSecret selects an exact top-level field of the bound object.
func (c *Client) GetSecret(ctx context.Context, key string) (any, error) {
	if !dynamo.ValidText(key, 256) {
		return nil, ErrInvalid
	}
	values, err := c.GetSecrets(ctx)
	if err != nil {
		return nil, err
	}
	value, exists := values[key]
	if !exists {
		return nil, ErrNotFound
	}
	return value, nil
}

// GetString requires a nonempty string value.
func (c *Client) GetString(ctx context.Context, key string) (string, error) {
	value, err := c.GetSecret(ctx, key)
	if err != nil {
		return "", err
	}
	str, ok := value.(string)
	if !ok || str == "" {
		return "", ErrInvalid
	}
	return str, nil
}

// Put atomically replaces the bound object or admits a new record when there
// is capacity. This is a trusted provisioning operation.
func (c *Client) Put(ctx context.Context, values map[string]any) error {
	if c == nil || c.store == nil || c.closed.Load() {
		return ErrUnavailable
	}
	if !validRecord(values) {
		return ErrInvalid
	}
	data, err := json.Marshal(values)
	if err != nil || len(data) > maxPayload {
		return ErrInvalid
	}
	return c.update(ctx, json.RawMessage(data), false)
}

// Delete removes the bound record. Repeated deletion of an absent record succeeds.
func (c *Client) Delete(ctx context.Context) error {
	if c == nil || c.store == nil || c.closed.Load() {
		return ErrUnavailable
	}
	return c.update(ctx, nil, true)
}

func (c *Client) update(ctx context.Context, value json.RawMessage, remove bool) error {
	ctx, cancel := context.WithTimeout(ctx, c.config.DynamoDB.Timeout)
	defer cancel()
	for {
		err := c.updateOnce(ctx, value, remove)
		if !errors.Is(err, dynamo.ErrConflict) {
			return storageError(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func (c *Client) updateOnce(ctx context.Context, value json.RawMessage, remove bool) error {
	var body json.RawMessage
	version, err := c.store.Get(ctx, c.key, &body)
	missing := errors.Is(err, dynamo.ErrNotFound)
	if err != nil && !missing {
		return err
	}
	if remove && missing {
		return nil
	}

	change := dynamo.Mutation{Key: c.key, Version: version, Delete: remove}
	if !remove {
		change.Value = value
	}
	if !remove && !missing {
		return c.store.Commit(ctx, change)
	}

	var storedCount *int
	countVersion, err := c.store.Get(ctx, countKey, &storedCount)
	if err != nil && !errors.Is(err, dynamo.ErrNotFound) {
		return err
	}
	count := 0
	if err == nil {
		if storedCount == nil {
			return ErrUnavailable
		}
		count = *storedCount
	}
	if count < 0 || count > maxRecords {
		return ErrUnavailable
	}
	if remove {
		if count == 0 {
			// The zero count might have overtaken the earlier record read.
			current, err := c.store.Get(ctx, c.key, &body)
			switch {
			case errors.Is(err, dynamo.ErrNotFound):
				return nil
			case err != nil:
				return err
			case current != version:
				return dynamo.ErrConflict
			default:
				return ErrUnavailable
			}
		}
		count--
	} else {
		if count == 0 {
			if err := c.checkEmptyScope(ctx, countVersion); err != nil {
				return err
			}
		}
		if count == maxRecords {
			// Another writer may have filled the last slot with this record,
			// in which case replacement is still allowed.
			_, err := c.store.Get(ctx, c.key, &body)
			switch {
			case err == nil:
				return dynamo.ErrConflict
			case errors.Is(err, dynamo.ErrNotFound):
				return ErrUnavailable
			default:
				return err
			}
		}
		count++
	}
	return c.store.Commit(ctx, change, dynamo.Mutation{Key: countKey, Version: countVersion, Value: count})
}

func (c *Client) checkEmptyScope(ctx context.Context, countVersion string) error {
	// A missing or zero counter only permits admission to an empty scope.
	records, cursor, err := c.store.Query(ctx, c.key.Partition, "", "", 1)
	if err != nil || len(records) == 0 && cursor == "" {
		return err
	}
	// Another process may have admitted a record after we read the counter.
	current, err := c.store.Get(ctx, countKey, new(json.RawMessage))
	if err != nil && !errors.Is(err, dynamo.ErrNotFound) {
		return err
	}
	if current != countVersion {
		return dynamo.ErrConflict
	}
	return ErrUnavailable
}

func storageError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), errors.Is(err, ErrCommitUncertain):
		return err
	default:
		return ErrUnavailable
	}
}

// Close retires this reader without altering persisted records. Other readers
// that share the DynamoDB client remain usable.
func (c *Client) Close() error {
	if c != nil {
		c.closed.Store(true)
	}
	return nil
}
