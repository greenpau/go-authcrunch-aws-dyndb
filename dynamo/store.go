package dynamo

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

const (
	revisionAttr = "rev"
	payloadAttr  = "data"
)

// Store is an isolated category and plugin instance within a Client.
type Store struct {
	client *Client
	scope  string
}

// Key identifies one record. Partition groups related records for Query.
type Key struct {
	Partition string
	ID        string
}

func (k Key) valid() bool {
	return ValidText(k.Partition, 1024) && ValidText(k.ID, 1024)
}

func stringAttr(v string) types.AttributeValue { return &types.AttributeValueMemberS{Value: v} }

func attrString(v types.AttributeValue) string {
	if field, ok := v.(*types.AttributeValueMemberS); ok {
		return field.Value
	}
	return ""
}

func (s *Store) key(k Key) map[string]types.AttributeValue {
	return map[string]types.AttributeValue{PartitionKey: stringAttr(s.partition(k.Partition)), SortKey: stringAttr(k.ID)}
}

// CheckReady checks table shape and a strongly consistent read permission.
func (s *Store) CheckReady(ctx context.Context) error {
	if s == nil || s.client == nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, s.client.config.Timeout)
	defer cancel()
	if err := s.client.checkTable(ctx); err != nil {
		return err
	}
	_, err := s.client.api.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: aws.String(s.client.config.Table), ConsistentRead: aws.Bool(true),
		Key: map[string]types.AttributeValue{PartitionKey: stringAttr(s.partition("")), SortKey: stringAttr("ready")},
	})
	if err != nil {
		return backendError(ctx)
	}
	return nil
}

// Get strongly reads a record and returns its opaque version. Expiry is a
// domain decision, so Get includes records waiting for DynamoDB TTL deletion.
func (s *Store) Get(ctx context.Context, key Key, dst any) (string, error) {
	if s == nil || s.client == nil {
		return "", ErrUnavailable
	}
	if !key.valid() {
		return "", ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.client.config.Timeout)
	defer cancel()
	out, err := s.client.api.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: aws.String(s.client.config.Table), Key: s.key(key), ConsistentRead: aws.Bool(true),
	})
	if err != nil || out == nil {
		return "", backendError(ctx)
	}
	if len(out.Item) == 0 {
		return "", ErrNotFound
	}
	r, err := s.record(key.Partition, out.Item)
	if err != nil {
		return "", err
	}
	if r.Key != key {
		return "", ErrUnavailable
	}
	if err := r.Decode(dst); err != nil {
		return "", err
	}
	return r.Version, nil
}

// Record is a detached snapshot with an opaque version for conditional writes.
type Record struct {
	Key     Key
	Version string
	data    []byte
}

// Decode unmarshals the record's JSON payload into dst.
func (r Record) Decode(dst any) error {
	if json.Unmarshal(r.data, dst) != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Store) record(partition string, item map[string]types.AttributeValue) (Record, error) {
	key := Key{Partition: partition, ID: attrString(item[SortKey])}
	version := attrString(item[revisionAttr])
	data, ok := item[payloadAttr].(*types.AttributeValueMemberB)
	if !key.valid() || attrString(item[PartitionKey]) != s.partition(partition) ||
		!ValidText(version, 64) || !ok || len(data.Value) > MaxPayloadSize || !json.Valid(data.Value) {
		return Record{}, ErrUnavailable
	}
	return Record{Key: key, Version: version, data: data.Value}, nil
}

// Query strongly reads one ascending page from a partition, optionally bounded
// by a key prefix. Pass the returned cursor with the same partition and prefix.
// Multiple pages do not form a transaction snapshot.
func (s *Store) Query(ctx context.Context, partition, prefix, cursor string, limit int) ([]Record, string, error) {
	if s == nil || s.client == nil {
		return nil, "", ErrUnavailable
	}
	if !ValidText(partition, 1024) || (prefix != "" && !ValidText(prefix, 1024)) ||
		(cursor != "" && (!ValidText(cursor, 1024) || !strings.HasPrefix(cursor, prefix))) ||
		limit < 1 || limit > 1000 {
		return nil, "", ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.client.config.Timeout)
	defer cancel()
	in := &dynamodb.QueryInput{
		TableName: aws.String(s.client.config.Table), ConsistentRead: aws.Bool(true), Limit: aws.Int32(int32(limit)),
		KeyConditionExpression:    aws.String("#pk = :pk"),
		ExpressionAttributeNames:  map[string]string{"#pk": PartitionKey},
		ExpressionAttributeValues: map[string]types.AttributeValue{":pk": stringAttr(s.partition(partition))},
	}
	if prefix != "" {
		in.KeyConditionExpression = aws.String("#pk = :pk AND begins_with(#sk, :prefix)")
		in.ExpressionAttributeNames["#sk"] = SortKey
		in.ExpressionAttributeValues[":prefix"] = stringAttr(prefix)
	}
	if cursor != "" {
		in.ExclusiveStartKey = s.key(Key{Partition: partition, ID: cursor})
	}
	out, err := s.client.api.Query(ctx, in)
	if err != nil || out == nil {
		return nil, "", backendError(ctx)
	}
	records := make([]Record, 0, len(out.Items))
	last := cursor
	for _, item := range out.Items {
		r, err := s.record(partition, item)
		if err != nil || r.Key.ID <= last || !strings.HasPrefix(r.Key.ID, prefix) {
			return nil, "", ErrUnavailable
		}
		records = append(records, r)
		last = r.Key.ID
	}
	if len(out.LastEvaluatedKey) == 0 {
		return records, "", nil
	}
	next := attrString(out.LastEvaluatedKey[SortKey])
	if !ValidText(next, 1024) || next <= cursor || next < last || !strings.HasPrefix(next, prefix) ||
		attrString(out.LastEvaluatedKey[PartitionKey]) != s.partition(partition) {
		return nil, "", ErrUnavailable
	}
	return records, next, nil
}

// Mutation specifies a record precondition and an action. Empty Version
// requires absence. Check performs only the precondition. Delete requires a
// current version. ExpiresAt is an optional physical cleanup hint on writes.
type Mutation struct {
	Key       Key
	Version   string
	Value     any
	Delete    bool
	Check     bool
	ExpiresAt time.Time
}

// Commit applies all mutations to this scope in one DynamoDB transaction.
func (s *Store) Commit(ctx context.Context, changes ...Mutation) error {
	if s == nil || s.client == nil {
		return ErrUnavailable
	}
	if len(changes) == 0 || len(changes) > 100 {
		return ErrInvalid
	}
	items := make([]types.TransactWriteItem, 0, len(changes))
	seen := make(map[Key]bool, len(changes))
	table := aws.String(s.client.config.Table)
	token := rand.Text()
	var total int
	for _, ch := range changes {
		if !ch.Key.valid() || seen[ch.Key] || (ch.Version != "" && !ValidText(ch.Version, 64)) {
			return ErrInvalid
		}
		seen[ch.Key] = true
		key := s.key(ch.Key)
		condition := aws.String("attribute_not_exists(#pk)")
		names := map[string]string{"#pk": PartitionKey}
		var values map[string]types.AttributeValue
		if ch.Version != "" {
			condition = aws.String("#rev = :rev")
			names = map[string]string{"#rev": revisionAttr}
			values = map[string]types.AttributeValue{":rev": stringAttr(ch.Version)}
		}
		switch {
		case ch.Check:
			if ch.Delete || ch.Value != nil || !ch.ExpiresAt.IsZero() {
				return ErrInvalid
			}
			items = append(items, types.TransactWriteItem{ConditionCheck: &types.ConditionCheck{
				TableName: table, Key: key, ConditionExpression: condition,
				ExpressionAttributeNames: names, ExpressionAttributeValues: values,
			}})
		case ch.Delete:
			if ch.Version == "" || ch.Value != nil || !ch.ExpiresAt.IsZero() {
				return ErrInvalid
			}
			items = append(items, types.TransactWriteItem{Delete: &types.Delete{
				TableName: table, Key: key, ConditionExpression: condition,
				ExpressionAttributeNames: names, ExpressionAttributeValues: values,
			}})
		default:
			data, err := json.Marshal(ch.Value)
			if err != nil || ch.Value == nil || len(data) > MaxPayloadSize || (!ch.ExpiresAt.IsZero() && ch.ExpiresAt.Unix() <= 0) {
				return ErrInvalid
			}
			total += len(data) + len(ch.Key.ID) + 256
			if total > 4*1024*1024 {
				return ErrInvalid
			}
			key[revisionAttr] = stringAttr(token)
			key[payloadAttr] = &types.AttributeValueMemberB{Value: data}
			if !ch.ExpiresAt.IsZero() {
				key[TTLAttribute] = &types.AttributeValueMemberN{Value: strconv.FormatInt(ch.ExpiresAt.Unix(), 10)}
			}
			items = append(items, types.TransactWriteItem{Put: &types.Put{
				TableName: table, Item: key, ConditionExpression: condition,
				ExpressionAttributeNames: names, ExpressionAttributeValues: values,
			}})
		}
	}
	ctx, cancel := context.WithTimeout(ctx, s.client.config.Timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := s.client.api.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: items, ClientRequestToken: aws.String(token),
	}, func(options *dynamodb.Options) {
		options.APIOptions = append(options.APIOptions, preserveWriteUncertainty)
	})
	result := writeError(ctx, err)
	var canceled *types.TransactionCanceledException
	if errors.Is(result, ErrUnavailable) && errors.As(err, &canceled) && len(canceled.CancellationReasons) == 0 &&
		s.hasStalePrecondition(ctx, changes) {
		return ErrConflict
	}
	return result
}

// DynamoDB can omit details for a transaction it rolled back. Check the
// preconditions with strong reads before classifying the failure as contention.
func (s *Store) hasStalePrecondition(ctx context.Context, changes []Mutation) bool {
	for _, change := range changes {
		var value json.RawMessage
		revision, err := s.Get(ctx, change.Key, &value)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return false
		}
		if revision != change.Version {
			return true
		}
	}
	return false
}

func preserveWriteUncertainty(stack *middleware.Stack) error {
	return stack.Finalize.Insert(middleware.FinalizeMiddlewareFunc("PreserveWriteUncertainty", func(
		ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler,
	) (middleware.FinalizeOutput, middleware.Metadata, error) {
		out, metadata, err := next.HandleFinalize(ctx, in)
		if err != nil {
			// A successful request with the same token resolves ambiguity. A
			// later rejection cannot establish what happened to an earlier write.
			attempts, _ := retry.GetAttemptResults(metadata)
			for _, attempt := range attempts.Results {
				if attempt.Retried && errors.Is(writeError(ctx, attempt.Err), ErrUncertain) {
					return out, metadata, ErrUncertain
				}
			}
		}
		return out, metadata, err
	}), "Retry", middleware.Before)
}

func writeError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var response *smithyhttp.ResponseError
	hasResponse := errors.As(err, &response)
	if hasResponse && (response.HTTPStatusCode() >= http.StatusInternalServerError || response.HTTPStatusCode() == http.StatusRequestTimeout) {
		// A server failure or timeout leaves transaction outcome uncertain
		// even when the response body describes a conditional rejection.
		return errors.Join(ErrUncertain, ctx.Err())
	}
	var canceled *types.TransactionCanceledException
	if errors.As(err, &canceled) {
		conflict := false
		for _, reason := range canceled.CancellationReasons {
			switch aws.ToString(reason.Code) {
			case "None", "":
			case "ConditionalCheckFailed", "TransactionConflict":
				conflict = true
			default:
				return ErrUnavailable
			}
		}
		if conflict {
			return ErrConflict
		}
		return ErrUnavailable
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "TransactionConflictException", "ConditionalCheckFailedException":
			return ErrConflict
		case "TransactionInProgressException", "IdempotentParameterMismatchException", "RequestTimeout", "RequestTimeoutException":
			return errors.Join(ErrUncertain, ctx.Err())
		}
		if hasResponse {
			return ErrUnavailable
		}
	}
	return errors.Join(ErrUncertain, ctx.Err())
}
