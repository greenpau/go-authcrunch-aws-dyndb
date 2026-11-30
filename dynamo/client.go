package dynamo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

type service interface {
	DescribeTable(context.Context, *dynamodb.DescribeTableInput, ...func(*dynamodb.Options)) (*dynamodb.DescribeTableOutput, error)
	GetItem(context.Context, *dynamodb.GetItemInput, ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error)
	Query(context.Context, *dynamodb.QueryInput, ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error)
	TransactWriteItems(context.Context, *dynamodb.TransactWriteItemsInput, ...func(*dynamodb.Options)) (*dynamodb.TransactWriteItemsOutput, error)
}

// Client shares an AWS client across independent plugin scopes. AWS credentials
// are obtained through the default AWS SDK credential provider chain.
type Client struct {
	config Config
	api    service
}

type dynamoHTTPClient struct{ *http.Client }

func (c dynamoHTTPClient) Do(req *http.Request) (*http.Response, error) {
	if _, ok := req.Body.(io.WriterTo); ok && req.Body != http.NoBody {
		// Smithy can close the request body as soon as it receives response
		// headers. Its WriteTo then returns EOF, which net/http treats as a
		// write failure when checking for trailing bytes. Ordinary Read
		// treats EOF as successful exhaustion and keeps the response readable.
		req = req.Clone(req.Context())
		req.Body = struct{ io.ReadCloser }{req.Body}
	}
	return c.Client.Do(req)
}

// Open verifies an existing table and constructs a client. The table is
// provisioned separately by the operator.
func Open(ctx context.Context, cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	loadCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	var opts []func(*config.LoadOptions) error
	if cfg.Region != "" {
		opts = append(opts, config.WithRegion(cfg.Region))
	}
	awsConfig, err := config.LoadDefaultConfig(loadCtx, opts...)
	if err != nil {
		return nil, backendError(loadCtx)
	}
	if awsConfig.Region == "" {
		return nil, errors.Join(ErrConfig, errors.New("AWS region is required"))
	}
	var redirectPolicySet bool
	api := dynamodb.NewFromConfig(awsConfig, func(o *dynamodb.Options) {
		// Endpoint selection is explicit at the plugin boundary. Ignore a
		// DynamoDB endpoint inherited via the SDK's shared configuration.
		o.BaseEndpoint = nil
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
		}
		// DynamoDB operations are signed for the resolved endpoint. Keep each
		// HTTP request there, including redirects that preserve the method.
		// Freeze the resolved SDK client to keep its CA bundle and timeouts.
		builder, ok := o.HTTPClient.(*awshttp.BuildableClient)
		if !ok {
			return
		}
		httpClient, ok := builder.Freeze().(*http.Client)
		if !ok {
			return
		}
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		o.HTTPClient = dynamoHTTPClient{httpClient}
		redirectPolicySet = true
	})
	if !redirectPolicySet {
		return nil, ErrUnavailable
	}
	client := &Client{config: cfg, api: api}
	if err := client.CheckReady(loadCtx); err != nil {
		return nil, err
	}
	return client, nil
}

// Config returns a detached, normalized copy of the connector configuration.
func (c *Client) Config() Config { return c.config }

// CheckReady checks the key schema and table status.
func (c *Client) CheckReady(ctx context.Context) error {
	if c == nil || c.api == nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, c.config.Timeout)
	defer cancel()
	return c.checkTable(ctx)
}

func (c *Client) checkTable(ctx context.Context) error {
	desc, err := c.api.DescribeTable(ctx, &dynamodb.DescribeTableInput{TableName: aws.String(c.config.Table)})
	if err != nil || desc == nil || desc.Table == nil {
		return backendError(ctx)
	}
	table := desc.Table
	if table.TableStatus != types.TableStatusActive && table.TableStatus != types.TableStatusUpdating {
		return ErrUnavailable
	}
	wantKeys := map[string]types.KeyType{PartitionKey: types.KeyTypeHash, SortKey: types.KeyTypeRange}
	if len(table.KeySchema) != len(wantKeys) {
		return ErrConfig
	}
	for _, key := range table.KeySchema {
		name := aws.ToString(key.AttributeName)
		if key.KeyType == "" || wantKeys[name] != key.KeyType {
			return ErrConfig
		}
		delete(wantKeys, name)
	}
	stringKeys := make(map[string]bool)
	for _, attr := range table.AttributeDefinitions {
		stringKeys[aws.ToString(attr.AttributeName)] = attr.AttributeType == types.ScalarAttributeTypeS
	}
	if !stringKeys[PartitionKey] || !stringKeys[SortKey] {
		return ErrConfig
	}
	// This service expects one regional authority. Replicated writes and expiry
	// across DynamoDB Global Tables have a different consistency contract.
	if len(table.Replicas) != 0 || table.GlobalTableVersion != nil {
		return ErrConfig
	}
	return nil
}

func backendError(ctx context.Context) error {
	return errors.Join(ErrUnavailable, ctx.Err())
}

// Scope creates a logical collection pinned to its category and instance name.
func (c *Client) Scope(category, name string) (*Store, error) {
	if c == nil || c.api == nil {
		return nil, ErrUnavailable
	}
	if !ValidText(category, 64) || !ValidText(name, 128) {
		return nil, ErrConfig
	}
	return &Store{client: c, scope: c.config.Namespace + "\x00" + category + "\x00" + name}, nil
}

func (s *Store) partition(partition string) string {
	digest := sha256.Sum256([]byte("authcrunch-dynamodb-v1\x00" + s.scope + "\x00" + partition))
	return "ac1#" + hex.EncodeToString(digest[:])
}
