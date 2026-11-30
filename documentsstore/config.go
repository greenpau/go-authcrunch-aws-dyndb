package documentsstore

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

const cleanupInterval = 30 * time.Second
const cleanupBatch = 32

// Config identifies a named DynamoDB metadata scope and private S3 bucket.
type Config struct {
	Name     string        `json:"name" yaml:"name" xml:"name"`
	DynamoDB dynamo.Config `json:"dynamodb" yaml:"dynamodb" xml:"dynamodb"`
	S3       S3Config      `json:"s3" yaml:"s3" xml:"s3"`
}

// Validate checks the configuration and applies defaults without contacting AWS.
func (c *Config) Validate() error {
	if c == nil || !dynamo.ValidText(c.Name, 128) {
		return documents.ErrConfig
	}
	if err := c.DynamoDB.Validate(); err != nil {
		return err
	}
	return c.S3.Validate()
}

// Factory returns a detached, validated factory for an AuthCrunch portal.
func (c Config) Factory() (documents.Factory, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, settings documents.Config, portalName string) (documents.Backend, error) {
		store, err := New(ctx, c, settings, portalName)
		if err != nil {
			return nil, err
		}
		return store, nil
	}, nil
}

// New verifies both AWS resources, then opens the portal-bound vault. The
// caller owns the resulting store and must close it when the portal stops.
func New(ctx context.Context, c Config, settings documents.Config, portalName string) (*Store, error) {
	if ctx == nil || !dynamo.ValidText(portalName, 128) || settings.Store != c.Name {
		return nil, documents.ErrConfig
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	client, err := dynamo.Open(ctx, c.DynamoDB)
	if err != nil {
		return nil, metadataError(ctx, err)
	}
	metadataScope, err := client.Scope("documents", c.Name)
	if err != nil {
		return nil, err
	}
	blob, err := openS3(ctx, c.S3)
	if err != nil {
		return nil, err
	}
	m, err := openMetadata(ctx, metadataScope, vaultBinding(portalName, settings, blob), c.DynamoDB.Timeout)
	if err != nil {
		return nil, err
	}
	store := &Store{metadata: m, limits: settings, blob: blob, now: time.Now}
	store.startCleanup(cleanupInterval)
	return store, nil
}

func vaultBinding(portalName string, settings documents.Config, blob *s3BlobStore) string {
	// Access policy may change on reload. All live replicas must agree on
	// accounting, the cryptographic origin and the physical object namespace.
	settings.Realms = nil
	binding := struct {
		Protocol string
		Portal   string
		Settings documents.Config
		Bucket   string
		Region   string
		Prefix   string
		Endpoint string
		Owner    string
	}{documents.Protocol, portalName, settings, blob.config.Bucket, blob.region, blob.config.Prefix,
		strings.TrimSuffix(blob.config.Endpoint, "/"), blob.config.ExpectedBucketOwner}
	encoded, _ := json.Marshal(binding) // This struct contains only strings and integers.
	digest := sha256.Sum256(encoded)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

var _ documents.Backend = (*Store)(nil)
