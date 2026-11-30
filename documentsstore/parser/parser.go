// Package parser decodes the DynamoDB and S3 File Vault configuration.
package parser

import (
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/documentsstore"
	common "github.com/greenpau/go-authcrunch-aws-dyndb/dynamo/parser"
)

// NewDynamoDBDocumentsStoreConfigFromDirectives parses a named store declaration.
func NewDynamoDBDocumentsStoreConfigFromDirectives(statements []string) (*documentsstore.Config, error) {
	c := &documentsstore.Config{}
	connection, err := common.Decode(statements, func(name, value string) error {
		switch name {
		case "name":
			c.Name = value
		case "s3_bucket":
			c.S3.Bucket = value
		case "s3_region":
			c.S3.Region = value
		case "s3_prefix":
			c.S3.Prefix = value
		case "s3_endpoint":
			c.S3.Endpoint = value
		case "s3_expected_bucket_owner":
			c.S3.ExpectedBucketOwner = value
		case "s3_timeout":
			timeout, err := time.ParseDuration(value)
			if err != nil || timeout <= 0 {
				return documentsstore.ErrS3Config
			}
			c.S3.Timeout = timeout
		default:
			return documentsstore.ErrS3Config
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.DynamoDB = connection
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}
