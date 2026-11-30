package parser

import (
	"slices"
	"testing"
	"time"
)

func TestDynamoDBDocumentsStoreDirectives(t *testing.T) {
	base := []string{`name "staff vault"`, "table authcrunch", "s3_bucket private-vault"}
	statements := slices.Concat(base, []string{
		"namespace production", "region us-east-1", "endpoint http://127.0.0.1:8000", "timeout 15s",
		"s3_region us-west-2", "s3_prefix app/vault", "s3_endpoint https://s3.example.test",
		"s3_expected_bucket_owner 123456789012", "s3_timeout 20s",
	})
	c, err := NewDynamoDBDocumentsStoreConfigFromDirectives(statements)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != "staff vault" || c.DynamoDB.Table != "authcrunch" || c.DynamoDB.Region != "us-east-1" ||
		c.DynamoDB.Namespace != "production" || c.DynamoDB.Endpoint != "http://127.0.0.1:8000" || c.DynamoDB.Timeout != 15*time.Second ||
		c.S3.Bucket != "private-vault" || c.S3.Region != "us-west-2" || c.S3.Prefix != "app/vault" ||
		c.S3.Endpoint != "https://s3.example.test" || c.S3.ExpectedBucketOwner != "123456789012" || c.S3.Timeout != 20*time.Second {
		t.Fatalf("wrong parsed settings: %+v", c)
	}
	for _, invalid := range [][]string{
		nil, base[:2], slices.Concat(base, []string{"s3_bucket other"}),
		slices.Concat(base, []string{"unknown value"}), slices.Concat(base, []string{"s3_timeout 0s"}),
		slices.Concat(base, []string{"s3_timeout invalid"}), slices.Concat(base, []string{"s3_prefix broken//path"}),
	} {
		if c, err := NewDynamoDBDocumentsStoreConfigFromDirectives(invalid); c != nil || err == nil {
			t.Fatalf("invalid directives accepted: %v", invalid)
		}
	}
}
