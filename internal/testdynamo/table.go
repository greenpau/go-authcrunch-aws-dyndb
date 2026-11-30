// Package testdynamo provisions isolated tables on a loopback DynamoDB Local.
package testdynamo

import (
	"context"
	"crypto/rand"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
)

// Config provisions a test-only table and registers cleanup.
func Config(t testing.TB) dynamo.Config {
	t.Helper()
	endpoint := os.Getenv("DYNAMODB_TEST_ENDPOINT")
	if endpoint == "" {
		t.Skip("DYNAMODB_TEST_ENDPOINT is required for DynamoDB Local")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" {
		t.Fatal("DYNAMODB_TEST_ENDPOINT must be a loopback HTTP endpoint")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !ip.IsLoopback() || u.Port() == "" {
		t.Fatal("DYNAMODB_TEST_ENDPOINT must use a numeric loopback host and port")
	}
	if connection, err := net.DialTimeout("tcp", u.Host, time.Second); err != nil {
		t.Fatal("DynamoDB Local is unreachable:", err)
	} else {
		_ = connection.Close()
	}
	if os.Getenv("AWS_ACCESS_KEY_ID") != "local" || os.Getenv("AWS_SECRET_ACCESS_KEY") != "local" {
		t.Fatal("set AWS_ACCESS_KEY_ID=local and AWS_SECRET_ACCESS_KEY=local for DynamoDB Local")
	}
	cfg := dynamo.Config{Table: "authcrunch-test-" + strings.ToLower(rand.Text()), Region: "us-east-1", Endpoint: endpoint}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	api := dynamodb.New(dynamodb.Options{
		Region: cfg.Region, BaseEndpoint: aws.String(endpoint),
		Credentials: credentials.NewStaticCredentialsProvider("local", "local", ""),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err = api.CreateTable(ctx, &dynamodb.CreateTableInput{
		TableName: aws.String(cfg.Table), BillingMode: types.BillingModePayPerRequest,
		AttributeDefinitions: []types.AttributeDefinition{
			{AttributeName: aws.String(dynamo.PartitionKey), AttributeType: types.ScalarAttributeTypeS},
			{AttributeName: aws.String(dynamo.SortKey), AttributeType: types.ScalarAttributeTypeS},
		},
		KeySchema: []types.KeySchemaElement{
			{AttributeName: aws.String(dynamo.PartitionKey), KeyType: types.KeyTypeHash},
			{AttributeName: aws.String(dynamo.SortKey), KeyType: types.KeyTypeRange},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := api.DeleteTable(ctx, &dynamodb.DeleteTableInput{TableName: aws.String(cfg.Table)}); err != nil {
			t.Error(err)
		}
	})
	return cfg
}

// Open opens a connector on a newly provisioned test table.
func Open(t testing.TB) *dynamo.Client {
	t.Helper()
	client, err := dynamo.Open(context.Background(), Config(t))
	if err != nil {
		t.Fatal(err)
	}
	return client
}
