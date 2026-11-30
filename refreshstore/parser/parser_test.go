package parser_test

import (
	"slices"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/refreshstore"
	"github.com/greenpau/go-authcrunch-aws-dyndb/refreshstore/parser"
)

func TestNewDynamoDBRefreshStorageConfigFromDirectives(t *testing.T) {
	input := []string{`name "staff refresh"`, "table authcrunch", "region us-east-1", "timeout 4s", "max_sessions 10", "max_rotations 30"}
	config, err := parser.NewDynamoDBRefreshStorageConfigFromDirectives(input)
	if err != nil {
		t.Fatal(err)
	}
	if config.Name != "staff refresh" || config.DynamoDB.Timeout != 4*time.Second || config.MaxSessions != 10 || config.MaxRotations != 30 {
		t.Fatalf("unexpected normalized values: %#v", config)
	}
	descriptor, err := config.ExternalConfig()
	if err != nil || descriptor.Name != config.Name || descriptor.Kind != refreshstore.Kind || len(descriptor.ConfigDigest) != 64 {
		t.Fatalf("invalid external descriptor: %v", err)
	}
	for _, scenario := range [][]string{
		slices.Delete(slices.Clone(input), 0, 1),
		append(slices.Clone(input), "name other"),
		append(slices.Clone(input), "bogus value"),
		{"name refresh", "table authcrunch", "max_rotations 0"},
		{"name refresh", "table authcrunch", "max_sessions 100001"},
	} {
		if got, err := parser.NewDynamoDBRefreshStorageConfigFromDirectives(scenario); err == nil || got != nil {
			t.Fatalf("accepted malformed directives %q", scenario)
		}
	}
}
