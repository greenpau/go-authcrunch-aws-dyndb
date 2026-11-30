package parser

import (
	"strings"
	"testing"
	"time"
)

func TestSecretsDirectives(t *testing.T) {
	cfg, err := NewDynamoDBSecretsConfigFromDirectives([]string{"name signer", "table authdata", `record "staging signer"`, "timeout 3s"})
	if err != nil || cfg.Name != "signer" || cfg.Record != "staging signer" || cfg.DynamoDB.Timeout != 3*time.Second {
		t.Fatal("valid secret config rejected", err)
	}
	for _, statements := range [][]string{
		{"name signer", "table authdata"},
		{"name signer", "table authdata", "record first", "record payload-do-not-log"},
		{"name signer", "table authdata", "path payload-do-not-log", "record first"},
	} {
		if _, err := NewDynamoDBSecretsConfigFromDirectives(statements); err == nil || strings.Contains(err.Error(), "payload-do-not-log") {
			t.Fatal("invalid directive accepted or value exposed", err)
		}
	}
}
