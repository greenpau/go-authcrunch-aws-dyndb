package parser

import (
	"strings"
	"testing"
	"time"
)

func TestMessagingDirectives(t *testing.T) {
	cfg, err := NewDynamoDBMessagingConfigFromDirectives([]string{"name notifications", "table authdata", "timeout 3s"})
	if err != nil || cfg.Name != "notifications" || cfg.DynamoDB.Timeout != 3*time.Second {
		t.Fatal("valid messaging config rejected", err)
	}
	for _, statements := range [][]string{
		{"table authdata"},
		{"name mail", "table authdata", "name content-do-not-log"},
		{"name mail", "table authdata", "unknown content-do-not-log"},
	} {
		if _, err := NewDynamoDBMessagingConfigFromDirectives(statements); err == nil || strings.Contains(err.Error(), "content-do-not-log") {
			t.Fatal("invalid directive accepted or value exposed", err)
		}
	}
}
