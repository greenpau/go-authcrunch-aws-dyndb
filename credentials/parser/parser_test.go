package parser_test

import (
	"testing"

	"github.com/greenpau/go-authcrunch-aws-dyndb/credentials/parser"
)

func TestCredentialsDirectives(t *testing.T) {
	base := []string{"table test-credentials", "name api"}
	cfg, err := parser.NewDynamoDBCredentialsConfigFromDirectives(append(base, "realm staff"))
	if err != nil || cfg.Realm != "staff" || cfg.DynamoDB.Namespace != "authcrunch" {
		t.Fatal(cfg, err)
	}
	for _, extra := range [][]string{nil, {"realm staff", "realm other"}, {"realm staff", "path /tmp/input"}} {
		if c, err := parser.NewDynamoDBCredentialsConfigFromDirectives(append(base, extra...)); c != nil || err == nil {
			t.Fatal("accepted malformed API-key configuration")
		}
	}
}
