package parser_test

import (
	"testing"

	"github.com/greenpau/go-authcrunch-aws-dyndb/oauthlogin/parser"
)

func TestOAuthLoginStoreDirectives(t *testing.T) {
	base := []string{"table test-logins", "name transactions"}
	cfg, err := parser.NewDynamoDBOAuthLoginStoreConfigFromDirectives(base)
	if err != nil || cfg.Capacity != 10000 {
		t.Fatal(cfg, err)
	}
	for _, extra := range []string{"capacity 0", "capacity -1", "capacity 100001", "capacity none", "unexpected value"} {
		if got, err := parser.NewDynamoDBOAuthLoginStoreConfigFromDirectives(append(base, extra)); got != nil || err == nil {
			t.Fatalf("accepted malformed capacity %q", extra)
		}
	}
}
