package parser_test

import (
	"testing"

	"github.com/greenpau/go-authcrunch-aws-dyndb/ticket/parser"
)

func TestTicketDirectives(t *testing.T) {
	base := []string{"table test-tickets", "name login", "realm application", "public_origin https://portal.test", "issuer_url https://issuer.test/login"}
	cfg, err := parser.NewDynamoDBTicketProviderConfigFromDirectives(base)
	if err != nil || cfg.BasePath != "/auth" || cfg.CookieName != "AUTHP_PROVIDER_SESSION_ID" {
		t.Fatal(cfg, err)
	}
	attached, err := parser.NewDynamoDBTicketProviderConfigFromDirectives(append(base, "attach to local identity store accounts", "cookie_name BINDING", "base_path /tenant/auth"))
	if err != nil || attached.Attachment == nil || attached.Attachment.LocalIdentityStore != "accounts" || attached.CookieName != "BINDING" || attached.BasePath != "/tenant/auth" {
		t.Fatal("valid attachment and custom options failed", err)
	}
	for _, extra := range []string{"cookie_name __Host-ticket", "base_path /oauth2", "issuer_url https://other.test/login", "unknown value", "attach wrong", "bad\x00input"} {
		got, err := parser.NewDynamoDBTicketProviderConfigFromDirectives(append(base, extra))
		if got != nil || err == nil {
			t.Fatalf("accepted malformed ticket configuration %q", extra)
		}
	}

	if cfg, err := parser.NewDynamoDBTicketProviderConfigFromDirectives(append(base, "attach to local identity store one", "attach to local identity store two")); cfg != nil || err == nil {
		t.Fatal("duplicate attachment allowed")
	}
}
