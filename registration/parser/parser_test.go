package parser_test

import (
	"fmt"
	"testing"

	"github.com/greenpau/go-authcrunch-aws-dyndb/registration/parser"
)

func TestDynamoDBRegistrationParser(t *testing.T) {
	base := []string{"table enrollment", "name signup", "realm staff", "identity_store accounts", "email_provider mail"}
	for _, value := range []string{
		"http://portal.example.test", "https://portal.example.test:65536", "https://portal.example.test/path",
		"https://PORTAL.example.test", "https://user@portal.example.test", "https://portal.example.test/#x",
	} {
		_, err := parser.NewDynamoDBRegistrationConfigFromDirectives(append(base, "public_origin "+value))
		if err == nil {
			t.Fatal("invalid canonical portal origin accepted", value)
		}
	}
	base = append(base, "public_origin https://portal.example.test")
	for _, value := range []string{"/auth/", "/tenant/api/auth", "/tenant/connected-accounts/auth", "/tenant/auth;scope=x"} {
		_, err := parser.NewDynamoDBRegistrationConfigFromDirectives(append(base, "base_path "+value))
		if err == nil {
			t.Fatal("invalid registration mount accepted", value)
		}
	}
}

func TestRegistrationRejectsUnknownOrMalformedDirective(t *testing.T) {
	settings := []string{"table enrollment", "name signup", "realm staff", "identity_store accounts", "email_provider mail", "public_origin https://portal.example.test"}
	for _, extra := range []string{"unknown value", "email_provider duplicate", "table\x00 bad"} {
		if cfg, err := parser.NewDynamoDBRegistrationConfigFromDirectives(append(settings, extra)); cfg != nil || err == nil {
			t.Fatal("unknown or duplicate directive accepted")
		}
	}
}

func ExampleNewDynamoDBRegistrationConfigFromDirectives() {
	config, err := parser.NewDynamoDBRegistrationConfigFromDirectives([]string{
		"table enrollment", "name signup", "identity_store accounts", "realm staff",
		"email_provider mail", "public_origin https://portal.example.test",
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(config.Name, config.BasePath, config.DynamoDB.Timeout)
	// Output: signup /auth 5s
}
