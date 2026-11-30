package parser_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore/parser"
	cfgutil "github.com/greenpau/go-authcrunch/pkg/util/cfg"
)

func TestDynamoDBIdentityStoreParser(t *testing.T) {
	valid := []string{"table accounts", "name directory", cfgutil.EncodeArgs([]string{"realm", "Staff identities"})}
	if cfg, err := parser.NewDynamoDBIdentityStoreConfigFromDirectives(valid); err != nil || cfg.Realm != "Staff identities" {
		t.Fatal("quoted setting was not preserved", err)
	}
	for _, statement := range []string{"realm duplicate", "timeout 0s", "name\nsecret", "unknown secret"} {
		if cfg, err := parser.NewDynamoDBIdentityStoreConfigFromDirectives(append(valid, statement)); err == nil || cfg != nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("malformed configuration was accepted or exposed")
		}
	}
}

func TestIdentityStoreParserRequiresRealm(t *testing.T) {
	if cfg, err := parser.NewDynamoDBIdentityStoreConfigFromDirectives([]string{"table accounts", "name users"}); err == nil || cfg != nil {
		t.Fatal("parser accepted a missing realm")
	}
}

func ExampleNewDynamoDBIdentityStoreConfigFromDirectives() {
	config, err := parser.NewDynamoDBIdentityStoreConfigFromDirectives([]string{
		"table accounts", "name directory", "realm staff", "region us-east-1",
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(config.Name, config.Realm, config.DynamoDB.Timeout)
	// Output: directory staff 5s
}
