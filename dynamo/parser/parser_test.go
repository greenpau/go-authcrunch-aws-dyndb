package parser_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo/parser"
)

func TestDecode(t *testing.T) {
	var local string
	cfg, err := parser.Decode([]string{"table customer-data", `namespace "staff office"`, "timeout 2s", `name "bound client"`}, func(key, value string) error {
		if key != "name" {
			return errors.New("private diagnostic")
		}
		local = value
		return nil
	})
	if err != nil || cfg.Table != "customer-data" || cfg.Namespace != "staff office" || cfg.Timeout != 2*time.Second || local != "bound client" {
		t.Fatal(cfg, local, err)
	}
	for _, statements := range [][]string{
		{"table customer-data", "table other"},
		{"table customer-data", "timeout 0s"},
		{"table customer-data", "unknown secret-value"},
		{"table customer-data", "region first second"},
		{"table customer-data", "region good\n endpoint hidden"},
	} {
		result, err := parser.Decode(statements, nil)
		if err == nil || strings.Contains(err.Error(), "secret-value") || result != (dynamo.Config{}) {
			t.Fatal("invalid input did not fail closed")
		}
	}
}
