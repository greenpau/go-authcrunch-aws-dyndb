// Package parser exposes the directive grammar shared by DynamoDB plugins.
package parser

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	cfgutil "github.com/greenpau/go-authcrunch/pkg/util/cfg"
)

// Decode parses one name/value pair per statement. Extra names are delegated
// to handle, which must reject unknown directives. Every directive is unique.
func Decode(statements []string, handle func(name, value string) error) (dynamo.Config, error) {
	var c dynamo.Config
	seen := make(map[string]bool)
	for i, statement := range statements {
		if !utf8.ValidString(statement) || strings.ContainsAny(statement, "\r\n\x00") {
			return dynamo.Config{}, lineError(i)
		}
		args, err := cfgutil.DecodeArgs(statement)
		if err != nil || len(args) != 2 || args[1] == "" || seen[args[0]] {
			return dynamo.Config{}, lineError(i)
		}
		name, value := args[0], args[1]
		seen[name] = true
		switch name {
		case "table":
			c.Table = value
		case "namespace":
			c.Namespace = value
		case "region":
			c.Region = value
		case "endpoint":
			c.Endpoint = value
		case "timeout":
			c.Timeout, err = time.ParseDuration(value)
			if err != nil || c.Timeout <= 0 {
				return dynamo.Config{}, lineError(i)
			}
		default:
			if handle == nil || handle(name, value) != nil {
				return dynamo.Config{}, lineError(i)
			}
		}
	}
	if err := c.Validate(); err != nil {
		return dynamo.Config{}, err
	}
	return c, nil
}

func lineError(index int) error {
	return fmt.Errorf("invalid DynamoDB directive at line %d", index+1)
}
