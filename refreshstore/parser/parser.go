// Package parser decodes refresh storage directives into a validated config.
package parser

import (
	"fmt"
	"strconv"

	common "github.com/greenpau/go-authcrunch-aws-dyndb/dynamo/parser"
	"github.com/greenpau/go-authcrunch-aws-dyndb/refreshstore"
)

// NewDynamoDBRefreshStorageConfigFromDirectives parses a one-directive-per-entry configuration.
func NewDynamoDBRefreshStorageConfigFromDirectives(statements []string) (*refreshstore.Config, error) {
	config := &refreshstore.Config{}
	connection, err := common.Decode(statements, func(name, value string) error {
		switch name {
		case "name":
			config.Name = value
		case "max_sessions", "max_rotations":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 {
				return fmt.Errorf("invalid refresh storage limit %q", name)
			}
			if name == "max_sessions" {
				config.MaxSessions = n
			} else {
				config.MaxRotations = n
			}
		default:
			return fmt.Errorf("unknown refresh store directive %q", name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	config.DynamoDB = connection
	if err := config.Validate(); err != nil {
		return nil, err
	}
	return config, nil
}
