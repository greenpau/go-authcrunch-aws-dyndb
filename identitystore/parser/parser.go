// Package parser decodes DynamoDB identity store block bodies.
package parser

import (
	"errors"

	backend "github.com/greenpau/go-authcrunch-aws-dyndb/dynamo/parser"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
)

// NewDynamoDBIdentityStoreConfigFromDirectives parses one setting per encoded statement.
func NewDynamoDBIdentityStoreConfigFromDirectives(statements []string) (*identitystore.Config, error) {
	c := &identitystore.Config{}
	config, err := backend.Decode(statements, func(name, value string) error {
		switch name {
		case "name":
			c.Name = value
		case "realm":
			c.Realm = value
		default:
			return errors.New("unknown identity store setting")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.DynamoDB = config
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}
