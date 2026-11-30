// Package parser decodes DynamoDB registration workflow block bodies.
package parser

import (
	"errors"

	backend "github.com/greenpau/go-authcrunch-aws-dyndb/dynamo/parser"
	"github.com/greenpau/go-authcrunch-aws-dyndb/registration"
)

// NewDynamoDBRegistrationConfigFromDirectives parses one setting per statement.
func NewDynamoDBRegistrationConfigFromDirectives(statements []string) (*registration.Config, error) {
	c := &registration.Config{}
	config, err := backend.Decode(statements, func(name, value string) error {
		switch name {
		case "name":
			c.Name = value
		case "identity_store":
			c.IdentityStore = value
		case "realm":
			c.Realm = value
		case "email_provider":
			c.EmailProvider = value
		case "public_origin":
			c.PublicOrigin = value
		case "base_path":
			c.BasePath = value
		default:
			return errors.New("unknown registration workflow setting")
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
