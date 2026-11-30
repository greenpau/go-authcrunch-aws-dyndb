// Package parser decodes DynamoDB API-key authenticator configuration.
package parser

import (
	"github.com/greenpau/go-authcrunch-aws-dyndb/credentials"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo/parser"
)

func NewDynamoDBCredentialsConfigFromDirectives(statements []string) (*credentials.Config, error) {
	c := &credentials.Config{}
	db, err := parser.Decode(statements, func(name, value string) error {
		switch name {
		case "name":
			c.Name = value
		case "realm":
			c.Realm = value
		default:
			return credentials.ErrInvalid
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.DynamoDB = db
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}
