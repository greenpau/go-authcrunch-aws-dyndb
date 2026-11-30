// Package parser decodes bound DynamoDB secrets configuration.
package parser

import (
	dynamoparser "github.com/greenpau/go-authcrunch-aws-dyndb/dynamo/parser"
	"github.com/greenpau/go-authcrunch-aws-dyndb/secrets"
)

// NewDynamoDBSecretsConfigFromDirectives parses the common DynamoDB settings
// plus name and record.
func NewDynamoDBSecretsConfigFromDirectives(statements []string) (*secrets.Config, error) {
	c := &secrets.Config{}
	base, err := dynamoparser.Decode(statements, func(name, value string) error {
		switch name {
		case "name":
			c.Name = value
		case "record":
			c.Record = value
		default:
			return secrets.ErrInvalid
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.DynamoDB = base
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}
