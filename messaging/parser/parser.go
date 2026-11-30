// Package parser decodes DynamoDB outbox configuration.
package parser

import (
	dynamoparser "github.com/greenpau/go-authcrunch-aws-dyndb/dynamo/parser"
	"github.com/greenpau/go-authcrunch-aws-dyndb/messaging"
)

// NewDynamoDBMessagingConfigFromDirectives parses the common DynamoDB settings
// plus the required queue name.
func NewDynamoDBMessagingConfigFromDirectives(statements []string) (*messaging.Config, error) {
	c := &messaging.Config{}
	base, err := dynamoparser.Decode(statements, func(name, value string) error {
		if name != "name" {
			return messaging.ErrInvalid
		}
		c.Name = value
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
