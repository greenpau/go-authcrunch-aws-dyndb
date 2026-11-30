// Package parser decodes DynamoDB OAuth login store configuration.
package parser

import (
	"strconv"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo/parser"
	"github.com/greenpau/go-authcrunch-aws-dyndb/oauthlogin"
)

func NewDynamoDBOAuthLoginStoreConfigFromDirectives(statements []string) (*oauthlogin.Config, error) {
	c := &oauthlogin.Config{}
	db, err := parser.Decode(statements, func(name, value string) error {
		switch name {
		case "name":
			c.Name = value
		case "capacity":
			capacity, err := strconv.Atoi(value)
			if err != nil || capacity < 1 {
				return dynamo.ErrConfig
			}
			c.Capacity = capacity
		default:
			return dynamo.ErrConfig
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
