// Package parser decodes browser-bound DynamoDB ticket provider configuration.
package parser

import (
	"fmt"
	"strings"
	"unicode/utf8"

	dynamoparser "github.com/greenpau/go-authcrunch-aws-dyndb/dynamo/parser"
	"github.com/greenpau/go-authcrunch-aws-dyndb/ticket"
	attachmentparser "github.com/greenpau/go-authcrunch/pkg/identity/attachment/parser"
	cfgutil "github.com/greenpau/go-authcrunch/pkg/util/cfg"
)

func NewDynamoDBTicketProviderConfigFromDirectives(statements []string) (*ticket.Config, error) {
	c := &ticket.Config{}
	other := make([]string, 0, len(statements))
	for i, statement := range statements {
		args, err := cfgutil.DecodeArgs(statement)
		if err != nil || !utf8.ValidString(statement) || strings.ContainsAny(statement, "\r\n\x00") {
			return nil, fmt.Errorf("invalid DynamoDB ticket directive at line %d", i+1)
		}
		if len(args) > 0 && args[0] == "attach" {
			if c.Attachment != nil {
				return nil, fmt.Errorf("duplicate DynamoDB ticket attachment at line %d", i+1)
			}
			c.Attachment, err = attachmentparser.NewIdentityAttachmentConfigFromDirectives([]string{statement})
			if err != nil {
				return nil, fmt.Errorf("invalid DynamoDB ticket attachment at line %d", i+1)
			}
			continue
		}
		other = append(other, statement)
	}
	db, err := dynamoparser.Decode(other, func(name, value string) error {
		switch name {
		case "name":
			c.Name = value
		case "realm":
			c.Realm = value
		case "public_origin":
			c.PublicOrigin = value
		case "base_path":
			c.BasePath = value
		case "cookie_name":
			c.CookieName = value
		case "issuer_url":
			c.IssuerURL = value
		default:
			return ticket.ErrInvalid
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
