// Package identitystore implements the AuthCrunch password identity store contract.
package identitystore

import "github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"

// Config binds a DynamoDB resource to a named identity store and realm.
type Config struct {
	DynamoDB dynamo.Config `json:"dynamodb" xml:"dynamodb" yaml:"dynamodb"`
	Name     string        `json:"name" xml:"name" yaml:"name"`
	Realm    string        `json:"realm" xml:"realm" yaml:"realm"`
}

// Validate normalizes backend defaults without contacting DynamoDB.
func (c *Config) Validate() error {
	if c == nil || !dynamo.ValidText(c.Name, 128) || !dynamo.ValidText(c.Realm, 256) {
		return ErrInvalid
	}
	return c.DynamoDB.Validate()
}
