// Package secrets stores bound JSON secret records in DynamoDB.
package secrets

import "github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"

// Config binds a client to one record. Name is a consumer alias, so different
// names with the same DynamoDB configuration and Record see the same values.
type Config struct {
	DynamoDB dynamo.Config `json:"dynamodb" xml:"dynamodb" yaml:"dynamodb"`
	Name     string        `json:"name" xml:"name" yaml:"name"`
	Record   string        `json:"record" xml:"record" yaml:"record"`
}

// Validate checks and normalizes settings without connecting to DynamoDB.
func (c *Config) Validate() error {
	if c == nil || !dynamo.ValidText(c.Name, 128) || !dynamo.ValidText(c.Record, 256) {
		return ErrInvalid
	}
	return c.DynamoDB.Validate()
}
