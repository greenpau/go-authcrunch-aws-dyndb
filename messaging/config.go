// Package messaging queues notifications in DynamoDB and supplies a bounded
// SMTP delivery worker for embedding hosts.
package messaging

import "github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"

// Config selects a named outbox. Its capacity is shared by all named outboxes
// bound to the same DynamoDB namespace.
type Config struct {
	DynamoDB dynamo.Config `json:"dynamodb" xml:"dynamodb" yaml:"dynamodb"`
	Name     string        `json:"name" xml:"name" yaml:"name"`
}

// Validate checks and normalizes settings without connecting to DynamoDB.
func (c *Config) Validate() error {
	if c == nil || !dynamo.ValidText(c.Name, 128) {
		return ErrInvalid
	}
	return c.DynamoDB.Validate()
}
