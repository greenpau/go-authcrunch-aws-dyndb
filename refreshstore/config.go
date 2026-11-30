// Package refreshstore implements the AuthCrunch refresh-token storage
// contracts on a single-region DynamoDB table.
package refreshstore

import (
	"fmt"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
)

// Kind is the managed refresh store kind used by AuthCrunch.
const Kind = "dynamodb"

// Config sets the table scope and limits for one independently named store.
type Config struct {
	DynamoDB     dynamo.Config `json:"dynamodb" yaml:"dynamodb" xml:"dynamodb"`
	Name         string        `json:"name" yaml:"name" xml:"name"`
	MaxSessions  int           `json:"max_sessions,omitempty" yaml:"max_sessions,omitempty" xml:"max_sessions,omitempty"`
	MaxRotations int           `json:"max_rotations,omitempty" yaml:"max_rotations,omitempty" xml:"max_rotations,omitempty"`
}

// Validate normalizes defaults without accessing DynamoDB.
func (c *Config) Validate() error {
	if c == nil || !dynamo.ValidText(c.Name, 128) {
		return fmt.Errorf("DynamoDB refresh store requires a valid name")
	}
	if err := c.DynamoDB.Validate(); err != nil {
		return err
	}
	if c.MaxSessions == 0 {
		c.MaxSessions = 10000
	}
	if c.MaxRotations == 0 {
		c.MaxRotations = 1024
	}
	if c.MaxSessions < 1 || c.MaxSessions > 100000 || c.MaxRotations < 1 || c.MaxRotations > 100000 {
		return fmt.Errorf("DynamoDB refresh store limits must be between 1 and 100000")
	}
	return nil
}

// ExternalConfig returns the detached declaration for a borrowed root binding.
func (c Config) ExternalConfig() (*tokenrefresh.ExternalStoreConfig, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return tokenrefresh.NewExternalStoreConfig(c.Name, Kind, c.MaxSessions, c.MaxRotations, c)
}
