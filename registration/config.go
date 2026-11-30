// Package registration implements email-confirmed DynamoDB account enrollment.
package registration

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/portalpath"
)

var realmPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var basePathPattern = regexp.MustCompile(`^(/[A-Za-z0-9_-]+)+$`)

// Config binds the pending workflow to its account store, mail outbox and canonical HTTPS portal.
type Config struct {
	DynamoDB      dynamo.Config `json:"dynamodb" xml:"dynamodb" yaml:"dynamodb"`
	Name          string        `json:"name" xml:"name" yaml:"name"`
	IdentityStore string        `json:"identity_store" xml:"identity_store" yaml:"identity_store"`
	Realm         string        `json:"realm" xml:"realm" yaml:"realm"`
	EmailProvider string        `json:"email_provider" xml:"email_provider" yaml:"email_provider"`
	PublicOrigin  string        `json:"public_origin" xml:"public_origin" yaml:"public_origin"`
	BasePath      string        `json:"base_path,omitempty" xml:"base_path,omitempty" yaml:"base_path,omitempty"`
}

// Validate normalizes defaults without contacting DynamoDB or the mail provider.
func (c *Config) Validate() error {
	if c == nil || !dynamo.ValidText(c.Name, 128) || !dynamo.ValidText(c.IdentityStore, 128) ||
		!dynamo.ValidText(c.EmailProvider, 128) || !realmPattern.MatchString(c.Realm) {
		return ErrInvalid
	}
	u, err := url.Parse(c.PublicOrigin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		c.PublicOrigin != "https://"+u.Host || strings.ToLower(u.Host) != u.Host ||
		!dynamo.ValidText(c.PublicOrigin, 2048) || strings.HasSuffix(u.Host, ":") {
		return ErrInvalid
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return ErrInvalid
		}
	}
	if c.BasePath == "" {
		c.BasePath = "/auth"
	}
	if len(c.BasePath) > 512 || (c.BasePath != "/" && !basePathPattern.MatchString(c.BasePath)) ||
		portalpath.Validate(c.BasePath) != nil {
		return ErrInvalid
	}
	return c.DynamoDB.Validate()
}
