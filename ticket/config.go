// Copyright 2026 Paul Greenberg greenpau@outlook.com
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package ticket authenticates single-use tickets issued by a trusted application.
package ticket

import (
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authn/cookie"
	"github.com/greenpau/go-authcrunch/pkg/identity/attachment"
	"github.com/greenpau/go-authcrunch/pkg/idp"
	"github.com/greenpau/go-authcrunch/pkg/portalpath"
	"golang.org/x/net/idna"
)

// Config binds a DynamoDB ticket scope to a canonical portal and trusted issuer.
type Config struct {
	DynamoDB     dynamo.Config      `json:"dynamodb" yaml:"dynamodb" xml:"dynamodb"`
	Attachment   *attachment.Config `json:"attachment,omitempty" xml:"attachment,omitempty" yaml:"attachment,omitempty"`
	Name         string             `json:"name,omitempty" xml:"name,omitempty" yaml:"name,omitempty"`
	Realm        string             `json:"realm,omitempty" xml:"realm,omitempty" yaml:"realm,omitempty"`
	PublicOrigin string             `json:"public_origin,omitempty" xml:"public_origin,omitempty" yaml:"public_origin,omitempty"`
	BasePath     string             `json:"base_path,omitempty" xml:"base_path,omitempty" yaml:"base_path,omitempty"`
	CookieName   string             `json:"cookie_name,omitempty" xml:"cookie_name,omitempty" yaml:"cookie_name,omitempty"`
	IssuerURL    string             `json:"issuer_url,omitempty" xml:"issuer_url,omitempty" yaml:"issuer_url,omitempty"`
}

func matches(pattern, value string) bool {
	matched, _ := regexp.MatchString(pattern, value)
	return matched
}
func secureURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || !dynamo.ValidText(raw, 2048) || u.Scheme != "https" || u.User != nil || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.RawPath != "" ||
		strings.Contains(raw, "#") || raw != u.String() || !canonicalAuthority(u) {
		return nil, ErrInvalid
	}
	return u, nil
}

// The callback compares the HTTP Host literally. Accept only spellings that
// survive browser serialization unchanged, including the form of IPv6 literals,
// DNS names that resemble IPv4, and numeric ports.
func canonicalAuthority(u *url.URL) bool {
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return false
		}
		canonical := ip.String()
		if ip.Is4In6() {
			address := ip.As16()
			canonical = "::ffff:" + strconv.FormatUint(uint64(address[12])<<8|uint64(address[13]), 16) +
				":" + strconv.FormatUint(uint64(address[14])<<8|uint64(address[15]), 16)
		}
		if canonical != host {
			return false
		}
		if ip.Is6() {
			host = "[" + host + "]"
		}
	} else if !canonicalDNSHost(host) {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || n == 443 || strconv.Itoa(n) != port {
			return false
		}
		host += ":" + port
	}
	return u.Host == host
}

func canonicalDNSHost(host string) bool {
	domain := strings.TrimSuffix(host, ".")
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil || ascii != host || host != strings.ToLower(host) || len(domain) > 253 {
		return false
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	// A numeric final label triggers legacy IPv4 parsing. All canonical IP
	// literals were handled earlier; aliases cannot be used as DNS hosts.
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != "" &&
		(!strings.HasPrefix(last, "0x") || strings.Trim(last[2:], "0123456789abcdef") != "")
}

// Validate applies defaults without contacting AWS or the issuer.
func (c *Config) Validate() error {
	if c == nil || !dynamo.ValidText(c.Name, 128) || !matches(`^[A-Za-z0-9_-]{1,64}$`, c.Realm) {
		return ErrInvalid
	}
	if c.Attachment != nil {
		if err := c.Attachment.Validate(); err != nil {
			return err
		}
	}
	origin, err := secureURL(c.PublicOrigin)
	if err != nil || origin.Path != "" {
		return ErrInvalid
	}
	issuer, err := secureURL(c.IssuerURL)
	if err != nil || issuer.Path == "" || !matches(`^(/[A-Za-z0-9_-]+)+$`, issuer.Path) {
		return ErrInvalid
	}
	if c.BasePath == "" {
		c.BasePath = "/auth"
	}
	if len(c.BasePath) > 512 || (c.BasePath != "/" && !matches(`^(/[A-Za-z0-9_-]+)+$`, c.BasePath)) {
		return ErrInvalid
	}
	if portalpath.Validate(c.BasePath) != nil {
		return ErrInvalid
	}
	if c.IssuerURL == c.PublicOrigin+strings.TrimSuffix(c.BasePath, "/")+"/provider/"+c.Realm {
		return ErrInvalid
	}
	if c.CookieName == "" {
		c.CookieName = "AUTHP_PROVIDER_SESSION_ID"
	}
	if len(c.CookieName) > 128 || (&http.Cookie{Name: c.CookieName}).Valid() != nil || cookie.ValidatePrefix(c.CookieName, "", strings.TrimSuffix(c.BasePath, "/")+"/provider/"+c.Realm, true) != nil {
		return ErrInvalid
	}
	return c.DynamoDB.Validate()
}

// ExternalConfig builds the descriptor for explicit AuthCrunch root injection.
func (c Config) ExternalConfig() (*idp.ExternalIdentityProviderConfig, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return idp.NewExternalIdentityProviderConfig(c.Name, Kind, "ticket", c.Realm, c)
}
