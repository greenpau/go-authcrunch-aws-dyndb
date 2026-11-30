// Package dynamo provides scoped, conditional DynamoDB persistence for the plugins.
package dynamo

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	// ErrConfig denotes invalid connector configuration or DynamoDB table shape.
	ErrConfig = errors.New("invalid AuthCrunch DynamoDB configuration")
	// ErrNotFound denotes an absent record.
	ErrNotFound = errors.New("DynamoDB record not found")
	// ErrConflict denotes a failed precondition or transaction contention.
	ErrConflict = errors.New("DynamoDB transaction conflict")
	// ErrUncertain means the server may have committed a transaction. No proof
	// or newly generated secret may be released to a caller on this error.
	ErrUncertain = errors.New("DynamoDB transaction outcome uncertain")
	// ErrUnavailable denotes a failed DynamoDB operation or malformed record.
	ErrUnavailable = errors.New("AuthCrunch DynamoDB backend unavailable")
	// ErrInvalid denotes an invalid record key, value, or mutation.
	ErrInvalid = errors.New("invalid AuthCrunch DynamoDB record operation")
)

const (
	// PartitionKey is the required string partition key of the table.
	PartitionKey = "pk"
	// SortKey is the required string sort key of the table.
	SortKey = "sk"
	// TTLAttribute is the optional DynamoDB TTL attribute in Unix seconds.
	TTLAttribute = "expires_at"
	// MaxPayloadSize leaves room for the table keys and metadata under 400 KiB.
	MaxPayloadSize = 380 * 1024
)

var tableName = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,255}$`)
var regionName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)

// Config identifies one table and a deployment namespace within that table.
type Config struct {
	Table     string        `json:"table" yaml:"table" xml:"table"`
	Namespace string        `json:"namespace,omitempty" yaml:"namespace,omitempty" xml:"namespace,omitempty"`
	Region    string        `json:"region,omitempty" yaml:"region,omitempty" xml:"region,omitempty"`
	Endpoint  string        `json:"endpoint,omitempty" yaml:"endpoint,omitempty" xml:"endpoint,omitempty"`
	Timeout   time.Duration `json:"timeout,omitempty" yaml:"timeout,omitempty" xml:"timeout,omitempty"`
}

// Validate checks configuration and applies defaults without contacting AWS.
func (c *Config) Validate() error {
	if c == nil || !tableName.MatchString(c.Table) {
		return ErrConfig
	}
	if c.Namespace == "" {
		c.Namespace = "authcrunch"
	}
	if c.Timeout == 0 {
		c.Timeout = 5 * time.Second
	}
	if !ValidText(c.Namespace, 128) || c.Timeout < time.Millisecond || c.Timeout > time.Minute {
		return ErrConfig
	}
	if c.Region != "" && !regionName.MatchString(c.Region) {
		return ErrConfig
	}
	if c.Endpoint != "" && !validEndpoint(c.Endpoint) {
		return ErrConfig
	}
	return nil
}

func validEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !ValidText(raw, 2048) || u.Opaque != "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") ||
		u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || u.RawPath != "" ||
		(u.Path != "" && u.Path != "/") {
		return false
	}
	if port := u.Port(); port != "" {
		v, err := strconv.ParseUint(port, 10, 16)
		if err != nil || v == 0 {
			return false
		}
	}
	if u.Scheme == "https" {
		return true
	}
	addr, _ := netip.ParseAddr(u.Hostname())
	return u.Scheme == "http" && addr.IsLoopback()
}

// ValidText checks bounded, unambiguous UTF-8 text without controls.
func ValidText(value string, maxBytes int) bool {
	return value != "" && len(value) <= maxBytes && utf8.ValidString(value) &&
		strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}
