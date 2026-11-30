package identitystore

import (
	"crypto/sha256"
	"encoding/json"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/identity"
	"golang.org/x/crypto/bcrypt"
)

const (
	maxAccounts     = 10000
	maxRoleDataSize = 8192
	dummyHash       = "$2a$10$4xaU6KMqOfcdoZ5DhtIvKuePgy62eGAvZYYwGM/f5/fwB9ZXEAgtG"
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{2,63}$`)
var verifierPattern = regexp.MustCompile(`^\$2[aby]\$10\$[A-Za-z0-9./]{53}$`)

// Account contains trusted account attributes. It never carries a credential.
type Account struct {
	Username string   `json:"username" xml:"username" yaml:"username"`
	Email    string   `json:"email" xml:"email" yaml:"email"`
	Name     string   `json:"name,omitempty" xml:"name,omitempty" yaml:"name,omitempty"`
	Roles    []string `json:"roles" xml:"roles" yaml:"roles"`
}

type accountRecord struct {
	Account
	ID         string `json:"id"`
	Hash       string `json:"verifier"`
	Generation uint64 `json:"generation"`
	Enabled    bool   `json:"enabled"`
	Lock       string `json:"lock,omitempty"`
}

type accountIndex struct {
	ID string `json:"id"`
}

type enrollmentRecord struct {
	ID          string   `json:"id"`
	Fingerprint [32]byte `json:"fingerprint"`
}

type enrollmentCount struct {
	Total int `json:"total"`
}

func canonicalID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func normalizeAccount(input *Account) (Account, error) {
	if input == nil {
		return Account{}, ErrInvalid
	}
	a := *input
	a.Roles = slices.Clone(input.Roles)
	a.Username = strings.ToLower(a.Username)
	a.Email = strings.ToLower(a.Email)
	if !usernamePattern.MatchString(a.Username) || a.Username == "nobody" ||
		!dynamo.ValidText(a.Email, 320) || (a.Name != "" && !dynamo.ValidText(a.Name, 256)) ||
		len(a.Roles) == 0 || len(a.Roles) > 32 {
		return Account{}, ErrInvalid
	}
	address, err := mail.ParseAddress(a.Email)
	if err != nil || address.Address != a.Email {
		return Account{}, ErrInvalid
	}
	for _, role := range a.Roles {
		if !dynamo.ValidText(role, 128) {
			return Account{}, ErrInvalid
		}
	}
	encoded, err := json.Marshal(a.Roles)
	if err != nil || len(encoded) > maxRoleDataSize {
		return Account{}, ErrInvalid
	}
	return a, nil
}

func validateRecord(a accountRecord, id string) error {
	normalized, err := normalizeAccount(&a.Account)
	if err != nil || a.ID != id || !canonicalID(a.ID) || a.Generation == 0 ||
		normalized.Username != a.Username || normalized.Email != a.Email ||
		(a.Lock != "" && !canonicalID(a.Lock)) {
		return ErrUnavailable
	}
	return nil
}

func validVerifier(hash string) bool {
	if !verifierPattern.MatchString(hash) {
		return false
	}
	cost, err := bcrypt.Cost([]byte(hash))
	return err == nil && cost == bcrypt.DefaultCost
}

// HashPassword hashes exact UTF-8 plaintext with the fixed bcrypt cost.
// Trusted enrollment uses the resulting verifier without retaining plaintext.
func HashPassword(password string) ([]byte, error) {
	if len(password) < 12 || len(password) > 72 || strings.TrimSpace(password) == "" || !utf8.ValidString(password) {
		return nil, ErrInvalid
	}
	return bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
}

func fingerprint(account Account, hash []byte) [32]byte {
	canonical, _ := json.Marshal(account)
	return sha256.Sum256(append(canonical, hash...))
}

func accountMap(a accountRecord) map[string]any {
	return map[string]any{"id": a.ID, "username": a.Username, "email": a.Email, "name": a.Name, "roles": slices.Clone(a.Roles)}
}

func profileUser(a accountRecord) *identity.User {
	u := &identity.User{
		ID: a.ID, Username: a.Username, Disabled: !a.Enabled, CredentialVersion: a.Generation,
		EmailAddress: &identity.EmailAddress{Address: a.Email}, Roles: make([]*identity.Role, 0, len(a.Roles)),
	}
	if a.Name != "" {
		u.Name = &identity.Name{Last: a.Name, Alias: true}
	}
	for _, name := range a.Roles {
		role := &identity.Role{Name: name}
		if organization, suffix, ok := strings.Cut(name, "/"); ok && organization != "" && suffix != "" {
			role.Organization, role.Name = organization, suffix
		}
		u.Roles = append(u.Roles, role)
	}
	return u
}
