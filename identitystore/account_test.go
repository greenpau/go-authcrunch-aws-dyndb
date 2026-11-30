package identitystore

import (
	"errors"
	"strings"
	"testing"
)

func TestPasswordVerifierAndNormalization(t *testing.T) {
	password := "  synthetic password  "
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	record := accountRecord{Hash: string(hash)}
	if err := authenticate(record, password, true); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{"", strings.TrimSpace(password), strings.Repeat("x", 1000)} {
		if err := authenticate(record, candidate, true); !errors.Is(err, ErrDenied) {
			t.Fatal("an invalid candidate was accepted or misclassified", err)
		}
	}
	record.Hash = "$2a$31$" + record.Hash[7:]
	if err := authenticate(record, password, true); !errors.Is(err, ErrUnavailable) {
		t.Fatal("stored verifier failure was misclassified", err)
	}

	input := &Account{Username: "ALICE", Email: "ALICE@EXAMPLE.TEST", Roles: []string{"authp/user"}}
	got, err := normalizeAccount(input)
	if err != nil || got.Username != "alice" || got.Email != "alice@example.test" {
		t.Fatal("account selectors were not canonicalized", err)
	}
	got.Roles[0] = "changed"
	if input.Roles[0] != "authp/user" {
		t.Fatal("normalization changed caller data")
	}
	input.Roles = make([]string, 32)
	for i := range input.Roles {
		input.Roles[i] = strings.Repeat("<", 128)
	}
	if _, err := normalizeAccount(input); !errors.Is(err, ErrInvalid) {
		t.Fatal("oversized escaped roles were accepted", err)
	}
}
