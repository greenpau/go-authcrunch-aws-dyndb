package identitystore

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
)

var staleManagementCases = []struct {
	name  string
	apply func(*Store, string, string) error
}{
	{"disable", (*Store).DisableUser},
	{"delete", (*Store).DeleteUser},
	{"add roles", func(s *Store, username, email string) error {
		_, err := s.AddUserRoles(username, email, []string{"authp/editor"})
		return err
	}},
}

func checkManagementTarget(t *testing.T, direct *Store, openCandidate func(func() error) *Store,
	apply func(*Store, string, string) error) {
	t.Helper()
	ctx := t.Context()
	account := &Account{Username: "alice", Email: "alice@example.test", Roles: []string{"authp/user"}}
	initial, err := direct.CreateEnrollment(ctx, uuid.NewString(), account, []byte(dummyHash))
	if err != nil {
		t.Fatal("create original account", err)
	}
	var swapped atomic.Bool
	results := make(chan error, 1)
	candidate := openCandidate(func() error {
		if !swapped.CompareAndSwap(false, true) {
			return nil
		}
		err := direct.DeleteUser(account.Username, account.Email)
		if err == nil {
			_, err = direct.CreateEnrollment(ctx, uuid.NewString(), account, []byte(dummyHash))
		}
		results <- err
		return err
	})
	err = apply(candidate, account.Username, account.Email)
	select {
	case result := <-results:
		if result != nil {
			t.Fatal("replace the original immutable account", result)
		}
	default:
		t.Fatal("management operation never reached its write boundary")
	}
	expectError(t, err, ErrDenied)
	replacement, err := direct.FetchUserData(account.Username, account.Email)
	if err != nil || replacement["id"] == initial["id"] || replacement["disabled"] != false ||
		replacement["credential_version"] != uint64(1) {
		t.Fatal("stale management operation changed the replacement account", err)
	}
}

func TestManagementRetryRetainsImmutableAccount(t *testing.T) {
	for _, tc := range staleManagementCases {
		t.Run(tc.name, func(t *testing.T) {
			s, f := openUnitStore(t)
			checkManagementTarget(t, s, func(replace func() error) *Store {
				f.Before(func(operation string, _ []byte) (int, any) {
					if operation == "TransactWriteItems" {
						if err := replace(); err != nil {
							return http.StatusInternalServerError, map[string]any{"message": "could not replace test account"}
						}
					}
					return 0, nil
				})
				return s
			}, tc.apply)
		})
	}
}
