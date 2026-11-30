package identitystore

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/authn/enums/operator"
	"github.com/greenpau/go-authcrunch/pkg/identity"
)

func TestIdentityStoreLockCommitBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failAt   int32
		status   int
		code     string
		apply    bool
		profiles bool
		want     error
	}{
		{"acquisition uncertainty withholds callback", 1, http.StatusInternalServerError, "InternalServerError", false, false, ErrCommitUncertain},
		{"release failure withholds proof", 2, http.StatusBadRequest, "AccessDeniedException", true, false, ErrCommitUncertain},
		{"password replacement failure withholds success", 2, http.StatusBadRequest, "AccessDeniedException", true, true, ErrUnavailable},
		{"retry lock acquisition contention", 1, http.StatusBadRequest, "TransactionConflictException", true, false, nil},
		{"retry lock release contention", 2, http.StatusBadRequest, "TransactionConflictException", true, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := openUnitStore(t)
			a, _ := seedUnitAccount(t, s)
			request := unitAuthRequest(s, a)
			var writes atomic.Int32
			f.Before(func(op string, _ []byte) (int, any) {
				if op == "TransactWriteItems" {
					writes.Add(1)
					if writes.Load() == tc.failAt {
						return testunit.Failure(tc.status, tc.code)
					}
				}
				return 0, nil
			})
			applied := false
			apply := func() error { applied = true; return nil }
			var err error
			if tc.profiles {
				request.ValidateIdentity = apply
				request.User.OldPassword = unitPassword
				request.User.Password = "Synthetic newer credential"
				err = s.RequestWithIdentity(operator.ChangePassword, request)
			} else {
				err = s.WithRefreshIdentity(t.Context(), request.Authentication, func(identity.RefreshIdentity) error { return apply() })
			}
			f.Before(nil)
			expectError(t, err, tc.want)
			if applied != tc.apply || request.Response.Code != 0 {
				t.Fatal("callback or successful response leaked across a failed transaction")
			}
			current, _, err := s.lookupID(t.Context(), a.ID)
			if err != nil || current.Generation != a.Generation || current.Hash != a.Hash {
				t.Fatal("failed transaction changed the stored credential", err)
			}
			// A definite release error leaves the lock for fenced recovery.
			if (current.Lock != "") != (tc.name == "release failure withholds proof") {
				t.Fatal("unexpected persisted lock state")
			}
		})
	}
}

func TestIdentityStoreCanceledCallbackAndAcquisition(t *testing.T) {
	s, _ := openUnitStore(t)
	a, _ := seedUnitAccount(t, s)
	proof := unitAuthRequest(s, a).Authentication
	parent, cancel := context.WithCancel(t.Context())
	err := s.WithRefreshIdentity(parent, proof, func(identity.RefreshIdentity) error {
		cancel()
		return nil
	})
	expectError(t, err, context.Canceled)
	persisted, version, err := s.lookupID(t.Context(), a.ID)
	if err != nil || persisted.Lock != "" {
		t.Fatal("cancellation did not release the held lock", err)
	}
	persisted.Lock = uuid.NewString()
	if err := s.db.Commit(t.Context(), dynamo.Mutation{Key: s.key("account/" + a.ID), Version: version, Value: persisted}); err != nil {
		t.Fatal(err)
	}
	parent, cancel = context.WithTimeout(t.Context(), 35*time.Millisecond)
	defer cancel()
	err = s.WithRefreshIdentity(parent, proof, func(identity.RefreshIdentity) error {
		t.Fatal("lock contention called the issuer")
		return nil
	})
	expectError(t, err, context.DeadlineExceeded)
	after, _, err := s.lookupID(t.Context(), a.ID)
	if err != nil || after.Lock != persisted.Lock {
		t.Fatal("acquirer usurped a lock under contention", err)
	}
}

func TestIdentityStoreRevocationBetweenPasswordAndProof(t *testing.T) {
	for _, fault := range []string{"generation changed", "second read failed"} {
		t.Run(fault, func(t *testing.T) {
			s, f := openUnitStore(t)
			a, version := seedUnitAccount(t, s)
			key := s.key("account/" + a.ID)
			var read atomic.Int32
			injected := make(chan error, 1)
			f.Before(func(op string, raw []byte) (int, any) {
				if op != "GetItem" || !strings.Contains(string(raw), key.ID) {
					return 0, nil
				}
				read.Add(1)
				if read.Load() != 2 {
					return 0, nil
				}
				if fault == "second read failed" {
					return testunit.Failure(http.StatusBadRequest, "AccessDeniedException")
				}
				revoked := a
				revoked.Generation++
				injected <- s.db.Commit(t.Context(), dynamo.Mutation{Key: key, Version: version, Value: revoked})
				return 0, nil
			})
			request := unitAuthRequest(s, a)
			request.User.Password = unitPassword
			err := s.Request(operator.Authenticate, request)
			f.Before(nil)
			if fault == "second read failed" {
				expectError(t, err, ErrUnavailable)
			} else {
				expectError(t, err, ErrDenied)
			}
			select {
			case err := <-injected:
				if err != nil {
					t.Fatal("fixture could not revoke the account", err)
				}
			default:
				if fault == "generation changed" {
					t.Fatal("the confirmation read did not reach the fixture")
				}
			}
			if read.Load() != 2 || request.Response.Authenticated || request.Authentication.UserID != "" {
				t.Fatal("password result escaped before revalidation")
			}
		})
	}
}
