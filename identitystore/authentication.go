package identitystore

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch/pkg/authn/enums/operator"
	"github.com/greenpau/go-authcrunch/pkg/identity"
	"github.com/greenpau/go-authcrunch/pkg/ids"
	"github.com/greenpau/go-authcrunch/pkg/requests"
	"golang.org/x/crypto/bcrypt"
)

func requestContext(r *requests.Request) context.Context {
	if r.Upstream.Request != nil {
		return r.Upstream.Request.Context()
	}
	return context.Background()
}

func fillRequest(r *requests.Request, a accountRecord) {
	r.User.Username = a.Username
	r.User.Email = a.Email
	r.User.FullName = a.Name
	r.User.Roles = slices.Clone(a.Roles)
	r.User.Challenges = []string{"password"}
	r.User.AuthMethods = []string{"password"}
}

func authenticate(a accountRecord, password string, real bool) error {
	hash := dummyHash
	if real {
		if !validVerifier(a.Hash) {
			return ErrUnavailable
		}
		hash = a.Hash
	}
	validLength := len(password) >= 1 && len(password) <= 72
	if !validLength {
		password = ""
	}
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	if err != nil && !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) && real {
		return ErrUnavailable
	}
	if !real || err != nil || !validLength {
		return ErrDenied
	}
	return nil
}

// Request supports identification, password authentication and trusted provisioning.
func (s *Store) Request(op operator.Type, r *requests.Request) error {
	if r == nil {
		return ErrInvalid
	}
	proof := r.Authentication
	r.Authentication = requests.AuthenticationEvidence{}
	r.Response = requests.Response{}
	ctx, cancel, err := s.operation(requestContext(r))
	if err != nil {
		return err
	}
	defer cancel()
	if r.Upstream.Realm != "" && r.Upstream.Realm != s.GetRealm() {
		return ErrDenied
	}
	switch op {
	case operator.AddUser:
		data, err := s.Create(ctx, &Account{Username: r.User.Username, Email: r.User.Email, Name: r.User.FullName, Roles: r.User.Roles}, r.User.Password)
		if err != nil {
			return err
		}
		r.Response.Payload = data
		return nil
	case operator.IdentifyUser, operator.Authenticate:
		r.User = requests.User{Username: r.User.Username, Password: r.User.Password}
	default:
		return ErrUnsupported
	}

	a, _, err := s.lookup(ctx, r.User.Username)
	if err != nil && !errors.Is(err, ErrDenied) {
		return err
	}
	present := err == nil && a.Enabled
	if op == operator.IdentifyUser && !present {
		fillRequest(r, accountRecord{Account: Account{Username: "nobody", Email: "nobody@localhost"}})
		return nil
	}
	if op == operator.Authenticate {
		if err := authenticate(a, r.User.Password, present); err != nil {
			return err
		}
		if proof.UserID != "" && (proof.UserID != a.ID || proof.CredentialVersion != a.Generation || proof.BackendVersion != s.epoch) {
			return ErrDenied
		}
		// The credential check is CPU-bound. Reject a result observed after
		// revocation or caller cancellation while bcrypt was running.
		current, _, err := s.lookupID(ctx, a.ID)
		if err != nil {
			return err
		}
		if !current.Enabled || current.Generation != a.Generation {
			return ErrDenied
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	fillRequest(r, a)
	r.Authentication = requests.AuthenticationEvidence{UserID: a.ID, CredentialVersion: a.Generation, BackendVersion: s.epoch}
	if op == operator.Authenticate {
		r.Authentication.AuthenticatedAt = time.Now().Unix()
		r.Authentication.Method = "pwd"
		r.Response.Authenticated = true
	}
	r.Response.Code = 200
	return nil
}

// withCurrent holds a durable account lock from proof validation through the
// caller's callback. Lock ownership cannot expire while another subsystem
// commits side effects. A process failure may leave a lock for operator recovery.
func (s *Store) withCurrent(ctx context.Context, proof requests.AuthenticationEvidence, apply func(context.Context, accountRecord) (*accountRecord, error)) (result error) {
	ctx, cancel, err := s.operation(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	if proof.BackendVersion != s.epoch || proof.CredentialVersion == 0 || !canonicalID(proof.UserID) {
		return ErrDenied
	}
	lock := uuid.NewString()
	a, originalVersion, err := s.acquireLock(ctx, proof, lock)
	if err != nil && !errors.Is(err, dynamo.ErrUncertain) {
		return err
	}
	changed := false
	defer func() {
		if err := s.releaseLock(context.WithoutCancel(ctx), proof.UserID, lock, originalVersion); err != nil {
			result = errors.Join(result, ErrCommitUncertain, err)
		}
		if result == nil && ctx.Err() != nil {
			result = ctx.Err()
			if changed {
				result = errors.Join(ErrCommitUncertain, result)
			}
		}
	}()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	replacement, err := apply(ctx, a)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if replacement != nil {
		if err := s.finishLock(ctx, a.ID, lock, "", replacement); err != nil {
			return err
		}
		changed = true
	}
	return nil
}

func (s *Store) acquireLock(ctx context.Context, proof requests.AuthenticationEvidence, lock string) (accountRecord, string, error) {
	key := s.key("account/" + proof.UserID)
	for {
		a, version, err := s.lookupID(ctx, proof.UserID)
		if err != nil {
			return accountRecord{}, "", err
		}
		if !a.Enabled || a.Generation != proof.CredentialVersion {
			return accountRecord{}, "", ErrDenied
		}
		if a.Lock == "" {
			a.Lock = lock
			err = s.db.Commit(ctx, dynamo.Mutation{Key: key, Version: version, Value: a})
			if !errors.Is(err, dynamo.ErrConflict) {
				return a, version, unavailable(err)
			}
		}
		if err := waitRetry(ctx); err != nil {
			return accountRecord{}, "", err
		}
	}
}

func (s *Store) releaseLock(ctx context.Context, id, lock, originalVersion string) error {
	ctx, cancel := context.WithTimeout(ctx, s.config.DynamoDB.Timeout)
	defer cancel()
	return s.finishLock(ctx, id, lock, originalVersion, nil)
}

func (s *Store) finishLock(ctx context.Context, id, lock, originalVersion string, replacement *accountRecord) error {
	for {
		current, version, err := s.lookupID(ctx, id)
		if err != nil {
			if replacement == nil && errors.Is(err, ErrDenied) {
				return nil
			}
			return err
		}
		// If an uncertain acquisition has not committed yet, it may still
		// succeed on the original revision. Fence that exact unlocked version
		// without changing credentials or touching another lock owner.
		sameUnlockedRevision := originalVersion != "" && version == originalVersion && current.Lock == ""
		if current.Lock != lock && !sameUnlockedRevision {
			if replacement == nil {
				return nil
			}
			return ErrCommitUncertain
		}
		if replacement != nil {
			current = *replacement
		}
		current.Lock = ""
		err = s.db.Commit(ctx, dynamo.Mutation{Key: s.key("account/" + id), Version: version, Value: current})
		// Definite contention is retryable. For a release the same lock token
		// also makes an uncertain write safe to reconcile on the next read.
		if !errors.Is(err, dynamo.ErrConflict) && !(replacement == nil && errors.Is(err, dynamo.ErrUncertain)) {
			return unavailable(err)
		}
		if err := waitRetry(ctx); err != nil {
			return err
		}
	}
}

// WithRefreshIdentity checks immutable evidence and bars credential mutations
// until apply returns. Callbacks must not reenter the store or publish results
// before success. Closing a handle does not interrupt an already admitted callback.
func (s *Store) WithRefreshIdentity(ctx context.Context, proof requests.AuthenticationEvidence, apply func(identity.RefreshIdentity) error) error {
	if apply == nil {
		return identity.ErrRefreshIdentityDenied
	}
	err := s.withCurrent(ctx, proof, func(_ context.Context, a accountRecord) (*accountRecord, error) {
		return nil, apply(identity.RefreshIdentity{
			Username: a.Username, Email: a.Email, Name: a.Name, Roles: slices.Clone(a.Roles),
			Challenges: []string{"password"}, AuthMethods: []string{"password"},
		})
	})
	if errors.Is(err, ErrDenied) && !errors.Is(err, ErrCommitUncertain) {
		return identity.ErrRefreshIdentityDenied
	}
	return err
}

// RequestWithIdentity runs a profile read or password change under current login proof.
func (s *Store) RequestWithIdentity(op operator.Type, r *requests.Request) error {
	if r == nil {
		return identity.ErrIdentityRequestDenied
	}
	r.Response = requests.Response{}
	if s == nil || r.User.Username == "" || r.User.Email == "" ||
		(r.Upstream.Realm != "" && r.Upstream.Realm != s.GetRealm()) {
		return identity.ErrIdentityRequestDenied
	}
	var result *identity.User
	err := s.withCurrent(requestContext(r), r.Authentication, func(_ context.Context, a accountRecord) (*accountRecord, error) {
		if a.Username != r.User.Username || a.Email != r.User.Email {
			return nil, identity.ErrIdentityRequestDenied
		}
		if r.ValidateIdentity != nil {
			if err := r.ValidateIdentity(); err != nil {
				return nil, err
			}
		}
		switch op {
		case operator.GetUser:
			result = profileUser(a)
			return nil, nil
		case operator.ChangePassword:
			if identity.IsPasswordHashImport(r.User.Password) || r.User.OldPassword == "" || len(r.User.OldPassword) > 72 {
				return nil, ErrInvalid
			}
			if err := authenticate(a, r.User.OldPassword, true); err != nil {
				if errors.Is(err, ErrDenied) {
					return nil, ErrInvalid
				}
				return nil, err
			}
			hash, err := HashPassword(r.User.Password)
			if err != nil {
				return nil, err
			}
			a.Hash = string(hash)
			if err := advanceGeneration(&a); err != nil {
				return nil, err
			}
			return &a, nil
		default:
			return nil, ErrUnsupported
		}
	})
	if err != nil {
		if errors.Is(err, ErrDenied) && !errors.Is(err, ErrCommitUncertain) {
			return identity.ErrIdentityRequestDenied
		}
		return err
	}
	if result != nil {
		r.Response.Payload = result
	}
	r.Response.Code = 200
	return nil
}

// GetCapabilities describes profile, document identity binding, and management support.
func (s *Store) GetCapabilities() identity.StoreCapabilities {
	return identity.StoreCapabilities{
		ProfileRead: true, PasswordChange: true, Documents: true,
		AdminOperations: []string{"info", "add", "delete", "disable", "enable", "reset_password", "overwrite_roles", "add_roles"},
	}
}

var _ ids.IdentityRequestStore = (*Store)(nil)
var _ identity.StoreCapabilityProvider = (*Store)(nil)
