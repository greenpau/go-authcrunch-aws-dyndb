package registration

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/identitystore"
	"github.com/greenpau/go-authcrunch/pkg/identity"
)

const (
	maxPending      = 10000
	maxAttempts     = 5
	pendingLifetime = 45 * time.Minute
	pendingState    = "pending"
	confirmingState = "confirming"
	confirmedState  = "confirmed"
	cancelledState  = "cancelled"
	exhaustedState  = "exhausted"
)

var registrationIDPattern = regexp.MustCompile(`^[A-Za-z0-9]{64,96}$`)
var registrationCodePattern = regexp.MustCompile(`^[A-Za-z0-9]{6,8}$`)
var usernamePattern = regexp.MustCompile(`^[a-z0-9]{3,25}$`)

type pendingCount struct {
	Total int `json:"total"`
}

type pending struct {
	Binding       [32]byte  `json:"binding"`
	State         string    `json:"state"`
	Expires       time.Time `json:"expires"`
	Attempts      int       `json:"attempts,omitempty"`
	Username      string    `json:"username,omitempty"`
	Email         string    `json:"email,omitempty"`
	Enrollment    string    `json:"enrollment,omitempty"`
	Password      []byte    `json:"verifier,omitempty"`
	Code          []byte    `json:"code_digest,omitempty"`
	ReturnURL     string    `json:"return_url,omitempty"`
	SeparateProof bool      `json:"separate_proof,omitempty"`
	proofVersion  string
}

type registrationProof struct {
	Password []byte `json:"verifier"`
	Code     []byte `json:"code_digest"`
}

func (p registrationProof) valid() bool {
	return len(p.Password) == 60 && len(p.Code) == sha256.Size
}

func (p pending) valid() bool {
	switch p.State {
	case confirmedState, cancelledState, exhaustedState:
		return !p.SeparateProof && p.Enrollment == "" && p.Username == "" && p.Email == "" &&
			len(p.Password) == 0 && len(p.Code) == 0 && p.ReturnURL == ""
	case pendingState, confirmingState:
		id, err := uuid.Parse(p.Enrollment)
		validProof := registrationProof{Password: p.Password, Code: p.Code}.valid()
		if p.SeparateProof {
			validProof = len(p.Password) == 0 && len(p.Code) == 0
		}
		return err == nil && id != uuid.Nil && id.String() == p.Enrollment &&
			!p.Expires.IsZero() && p.Attempts >= 0 && p.Attempts < maxAttempts &&
			usernamePattern.MatchString(p.Username) && p.Username != "nobody" &&
			validEmail(p.Email) && validProof &&
			(p.ReturnURL == "" || dynamo.ValidText(p.ReturnURL, 16384))
	default:
		return false
	}
}

func (p pending) live() bool {
	return (p.State == pendingState || p.State == confirmingState) &&
		(!p.SeparateProof || p.proofVersion != "") && time.Now().Before(p.Expires)
}

func (p pending) terminal(state string) pending {
	return pending{Binding: p.Binding, State: state, Expires: p.Expires, Attempts: p.Attempts, proofVersion: p.proofVersion}
}

func (p pending) ledger() pending {
	if p.SeparateProof {
		p.Password, p.Code = nil, nil
	}
	return p
}

func codeDigest(id, code string) [32]byte {
	return sha256.Sum256([]byte(id + "." + code))
}

func (p pending) matches(id, code string) bool {
	digest := codeDigest(id, code)
	return subtle.ConstantTimeCompare(p.Code, digest[:]) == 1
}

func validEmail(email string) bool {
	if !dynamo.ValidText(email, 254) || email != strings.ToLower(email) {
		return false
	}
	address, err := mail.ParseAddress(email)
	return err == nil && address.Address == email
}

func (w *Workflow) key(id string) dynamo.Key {
	digest := sha256.Sum256([]byte(id))
	return dynamo.Key{Partition: w.GetRealmName(), ID: "registration/" + hex.EncodeToString(digest[:])}
}

func proofKey(key dynamo.Key) dynamo.Key {
	key.ID = "proof/" + strings.TrimPrefix(key.ID, "registration/")
	return key
}

func (w *Workflow) countKey() dynamo.Key {
	return dynamo.Key{Partition: w.GetRealmName(), ID: "meta/registrations"}
}

func (w *Workflow) readLedger(ctx context.Context, key dynamo.Key) (pending, string, error) {
	var entry pending
	version, err := w.db.Get(ctx, key, &entry)
	if errors.Is(err, dynamo.ErrNotFound) {
		return pending{}, "", ErrDenied
	}
	if err != nil {
		return pending{}, "", unavailable(err)
	}
	if !entry.valid() {
		return pending{}, "", ErrUnavailable
	}
	if subtle.ConstantTimeCompare(entry.Binding[:], w.binding[:]) != 1 {
		return pending{}, "", ErrDenied
	}
	return entry, version, nil
}

func (w *Workflow) read(ctx context.Context, key dynamo.Key) (pending, string, error) {
	entry, version, err := w.readLedger(ctx, key)
	for err == nil && entry.SeparateProof {
		var proof registrationProof
		proofVersion, proofErr := w.db.Get(ctx, proofKey(key), &proof)
		if !errors.Is(proofErr, dynamo.ErrNotFound) {
			if proofErr != nil || !proof.valid() {
				return pending{}, "", errors.Join(ErrUnavailable, proofErr)
			}
			entry.Password, entry.Code, entry.proofVersion = proof.Password, proof.Code, proofVersion
			break
		}
		// A terminal transaction may have committed between the ledger and
		// proof reads. Reconcile its new revision before treating the proof as
		// independently removed by TTL or unavailable for confirmation.
		previousVersion := version
		entry, version, err = w.readLedger(ctx, key)
		if version == previousVersion {
			break
		}
	}
	return entry, version, err
}

func (w *Workflow) save(ctx context.Context, key dynamo.Key, version string, entry pending) error {
	update := dynamo.Mutation{Key: key, Version: version, Value: entry.ledger()}
	if entry.proofVersion == "" {
		return w.db.Commit(ctx, update)
	}
	// TTL can remove the proof independently of the ledger. A claim or
	// attempt must still observe the proof it verified when it commits.
	proof := dynamo.Mutation{Key: proofKey(key), Version: entry.proofVersion, Check: entry.SeparateProof, Delete: !entry.SeparateProof}
	return w.db.Commit(ctx, update, proof)
}

func retry(ctx context.Context) error {
	timer := time.NewTimer(15 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// AddRegistrationEntry snapshots a new registration's verified shape and hashed credentials.
func (w *Workflow) AddRegistrationEntry(id string, data map[string]string) error {
	ctx, cancel, err := w.operation(context.Background())
	if err != nil {
		return err
	}
	defer cancel()
	email := strings.ToLower(data["email"])
	if !registrationIDPattern.MatchString(id) || data["realm_name"] != w.GetRealmName() ||
		!usernamePattern.MatchString(data["username"]) || data["username"] == "nobody" || !validEmail(email) ||
		!registrationCodePattern.MatchString(data["registration_code"]) || identity.IsPasswordHashImport(data["password"]) ||
		(data["return_url"] != "" && !dynamo.ValidText(data["return_url"], 16384)) {
		return ErrInvalid
	}
	hash, err := identitystore.HashPassword(data["password"])
	if err != nil {
		return ErrInvalid
	}
	digest := codeDigest(id, data["registration_code"])
	entry := pending{
		Binding: w.binding, Username: data["username"], Email: email, State: pendingState,
		Enrollment: uuid.NewString(), Password: hash, Code: digest[:], ReturnURL: data["return_url"],
		Expires: time.Now().Add(pendingLifetime).UTC(), SeparateProof: true,
	}
	key := w.key(id)
	for {
		var existing pending
		_, err := w.db.Get(ctx, key, &existing)
		if err == nil {
			return ErrConflict
		}
		if !errors.Is(err, dynamo.ErrNotFound) {
			return unavailable(err)
		}
		var count pendingCount
		version, err := w.db.Get(ctx, w.countKey(), &count)
		if err != nil && !errors.Is(err, dynamo.ErrNotFound) {
			return unavailable(err)
		}
		if count.Total < 0 || count.Total > maxPending || (err == nil && count.Total == 0) {
			return ErrUnavailable
		}
		if count.Total == maxPending {
			return ErrFull
		}
		count.Total++
		// TTL uses integer seconds. Round up so physical cleanup cannot
		// shorten the exact logical confirmation window.
		expiry := entry.Expires.Truncate(time.Second).Add(time.Second)
		err = w.db.Commit(ctx,
			dynamo.Mutation{Key: key, Value: entry.ledger()},
			dynamo.Mutation{Key: proofKey(key), Value: registrationProof{Password: entry.Password, Code: entry.Code}, ExpiresAt: expiry},
			dynamo.Mutation{Key: w.countKey(), Version: version, Value: count},
		)
		if !errors.Is(err, dynamo.ErrConflict) {
			return unavailable(err)
		}
		if err := retry(ctx); err != nil {
			return err
		}
	}
}

// GetRegistrationEntry returns only live navigation and account metadata.
func (w *Workflow) GetRegistrationEntry(id string) (map[string]string, error) {
	if !registrationIDPattern.MatchString(id) {
		return nil, ErrDenied
	}
	ctx, cancel, err := w.operation(context.Background())
	if err != nil {
		return nil, err
	}
	defer cancel()
	entry, _, err := w.read(ctx, w.key(id))
	if err != nil {
		return nil, err
	}
	if !entry.live() {
		return nil, ErrDenied
	}
	return map[string]string{"username": entry.Username, "email": entry.Email, "realm_name": w.GetRealmName(), "return_url": entry.ReturnURL}, nil
}

// DeleteRegistrationEntry cancels pending enrollment and retains its identifier.
// A matched confirmation may already have created an account and stays recoverable.
func (w *Workflow) DeleteRegistrationEntry(id string) error {
	if !registrationIDPattern.MatchString(id) {
		return ErrDenied
	}
	ctx, cancel, err := w.operation(context.Background())
	if err != nil {
		return err
	}
	defer cancel()
	key := w.key(id)
	for {
		entry, version, err := w.read(ctx, key)
		if errors.Is(err, ErrDenied) || (err == nil && entry.State != pendingState) {
			return nil
		}
		if err != nil {
			return err
		}
		err = w.save(ctx, key, version, entry.terminal(cancelledState))
		if !errors.Is(err, dynamo.ErrConflict) {
			return unavailable(err)
		}
		if err := retry(ctx); err != nil {
			return err
		}
	}
}

func (w *Workflow) claim(ctx context.Context, key dynamo.Key, id, code string) (pending, error) {
	for {
		entry, version, err := w.read(ctx, key)
		if err != nil {
			return pending{}, err
		}
		if !entry.live() {
			return pending{}, ErrDenied
		}
		matches := entry.matches(id, code)
		if entry.State == confirmingState {
			if !matches {
				return pending{}, ErrDenied
			}
			return entry, nil
		}
		if matches {
			entry.State = confirmingState
		} else {
			entry.Attempts++
			if entry.Attempts == maxAttempts {
				entry = entry.terminal(exhaustedState)
			}
		}
		live, cancel := context.WithDeadline(ctx, entry.Expires)
		err = w.save(live, key, version, entry)
		cancel()
		switch {
		case err == nil && matches:
			return entry, nil
		case err == nil:
			return pending{}, ErrDenied
		case !errors.Is(err, dynamo.ErrConflict):
			return pending{}, unavailable(err)
		}
		if err := retry(ctx); err != nil {
			return pending{}, err
		}
	}
}

// ConfirmRegistration uses a durable claim and idempotent account enrollment.
// After a backend failure while completing confirmation, retry the same code
// before its expiry. Only the final conditional transition can report success.
func (w *Workflow) ConfirmRegistration(ctx context.Context, id, code string) error {
	if !registrationIDPattern.MatchString(id) || len(code) > 128 {
		return ErrDenied
	}
	ctx, cancel, err := w.operation(ctx)
	if err != nil {
		return err
	}
	defer cancel()
	key := w.key(id)
	entry, err := w.claim(ctx, key, id, code)
	if err != nil {
		return err
	}
	ctx, live := context.WithDeadline(ctx, entry.Expires)
	defer live()
	if err := ctx.Err(); err != nil {
		return err
	}
	account := &identitystore.Account{Username: entry.Username, Email: entry.Email, Roles: []string{"authp/user"}}
	_, err = w.store.CreateEnrollment(ctx, entry.Enrollment, account, entry.Password)
	if err != nil {
		return unavailable(err)
	}
	for {
		current, version, err := w.read(ctx, key)
		if err != nil {
			return errors.Join(ErrCommitUncertain, err)
		}
		if current.State == confirmedState {
			return ErrDenied
		}
		if current.State != confirmingState || current.Enrollment != entry.Enrollment ||
			!current.live() || !current.matches(id, code) {
			return errors.Join(ErrCommitUncertain, ErrDenied)
		}
		err = w.save(ctx, key, version, current.terminal(confirmedState))
		switch {
		case err == nil:
			if !time.Now().Before(current.Expires) {
				return errors.Join(ErrCommitUncertain, ErrDenied)
			}
			return nil
		case !errors.Is(err, dynamo.ErrConflict):
			return errors.Join(ErrCommitUncertain, err)
		}
		if err := retry(ctx); err != nil {
			return errors.Join(ErrCommitUncertain, err)
		}
	}
}
