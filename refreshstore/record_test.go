package refreshstore

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
	"github.com/greenpau/go-authcrunch/pkg/requests"
)

func TestSessionRecord(t *testing.T) {
	now := time.Now().Unix()
	session := tokenrefresh.Session{
		ID: "session",
		Binding: tokenrefresh.Binding{
			Portal: "portal", Origin: "https://auth.example.test", BasePath: "/", Transport: tokenrefresh.CookieTransport,
			Namespace: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64),
		},
		Principal: tokenrefresh.Principal{
			Backend: "github", Realm: "github", UserID: "remote-id", Subject: "staff",
			BackendVersion: "origin-version", CredentialVersion: 5, AuthTime: now,
			Methods: []string{"federated"}, Audience: []string{"app"}, Scopes: []string{"access"},
			Source: tokenrefresh.ProviderSnapshotSource, BackendKind: "oauth",
			ProviderSnapshot: []byte(`{"role":"staff"}`),
			ExternalIdentity: requests.ExternalIdentity{
				Provider: "github", Kind: "oauth", Issuer: "https://github.com", Subject: "remote-id",
				Evidence: requests.AuthenticationEvidence{
					UserID: "local-id", BackendVersion: "local-version", CredentialVersion: 9,
					AuthenticatedAt: now, Method: "federated",
				},
			},
		},
		Current: sha256.Sum256([]byte("fixture")), Revision: 7, IdleExpiresAt: now + 10, AbsoluteExpiresAt: now + 20,
	}
	data, err := encodeSession(session)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := decodeSession(data)
	if err != nil || !reflect.DeepEqual(recovered, session) {
		t.Fatalf("did not preserve renewal evidence: %v", err)
	}
	if encoded, err := json.Marshal(recovered); err != nil || string(encoded) != "{}" {
		t.Fatal("public session exposed storage evidence")
	}
	if _, err := decodeSession(append([]byte{' '}, data...)); !errors.Is(err, tokenrefresh.ErrUnavailable) {
		t.Fatal("accepted a noncanonical record")
	}
	session.Principal.ProviderSnapshot = make([]byte, tokenrefresh.MaxProviderSnapshotSize+1)
	if _, err := encodeSession(session); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("accepted an oversized provider snapshot")
	}
}

func TestDynamoLocalExpiredCapacity(t *testing.T) {
	client := testdynamo.Open(t)
	cfg := &Config{Name: "capacity", DynamoDB: client.Config(), MaxSessions: 1}
	store, err := NewWithClient(t.Context(), cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Now()
	store.now = func() time.Time { return now }
	newSession := func(id string) tokenrefresh.Session {
		return tokenrefresh.Session{
			ID: id, Current: sha256.Sum256([]byte(id)),
			Principal: tokenrefresh.Principal{Backend: "accounts", Realm: "staff", UserID: "id", Subject: "person",
				AuthTime: now.Unix(), Methods: []string{"password"}},
			Binding:       tokenrefresh.Binding{Portal: "auth", Origin: "https://auth.example.test", BasePath: "/auth", Transport: tokenrefresh.CookieTransport},
			IdleExpiresAt: now.Add(time.Minute).Unix(), AbsoluteExpiresAt: now.Add(time.Hour).Unix(),
		}
	}
	old := newSession("old")
	if err := store.Create(t.Context(), old, old.IdleExpiresAt); err != nil {
		t.Fatal(err)
	}
	blocked := newSession("blocked")
	if err := store.Create(t.Context(), blocked, blocked.IdleExpiresAt); !errors.Is(err, tokenrefresh.ErrUnavailable) {
		t.Fatalf("admitted above capacity: %v", err)
	}
	now = now.Add(time.Minute)
	fresh := newSession("fresh")
	if err := store.Create(t.Context(), fresh, fresh.IdleExpiresAt); err != nil {
		t.Fatal("failed to reclaim the expired slot:", err)
	}
	if _, err := store.Lookup(t.Context(), old.Current, old.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatalf("expired family remained usable: %v", err)
	}
}

func TestRefreshRecordValidationFailures(t *testing.T) {
	now := time.Now()
	base := makeSession("family", now, tokenrefresh.Generation{})
	for name, mutate := range map[string]func(*tokenrefresh.Session){
		"partial scope":                         func(s *tokenrefresh.Session) { s.Binding.Namespace = strings.Repeat("a", 64) },
		"stray federated evidence":              func(s *tokenrefresh.Session) { s.Principal.ExternalIdentity.Provider = "unauthorized" },
		"local evidence with provider snapshot": func(s *tokenrefresh.Session) { s.Principal.ProviderSnapshot = []byte(`{}`) },
		"wrong provider kind": func(s *tokenrefresh.Session) {
			s.Principal.Source = tokenrefresh.ProviderSnapshotSource
			s.Principal.BackendKind = "saml"
			s.Principal.ProviderSnapshot = []byte(`{}`)
		},
		"unknown source":          func(s *tokenrefresh.Session) { s.Principal.Source = "unknown" },
		"missing principal":       func(s *tokenrefresh.Session) { s.Principal.Subject = "" },
		"invalid backend version": func(s *tokenrefresh.Session) { s.Principal.BackendVersion = " version " },
		"invalid transport":       func(s *tokenrefresh.Session) { s.Binding.Transport = "unknown" },
		"missing methods":         func(s *tokenrefresh.Session) { s.Principal.Methods = nil },
		"too many values":         func(s *tokenrefresh.Session) { s.Principal.Methods = make([]string, 129) },
		"invalid method":          func(s *tokenrefresh.Session) { s.Principal.Methods = []string{"invalid\nmethod"} },
		"combined payload bound": func(s *tokenrefresh.Session) {
			s.Principal.Challenges = make([]string, 32)
			for i := range s.Principal.Challenges {
				s.Principal.Challenges[i] = strings.Repeat("a", 4096)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			invalid := base
			mutate(&invalid)
			if bytes, err := encodeSession(invalid); bytes != nil || !errors.Is(err, tokenrefresh.ErrInvalid) {
				t.Fatal("invalid session yielded a persistent payload")
			}
		})
	}
	data, err := encodeSession(base)
	requireError(t, err, nil)
	for _, invalid := range [][]byte{
		nil, make([]byte, maxRotatedSessionBytes+1), []byte(`{"unexpected":true}`), append(append([]byte{}, data...), []byte(`{}`)...), []byte(`{}`),
	} {
		if decoded, err := decodeSession(invalid); decoded.ID != "" || !errors.Is(err, tokenrefresh.ErrUnavailable) {
			t.Fatal("invalid persistent data yielded a refresh authority")
		}
	}
}

// fillSessionRecord gives the fixture exactly the requested wire size without
// introducing escaped text or exceeding individual claims limits.
func fillSessionRecord(t *testing.T, session tokenrefresh.Session, size int) tokenrefresh.Session {
	t.Helper()
	const entries = 16
	session.Principal.Challenges = make([]string, entries)
	for i := range session.Principal.Challenges {
		session.Principal.Challenges[i] = "x"
	}
	base, err := encodeSession(session)
	requireError(t, err, nil)
	extra := size - len(base)
	for i := range session.Principal.Challenges {
		width := 1 + extra/entries
		if i < extra%entries {
			width++
		}
		session.Principal.Challenges[i] = strings.Repeat("x", width)
	}
	return session
}

func fillDigest(value byte) [32]byte {
	var digest [32]byte
	for i := range digest {
		digest[i] = value
	}
	return digest
}

func TestSessionRecordReservesOnlyRotationGrowth(t *testing.T) {
	original := makeSession("max-size", time.Unix(1, 0), tokenrefresh.Generation{})
	original.Current = fillDigest(1)
	original.IdleExpiresAt = 2
	original.AbsoluteExpiresAt = math.MaxInt64
	overLimit := fillSessionRecord(t, original, maxIssuedSessionBytes+1)
	if payload, err := encodeSession(overLimit); payload != nil || !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("issuance exceeded the original private payload limit", err)
	}
	original = fillSessionRecord(t, original, maxIssuedSessionBytes)
	before, err := encodeSession(original)
	requireError(t, err, nil)
	if len(before) != maxIssuedSessionBytes {
		t.Fatal("fixture did not reach the maximum issued record size")
	}
	if _, err := decodeSession(append(before, ' ')); !errors.Is(err, tokenrefresh.ErrUnavailable) {
		t.Fatal("oversized unrotated record was accepted on read", err)
	}
	rotated := original
	rotated.Current = fillDigest(255)
	rotated.Revision = maxSessionRevision
	rotated.IdleExpiresAt = rotated.AbsoluteExpiresAt
	after, err := encodeSession(rotated)
	requireError(t, err, nil)
	if len(after) != maxRotatedSessionBytes {
		t.Fatal("rotation fixture did not reach the maximum mutable field growth")
	}
	value, err := decodeSession(after)
	if err != nil || !reflect.DeepEqual(value, rotated) {
		t.Fatal("rotation changed or lost the issued evidence at the boundary", err)
	}
	rotated.Principal.Challenges = append([]string(nil), rotated.Principal.Challenges...)
	rotated.Principal.Challenges[0] += "x"
	if payload, err := encodeSession(rotated); payload != nil || !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("rotation exceeded the reserved mutable field growth", err)
	}
}

func TestDynamoLocalRefreshRotationAtIssuanceLimit(t *testing.T) {
	client := testdynamo.Open(t)
	config := &Config{Name: "record-boundary", DynamoDB: client.Config(), MaxSessions: 1}
	store, err := NewWithClient(t.Context(), config, client)
	requireError(t, err, nil)
	t.Cleanup(func() { _ = store.Close() })
	peer, err := New(t.Context(), config)
	requireError(t, err, nil)
	t.Cleanup(func() { _ = peer.Close() })
	now := time.Now()
	issued := makeSession("max-size", now, tokenrefresh.Generation{})
	issued.Current = fillDigest(1)
	issued = fillSessionRecord(t, issued, maxIssuedSessionBytes)
	access := now.Add(time.Minute).Unix()
	requireError(t, store.Create(t.Context(), issued, access), nil)
	current, err := peer.Lookup(t.Context(), issued.Current, issued.Binding)
	requireError(t, err, nil)
	digest := fillDigest(255)
	requireError(t, peer.Rotate(t.Context(), current, digest, issued.IdleExpiresAt+5, access), nil)
	rotated, err := store.Lookup(t.Context(), digest, issued.Binding)
	requireError(t, err, nil)
	if rotated.ID != issued.ID || rotated.Revision != 1 || !reflect.DeepEqual(rotated.Principal, issued.Principal) {
		t.Fatal("persisted rotation altered the original principal")
	}
	if _, err := peer.Lookup(t.Context(), issued.Current, issued.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("a spent boundary-case credential was accepted", err)
	}
	if _, err := store.Lookup(t.Context(), digest, issued.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("the spent boundary-case credential failed to revoke its successor", err)
	}
}
