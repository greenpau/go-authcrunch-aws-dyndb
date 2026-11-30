package refreshstore_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/refreshstore"
	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
)

type consumer struct{}

func (consumer) WithIdentity(_ context.Context, principal tokenrefresh.Principal, accept func(map[string]any) error) error {
	return accept(map[string]any{"sub": principal.Subject, "aud": []string{"dashboard"}, "roles": []string{"staff"}})
}
func (consumer) Sign(context.Context, map[string]any) (string, error) {
	return "test-signed-access", nil
}

func newStore(t *testing.T, cfg *refreshstore.Config, client *dynamo.Client) *refreshstore.Store {
	t.Helper()
	store, err := refreshstore.NewWithClient(t.Context(), cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func newView(t *testing.T, store *refreshstore.Store, generation tokenrefresh.Generation) tokenrefresh.ActiveStore {
	t.Helper()
	view, err := store.ActivateGeneration(t.Context(), generation)
	if err != nil {
		t.Fatal(err)
	}
	return view
}

func TestDynamoLocalManagedRefreshConsumer(t *testing.T) {
	client := testdynamo.Open(t)
	conf := &refreshstore.Config{Name: "portal", DynamoDB: client.Config(), MaxSessions: 1, MaxRotations: 3}
	first := newStore(t, conf, client)
	second, err := refreshstore.New(t.Context(), conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })
	descriptor, err := conf.ExternalConfig()
	if err != nil {
		t.Fatal(err)
	}
	binding := &tokenrefresh.ExternalStoreBinding{Config: descriptor, Store: second}
	if _, err := binding.Prepare(t.Context()); err != nil {
		t.Fatal("root metadata/readiness did not agree:", err)
	}
	conflict := *conf
	conflict.MaxSessions = 2
	if _, err := refreshstore.NewWithClient(t.Context(), &conflict, client); !errors.Is(err, tokenrefresh.ErrUnavailable) {
		t.Fatal("another replica changed persisted refresh limits:", err)
	}
	generation := tokenrefresh.Generation{Namespace: strings.Repeat("a", 64), ID: strings.Repeat("b", 64)}
	v1, v2 := newView(t, first, generation), newView(t, second, generation)
	policy := tokenrefresh.Policy{AccessLifetime: time.Minute, IdleTimeout: time.Hour, AbsoluteTimeout: 2 * time.Hour}
	portal := tokenrefresh.Binding{Portal: "auth", Origin: "https://auth.example.test", BasePath: "/auth", Namespace: generation.Namespace, Generation: generation.ID}
	manager := func(view tokenrefresh.ActiveStore, portal tokenrefresh.Binding) *tokenrefresh.Manager {
		t.Helper()
		manager, err := tokenrefresh.NewManager(view, consumer{}, consumer{}, policy, portal)
		if err != nil {
			t.Fatal(err)
		}
		return manager
	}
	login, renewal := manager(v1, portal), manager(v2, portal)
	principal := tokenrefresh.Principal{Backend: "accounts", Realm: "staff", UserID: "id", Subject: "person",
		AuthTime: time.Now().Unix(), Methods: []string{"password"}}
	const transport = tokenrefresh.CookieTransport
	issued, err := login.Issue(t.Context(), principal, transport)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := renewal.Refresh(t.Context(), issued.RefreshToken, tokenrefresh.BodyTransport); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("a different transport accepted the cookie grant:", err)
	}
	next, err := renewal.Refresh(t.Context(), issued.RefreshToken, transport)
	if err != nil || next.SessionID != issued.SessionID {
		t.Fatal("an independent runtime could not renew:", err)
	}
	if _, err := login.Refresh(t.Context(), issued.RefreshToken, transport); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("spent credential did not revoke the family:", err)
	}
	if err := renewal.ValidateSession(t.Context(), next.SessionID, transport); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("replayed family retained authority:", err)
	}
	scope, err := client.Scope("refresh", conf.Name)
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("%x", sha256.Sum256([]byte(next.SessionID)))
	for _, key := range []dynamo.Key{
		{Partition: "family", ID: id},
		{Partition: "expiry", ID: fmt.Sprintf("%019d-%s", next.RefreshExpiresAt, id)},
	} {
		if _, err := scope.Get(t.Context(), key, new(json.RawMessage)); !errors.Is(err, dynamo.ErrNotFound) {
			t.Fatal("replay did not remove the selected store's terminal family records:", err)
		}
	}
	restored, err := renewal.Issue(t.Context(), principal, transport)
	if err != nil {
		t.Fatal("revoked family still counted against capacity:", err)
	}
	newGeneration := generation
	newGeneration.ID = strings.Repeat("c", 64)
	newPortal := portal
	newPortal.Generation = newGeneration.ID
	current := manager(newView(t, second, newGeneration), newPortal)
	if err := login.ValidateSession(t.Context(), restored.SessionID, transport); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("old generation was still usable:", err)
	}
	if _, err := current.Issue(t.Context(), principal, transport); err != nil {
		t.Fatal("generation retirement did not reclaim its capacity:", err)
	}
	reactivated := manager(newView(t, second, generation), portal)
	if err := reactivated.ValidateSession(t.Context(), restored.SessionID, transport); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("reactivation resurrected retired credentials:", err)
	}
	if _, err := login.Issue(t.Context(), principal, transport); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("old view rejoined a later activation of the same generation:", err)
	}
}

func TestDynamoLocalRefreshReplacementAndRotationRace(t *testing.T) {
	client := testdynamo.Open(t)
	config := &refreshstore.Config{Name: "standalone", DynamoDB: client.Config(), MaxSessions: 128, MaxRotations: 2}
	first, second := newStore(t, config, client), newStore(t, config, client)
	now := time.Now().Unix()
	newSession := func(id string) tokenrefresh.Session {
		return tokenrefresh.Session{
			ID: id, Current: sha256.Sum256([]byte(id)),
			Principal: tokenrefresh.Principal{Backend: "accounts", Realm: "staff", UserID: "id", Subject: "person",
				AuthTime: now, Methods: []string{"password"}},
			Binding:       tokenrefresh.Binding{Portal: "auth", Origin: "https://auth.example.test", BasePath: "/auth", Transport: tokenrefresh.CookieTransport},
			IdleExpiresAt: now + 600, AbsoluteExpiresAt: now + 1200,
		}
	}
	sessions := make([]tokenrefresh.Session, 128)
	previous := make([][32]byte, len(sessions))
	for index := range sessions {
		sessions[index] = newSession(fmt.Sprintf("session-%03d", index))
		previous[index] = sessions[index].Current
		if err := first.Create(t.Context(), sessions[index], now+300); err != nil {
			t.Fatal(err)
		}
	}
	collision := sessions[0]
	if err := second.CreateReplacing(t.Context(), collision, now+300, previous); !errors.Is(err, tokenrefresh.ErrUnavailable) {
		t.Fatal("replacement did not reject the colliding ID and digest:", err)
	}
	if err := first.ValidateSession(t.Context(), collision.ID, collision.Binding); err != nil {
		t.Fatal("failed replacement retired a prior family:", err)
	}
	wrongBinding := newSession("wrong-binding")
	wrongBinding.Binding.Transport = tokenrefresh.BodyTransport
	if err := second.CreateReplacing(t.Context(), wrongBinding, now+300, previous); !errors.Is(err, tokenrefresh.ErrUnavailable) {
		t.Fatal("replacement evicted families from a different transport:", err)
	}

	replacement := newSession("replacement")
	if err := second.CreateReplacing(t.Context(), replacement, now+300, previous); err != nil {
		t.Fatal("could not atomically replace 128 families:", err)
	}
	for _, retired := range sessions {
		if err := first.ValidateSession(t.Context(), retired.ID, retired.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
			t.Fatal("replacement left a prior family live:", err)
		}
	}
	if err := first.ValidateSession(t.Context(), replacement.ID, replacement.Binding); err != nil {
		t.Fatal("replacement family unavailable:", err)
	}
	successors := [][32]byte{sha256.Sum256([]byte("next-first")), sha256.Sum256([]byte("next-second"))}
	writes := make([]error, len(successors))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for index, store := range []*refreshstore.Store{first, second} {
		wg.Go(func() {
			<-start
			writes[index] = store.Rotate(t.Context(), replacement, successors[index], now+650, now+300)
		})
	}
	close(start)
	wg.Wait()
	var wins int
	for index, err := range writes {
		switch {
		case err == nil:
			wins++
		case errors.Is(err, tokenrefresh.ErrInvalid):
		default:
			t.Fatal("unexpected rotation result:", err)
		}
		if _, err := first.Lookup(t.Context(), successors[index], replacement.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
			t.Fatal("race preserved a replayed descendant:", err)
		}
	}
	if wins != 1 {
		t.Fatalf("concurrent rotations published %d winners", wins)
	}
	current := newSession("rotation-limit")
	if err := first.Create(t.Context(), current, now+300); err != nil {
		t.Fatal(err)
	}
	for index := range 2 {
		digest := sha256.Sum256([]byte(fmt.Sprintf("rotation-%d", index)))
		if err := second.Rotate(t.Context(), current, digest, now+650, now+300); err != nil {
			t.Fatal(err)
		}
		var err error
		current, err = first.Lookup(t.Context(), digest, current.Binding)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := first.Rotate(t.Context(), current, sha256.Sum256([]byte("too-many-rotations")), now+650, now+300); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("rotation limit did not retire the family:", err)
	}
	if err := second.ValidateSession(t.Context(), current.ID, current.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("rotation exhaustion left the family live:", err)
	}

}
