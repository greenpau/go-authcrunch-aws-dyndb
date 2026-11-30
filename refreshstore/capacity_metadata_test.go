package refreshstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
)

func omitField(t *testing.T, control any, field string, null bool) json.RawMessage {
	t.Helper()
	encoded, err := json.Marshal(control)
	requireError(t, err, nil)
	var fields map[string]json.RawMessage
	requireError(t, json.Unmarshal(encoded, &fields), nil)
	if null {
		fields[field] = json.RawMessage("null")
	} else {
		delete(fields, field)
	}
	altered, err := json.Marshal(fields)
	requireError(t, err, nil)
	return altered
}

func verifyCapacityMetadata(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	config := &Config{Name: "required-capacity", DynamoDB: client.Config(), MaxSessions: 1, MaxRotations: 2}
	store, err := NewWithClient(ctx, config, client)
	requireError(t, err, nil)
	t.Cleanup(func() { _ = store.Close() })
	scope := generationFixture()
	view := activateFixture(t, store, scope)
	now := time.Now()
	current := makeSession("occupies-slot", now, scope)
	access := now.Add(time.Minute).Unix()
	requireError(t, view.Create(ctx, current, access), nil)
	savedSettings, _, err := store.readSettings(ctx)
	requireError(t, err, nil)
	generationKey := markerKey(scope.Namespace)
	savedGeneration, _, err := store.readGeneration(ctx, generationKey)
	requireError(t, err, nil)
	if savedSettings.Count != 1 || savedGeneration.Count != 1 {
		t.Fatal("fixture has no live counted family")
	}
	fresh := makeSession("another-family", now, scope)
	proposed := scope
	proposed.ID = strings.Repeat("c", 64)

	for _, scenario := range []struct {
		name string
		key  dynamo.Key
		data any
	}{
		{"settings", settingsKey, savedSettings},
		{"generation", generationKey, savedGeneration},
	} {
		for _, null := range []bool{false, true} {
			shape := "missing"
			if null {
				shape = "null"
			}
			t.Run(scenario.name+" "+shape, func(t *testing.T) {
				overwrite(t, store.db, scenario.key, omitField(t, scenario.data, "Count", null))
				defer overwrite(t, store.db, scenario.key, scenario.data)
				if scenario.key == settingsKey {
					requireError(t, store.CheckReady(ctx), tokenrefresh.ErrUnavailable)
					if peer, err := NewWithClient(ctx, config, client); peer != nil || !errors.Is(err, tokenrefresh.ErrUnavailable) {
						t.Fatal("a new client adopted incomplete global capacity occupancy", err)
					}
				}
				requireError(t, view.Create(ctx, fresh, access), tokenrefresh.ErrUnavailable)
				if value, err := view.Lookup(ctx, current.Current, current.Binding); value.ID != "" || !errors.Is(err, tokenrefresh.ErrUnavailable) {
					t.Fatal("a new refresh result was available with invalid capacity metadata", err)
				}
				if active, err := store.ActivateGeneration(ctx, proposed); active != nil || !errors.Is(err, tokenrefresh.ErrUnavailable) {
					t.Fatal("generation activation accepted incomplete occupancy", err)
				}
				if _, err := store.db.Get(ctx, familyKey(familyID(fresh.ID)), new(json.RawMessage)); !errors.Is(err, dynamo.ErrNotFound) {
					t.Fatal("a failed capacity check staged an additional family", err)
				}
			})
		}
	}
	requireError(t, view.ValidateSession(ctx, current.ID, current.Binding), nil)
	requireError(t, view.Create(ctx, fresh, access), tokenrefresh.ErrUnavailable)
	newView := activateFixture(t, store, proposed)
	replacement := makeSession("new-generation", now, proposed)
	requireError(t, newView.Create(ctx, replacement, access), nil)
	requireError(t, newView.ValidateSession(ctx, replacement.ID, replacement.Binding), nil)
}

func TestRefreshCapacityMetadataRequiresExplicitCount(t *testing.T) {
	verifyCapacityMetadata(t, testunit.Open(t))
}

func TestDynamoLocalRefreshCapacityMetadataRequiresExplicitCount(t *testing.T) {
	verifyCapacityMetadata(t, testdynamo.Open(t))
}

func verifyRequiredRetirementLedger(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	config := &Config{Name: "required-retirement-ledger", DynamoDB: client.Config(), MaxSessions: cleanupBatch + 1, MaxRotations: 2}
	store, err := NewWithClient(ctx, config, client)
	requireError(t, err, nil)
	t.Cleanup(func() { _ = store.Close() })
	scope := generationFixture()
	view := activateFixture(t, store, scope)
	now := time.Now()
	access := now.Add(time.Minute).Unix()
	sessions := make([]tokenrefresh.Session, cleanupBatch+1)
	digests := make([][32]byte, len(sessions))
	for i := range sessions {
		sessions[i] = makeSession(fmt.Sprintf("family-%d", i), now, scope)
		digests[i] = sessions[i].Current
		if err := view.Create(ctx, sessions[i], access); err != nil {
			t.Fatalf("create initial family %d: %v", i, err)
		}
	}
	replacement := makeSession("replacement", now, scope)
	requireError(t, view.CreateReplacing(ctx, replacement, access, digests), nil)
	saved, _, err := store.readSettings(ctx)
	requireError(t, err, nil)
	if len(saved.Retired) != len(sessions) {
		t.Fatal("fixture did not retain a bulk retirement ledger")
	}
	old := sessions[0]
	if _, err := store.db.Get(ctx, familyKey(familyID(old.ID)), new(json.RawMessage)); err != nil {
		t.Fatal("fixture did not retain the logically retired family's physical row", err)
	}
	if _, err := view.Lookup(ctx, old.Current, old.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("valid retirement metadata does not revoke the old family", err)
	}
	for _, damage := range []string{"missing ledger", "missing settings"} {
		t.Run(damage, func(t *testing.T) {
			if damage == "missing ledger" {
				overwrite(t, store.db, settingsKey, omitField(t, saved, "Retired", false))
			} else {
				version, err := store.db.Get(ctx, settingsKey, new(json.RawMessage))
				requireError(t, err, nil)
				requireError(t, store.db.Commit(ctx, dynamo.Mutation{Key: settingsKey, Version: version, Delete: true}), nil)
			}
			defer overwrite(t, store.db, settingsKey, saved)
			peer, err := NewWithClient(ctx, config, client)
			if peer != nil {
				defer peer.Close()
			}
			if peer != nil || !errors.Is(err, tokenrefresh.ErrUnavailable) {
				t.Error("startup replaced missing retirement metadata while retained families still exist", err)
			}
			if result, err := view.Lookup(ctx, old.Current, old.Binding); result.ID != "" || !errors.Is(err, tokenrefresh.ErrUnavailable) {
				t.Fatal("missing retirement metadata restored a previous family's authority", err)
			}
		})
	}
	if _, err := view.Lookup(ctx, old.Current, old.Binding); !errors.Is(err, tokenrefresh.ErrInvalid) {
		t.Fatal("restoring settings changed the retired family's authority", err)
	}
	requireError(t, view.ValidateSession(ctx, replacement.ID, replacement.Binding), nil)
}

func TestRefreshSettingsRequireRetirementLedger(t *testing.T) {
	verifyRequiredRetirementLedger(t, testunit.NewRetrying(t).Client)
}

func TestDynamoLocalRefreshSettingsRequireRetirementLedger(t *testing.T) {
	verifyRequiredRetirementLedger(t, testdynamo.Open(t))
}

func TestRefreshFirstUseRejectsOrphanedState(t *testing.T) {
	client := testunit.Open(t)
	for _, partition := range []string{"family", "generation", "digest", "expiry"} {
		t.Run(partition, func(t *testing.T) {
			ctx := t.Context()
			config := &Config{Name: "orphaned-" + partition, DynamoDB: client.Config()}
			db, err := client.Scope("refresh", config.Name)
			requireError(t, err, nil)
			requireError(t, db.Commit(ctx, dynamo.Mutation{Key: dynamo.Key{Partition: partition, ID: "orphan"}, Value: struct{}{}}), nil)
			if store, err := NewWithClient(ctx, config, client); store != nil || !errors.Is(err, tokenrefresh.ErrUnavailable) {
				t.Fatal("opening an occupied scope reconstructed settings", err)
			}
			_, err = db.Get(ctx, settingsKey, new(json.RawMessage))
			requireError(t, err, dynamo.ErrNotFound)
		})
	}
}

func TestRefreshFirstUseCanJoinConcurrentActiveInitializer(t *testing.T) {
	fixture := testunit.New(t)
	ctx := t.Context()
	config := &Config{Name: "concurrent-first-use", DynamoDB: fixture.Config, MaxSessions: 1}
	started, proceed := make(chan struct{}), make(chan struct{})
	var blocked atomic.Bool
	resume := sync.OnceFunc(func() { close(proceed) })
	defer resume()
	fixture.Before(func(op string, _ []byte) (int, any) {
		if op == "Query" && blocked.CompareAndSwap(false, true) {
			close(started)
			<-proceed
		}
		return 0, nil
	})
	type result struct {
		store *Store
		err   error
	}
	done := make(chan result, 1)
	go func() {
		store, err := NewWithClient(ctx, config, fixture.Client)
		done <- result{store, err}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first constructor did not reach the first-use query")
	}
	peer, err := NewWithClient(ctx, config, fixture.Client)
	requireError(t, err, nil)
	defer peer.Close()
	now := time.Now()
	session := makeSession("created-by-peer", now, tokenrefresh.Generation{})
	requireError(t, peer.Create(ctx, session, now.Add(time.Minute).Unix()), nil)
	resume()
	select {
	case opening := <-done:
		requireError(t, opening.err, nil)
		defer opening.store.Close()
		requireError(t, opening.store.ValidateSession(ctx, session.ID, session.Binding), nil)
		fresh := makeSession("capacity-must-still-be-full", now, tokenrefresh.Generation{})
		requireError(t, opening.store.Create(ctx, fresh, now.Add(time.Minute).Unix()), tokenrefresh.ErrUnavailable)
	case <-time.After(5 * time.Second):
		t.Fatal("first constructor could not join the initialized scope")
	}
}
