package credentials

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/authproxy"
)

func TestAPIKeyRevocationRequiresStorageMetadata(t *testing.T) {
	verifyRevocationMetadata(t, testunit.Open(t))
}

func TestDynamoLocalAPIKeyRevocationRequiresStorageMetadata(t *testing.T) {
	verifyRevocationMetadata(t, testdynamo.Open(t))
}

func verifyRevocationMetadata(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	config := &Config{Name: "revocation-metadata", Realm: "staff", DynamoDB: client.Config()}
	issuer, err := NewWithClient(ctx, config, client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = issuer.Close() })
	peer, err := NewWithClient(ctx, config, client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	key, err := issuer.Issue(ctx, "reviewer", "reviewer@example.test", []string{"viewer"}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	db, err := client.Scope("credentials", digestKey(config.Name+"\x00"+config.Realm))
	if err != nil {
		t.Fatal(err)
	}
	expiry, _, err := db.Query(ctx, "expiry", "", "", 1)
	if err != nil || len(expiry) != 1 {
		t.Fatalf("expected one expiry index, got %d, %v", len(expiry), err)
	}
	request := &authproxy.Request{Realm: config.Realm, Secret: key}
	for _, metadata := range []dynamo.Key{{Partition: "control", ID: "capacity"}, expiry[0].Key} {
		t.Run(metadata.Partition, func(t *testing.T) {
			var saved json.RawMessage
			version, err := db.Get(ctx, metadata, &saved)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.Commit(ctx, dynamo.Mutation{Key: metadata, Version: version, Delete: true}); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := db.Commit(ctx, dynamo.Mutation{Key: metadata, Value: saved}); err != nil {
					t.Error(err)
				}
			}()
			if err := peer.Revoke(ctx, key); !errors.Is(err, ErrUnavailable) {
				t.Errorf("revocation did not report damaged storage: %v", err)
			}
			if err := issuer.APIKeyAuthContext(ctx, request); err != nil {
				t.Fatal("rejected revocation changed the API key before a successful write", err)
			}
		})
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, caller := range []*Authenticator{issuer, peer} {
		go func() {
			<-start
			results <- caller.Revoke(ctx, key)
		}()
	}
	close(start)
	for range 2 {
		if err := <-results; err != nil {
			t.Error("concurrent revocation failed after restoring metadata", err)
		}
	}
	if err := issuer.APIKeyAuthContext(ctx, request); !errors.Is(err, ErrDenied) {
		t.Fatal("the API key still authenticated after successful revocation", err)
	}
	if err := peer.Revoke(ctx, key); err != nil {
		t.Fatal("revoking the now-absent key should be idempotent", err)
	}
}
