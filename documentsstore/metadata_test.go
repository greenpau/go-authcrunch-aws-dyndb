package documentsstore

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

func TestMetadataRequiresExplicitValidUsage(t *testing.T) {
	pair := newDocumentID()
	initial := vaultControl{Schema: metadataSchema, Binding: pair, Portal: pair}
	data, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"Usage", "Sources", "Keys"} {
		t.Run(field, func(t *testing.T) {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			delete(fields, field)
			omitted, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			var decoded vaultControl
			if err := json.Unmarshal(omitted, &decoded); !errors.Is(err, errUnavailable) {
				t.Fatalf("missing %s was accepted: %v", field, err)
			}
		})
	}
	for _, data := range []string{
		`{"Files":0}`, `{"Files":0,"Bytes":1}`, `{"Files":1,"Bytes":15}`,
		`{"Files":-1,"Bytes":32}`, `{"Files":1000001,"Bytes":32}`,
		`{"Files":1,"Bytes":1125899906842625}`,
	} {
		var decoded usage
		if err := json.Unmarshal([]byte(data), &decoded); !errors.Is(err, errUnavailable) {
			t.Fatalf("invalid usage was accepted: %s, %v", data, err)
		}
	}
}

func TestMetadataFencesSnapshotAndInitialization(t *testing.T) {
	verifyMetadataFence(t, testunit.Open(t))
}

func TestDynamoLocalDocumentsMetadataFencesSnapshotAndInitialization(t *testing.T) {
	verifyMetadataFence(t, testdynamo.Open(t))
}

func verifyMetadataFence(t *testing.T, client *dynamo.Client) {
	t.Helper()
	ctx := t.Context()
	db, err := client.Scope("documents", "metadata-fence")
	if err != nil {
		t.Fatal(err)
	}
	binding := newDocumentID()
	first, err := openMetadata(ctx, db, binding, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := openMetadata(ctx, db, binding, 5*time.Second)
	if err != nil || peer.portal != first.portal || !documents.ValidID(peer.portal) {
		t.Fatalf("portal did not reopen with the same identity: %v", err)
	}
	if other, err := openMetadata(ctx, db, newDocumentID(), 5*time.Second); other != nil || !errors.Is(err, documents.ErrConfig) {
		t.Fatalf("foreign portal binding was accepted: %v", err)
	}

	fileKey := dynamo.Key{Partition: "files", ID: newDocumentID()}
	accountKey := dynamo.Key{Partition: "accounts", ID: "account"}
	attempts := 0
	err = first.run(ctx, func(ctx context.Context, view *snapshot) error {
		attempts++
		if attempts == 1 {
			if err := peer.run(ctx, func(_ context.Context, peerView *snapshot) error {
				peerView.control.Sources++
				peerView.mutations = append(peerView.mutations, dynamo.Mutation{Key: accountKey, Value: struct{}{}})
				return nil
			}); err != nil {
				return err
			}
		}
		view.control.Usage = usage{Files: 1, Bytes: 16}
		view.mutations = append(view.mutations, dynamo.Mutation{Key: fileKey, Value: struct{}{}})
		return nil
	})
	if err != nil || attempts != 2 {
		t.Fatalf("transaction did not retry a stale snapshot: attempts=%d error=%v", attempts, err)
	}
	control, revision, err := first.control(ctx)
	if err != nil || control.Sources != 1 || control.Usage != (usage{Files: 1, Bytes: 16}) {
		t.Fatalf("a committed update was lost: control=%+v error=%v", control, err)
	}
	attempts = 0
	err = first.run(ctx, func(ctx context.Context, _ *snapshot) error {
		attempts++
		if attempts != 1 {
			return nil
		}
		if err := peer.run(ctx, func(_ context.Context, view *snapshot) error {
			view.mutations = append(view.mutations, dynamo.Mutation{
				Key: dynamo.Key{Partition: "accounts", ID: "another"}, Value: struct{}{},
			})
			return nil
		}); err != nil {
			return err
		}
		return documents.ErrNotFound
	})
	if err != nil || attempts != 2 {
		t.Fatalf("read published a stale domain decision: attempts=%d error=%v", attempts, err)
	}
	_, revision, err = first.control(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Commit(ctx, dynamo.Mutation{Key: controlKey, Version: revision, Delete: true}); err != nil {
		t.Fatal(err)
	}
	if reopened, err := openMetadata(ctx, db, binding, 5*time.Second); reopened != nil || !errors.Is(err, errUnavailable) {
		t.Fatalf("missing control in an occupied scope was recreated: %v", err)
	}
	if _, err := db.Get(ctx, controlKey, new(json.RawMessage)); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatalf("failed initialization modified the damaged scope: %v", err)
	}
}
