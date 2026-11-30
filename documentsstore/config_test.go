package documentsstore

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

func TestDocumentsFactoryAndBinding(t *testing.T) {
	db := testunit.New(t)
	setupS3TestEnv(t)
	var denied atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkS3TestRequest(t, r)
		if r.URL.Path != "/"+s3TestBucket {
			t.Errorf("unexpected readiness path %s", r.URL.Path)
		}
		if denied.Load() {
			writeS3TestError(w, http.StatusForbidden, "AccessDenied")
			return
		}
		switch {
		case r.Method == http.MethodHead:
			w.Header().Set("x-amz-bucket-region", s3TestRegion)
		case r.Method == http.MethodGet && r.URL.Query().Has("versioning"):
			writeS3TestVersioning(w, "Enabled")
		default:
			t.Errorf("unexpected readiness request %s", r.Method)
		}
	}))
	defer server.Close()
	c := Config{Name: "vault", DynamoDB: db.Config, S3: S3Config{Bucket: s3TestBucket, Endpoint: server.URL, Region: s3TestRegion, ExpectedBucketOwner: s3TestOwner}}
	settings := documents.Config{Store: c.Name, PublicOrigin: "https://portal.example.test", BasePath: "/vault", Realms: []string{"staff"}}
	var nilConfig *Config
	if err := nilConfig.Validate(); !errors.Is(err, documents.ErrConfig) {
		t.Fatal("missing backend config returned", err)
	}
	for _, invalid := range []Config{{Name: ""}, {Name: "vault"}, {Name: "vault", DynamoDB: db.Config}} {
		if factory, err := invalid.Factory(); err == nil || factory != nil {
			t.Fatal("invalid config produced a factory", err)
		}
	}
	if runtime, err := New(nil, c, settings, "portal"); runtime != nil || !errors.Is(err, documents.ErrConfig) {
		t.Fatal("nil context opened a store", err)
	}
	if runtime, err := New(t.Context(), Config{}, documents.Config{}, "portal"); runtime != nil || !errors.Is(err, documents.ErrConfig) {
		t.Fatal("empty backend config opened a store", err)
	}
	if runtime, err := New(t.Context(), c, documents.Config{Store: c.Name}, "portal"); runtime != nil || !errors.Is(err, documents.ErrConfig) {
		t.Fatal("invalid portal config opened a store", err)
	}
	factory, err := c.Factory()
	if err != nil {
		t.Fatal(err)
	}
	if c.S3.Prefix != "" || c.S3.Timeout != 0 {
		t.Fatal("preparing a factory mutated its declaration")
	}
	denied.Store(true)
	if runtime, err := factory(t.Context(), settings, "portal"); runtime != nil || !errors.Is(err, errBlobUnavailable) {
		t.Fatal("inaccessible bucket opened a store", err)
	}
	scope, err := db.Client.Scope("documents", c.Name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scope.Get(t.Context(), controlKey, new(vaultControl)); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("failed S3 readiness mutated DynamoDB", err)
	}
	denied.Store(false)
	ctx, cancel := context.WithCancel(t.Context())
	first, err := factory(ctx, settings, "portal")
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	if !documents.ValidID(first.PortalID()) {
		t.Fatal("invalid portal ID")
	}
	shared := c
	shared.S3.Endpoint += "/"
	shared.S3.Timeout = 2 * time.Second
	settings.Realms = []string{"operators"}
	peer, err := New(t.Context(), shared, settings, "portal")
	if err != nil || peer.PortalID() != first.PortalID() {
		t.Fatal("same vault did not reopen after policy-only changes", err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	for _, change := range []func(*Config, *documents.Config, *string){
		func(_ *Config, _ *documents.Config, portal *string) { *portal = "other" },
		func(_ *Config, settings *documents.Config, _ *string) { settings.MaxKeys = 1234 },
		func(_ *Config, settings *documents.Config, _ *string) {
			settings.PublicOrigin = "https://other.example.test"
		},
		func(_ *Config, settings *documents.Config, _ *string) { settings.BasePath = "/other" },
		func(c *Config, _ *documents.Config, _ *string) { c.S3.Prefix = "other" },
	} {
		connector, portalSettings, portal := c, settings, "portal"
		change(&connector, &portalSettings, &portal)
		if runtime, err := New(t.Context(), connector, portalSettings, portal); runtime != nil || !errors.Is(err, documents.ErrConfig) {
			t.Fatal("changed binding adopted an existing vault", err)
		}
	}
	c.DynamoDB.Endpoint = "http://127.0.0.1:1"
	if runtime, err := New(t.Context(), c, settings, "portal"); runtime != nil || !errors.Is(err, documents.ErrUnavailable) {
		t.Fatal("inaccessible table opened a store", err)
	}
	var nilStore *Store
	if nilStore.PortalID() != "" || nilStore.Close() != nil {
		t.Fatal("nil store unexpectedly had state")
	}
	var calls sync.WaitGroup
	for range 4 {
		calls.Go(func() {
			if err := first.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	calls.Wait()
}

func TestDocumentsWorkerRunsAndDrains(t *testing.T) {
	db := testunit.New(t)
	scope, err := db.Client.Scope("documents", "worker")
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := openMetadata(t.Context(), scope, newDocumentID(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	called := make(chan struct{}, 1)
	db.Before(func(operation string, _ []byte) (int, any) {
		if operation == "Query" {
			select {
			case called <- struct{}{}:
			default:
			}
		}
		return 0, nil
	})
	s := &Store{metadata: metadata, now: time.Now}
	s.startCleanup(time.Millisecond)
	t.Cleanup(func() { _ = s.Close() })
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup never queried the retirement queue")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.cleanupDone:
	default:
		t.Fatal("Close returned before the worker drained")
	}
	if err := s.Sweep(t.Context(), 1); !errors.Is(err, documents.ErrUnavailable) {
		t.Fatal("closed store accepted another sweep", err)
	}
}
