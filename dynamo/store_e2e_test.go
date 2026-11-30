package dynamo_test

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
)

func TestE2EAtomicTransactionsAndPagination(t *testing.T) {
	checkAtomicTransactionsAndPagination(t, testdynamo.Open(t))
}

func TestAtomicTransactionsAndPagination(t *testing.T) {
	checkAtomicTransactionsAndPagination(t, testunit.Open(t))
}

func TestE2EDynamoDBClientStopsAtRedirects(t *testing.T) {
	reader := testdynamo.Open(t)
	cfg := reader.Config()
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(endpoint)
	var redirect, alternate atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/alternate" {
			alternate.Store(true)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if redirect.Load() && r.Header.Get("X-Amz-Target") == "DynamoDB_20120810.GetItem" {
			w.Header().Set("Location", "/alternate")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CA_BUNDLE", ca)
	cfg.Endpoint = server.URL
	client, err := dynamo.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	store, err := client.Scope("test", "endpoint")
	if err != nil {
		t.Fatal(err)
	}
	key := dynamo.Key{Partition: "group", ID: "sample"}
	if err := store.Commit(t.Context(), dynamo.Mutation{Key: key, Value: 42}); err != nil {
		t.Fatal(err)
	}
	redirect.Store(true)
	if _, err := store.Get(t.Context(), key, new(int)); !errors.Is(err, dynamo.ErrUnavailable) || alternate.Load() {
		t.Fatal("redirect was followed or misclassified", err)
	}
	redirect.Store(false)
	var value int
	if _, err := store.Get(t.Context(), key, &value); err != nil || value != 42 {
		t.Fatal("ordinary requests stopped working after redirect", err)
	}
}

func TestE2EAtomicTransactionsWithoutCancellationReasons(t *testing.T) {
	cfg := testdynamo.Config(t)
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	var stripped atomic.Bool
	proxy := httputil.NewSingleHostReverseProxy(endpoint)
	proxy.ModifyResponse = func(response *http.Response) error {
		if response.Request.Header.Get("X-Amz-Target") != "DynamoDB_20120810.TransactWriteItems" || response.StatusCode != http.StatusBadRequest {
			return nil
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			return err
		}
		var cancellation struct {
			Type string `json:"__type"`
		}
		if json.Unmarshal(body, &cancellation) == nil && strings.HasSuffix(cancellation.Type, "TransactionCanceledException") {
			body = []byte(`{"__type":"TransactionCanceledException"}`)
			stripped.Store(true)
		}
		replaceProxyBody(response, string(body))
		return nil
	}
	server := httptest.NewServer(proxy)
	t.Cleanup(server.Close)
	cfg.Endpoint = server.URL
	client, err := dynamo.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	checkAtomicTransactionsAndPagination(t, client)
	if !stripped.Load() {
		t.Fatal("test did not exercise a canceled transaction")
	}
}

func TestE2ECommitStaysUncertainAfterLostAcknowledgement(t *testing.T) {
	for _, code := range []string{"InternalServerError", "TransactionCanceledException"} {
		t.Run(code, func(t *testing.T) {
			checkLostAcknowledgement(t, code)
		})
	}
}

func checkLostAcknowledgement(t *testing.T, errorCode string) {
	t.Helper()
	readerClient := testdynamo.Open(t)
	cfg := readerClient.Config()
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(endpoint)
	proxy.ModifyResponse = func(response *http.Response) error {
		if response.Request.Header.Get("X-Amz-Target") == "DynamoDB_20120810.TransactWriteItems" && response.StatusCode == http.StatusOK {
			// DynamoDB committed the write. Replace its acknowledgement before
			// the caller sees it, then reject the SDK's same-token retry.
			response.StatusCode = http.StatusInternalServerError
			response.Status = "500 Internal Server Error"
			replaceProxyBody(response, fmt.Sprintf(`{"__type":%q}`, errorCode))
		}
		return nil
	}
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Amz-Target") == "DynamoDB_20120810.TransactWriteItems" && attempts.Add(1) > 1 {
			w.Header().Set("Content-Type", "application/x-amz-json-1.0")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"__type":"TransactionConflictException"}`)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	t.Setenv("AWS_MAX_ATTEMPTS", "2")
	t.Setenv("AWS_RETRY_MODE", "standard")
	cfg.Endpoint = server.URL
	cfg.Timeout = 10 * time.Second
	writerClient, err := dynamo.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := writerClient.Scope("test", "lost-acknowledgement")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := readerClient.Scope("test", "lost-acknowledgement")
	if err != nil {
		t.Fatal(err)
	}
	key := dynamo.Key{Partition: "group", ID: "key"}
	if err := writer.Commit(t.Context(), dynamo.Mutation{Key: key, Value: 1}); !errors.Is(err, dynamo.ErrUncertain) {
		t.Fatalf("Commit() = %v, want ErrUncertain", err)
	}
	if count := attempts.Load(); count != 2 {
		t.Fatalf("transaction attempted %d times, want 2", count)
	}
	var value int
	if _, err := reader.Get(t.Context(), key, &value); err != nil || value != 1 {
		t.Fatalf("independent reader got %d, %v after acknowledgement loss", value, err)
	}
}

func replaceProxyBody(response *http.Response, body string) {
	_ = response.Body.Close()
	response.Body = io.NopCloser(strings.NewReader(body))
	response.ContentLength = int64(len(body))
	response.Header.Set("Content-Length", strconv.Itoa(len(body)))
	response.Header.Del("X-Amz-Crc32")
}

func checkAtomicTransactionsAndPagination(t *testing.T, client *dynamo.Client) {
	t.Helper()
	other, err := dynamo.Open(t.Context(), client.Config())
	if err != nil {
		t.Fatal(err)
	}
	writer, err := client.Scope("test", "main")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := other.Scope("test", "main")
	if err != nil {
		t.Fatal(err)
	}
	isolated, err := other.Scope("test", "other")
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.CheckReady(t.Context()); err != nil {
		t.Fatal(err)
	}
	key := func(id string) dynamo.Key { return dynamo.Key{Partition: "group", ID: id} }
	for i := range 4 {
		if err := writer.Commit(t.Context(), dynamo.Mutation{Key: key(fmt.Sprintf("p-%d", i)), Value: i}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := isolated.Get(t.Context(), key("p-0"), new(int)); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("scope read crossed instance boundary", err)
	}
	value := 0
	version, err := reader.Get(t.Context(), key("p-0"), &value)
	if err != nil || value != 0 {
		t.Fatal(value, err)
	}
	err = writer.Commit(t.Context(),
		dynamo.Mutation{Key: key("p-0"), Version: version, Value: 10},
		dynamo.Mutation{Key: key("p-1"), Check: true},
		dynamo.Mutation{Key: key("p-4"), Value: 4},
	)
	if !errors.Is(err, dynamo.ErrConflict) {
		t.Fatal("conflicting transaction", err)
	}
	after, err := reader.Get(t.Context(), key("p-0"), &value)
	if err != nil || after != version || value != 0 {
		t.Fatal("partial transaction became visible", value, err)
	}
	if _, err := reader.Get(t.Context(), key("p-4"), &value); !errors.Is(err, dynamo.ErrNotFound) {
		t.Fatal("partial transaction created its last item", err)
	}
	if err := writer.Commit(t.Context(),
		dynamo.Mutation{Key: key("p-0"), Version: version, Value: 10},
		dynamo.Mutation{Key: key("p-4"), Value: 4},
	); err != nil {
		t.Fatal(err)
	}
	seen, cursor := 0, ""
	for {
		page, next, err := reader.Query(t.Context(), "group", "p-", cursor, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range page {
			want := seen
			if seen == 0 {
				want = 10
			}
			if err := row.Decode(&value); err != nil || value != want {
				t.Fatal("unexpected page record", row.Key.ID, value, err)
			}
			seen++
		}
		if next == "" {
			break
		}
		cursor = next
	}
	if seen != 5 {
		t.Fatal("wrong count", seen)
	}
}
