package dynamo_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
)

func TestDynamoDBClientStopsAtRedirects(t *testing.T) {
	cfg := testunit.New(t).Config
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var first, alternate atomic.Int32
			service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/alternate" {
					alternate.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				first.Add(1)
				w.Header().Set("Location", "/alternate")
				w.WriteHeader(status)
			}))
			t.Cleanup(service.Close)
			cfg.Endpoint = service.URL
			client, err := dynamo.Open(t.Context(), cfg)
			if client != nil || !errors.Is(err, dynamo.ErrUnavailable) {
				t.Fatal("redirected table readiness succeeded", err)
			}
			if gotFirst, gotAlternate := first.Load(), alternate.Load(); gotFirst != 1 || gotAlternate != 0 {
				t.Fatalf("requests at configured path %d, alternate %d", gotFirst, gotAlternate)
			}
		})
	}
}

func TestOpenRejectsWrongTableAndMissingRegion(t *testing.T) {
	f := testunit.New(t)
	ctx := t.Context()
	cfg := f.Config
	bad := cfg
	bad.Table = "?"
	if _, err := dynamo.Open(ctx, bad); !errors.Is(err, dynamo.ErrConfig) {
		t.Fatal(err)
	}
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/missing")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/missing")
	bad = cfg
	bad.Region = ""
	if _, err := dynamo.Open(ctx, bad); !errors.Is(err, dynamo.ErrConfig) {
		t.Fatalf("missing region: %v", err)
	}
	t.Setenv("AWS_PROFILE", "test-profile-that-does-not-exist")
	if _, err := dynamo.Open(ctx, cfg); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatalf("missing SDK profile: %v", err)
	}
	t.Setenv("AWS_PROFILE", "")

	for _, tc := range []struct {
		name     string
		mutate   func(map[string]any)
		expected error
	}{
		{"inactive", func(tab map[string]any) { tab["TableStatus"] = "DELETING" }, dynamo.ErrUnavailable},
		{"hash only", func(tab map[string]any) { tab["KeySchema"] = []any{} }, dynamo.ErrConfig},
		{"unknown sort key", func(tab map[string]any) {
			tab["KeySchema"].([]map[string]string)[1]["AttributeName"] = "record"
		}, dynamo.ErrConfig},
		{"binary key", func(tab map[string]any) {
			tab["AttributeDefinitions"].([]map[string]string)[0]["AttributeType"] = "B"
		}, dynamo.ErrConfig},
		{"global table", func(tab map[string]any) {
			tab["Replicas"] = []map[string]string{{"RegionName": "us-west-2"}}
		}, dynamo.ErrConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.Before(func(op string, _ []byte) (int, any) {
				if op != "DescribeTable" {
					return 0, nil
				}
				tab := map[string]any{
					"TableStatus": "ACTIVE",
					"KeySchema": []map[string]string{
						{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"},
					},
					"AttributeDefinitions": []map[string]string{
						{"AttributeName": "pk", "AttributeType": "S"}, {"AttributeName": "sk", "AttributeType": "S"},
					},
				}
				tc.mutate(tab)
				return 200, map[string]any{"Table": tab}
			})
			if _, err := dynamo.Open(ctx, cfg); !errors.Is(err, tc.expected) {
				t.Fatal(err)
			}
		})
	}
	f.Before(nil)
	var empty dynamo.Client
	if err := empty.CheckReady(ctx); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := empty.Scope("category", "instance"); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := f.Client.Scope("category", "\x00bad"); !errors.Is(err, dynamo.ErrConfig) {
		t.Fatal(err)
	}
}

func TestStoreRejectsMalformedReads(t *testing.T) {
	f := testunit.New(t)
	ctx := t.Context()
	key := dynamo.Key{Partition: "group", ID: "key"}
	s, err := f.Client.Scope("tests", "probe")
	if err != nil {
		t.Fatal(err)
	}
	var unopened dynamo.Store
	if err := unopened.CheckReady(ctx); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := unopened.Get(ctx, key, new(string)); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, _, err := unopened.Query(ctx, "group", "", "", 1); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal(err)
	}
	if err := unopened.Commit(ctx, dynamo.Mutation{Key: key, Value: "value"}); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, dynamo.Key{}, new(string)); !errors.Is(err, dynamo.ErrInvalid) {
		t.Fatal(err)
	}
	if _, _, err := s.Query(ctx, "group", "p-", "outside", 0); !errors.Is(err, dynamo.ErrInvalid) {
		t.Fatal(err)
	}
	fail := func(target string) {
		f.Before(func(op string, _ []byte) (int, any) {
			if op == target {
				return testunit.Failure(400, "ResourceNotFoundException")
			}
			return 0, nil
		})
	}
	fail("DescribeTable")
	if err := s.CheckReady(ctx); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal(err)
	}
	fail("GetItem")
	if err := s.CheckReady(ctx); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, key, new(string)); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal(err)
	}
	fail("Query")
	if _, _, err := s.Query(ctx, "group", "", "", 1); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal(err)
	}
	f.Before(nil)
	if err := s.Commit(ctx, dynamo.Mutation{Key: key, Value: "value"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, key, new(int)); !errors.Is(err, dynamo.ErrUnavailable) {
		t.Fatal("wrong target type", err)
	}
	for _, scenario := range []string{"wrong key", "bad revision", "malformed payload", "wrong sort order", "wrong cursor partition", "invalid cursor sort key", "oversized cursor sort key"} {
		t.Run(scenario, func(t *testing.T) {
			f.Before(func(op string, data []byte) (int, any) {
				var in struct {
					Key                       testunit.Item
					ExpressionAttributeValues testunit.Item
				}
				_ = json.Unmarshal(data, &in)
				pk := in.Key["pk"]
				if op == "Query" {
					pk = in.ExpressionAttributeValues[":pk"]
				}
				item := testunit.Item{"pk": pk, "sk": {"S": "key"}, "rev": {"S": "valid-version"}, "data": {"B": base64.StdEncoding.EncodeToString([]byte(`"ok"`))}}
				switch scenario {
				case "wrong key":
					item["sk"]["S"] = "another key"
				case "bad revision":
					item["rev"] = testunit.Attribute{"N": "12"}
				case "malformed payload":
					item["data"]["B"] = base64.StdEncoding.EncodeToString([]byte("notJSON"))
				case "wrong sort order":
					return 200, map[string]any{"Items": []testunit.Item{item, item}}
				case "wrong cursor partition", "invalid cursor sort key", "oversized cursor sort key":
					cursor := testunit.Item{"pk": pk, "sk": {"S": "other"}}
					switch scenario {
					case "wrong cursor partition":
						cursor["pk"] = testunit.Attribute{"S": "elsewhere"}
					case "invalid cursor sort key":
						cursor["sk"]["S"] = "other\x00"
					case "oversized cursor sort key":
						cursor["sk"]["S"] = strings.Repeat("z", 1025)
					}
					return 200, map[string]any{"Items": []testunit.Item{item}, "LastEvaluatedKey": cursor}
				}
				return 200, map[string]any{"Item": item}
			})
			switch scenario {
			case "wrong sort order", "wrong cursor partition", "invalid cursor sort key", "oversized cursor sort key":
				if items, cursor, err := s.Query(ctx, "group", "", "", 10); !errors.Is(err, dynamo.ErrUnavailable) || len(items) != 0 || cursor != "" {
					t.Fatal("corrupt page published", err)
				}
			default:
				if revision, err := s.Get(ctx, key, new(string)); !errors.Is(err, dynamo.ErrUnavailable) || revision != "" {
					t.Fatal("corrupt record published", err)
				}
			}
		})
	}
}

func TestCommitChecksPreconditionsWhenCancellationReasonsAreMissing(t *testing.T) {
	f := testunit.New(t)
	s, err := f.Client.Scope("tests", "canceled")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	present := dynamo.Key{Partition: "group", ID: "present"}
	missing := dynamo.Key{Partition: "group", ID: "missing"}
	if err := s.Commit(ctx, dynamo.Mutation{Key: present, Value: 1}); err != nil {
		t.Fatal(err)
	}
	rev, err := s.Get(ctx, present, new(int))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		change  dynamo.Mutation
		badRead bool
		want    error
	}{
		{"create raced", dynamo.Mutation{Key: present, Value: 2}, false, dynamo.ErrConflict},
		{"update raced", dynamo.Mutation{Key: present, Version: "stale", Value: 2}, false, dynamo.ErrConflict},
		{"delete raced", dynamo.Mutation{Key: missing, Version: rev, Delete: true}, false, dynamo.ErrConflict},
		{"update still matches", dynamo.Mutation{Key: present, Version: rev, Value: 2}, false, dynamo.ErrUnavailable},
		{"create still matches", dynamo.Mutation{Key: missing, Value: 2}, false, dynamo.ErrUnavailable},
		{"cannot verify", dynamo.Mutation{Key: present, Value: 2}, true, dynamo.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.Before(func(op string, _ []byte) (int, any) {
				if op == "TransactWriteItems" {
					return testunit.Failure(http.StatusBadRequest, "TransactionCanceledException")
				}
				if tc.badRead && op == "GetItem" {
					return testunit.Failure(http.StatusBadRequest, "AccessDeniedException")
				}
				return 0, nil
			})
			if err := s.Commit(ctx, tc.change); !errors.Is(err, tc.want) {
				t.Fatalf("Commit() = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestCommitClassifiesAllSDKAttempts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		firstCode string
		first     int
		last      int
		want      error
	}{
		{"ambiguous then contention", "InternalServerError", 500, 400, dynamo.ErrUncertain},
		{"server failure with a cancellation body then contention", "TransactionCanceledException", 500, 400, dynamo.ErrUncertain},
		{"definitive then contention", "ProvisionedThroughputExceededException", 400, 400, dynamo.ErrConflict},
		{"ambiguous then success", "InternalServerError", 500, 200, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testunit.New(t)
			t.Setenv("AWS_MAX_ATTEMPTS", "2")
			t.Setenv("AWS_RETRY_MODE", "standard")
			cfg := f.Config
			cfg.Timeout = 5 * time.Second
			client, err := dynamo.Open(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			s, err := client.Scope("tests", "write-retry")
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var tokens []string
			f.Before(func(op string, body []byte) (int, any) {
				if op != "TransactWriteItems" {
					return 0, nil
				}
				var in struct{ ClientRequestToken string }
				if err := json.Unmarshal(body, &in); err != nil {
					t.Error(err)
				}
				mu.Lock()
				defer mu.Unlock()
				tokens = append(tokens, in.ClientRequestToken)
				if len(tokens) == 1 {
					return testunit.Failure(tc.first, tc.firstCode)
				}
				if tc.last == http.StatusOK {
					return http.StatusOK, struct{}{}
				}
				return testunit.Failure(tc.last, "TransactionConflictException")
			})
			key := dynamo.Key{Partition: "group", ID: "key"}
			if err := s.Commit(t.Context(), dynamo.Mutation{Key: key, Value: 1}); !errors.Is(err, tc.want) {
				t.Fatalf("Commit() = %v, want %v", err, tc.want)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(tokens) != 2 || tokens[0] == "" || tokens[0] != tokens[1] {
				t.Fatal("expected two attempts under the same transaction token")
			}
		})
	}
}

func TestCommitValidationAndUncertainty(t *testing.T) {
	f := testunit.New(t)
	s, err := f.Client.Scope("tests", "write")
	if err != nil {
		t.Fatal(err)
	}
	key := dynamo.Key{Partition: "group", ID: "key"}
	for _, changes := range [][]dynamo.Mutation{
		nil,
		make([]dynamo.Mutation, 101),
		{{Key: key, Value: 1}, {Key: key, Value: 2}},
		{{Key: key, Version: "\x00", Value: 1}},
		{{Key: key, Check: true, Delete: true}},
		{{Key: key, Delete: true}},
		{{Key: key, Value: func() {}}},
		{{Key: key, Value: strings.Repeat("s", dynamo.MaxPayloadSize)}},
		{{Key: key, Value: 1, ExpiresAt: time.Unix(-1, 0)}},
	} {
		if err := s.Commit(t.Context(), changes...); !errors.Is(err, dynamo.ErrInvalid) {
			t.Fatal("invalid transaction accepted", err)
		}
	}
	var large []dynamo.Mutation
	blob := strings.Repeat("s", dynamo.MaxPayloadSize-10)
	for letter := 'a'; letter <= 'm'; letter++ {
		large = append(large, dynamo.Mutation{Key: dynamo.Key{Partition: key.Partition, ID: string(letter)}, Value: blob})
	}
	if err := s.Commit(t.Context(), large...); !errors.Is(err, dynamo.ErrInvalid) {
		t.Fatal("oversize transaction accepted", err)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Commit(stopped, dynamo.Mutation{Key: key, Value: 1}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		status int
		code   string
		want   error
	}{
		{http.StatusBadRequest, "TransactionConflictException", dynamo.ErrConflict},
		{http.StatusBadRequest, "ResourceNotFoundException", dynamo.ErrUnavailable},
		{http.StatusBadRequest, "RequestTimeout", dynamo.ErrUncertain},
		{http.StatusRequestTimeout, "UnknownError", dynamo.ErrUncertain},
		{http.StatusRequestTimeout, "ConditionalCheckFailedException", dynamo.ErrUncertain},
		{http.StatusInternalServerError, "InternalServerError", dynamo.ErrUncertain},
		{http.StatusBadGateway, "TransactionConflictException", dynamo.ErrUncertain},
		{http.StatusServiceUnavailable, "TransactionCanceledException", dynamo.ErrUncertain},
	} {
		f.Before(func(string, []byte) (int, any) { return testunit.Failure(tc.status, tc.code) })
		if err := s.Commit(t.Context(), dynamo.Mutation{Key: key, Value: 1}); !errors.Is(err, tc.want) ||
			strings.Contains(err.Error(), "synthetic") {
			t.Fatal("write failure classification", err)
		}
	}
}
