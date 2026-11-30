package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
)

func TestSecretRecordValidation(t *testing.T) {
	cycle := map[string]any{}
	cycle["self"] = cycle
	for _, invalid := range []map[string]any{
		nil,
		{"": "a"},
		{" leading": "a"},
		{"content": "\xff"},
		{"value": math.Inf(1)},
		{"value": json.Number("null")},
		{"value": json.Number("01")},
		{"value": cycle},
		{"value": []byte("a")},
		{"value": make([]any, 4096)},
		{"value": strings.Repeat("a", maxPayload)},
	} {
		if validRecord(invalid) {
			t.Fatal("invalid secret record accepted")
		}
	}
	if !validRecord(map[string]any{
		"db.username": "sample", "nested": []any{json.Number("123456789012345678901234567890"), nil, true},
	}) {
		t.Fatal("valid structured secret rejected")
	}
}

func TestDynamoDBSecretAliasesAndIsolatedSnapshots(t *testing.T) {
	checkSecretAliasesAndIsolatedSnapshots(t, testdynamo.Open(t))
}

func TestSecretAliasesAndIsolatedSnapshots(t *testing.T) {
	checkSecretAliasesAndIsolatedSnapshots(t, testunit.Open(t))
}

func checkSecretAliasesAndIsolatedSnapshots(t *testing.T, db *dynamo.Client) {
	t.Helper()
	cfg := &Config{DynamoDB: db.Config(), Name: "provision", Record: "application"}
	writer, err := NewWithClient(t.Context(), cfg, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })

	cfg.Name = "reader"
	reader, err := NewWithClient(t.Context(), cfg, db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	if err := writer.Put(t.Context(), map[string]any{
		"db.username": "sample", "nested": []any{json.Number("123456789012345678901234567890"), nil, true},
	}); err != nil {
		t.Fatal(err)
	}
	value, err := reader.GetString(t.Context(), "db.username")
	if err != nil || value != "sample" {
		t.Fatal("exact key unavailable through reader alias", err)
	}
	result, err := reader.GetSecrets(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	nested := result["nested"].([]any)
	if nested[0] != json.Number("123456789012345678901234567890") {
		t.Fatal("number precision lost")
	}
	nested[0] = "modified"
	again, err := reader.GetSecrets(t.Context())
	if err != nil || again["nested"].([]any)[0] != json.Number("123456789012345678901234567890") {
		t.Fatal("returned data mutated storage snapshot", err)
	}
	if _, err := reader.GetString(t.Context(), "nested"); !errors.Is(err, ErrInvalid) {
		t.Fatal("non-string secret accepted", err)
	}
	if err := writer.Delete(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := writer.Delete(t.Context()); err != nil {
		t.Fatal("repeat delete failed", err)
	}
	if _, err := reader.GetSecrets(t.Context()); !errors.Is(err, ErrNotFound) {
		t.Fatal("deletion did not affect alias", err)
	}
}

func TestBoundSecretStorageFailures(t *testing.T) {
	f := testunit.New(t)
	ctx := t.Context()
	cfg := &Config{DynamoDB: f.Config, Name: "private", Record: "config"}
	for _, bad := range []*Config{nil, {Name: "bad\nname", Record: "config", DynamoDB: f.Config}} {
		if _, err := New(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid configuration opened", err)
		}
		if _, err := NewWithClient(ctx, bad, f.Client); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid borrowed configuration opened", err)
		}
	}
	if _, err := NewWithClient(ctx, cfg, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("nil client accepted", err)
	}
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "DescribeTable" {
			return testunit.Failure(400, "ResourceNotFoundException")
		}
		return 0, nil
	})
	if _, err := New(ctx, cfg); !errors.Is(err, ErrUnavailable) {
		t.Fatal("unavailable table opened", err)
	}
	if _, err := NewWithClient(ctx, cfg, f.Client); !errors.Is(err, ErrUnavailable) {
		t.Fatal("unavailable scoped connection opened", err)
	}
	f.Before(nil)
	client, err := New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var absent *Client
	if m := absent.GetConfig(); m != nil {
		t.Fatal("nil binding returned metadata", m)
	}
	if m := client.GetConfig(); m["name"] != cfg.Name || m["record"] != cfg.Record || m["kind"] != Kind || len(m) != 3 {
		t.Fatal("unexpected metadata", m)
	}
	if _, err := client.GetSecret(ctx, "\nunsafe"); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid key accepted", err)
	}
	if _, err := client.GetString(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatal("missing record not classified", err)
	}
	if err := client.Put(ctx, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("empty record accepted", err)
	}
	if err := client.Put(ctx, map[string]any{"escape": strings.Repeat("\\", maxPayload/2)}); !errors.Is(err, ErrInvalid) {
		t.Fatal("expanded payload exceeded capacity", err)
	}
	if err := client.Put(ctx, map[string]any{"key": "initial"}); err != nil {
		t.Fatal(err)
	}
	if err := client.Put(ctx, map[string]any{"key": "replacement"}); err != nil {
		t.Fatal(err)
	}
	if s, err := client.GetString(ctx, "key"); err != nil || s != "replacement" {
		t.Fatal("did not observe latest record", err)
	}
	if _, err := client.GetSecret(ctx, "absent"); !errors.Is(err, ErrNotFound) {
		t.Fatal("key absent inside valid record", err)
	}
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "TransactWriteItems" {
			return testunit.Failure(500, "InternalServerError")
		}
		return 0, nil
	})
	if err := client.Put(ctx, map[string]any{"key": "uncertain"}); !errors.Is(err, ErrCommitUncertain) {
		t.Fatal("uncertain write was reported as successful or retryable", err)
	}
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "GetItem" {
			return testunit.Failure(400, "ResourceNotFoundException")
		}
		return 0, nil
	})
	if _, err := client.GetSecrets(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("backend fault treated as missing secret", err)
	}
	if err := client.Put(ctx, map[string]any{"key": "failed"}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("backend fault allowed a write", err)
	}
	f.Before(nil)
	version, err := client.store.Get(ctx, client.key, new(json.RawMessage))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.store.Commit(ctx, dynamo.Mutation{Key: client.key, Version: version, Value: []int{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetSecrets(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("non-object durable payload returned secrets", err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetSecrets(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed client returned secrets", err)
	}
	if err := client.Put(ctx, map[string]any{"key": "closed"}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed client wrote secrets", err)
	}
	if err := client.Delete(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed client removed secrets", err)
	}
}

func TestSecretsCapacityAndConflictingWrites(t *testing.T) {
	f := testunit.New(t)
	ctx := t.Context()
	client, err := New(ctx, &Config{DynamoDB: f.Config, Name: "private", Record: "target"})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.store.Commit(ctx, dynamo.Mutation{Key: countKey, Value: maxRecords}); err != nil {
		t.Fatal(err)
	}
	values := map[string]any{"key": "value"}
	if err := client.Put(ctx, values); !errors.Is(err, ErrUnavailable) {
		t.Fatal("new record exceeded scope capacity", err)
	}
	ver, err := client.store.Get(ctx, countKey, new(int))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.store.Commit(ctx, dynamo.Mutation{Key: countKey, Version: ver, Value: -1}); err != nil {
		t.Fatal(err)
	}
	if err := client.Put(ctx, values); !errors.Is(err, ErrUnavailable) {
		t.Fatal("corrupt counter admitted record", err)
	}
	ver, err = client.store.Get(ctx, countKey, new(int))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.store.Commit(ctx, dynamo.Mutation{Key: countKey, Version: ver, Value: maxRecords - 1}); err != nil {
		t.Fatal(err)
	}
	once := new(atomic.Bool)
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "TransactWriteItems" && once.CompareAndSwap(false, true) {
			return 400, map[string]any{"__type": "TransactionCanceledException", "CancellationReasons": []map[string]string{{"Code": "ConditionalCheckFailed"}}}
		}
		return 0, nil
	})
	if err := client.Put(ctx, values); err != nil || !once.Load() {
		t.Fatal("one known conflict should permit retry", err)
	}
	f.Before(nil)
	if err := client.Put(ctx, map[string]any{"key": "existing replacement"}); err != nil {
		t.Fatal("full scope refused replacement", err)
	}
	f.Before(func(op string, raw []byte) (int, any) {
		if op == "GetItem" && bytes.Contains(raw, []byte(`"count"`)) {
			return testunit.Failure(400, "ResourceNotFoundException")
		}
		return 0, nil
	})
	if err := client.Delete(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("failed count read did not block deletion", err)
	}
	f.Before(nil)
	if v, err := client.GetString(ctx, "key"); err != nil || v != "existing replacement" {
		t.Fatal("failed deletion changed the record", err)
	}
}

func TestSecretJSONTraversalBudgets(t *testing.T) {
	var emptyStrings []string
	var emptyValues []any
	var emptyMap map[string]any
	for _, value := range []any{
		emptyStrings, emptyValues, emptyMap, []string{"nested", "text"}, float32(1.25), float64(1.25), int64(-5), uint64(10),
	} {
		if !validRecord(map[string]any{"value": value}) {
			t.Fatal("expected valid JSON value")
		}
	}
	for _, value := range []any{
		[]string{"\xff"}, []string{strings.Repeat(" ", maxPayload)}, make([]string, 4096), float32(math.Inf(1)),
		[]any{map[string]any{"nested": []any{func() {}}}}, map[string]any{"\xff": "invalid"},
	} {
		if validRecord(map[string]any{"value": value}) {
			t.Fatal("invalid structured value")
		}
	}
	nodes, text := 0, 10
	if validSecretJSON("value", 1, &nodes, &text) {
		t.Fatal("exhausted node budget allowed another value")
	}
}

func TestInvalidSecretsCounterPreservesRecords(t *testing.T) {
	checkInvalidSecretsCounterPreservesRecords(t, testunit.Open)
}

func TestDynamoDBInvalidSecretsCounterPreservesRecords(t *testing.T) {
	checkInvalidSecretsCounterPreservesRecords(t, testdynamo.Open)
}

func checkInvalidSecretsCounterPreservesRecords(t *testing.T, open func(testing.TB) *dynamo.Client) {
	t.Helper()
	for _, broken := range []struct {
		name    string
		payload json.RawMessage
	}{
		{"null", json.RawMessage("null")},
		{"zero", json.RawMessage("0")},
		{"missing", nil},
	} {
		t.Run(broken.name, func(t *testing.T) {
			db := open(t)
			ctx := t.Context()
			existing, err := NewWithClient(ctx, &Config{DynamoDB: db.Config(), Name: "existing", Record: "existing"}, db)
			if err != nil {
				t.Fatal(err)
			}
			defer existing.Close()
			candidate, err := NewWithClient(ctx, &Config{DynamoDB: db.Config(), Name: "new", Record: "new"}, db)
			if err != nil {
				t.Fatal(err)
			}
			defer candidate.Close()

			if err := existing.Put(ctx, map[string]any{"value": "existing"}); err != nil {
				t.Fatal(err)
			}
			var count int
			version, err := existing.store.Get(ctx, countKey, &count)
			if err != nil || count != 1 {
				t.Fatal("unexpected initial counter", err)
			}
			bad := dynamo.Mutation{Key: countKey, Version: version, Value: broken.payload}
			if broken.payload == nil {
				bad.Delete, bad.Value = true, nil
			}
			if err := existing.store.Commit(ctx, bad); err != nil {
				t.Fatal(err)
			}
			var current json.RawMessage
			version, err = existing.store.Get(ctx, countKey, &current)
			if broken.payload == nil {
				if !errors.Is(err, dynamo.ErrNotFound) {
					t.Fatal("counter deletion did not take effect", err)
				}
			} else if err != nil || !bytes.Equal(current, broken.payload) {
				t.Fatal("counter mutation did not take effect", err)
			}

			values := map[string]any{"value": "new"}
			if err := candidate.Put(ctx, values); !errors.Is(err, ErrUnavailable) {
				t.Fatal("inconsistent counter let a new secret reset capacity", err)
			}
			if err := existing.Delete(ctx); !errors.Is(err, ErrUnavailable) {
				t.Fatal("inconsistent counter did not fail the deletion as unavailable", err)
			}
			if value, err := existing.GetString(ctx, "value"); err != nil || value != "existing" {
				t.Fatal("inconsistent counter caused an existing record to change", err)
			}
			if _, err := candidate.GetSecrets(ctx); !errors.Is(err, ErrNotFound) {
				t.Fatal("rejected record was stored", err)
			}
			if err := existing.store.Commit(ctx, dynamo.Mutation{Key: countKey, Version: version, Value: count}); err != nil {
				t.Fatal("rejected operations changed the counter", err)
			}
			if err := candidate.Put(ctx, values); err != nil {
				t.Fatal("restored counter did not permit provisioning", err)
			}
			if err := existing.Delete(ctx); err != nil {
				t.Fatal("restored counter did not permit deletion", err)
			}
		})
	}
}

func TestSecretsAdmissionRetriesConcurrentFirstWrite(t *testing.T) {
	f := testunit.New(t)
	ctx := t.Context()
	first, err := NewWithClient(ctx, &Config{DynamoDB: f.Config, Name: "first", Record: "first"}, f.Client)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewWithClient(ctx, &Config{DynamoDB: f.Config, Name: "second", Record: "second"}, f.Client)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	values := map[string]any{"value": "fixture"}
	var inserted atomic.Bool
	f.Before(func(op string, _ []byte) (int, any) {
		if op == "Query" && inserted.CompareAndSwap(false, true) {
			if err := first.Put(ctx, values); err != nil {
				t.Error("concurrent first admission failed", err)
			}
		}
		return 0, nil
	})
	if err := second.Put(ctx, values); err != nil || !inserted.Load() {
		t.Fatal("concurrent initialization did not permit both admissions", err)
	}
	var count int
	if _, err := first.store.Get(ctx, countKey, &count); err != nil || count != 2 {
		t.Fatal("concurrent first writes did not both count", err)
	}
}
