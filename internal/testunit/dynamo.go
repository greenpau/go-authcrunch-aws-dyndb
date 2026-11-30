// Package testunit provides a deterministic, in-memory DynamoDB protocol double
// for unit tests. Real DynamoDB behavior is exercised by internal/testdynamo.
package testunit

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
)

type Attribute map[string]string
type Item map[string]Attribute

type request struct {
	TableName                 string
	Key                       Item
	Item                      Item
	ExclusiveStartKey         Item
	Limit                     int
	ExpressionAttributeValues Item
	ConditionExpression       string
	TransactItems             []map[string]json.RawMessage
}

type Fixture struct {
	Client   *dynamo.Client
	Config   dynamo.Config
	Endpoint string
	mu       sync.Mutex
	rows     map[string]Item
	before   func(operation string, request []byte) (status int, response any)
}

// Before installs an override. A zero status delegates to the normal double.
// Callbacks run outside the fixture mutex and may arrange state for the request.
func (f *Fixture) Before(fn func(string, []byte) (int, any)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.before = fn
}

func Open(t testing.TB) *dynamo.Client {
	t.Helper()
	return New(t).Client
}

func New(t testing.TB) *Fixture {
	t.Helper()
	return newWithAttempts(t, "1")
}

// NewRetrying permits one SDK retry for tests of ordinary backend behavior.
// Use New when a test needs to observe a single injected failure.
func NewRetrying(t testing.TB) *Fixture {
	t.Helper()
	return newWithAttempts(t, "2")
}

func newWithAttempts(t testing.TB, attempts string) *Fixture {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "local")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "local")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_MAX_ATTEMPTS", attempts)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	f := &Fixture{rows: map[string]Item{}}
	s := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(s.Close)
	f.Endpoint = s.URL
	// Identity tests spend part of this operation budget in race-instrumented
	// bcrypt. Deadline-specific tests set their own shorter bound.
	f.Config = dynamo.Config{Table: "unit-data", Region: "us-east-1", Endpoint: s.URL, Timeout: 15 * time.Second}
	if err := f.Config.Validate(); err != nil {
		t.Fatal(err)
	}
	var err error
	f.Client, err = dynamo.Open(t.Context(), f.Config)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *Fixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.0")
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "DynamoDB_20120810.")
	data, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		failure(w, "ValidationException", nil)
		return
	}
	f.mu.Lock()
	before := f.before
	f.mu.Unlock()
	if before != nil {
		if status, value := before(op, data); status != 0 {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(value)
			return
		}
	}
	var in request
	if json.Unmarshal(data, &in) != nil {
		failure(w, "ValidationException", nil)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch op {
	case "DescribeTable":
		_ = json.NewEncoder(w).Encode(map[string]any{"Table": map[string]any{
			"TableStatus": "ACTIVE",
			"KeySchema": []map[string]string{
				{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"},
			},
			"AttributeDefinitions": []map[string]string{
				{"AttributeName": "pk", "AttributeType": "S"}, {"AttributeName": "sk", "AttributeType": "S"},
			},
		}})
	case "GetItem":
		_ = json.NewEncoder(w).Encode(map[string]any{"Item": f.rows[rowKey(in.Key)]})
	case "Query":
		_ = json.NewEncoder(w).Encode(f.query(in))
	case "TransactWriteItems":
		f.transact(w, in)
	default:
		failure(w, "ValidationException", nil)
	}
}

func rowKey(item Item) string { return item["pk"]["S"] + "\x00" + item["sk"]["S"] }

func (f *Fixture) query(in request) map[string]any {
	pk, prefix := in.ExpressionAttributeValues[":pk"]["S"], in.ExpressionAttributeValues[":prefix"]["S"]
	after := in.ExclusiveStartKey["sk"]["S"]
	var rows []Item
	for _, item := range f.rows {
		if sk := item["sk"]["S"]; item["pk"]["S"] == pk && strings.HasPrefix(sk, prefix) && sk > after {
			rows = append(rows, item)
		}
	}
	slices.SortFunc(rows, func(a, b Item) int { return cmp.Compare(a["sk"]["S"], b["sk"]["S"]) })
	out := map[string]any{}
	if in.Limit > 0 && len(rows) > in.Limit {
		rows = rows[:in.Limit]
		last := rows[len(rows)-1]
		out["LastEvaluatedKey"] = Item{"pk": last["pk"], "sk": last["sk"]}
	}
	out["Items"] = rows
	return out
}

func (f *Fixture) transact(w http.ResponseWriter, in request) {
	updates := map[string]Item{}
	reasons := make([]map[string]string, 0, len(in.TransactItems))
	conflict := false
	for _, operation := range in.TransactItems {
		for action, data := range operation {
			var step request
			if json.Unmarshal(data, &step) != nil {
				failure(w, "ValidationException", nil)
				return
			}
			key := rowKey(step.Key)
			if action == "Put" {
				key = rowKey(step.Item)
			}
			previous := f.rows[key]
			match := false
			switch step.ConditionExpression {
			case "attribute_not_exists(#pk)":
				match = previous == nil
			case "#rev = :rev":
				match = previous != nil && previous["rev"]["S"] == step.ExpressionAttributeValues[":rev"]["S"]
			}
			reason := "None"
			if !match {
				conflict = true
				reason = "ConditionalCheckFailed"
			}
			reasons = append(reasons, map[string]string{"Code": reason})
			if action != "ConditionCheck" {
				updates[key] = step.Item
			}
		}
	}
	if conflict {
		failure(w, "TransactionCanceledException", reasons)
		return
	}
	for key, item := range updates {
		if item == nil {
			delete(f.rows, key)
		} else {
			f.rows[key] = item
		}
	}
	_, _ = io.WriteString(w, "{}")
}

func failure(w http.ResponseWriter, code string, reasons []map[string]string) {
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{"__type": code, "CancellationReasons": reasons})
}

// Failure returns a synthetic error response for use in Before.
func Failure(status int, code string) (int, any) {
	return status, map[string]string{"__type": code, "message": fmt.Sprintf("synthetic %s error", strconv.Itoa(status))}
}
