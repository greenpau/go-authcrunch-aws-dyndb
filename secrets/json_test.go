package secrets

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testunit"
)

func TestDecodeRecordPreservesUnambiguousJSON(t *testing.T) {
	valid := "{\"value\":\"\\\\ud800\", \"escaped\":\"\\ud83d\\ude00\", \"legitimate\":\"\\ufffd\", \"nested\":[{\"count\":9007199254740993},null,[]]}"
	value, err := DecodeRecord([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if value["value"] != "\\ud800" || value["escaped"] != "😀" || value["legitimate"] != "�" {
		t.Fatal("decoder changed string content")
	}
	nested := value["nested"].([]any)
	if nested[0].(map[string]any)["count"] != json.Number("9007199254740993") || nested[1] != nil || nested[2] == nil {
		t.Fatal("decoder changed value types")
	}

	for _, input := range []string{
		"", "null", "[]", "{}", "{\"value\":false} null", "{\"value\":\"\xff\"}",
		"{\"value\":\"\\ud800\"}", "{\"value\":\"\\udfff\"}",
		"{\"value\":\"\\ud800\\u0061\"}", "{\"value\":\"\\ud800\\ud800\"}",
		"{\"value\":\"\\ud800\\n\"}", "{\"\\udc00\":\"value\"}",
		"{\"value\":null,\"\\u0076alue\":true}",
		"{\"nested\":[{\"a\":1,\"a\":2}]}",
		"{\"nested\":{\"value\":" + strings.Repeat("[", 17) + "true" + strings.Repeat("]", 17) + "}}",
		"{\"value\":" + strings.Repeat("[", 17) + "true" + strings.Repeat("]", 17) + "}",
		"{\"value\":\"" + strings.Repeat("x", maxPayload) + "\"}",
	} {
		if value, err := DecodeRecord([]byte(input)); value != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("ambiguous or malformed record was accepted")
		}
	}
}

func checkCorruptPersistedSecrets(t *testing.T, db *dynamo.Client) {
	t.Helper()
	configuration := Config{DynamoDB: db.Config(), Name: "consumer", Record: "active"}
	reader, err := NewWithClient(t.Context(), &configuration, db)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := reader.Put(t.Context(), map[string]any{"signing_key": "private-fixture"}); err != nil {
		t.Fatal(err)
	}
	version, err := reader.store.Get(t.Context(), reader.key, new(json.RawMessage))
	if err != nil {
		t.Fatal(err)
	}
	faults := []json.RawMessage{
		[]byte("{\"signing_key\":\"\\ud800\"}"),
		[]byte("{\"signing_key\":\"private-fixture\",\"signing_key\":\"different\"}"),
	}
	for _, payload := range faults {
		if err := reader.store.Commit(t.Context(), dynamo.Mutation{Key: reader.key, Version: version, Value: payload}); err != nil {
			t.Fatal(err)
		}
		if snapshot, err := reader.GetSecrets(t.Context()); snapshot != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatal("invalid persisted record was published")
		}
		version, err = reader.store.Get(t.Context(), reader.key, new(json.RawMessage))
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := reader.Put(t.Context(), map[string]any{"signing_key": "restored-fixture"}); err != nil {
		t.Fatal(err)
	}
	if value, err := reader.GetString(t.Context(), "signing_key"); err != nil || value != "restored-fixture" {
		t.Fatal("trusted replacement did not restore readiness")
	}
}

func TestCorruptPersistedSecretsFailClosed(t *testing.T) {
	checkCorruptPersistedSecrets(t, testunit.Open(t))
}

func TestDynamoDBCorruptPersistedSecretsFailClosed(t *testing.T) {
	checkCorruptPersistedSecrets(t, testdynamo.Open(t))
}
