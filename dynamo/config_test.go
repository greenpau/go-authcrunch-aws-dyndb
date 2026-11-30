package dynamo

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

func TestConfiguration(t *testing.T) {
	tests := []struct {
		config Config
		valid  bool
	}{
		{Config{Table: "auth-data"}, true},
		{Config{Table: "ab"}, false},
		{Config{Table: "auth-data", Namespace: "bad\x00name"}, false},
		{Config{Table: "auth-data", Timeout: time.Microsecond}, false},
		{Config{Table: "auth-data", Region: "us-east-1", Endpoint: "http://127.0.0.1:8000"}, true},
		{Config{Table: "auth-data", Endpoint: "http://[::1]:8000"}, true},
		{Config{Table: "auth-data", Endpoint: "http://192.0.2.1:8000"}, false},
		{Config{Table: "auth-data", Endpoint: "https://example.test/"}, true},
		{Config{Table: "auth-data", Endpoint: "https://example.test:65536"}, false},
		{Config{Table: "auth-data", Endpoint: "https://example.test?"}, false},
		{Config{Table: "auth-data", Region: "US East"}, false},
		{Config{Table: "auth-data", Endpoint: "https://user@example.test"}, false},
		{Config{Table: "auth-data", Endpoint: "https://example.test/#"}, false},
	}
	for _, tc := range tests {
		if err := tc.config.Validate(); (err == nil) != tc.valid {
			t.Errorf("Validate(%+v) = %v", tc.config, err)
		}
		if tc.valid && (tc.config.Namespace == "" || tc.config.Timeout <= 0) {
			t.Fatal("defaults were omitted")
		}
	}
}

func TestWriteError(t *testing.T) {
	canceled := func(codes ...string) error {
		err := &types.TransactionCanceledException{}
		for _, code := range codes {
			err.CancellationReasons = append(err.CancellationReasons, types.CancellationReason{Code: aws.String(code)})
		}
		return err
	}
	tests := []struct{ err, want error }{
		{canceled("None", "ConditionalCheckFailed"), ErrConflict},
		{canceled("TransactionConflict"), ErrConflict},
		{canceled("ConditionalCheckFailed", "ValidationError"), ErrUnavailable},
		{canceled(), ErrUnavailable},
		{&types.TransactionInProgressException{}, ErrUncertain},
		{errors.New("private transport diagnostic"), ErrUncertain},
	}
	for _, tc := range tests {
		got := writeError(context.Background(), tc.err)
		if !errors.Is(got, tc.want) || got.Error() != tc.want.Error() {
			t.Errorf("writeError(%T) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
