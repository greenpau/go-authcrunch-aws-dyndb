package testunit

import (
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
)

func TestQueryAttempts(t *testing.T) {
	for _, tc := range []struct {
		name         string
		open         func(testing.TB) *Fixture
		failures     int32
		wantAttempts int32
		wantErr      error
	}{
		{name: "single attempt", open: New, failures: 1, wantAttempts: 1, wantErr: dynamo.ErrUnavailable},
		{name: "recovers after one failure", open: NewRetrying, failures: 1, wantAttempts: 2},
		{name: "stops after one retry", open: NewRetrying, failures: 2, wantAttempts: 2, wantErr: dynamo.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := tc.open(t)
			store, err := fixture.Client.Scope("fixture", "attempts")
			if err != nil {
				t.Fatal(err)
			}
			var attempts atomic.Int32
			fixture.Before(func(op string, _ []byte) (int, any) {
				if op == "Query" && attempts.Add(1) <= tc.failures {
					return Failure(http.StatusServiceUnavailable, "InternalServerError")
				}
				return 0, nil
			})
			if _, _, err := store.Query(t.Context(), "empty", "", "", 1); !errors.Is(err, tc.wantErr) {
				t.Fatalf("query error %v, want %v", err, tc.wantErr)
			}
			if got := attempts.Load(); got != tc.wantAttempts {
				t.Fatalf("query attempts %d, want %d", got, tc.wantAttempts)
			}
		})
	}
}
