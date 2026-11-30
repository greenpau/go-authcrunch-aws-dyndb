package testdynamo

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/dynamo"
)

// FaultDelay switches on a request delay for a single DynamoDB API operation.
type FaultDelay struct {
	Enabled  atomic.Bool
	Requests atomic.Int32
}

// Delay proxies an isolated loopback DynamoDB Local table. Delay the chosen
// operation before forwarding, using each caller's real transport context.
func Delay(t testing.TB, config dynamo.Config, operation string, duration time.Duration) (dynamo.Config, *FaultDelay) {
	t.Helper()
	upstream, err := url.Parse(config.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	activated := new(FaultDelay)
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	target := "DynamoDB_20120810." + operation
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if activated.Enabled.Load() && r.Header.Get("X-Amz-Target") == target {
			activated.Requests.Add(1)
			timer := time.NewTimer(duration)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-r.Context().Done():
				return
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(listener.Close)
	config.Endpoint = listener.URL
	return config, activated
}
