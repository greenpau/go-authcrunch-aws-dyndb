package ticket

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch-aws-dyndb/internal/testdynamo"
)

func TestE2ETicketSharesDynamoDBTimeoutAcrossReadsAndWrites(t *testing.T) {
	conn, delayed := testdynamo.Delay(t, testdynamo.Config(t), "GetItem", 1100*time.Millisecond)
	conn.Timeout = 2 * time.Second
	config := ticketConfig()
	config.DynamoDB = conn
	provider, err := New(t.Context(), &config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close() })
	begin, err := provider.Login(t.Context(), httptest.NewRequest(http.MethodGet, provider.CallbackURL(), nil))
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := url.Parse(begin.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	state := redirect.Query().Get("request")

	delayed.Enabled.Store(true)
	issued, err := provider.Issue(t.Context(), state, testIdentity())
	delayed.Enabled.Store(false)
	if issued != "" || !errors.Is(err, context.DeadlineExceeded) || delayed.Requests.Load() != 2 {
		t.Fatal("issuance did not share its DynamoDB budget across the read and update", err)
	}
	issued, err = provider.Issue(t.Context(), state, testIdentity())
	if err != nil {
		t.Fatal("timed-out issuance consumed the pending record", err)
	}
	callback := httptest.NewRequest(http.MethodGet, provider.CallbackURL()+"?"+url.Values{
		"state": {state}, "ticket": {issued},
	}.Encode(), nil)
	callback.AddCookie(begin.Cookie)

	delayed.Enabled.Store(true)
	result, err := provider.Login(t.Context(), callback)
	delayed.Enabled.Store(false)
	if result != nil || !errors.Is(err, context.DeadlineExceeded) || delayed.Requests.Load() != 4 {
		t.Fatal("callback did not share its DynamoDB budget across the read and delete", err)
	}
	if result, err := provider.Login(t.Context(), callback); err != nil || result.Identity.Subject != testIdentity().Subject {
		t.Fatal("the definitely unconsumed ticket failed its legitimate callback", err)
	}
	if replay, err := provider.Login(t.Context(), callback); replay != nil || !errors.Is(err, ErrDenied) {
		t.Fatal("spent ticket authenticated again", err)
	}
}
