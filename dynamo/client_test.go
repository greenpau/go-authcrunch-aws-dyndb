package dynamo

import (
	"io"
	"net/http"
	"strings"
	"testing"

	smithyhttp "github.com/aws/smithy-go/transport/http"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestDynamoHTTPClientReadsEOFWhenSmithyClosesBody(t *testing.T) {
	const payload = `{"TableName":"fixture"}`
	const target = "DynamoDB_20120810.DescribeTable"
	input, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://dynamodb.example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	input.Header.Set("X-Amz-Target", target)
	request, err := (&smithyhttp.Request{Request: input}).SetStream(strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	wire := request.Build(t.Context())
	originalBody := wire.Body
	client := dynamoHTTPClient{&http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.ContentLength != int64(len(payload)) || req.Header.Get("X-Amz-Target") != target {
			t.Fatal("request metadata changed before transmission")
		}
		data := make([]byte, req.ContentLength)
		if _, err := io.ReadFull(req.Body, data); err != nil || string(data) != payload {
			t.Fatalf("request body %q, error %v", data, err)
		}
		// Smithy closes its copy after receiving the response headers. Go's
		// write loop may still be checking for bytes beyond Content-Length.
		if err := originalBody.Close(); err != nil {
			t.Fatal(err)
		}
		if n, err := io.Copy(io.Discard, req.Body); n != 0 || err != nil {
			t.Fatalf("checking trailing request bytes returned %d, %v", n, err)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})}}
	resp, err := client.Do(wire)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || wire.Body != originalBody {
		t.Fatal("response or Smithy request was changed")
	}
}
