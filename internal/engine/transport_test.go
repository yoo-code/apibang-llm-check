package engine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type fakeTransport func(*http.Request) (*http.Response, error)

func (f fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestClaude55ConnectivityUsesMessagesWithoutSampling(t *testing.T) {
	calls := 0
	c := NativeModelAuthenticityChecker{Client: &http.Client{Transport: fakeTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path != "/v1/messages" || r.Header.Get("x-api-key") != "test" || r.Header.Get("anthropic-version") == "" {
			t.Fatal("wrong Claude protocol")
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if body["stream"] != true || r.Header.Get("Accept") != "text/event-stream" {
			t.Fatal("connectivity must stream")
		}
		if _, ok := body["temperature"]; ok {
			t.Fatal("unsupported sampling parameter")
		}
		prompt := body["messages"].([]any)[0].(map[string]any)["content"].(string)
		marker := strings.Fields(prompt)[3]
		raw := []byte(renderConnectivityFixture(connectivityAnthropic, marker))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw))), Header: http.Header{}}, nil
	})}, RequestTimeout: time.Second}
	if err := c.CheckConnectivity(context.Background(), ModelAuthenticityRequest{Endpoint: "https://test.local/v1", APIKey: "test", Model: "claude-opus-5-5", Protocol: "anthropic_messages"}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal(calls)
	}
}
