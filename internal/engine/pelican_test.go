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

func TestPelicanProtocols(t *testing.T) {
	for _, tc := range []struct{ protocol, path, body string }{{"anthropic_messages", "/v1/messages", `{"content":[{"type":"text","text":"<svg/>"}]}`}, {"openai_responses", "/v1/responses", `{"output":[{"type":"message","content":[{"type":"output_text","text":"<svg/>"}]}]}`}, {"openai_chat", "/v1/chat/completions", `{"choices":[{"message":{"content":"<svg/>"}}]}`}} {
		t.Run(tc.protocol, func(t *testing.T) {
			c := NativeModelAuthenticityChecker{Client: &http.Client{Transport: fakeTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != tc.path {
					t.Fatal(r.URL.Path)
				}
				var body map[string]any
				json.NewDecoder(r.Body).Decode(&body)
				if body["temperature"] != nil {
					t.Fatal("unexpected sampling")
				}
				if tc.protocol == "anthropic_messages" && r.Header.Get("x-api-key") != "key" {
					t.Fatal("missing key")
				}
				if tc.protocol == "openai_responses" && body["input"] != PelicanPrompt {
					t.Fatal("missing prompt")
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}, RequestTimeout: time.Second}
			text, err := c.Pelican(context.Background(), ModelAuthenticityRequest{Endpoint: "https://example.test/v1", APIKey: "key", Model: "claude-opus-5-5", Protocol: tc.protocol})
			if err != nil || text != "<svg/>" {
				t.Fatalf("%s %v", text, err)
			}
		})
	}
}
func TestPelicanErrorAndEmptyResponse(t *testing.T) {
	for _, status := range []int{200, 502} {
		c := NativeModelAuthenticityChecker{Client: &http.Client{Transport: fakeTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{}`)), Header: http.Header{}}, nil
		})}}
		if _, err := c.Pelican(context.Background(), ModelAuthenticityRequest{Endpoint: "https://example.test", APIKey: "key", Model: "m", Protocol: "openai_chat"}); err == nil {
			t.Fatal("empty/error accepted")
		}
	}
}
