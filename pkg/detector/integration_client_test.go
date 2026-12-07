package detector

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type suppliedTransport struct {
	calls  int
	closed bool
	handle func(*http.Request) (*http.Response, error)
}

func (s *suppliedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	s.calls++
	return s.handle(r)
}
func (s *suppliedTransport) CloseIdleConnections() { s.closed = true }

func TestSuppliedClientRetainedAcrossAllModes(t *testing.T) {
	for _, mode := range []Mode{Connectivity, Pelican, Authenticity} {
		t.Run(string(mode), func(t *testing.T) {
			tr := &suppliedTransport{handle: func(r *http.Request) (*http.Response, error) { return nil, errors.New("private-proxy-credential") }}
			client := &http.Client{Transport: tr, Timeout: time.Second}
			d := New(Config{HTTPClient: client, MaxRequests: 2, RequestTimeout: time.Second, FingerprintTimeout: time.Second})
			result, _ := d.Check(t.Context(), Request{BaseURL: "https://unreachable.invalid", APIKey: "secret-key", Model: "claude-fable-5-2", Mode: mode})
			d.Close()
			data, _ := json.Marshal(result)
			if tr.calls == 0 || tr.calls > 2 || tr.closed || client.Transport != tr || strings.Contains(string(data), "private-proxy-credential") {
				t.Fatalf("custom client bypassed, mutated or exposed: calls=%d closed=%v", tr.calls, tr.closed)
			}
		})
	}
}

func TestModelsRejectIncompleteResponses(t *testing.T) {
	for _, body := range []string{`{}`, `{"data":null}`, `{"data":[{"id":"good"},{"id":""}]}`, `{"data":[{"id":"good"}],"has_more":true}`, `{"data":[{"id":"bad\nvalue"}]}`} {
		tr := &suppliedTransport{handle: func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		}}
		d := New(Config{HTTPClient: &http.Client{Transport: tr}})
		if models, err := d.Models(t.Context(), Request{BaseURL: "https://example.test", APIKey: "key"}); err == nil || models != nil {
			t.Fatalf("incomplete list accepted: %v", models)
		}
	}
}

func TestModelsPaginatesGeminiWithoutLeakingCredentials(t *testing.T) {
	tr := &suppliedTransport{handle: func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/gateway/v1beta/models" || r.Header.Get("x-goog-api-key") != "private-key" || r.URL.Query().Has("key") {
			t.Error("incorrect Gemini target/auth")
		}
		body := `{"models":[{"name":"models/gemini-4-carbon","supportedGenerationMethods":["generateContent"]}],"nextPageToken":"next"}`
		if r.URL.Query().Get("pageToken") == "next" {
			body = `{"models":[{"name":"models/gemini-4-neon","supportedGenerationMethods":["generateContent"]}]}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	}}
	d := New(Config{HTTPClient: &http.Client{Transport: tr}})
	models, err := d.Models(context.Background(), Request{BaseURL: "https://example.test/gateway/v1", APIKey: "private-key", Protocol: Gemini})
	if err != nil || len(models) != 2 || tr.calls != 2 {
		t.Fatalf("pagination: %v %v calls=%d", models, err, tr.calls)
	}
	tr.handle = func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"models":[],"nextPageToken":"repeated"}`))}, nil
	}
	if models, err = d.Models(t.Context(), Request{BaseURL: "https://example.test", APIKey: "key", Protocol: Gemini}); err == nil || models != nil {
		t.Fatal("repeating cursor returned partial list")
	}
}
