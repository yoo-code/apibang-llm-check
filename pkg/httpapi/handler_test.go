package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/apibang/apibang-llm-check/pkg/detector"
)

type fakeChecker struct {
	calls            atomic.Int64
	entered, release chan struct{}
}

func (f *fakeChecker) Check(ctx context.Context, r detector.Request) (detector.Result, error) {
	f.calls.Add(1)
	if f.entered != nil {
		close(f.entered)
		select {
		case <-f.release:
		case <-ctx.Done():
		}
	}
	return detector.Result{Version: "test", Status: "unknown"}, nil
}
func (f *fakeChecker) Models(context.Context, detector.Request) ([]string, error) {
	f.calls.Add(1)
	return []string{"test-model"}, nil
}

func TestAuthenticationAndInputBoundary(t *testing.T) {
	f := &fakeChecker{}
	h := New(f, Config{Token: "test-service-token"})
	for _, tc := range []struct {
		name, body, token, origin, content string
		want                               int
	}{
		{"valid", `{"base_url":"https://example.com","api_key":"test","model":"test-model"}`, "test-service-token", "", "application/json", 200},
		{"auth", `{}`, "wrong", "", "application/json", 401},
		{"cross origin", `{}`, "test-service-token", "https://other.invalid", "application/json", 403},
		{"form", `{}`, "test-service-token", "", "text/plain", 415},
		{"extra field", `{"cookie":"private"}`, "test-service-token", "", "application/json", 400},
		{"trailing JSON", `{} {}`, "test-service-token", "", "application/json", 400},
		{"too large", `{"api_key":"` + strings.Repeat("x", 17000) + `"}`, "test-service-token", "", "application/json", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "http://localhost/api/v1/check", strings.NewReader(tc.body))
			r.Header.Set("Authorization", "Bearer "+tc.token)
			r.Header.Set("Content-Type", tc.content)
			r.Header.Set("Origin", tc.origin)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d: %s", w.Code, w.Body.String())
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("response may be cached")
			}
		})
	}
	if f.calls.Load() != 1 {
		t.Fatal("invalid request reached detector")
	}
}

func TestConcurrencyLimitReleasesSlot(t *testing.T) {
	f := &fakeChecker{entered: make(chan struct{}), release: make(chan struct{})}
	h := New(f, Config{MaxConcurrent: 1})
	request := func(path string) *http.Request {
		r := httptest.NewRequest("POST", path, strings.NewReader(`{}`))
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	done := make(chan struct{})
	go func() { h.ServeHTTP(httptest.NewRecorder(), request("/api/v1/check")); close(done) }()
	<-f.entered
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("/api/v1/models"))
	if w.Code != 429 {
		t.Fatal("concurrency not bounded")
	}
	close(f.release)
	<-done
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request("/api/v1/models"))
	if w.Code != 200 {
		t.Fatal("slot was not released")
	}
}
