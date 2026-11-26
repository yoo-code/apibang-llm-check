package detector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apibang/apibang-llm-check/internal/engine"
)

func TestConnectivityAcrossProtocols(t *testing.T) {
	for _, protocol := range []Protocol{OpenAIChat, OpenAIResponses, AnthropicMessages} {
		t.Run(string(protocol), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var p map[string]any
				_ = json.NewDecoder(r.Body).Decode(&p)
				raw, _ := json.Marshal(p)
				nonce := regexp.MustCompile(`ACK-[a-zA-Z0-9]+`).FindString(string(raw))
				if nonce == "" {
					t.Error("missing challenge")
				}
				w.Header().Set("Content-Type", "application/json")
				switch protocol {
				case AnthropicMessages:
					if r.URL.Path != "/v1/messages" || r.Header.Get("x-api-key") != "test-secret" {
						t.Error("wrong messages transport")
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"content": []any{map[string]any{"type": "text", "text": nonce}}})
				case OpenAIResponses:
					if r.URL.Path != "/v1/responses" || r.Header.Get("Authorization") != "Bearer test-secret" {
						t.Error("wrong responses transport")
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"id": "resp_test", "object": "response", "status": "completed", "model": "test-model", "output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": nonce}}}}, "usage": map[string]int{"input_tokens": 10, "output_tokens": 10}})
				default:
					if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer test-secret" {
						t.Error("wrong chat transport")
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": nonce}}}})
				}
			}))
			defer server.Close()
			d := New(Config{AllowPrivate: true})
			defer d.Close()
			result, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "test-secret", Model: "test-model", Protocol: protocol, Mode: Connectivity})
			if err != nil || result.Status != "passed" || result.Requests != 1 || result.Score != nil || result.IdentityVerified {
				t.Fatalf("bad result: %+v %v", result, err)
			}
		})
	}
}

func TestUnknownModelNeverPassesIdentity(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(mockChatProtocol))
	defer server.Close()
	d := New(Config{AllowPrivate: true})
	defer d.Close()
	result, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "test-key", Model: "never-enrolled-model", Protocol: OpenAIChat})
	if err != nil || result.Status != "unknown" || result.Score != nil || result.IdentityStatus != "unsupported" || result.Requests != 4 || result.ProtocolStatus != "passed" || result.FingerprintStatus != "unknown" {
		t.Fatalf("unsupported model promoted: %+v %v", result, err)
	}
	last := result.Checks[len(result.Checks)-1]
	if last.Status != "unknown" || last.Details["reason"] != "reference_missing" {
		t.Fatalf("missing reference was not explained: %+v", last)
	}
}

func TestUpstreamSecretsAreNotReturned(t *testing.T) {
	secret := "test-secret-should-never-appear"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		fmt.Fprintf(w, `{"error":%q}`, secret+" https://private.invalid/account")
	}))
	defer server.Close()
	d := New(Config{AllowPrivate: true})
	defer d.Close()
	request := Request{BaseURL: server.URL, APIKey: secret, Model: "gpt-6.2-sol", Mode: ProtocolOnly}
	result, err := d.Check(t.Context(), request)
	if err == nil || result.Status != "error" || result.Score != nil {
		t.Fatal("upstream error lost")
	}
	raw, _ := json.Marshal(result)
	reqJSON, _ := json.Marshal(request)
	for _, s := range []string{string(raw), string(reqJSON), fmt.Sprintf("%+v %#v", request, request), err.Error()} {
		if strings.Contains(s, secret) || strings.Contains(s, server.URL) || strings.Contains(s, "private.invalid") {
			t.Fatal("credentials or upstream response leaked")
		}
	}
}

func TestCancellationAndBudget(t *testing.T) {
	for _, mode := range []Mode{Connectivity, Authenticity, Pelican} {
		t.Run("cancel/"+string(mode), func(t *testing.T) {
			started := make(chan struct{})
			stopped := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				close(started)
				<-r.Context().Done()
				close(stopped)
			}))
			defer server.Close()
			d := New(Config{AllowPrivate: true})
			defer d.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go func() { <-started; cancel() }()
			result, _ := d.Check(ctx, Request{BaseURL: server.URL, APIKey: "test", Model: "test-model", Mode: mode})
			if result.Status != "cancelled" {
				t.Fatal(result.Status)
			}
			select {
			case <-stopped:
			case <-time.After(time.Second):
				t.Fatal("upstream context not cancelled")
			}
		})
	}
	t.Run("budget", func(t *testing.T) {
		var calls atomic.Int64
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		}))
		defer server.Close()
		d := New(Config{AllowPrivate: true, MaxRequests: 1})
		defer d.Close()
		result, _ := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "test", Model: "gpt-6.2-sol", Mode: ProtocolOnly})
		if calls.Load() != 1 || result.Requests != 1 || result.Score != nil {
			t.Fatalf("budget exceeded: %+v calls=%d", result, calls.Load())
		}
	})
}

func TestModelListRedirectNeverForwardsKey(t *testing.T) {
	var calls atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 302) }))
	defer source.Close()
	d := New(Config{AllowPrivate: true})
	defer d.Close()
	_, err := d.Models(t.Context(), Request{BaseURL: source.URL, APIKey: "test"})
	if err == nil || calls.Load() != 0 {
		t.Fatal("credential-carrying redirect followed")
	}
}

func TestSummaryKeepsOnlySafeEvidence(t *testing.T) {
	raw := engine.ModelAuthenticityResult{Status: "unknown", Score: 100, Checks: map[string]any{"results": []any{map[string]any{"name": "basic_message", "status": "error", "details": map[string]any{"response": "private secret", "error": "private secret", "signature": "private secret", "status_code": 401, "model_matches": false}}}}}
	var result Result
	summarize(&result, raw)
	data, _ := json.Marshal(result)
	if strings.Contains(string(data), "private") || result.Score != nil || result.Checks[0].Details["status_code"] != float64(401) {
		t.Fatalf("unsafe summary %s", data)
	}
}
