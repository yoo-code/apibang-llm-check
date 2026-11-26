package detector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/apibang/apibang-llm-check/internal/engine"
)

// A simulated Chat upstream supports real protocol challenges. Numeric prompts
// deliberately return insufficient samples to exercise the unknown outcome.
func mockChatProtocol(w http.ResponseWriter, r *http.Request) {
	var p map[string]any
	_ = json.NewDecoder(r.Body).Decode(&p)
	raw, _ := json.Marshal(p)
	nonce := regexp.MustCompile(`P[A-Z0-9]{15}`).FindString(string(raw))
	if nonce == "" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"1 2 3"}}]}`))
		return
	}
	usage := map[string]int{"prompt_tokens": 12, "completion_tokens": 10}
	response := map[string]any{"id": "chatcmpl-test", "object": "chat.completion", "model": p["model"], "usage": usage}
	if p["stream"] == true {
		response["object"] = "chat.completion.chunk"
		response["choices"] = []any{map[string]any{"delta": map[string]any{"content": nonce}, "finish_reason": "stop"}}
		data, _ := json.Marshal(response)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", data)
		return
	}
	message := map[string]any{"role": "assistant", "content": nonce}
	finish := "stop"
	if tools, ok := p["tools"].([]any); ok {
		function := tools[0].(map[string]any)["function"].(map[string]any)
		args, _ := json.Marshal(map[string]string{"nonce": nonce})
		message["tool_calls"] = []any{map[string]any{"id": "call_test", "type": "function", "function": map[string]any{"name": function["name"], "arguments": string(args)}}}
		finish = "tool_calls"
	}
	if p["response_format"] != nil {
		v, _ := json.Marshal(map[string]string{"nonce": nonce})
		message["content"] = string(v)
	}
	response["choices"] = []any{map[string]any{"message": message, "finish_reason": finish}}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func TestUnifiedCheckExecutesProtocolAndFingerprint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(mockChatProtocol))
	defer server.Close()
	d := New(Config{AllowPrivate: true})
	defer d.Close()
	result, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "test-key", Model: "deepseek-v3.2", Protocol: OpenAIChat})
	if err != nil || result.Scope != "protocol_and_fingerprint" || result.Mode != Authenticity || result.ProtocolStatus != "passed" || result.FingerprintStatus != "unknown" || result.Status != "unknown" || result.Score != nil || result.Requests != 7 {
		t.Fatalf("combined check: %+v %v", result, err)
	}
	counts := map[string]int{}
	for _, c := range result.Checks {
		counts[c.Category]++
	}
	last := result.Checks[len(result.Checks)-1]
	if last.Status != "unknown" || last.Details["reason"] != "insufficient_valid_samples" {
		t.Fatalf("incomplete real sampling was reported as an unsupported interface: %+v", last)
	}
	if counts["protocol"] != 4 || counts["fingerprint"] != 4 {
		t.Fatalf("missing evidence: %v", counts)
	}
}

func TestCombinedVerdictRequiresBothEvidenceStages(t *testing.T) {
	for _, tc := range []struct {
		protocol, fingerprint, want string
		score                       int
	}{
		{"passed", "passed", "passed", 100},
		{"passed", "failed", "failed", 40},
		{"failed", "passed", "failed", 60},
		{"passed", "unknown", "unknown", -1},
		{"unknown", "passed", "unknown", -1},
		{"failed", "unknown", "failed", -1},
		{"error", "passed", "error", -1},
		{"passed", "error", "error", -1},
	} {
		t.Run(tc.protocol+"/"+tc.fingerprint, func(t *testing.T) {
			raw := func(status string) engine.ModelAuthenticityResult {
				score := 0
				if status == "passed" {
					score = 100
				}
				return engine.ModelAuthenticityResult{Status: status, Score: score, Checks: map[string]any{}}
			}
			var result Result
			mergeEvidence(&result, raw(tc.protocol), raw(tc.fingerprint))
			if result.Status != tc.want || result.IdentityVerified {
				t.Fatalf("wrong verdict: %+v", result)
			}
			if tc.score < 0 {
				if result.Score != nil {
					t.Fatal("incomplete evidence scored")
				}
			} else if result.Score == nil || *result.Score != tc.score {
				t.Fatalf("wrong score: %+v", result)
			}
		})
	}
}
func TestOldModesCannotBypassUnifiedCheck(t *testing.T) {
	for _, mode := range []Mode{"", Adaptive, ProtocolOnly, Fingerprint, Authenticity} {
		if normalize(Request{Mode: mode}).Mode != Authenticity {
			t.Fatalf("standalone mode remains: %s", mode)
		}
	}
}

func TestFingerprintFailureKeepsCompletedProtocolEvidence(t *testing.T) {
	for _, budget := range []int{4, 80} {
		t.Run(fmt.Sprint(budget), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
				if !regexp.MustCompile(`P[A-Z0-9]{15}`).Match(body) {
					w.WriteHeader(401)
					return
				}
				mockChatProtocol(w, r)
			}))
			defer server.Close()
			d := New(Config{AllowPrivate: true, MaxRequests: budget})
			defer d.Close()
			result, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "test-key", Model: "deepseek-v3.2", Protocol: OpenAIChat})
			if err == nil || result.Status != "error" || result.ProtocolStatus != "passed" || result.Score != nil {
				t.Fatalf("lost completed evidence: %+v %v", result, err)
			}
			protocols := 0
			for _, c := range result.Checks {
				if c.Category == "protocol" && c.Status == "pass" {
					protocols++
				}
			}
			if protocols != 4 {
				t.Fatalf("completed checks lost: %d", protocols)
			}
		})
	}
}
