package engine

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func textFixture(t *testing.T, profile textProfile) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		if json.NewDecoder(r.Body).Decode(&p) != nil {
			t.Error("invalid request")
			return
		}
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer fixture-key" {
			t.Error("wrong transport")
		}
		if p["temperature"] != nil || p["top_p"] != nil {
			t.Error("unsupported sampling parameter")
		}
		if profile.Family == "minimax" && p["max_completion_tokens"] == nil {
			t.Error("missing native output budget")
		}
		raw, _ := json.Marshal(p)
		nonce := regexp.MustCompile(`ACK-[A-Z0-9]+|P[A-Z0-9]{15}`).FindString(string(raw))
		text := nonce
		message := map[string]any{"role": "assistant", "content": text, "reasoning_content": "private reasoning trace", "encrypted_content": "opaque-reasoning-envelope"}
		response := map[string]any{"id": "provider-specific-id", "object": "chat.completion", "model": profile.ID, "choices": []any{map[string]any{"index": 0, "message": message, "finish_reason": "stop"}}, "usage": map[string]any{"prompt_tokens": 6000, "completion_tokens": 10, "prompt_cache_hit_tokens": 5000}}
		thinking, _ := p["thinking"].(map[string]any)
		if thinking["type"] == "disabled" {
			if textRejectsDisable(profile) {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"error":{"message":"thinking type disabled is not supported"}}`))
				return
			}
			message["reasoning_content"] = ""
		}
		if p["tools"] != nil {
			history := p["messages"].([]any)
			if len(history) == 1 {
				name := p["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)["name"]
				args, _ := json.Marshal(map[string]any{"nonce": nonce})
				message["tool_calls"] = []any{map[string]any{"type": "function", "id": "vendor-call-123", "function": map[string]any{"name": name, "arguments": string(args)}}}
				response["choices"].([]any)[0].(map[string]any)["finish_reason"] = "tool_calls"
			} else {
				prior := history[1].(map[string]any)
				if prior["reasoning_content"] != "private reasoning trace" || prior["encrypted_content"] != "opaque-reasoning-envelope" {
					t.Error("tool history discarded reasoning")
				}
				message["content"] = history[2].(map[string]any)["content"]
			}
		}
		if format, ok := p["response_format"].(map[string]any); ok {
			if format["type"] != "json_object" {
				t.Error("schema assumed for vendor")
			}
			v, _ := json.Marshal(map[string]string{"nonce": nonce})
			message["content"] = string(v)
		}
		if p["stream"] == true {
			w.Header().Set("Content-Type", "text/event-stream")
			response["object"] = "chat.completion.chunk"
			response["choices"] = []any{map[string]any{"index": 0, "delta": map[string]any{"content": nonce, "reasoning_content": "private reasoning trace", "encrypted_content": "opaque-reasoning-envelope"}, "finish_reason": "stop"}}
			body, _ := json.Marshal(response)
			fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", body)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}
}
func TestRequestedTextModelsHaveRunnableSuites(t *testing.T) {
	for _, profile := range textProfiles {
		t.Run(profile.ID, func(t *testing.T) {
			server := httptest.NewServer(textFixture(t, profile))
			defer server.Close()
			c := NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 3 * time.Second}
			result, err := c.Check(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "fixture-key", Model: profile.ID, Protocol: GenericProtocolOpenAIChat})
			if err != nil || result.Status != "passed" || result.Score != 100 {
				t.Fatalf("suite: %+v %v", result, err)
			}
			probes := result.Checks["results"].([]nativeAuthenticityProbe)
			for _, probe := range probes {
				if probe.Status != "pass" {
					t.Fatalf("missing check: %+v", probe)
				}
			}
			if err := c.CheckConnectivity(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "fixture-key", Model: profile.ID, Protocol: GenericProtocolOpenAIChat}); err != nil {
				t.Fatal("connectivity did not use provider controls", err)
			}

		})
	}
}
func TestTextModelAliasesAndCoverage(t *testing.T) {
	for _, tc := range []struct{ model, reference string }{
		{"deepseek/deepseek-v4.1-flash", "deepseek-v4.1-flash"}, {"z-ai/glm-5.4", "glm-5.4"}, {"moonshotai/kimi-k3.1-pro", "kimi-k3.1-pro"}, {"qwen/qwen4-max", "qwen4-max"}, {"MiniMax/MiniMax-M3.1-Flash", "minimax-m3.1-flash"}, {"meta/muse-ember", "muse-ember"}, {"qwen3.8-max", "qwen3.8-max-0902"},
	} {
		s, err := LookupDetectionSupport(tc.model, "openai_chat")
		if err != nil || s.Level != "supported" || s.Reference != tc.reference {
			t.Fatalf("%s: %+v %v", tc.model, s, err)
		}
	}
	for _, model := range []string{"minimax-m3", "kimi-k3.1-pro-highspeed"} {
		s, err := LookupDetectionSupport(model, "openai_chat")
		if err != nil || s.Level != "partial" || s.Reference != "" {
			t.Fatal(s, err)
		}
	}
	for _, model := range []string{"deepseek-v4-fake", "glm-5.4-flash-invented", "qwen4-fake", "muse-spark-9", "minimax-m3.10-flash", "other/kimi-k3"} {
		s, err := LookupDetectionSupport(model, "openai_chat")
		if err != nil || s.Level != "unsupported" {
			t.Fatal("wildcard falsely enrolled", model, s, err)
		}
	}
}
func TestTextDisabledThinkingDoesNotTreatGenericErrorsAsMatch(t *testing.T) {
	for _, outcome := range []string{"accepted", "generic_error", "auth"} {
		t.Run(outcome, func(t *testing.T) {
			profile := textProfiles["minimax-m3.1-flash"]
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var p map[string]any
				_ = json.NewDecoder(r.Body).Decode(&p)
				thinking, _ := p["thinking"].(map[string]any)
				if thinking["type"] == "disabled" {
					switch outcome {
					case "generic_error":
						w.WriteHeader(400)
						_, _ = w.Write([]byte(`{"error":{"message":"invalid request"}}`))
						return
					case "auth":
						w.WriteHeader(401)
						return
					}
				}
				raw, _ := json.Marshal(p)
				nonce := nativeTestNoncePattern.FindString(string(raw))
				_ = json.NewEncoder(w).Encode(map[string]any{"object": "chat.completion", "model": profile.ID, "choices": []any{map[string]any{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": nonce, "reasoning_content": "private"}}}, "usage": map[string]any{"prompt_tokens": 20, "completion_tokens": 10}})
			}))
			defer server.Close()
			c := NativeModelAuthenticityChecker{Client: server.Client()}
			_, d, err := c.probeTextReasoning(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "fixture-key", Model: profile.ID}, nativeProbeNonce())
			if outcome == "auth" {
				if err == nil {
					t.Fatal("auth treated as behavior")
				}
				return
			}
			want := "conflict"
			if outcome == "generic_error" {
				want = "inconclusive"
			}
			if err != nil || d["version_assessment"] != want {
				t.Fatal(d, err)
			}
		})
	}
}
func TestTextReferenceDoesNotRewriteRequestedModel(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var p map[string]any
		_ = json.NewDecoder(r.Body).Decode(&p)
		if p["model"] != "qwen/qwen3.8-max" {
			t.Error("routing ID rewritten")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"1 2 3"}}]}`))
	}))
	defer server.Close()
	c := NativeModelAuthenticityChecker{Client: server.Client(), GeneralFingerprintTimeout: 5 * time.Second}
	result, err := c.CheckFingerprint(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "fixture-key", Model: "qwen/qwen3.8-max", Protocol: GenericProtocolOpenAIChat})
	if err != nil || calls != 3 || result.Checks["reference_model"] != "qwen3.8-max-0902" || result.Status != "unknown" {
		t.Fatal(calls, result, err)
	}
	if strings.Contains(fmt.Sprint(result.Checks), "fixture-key") {
		t.Fatal("key leaked")
	}
}
