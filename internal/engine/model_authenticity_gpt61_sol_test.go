package engine

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestNativeGPT61SolSelection(t *testing.T) {
	for _, model := range []string{"gpt-6.1-sol", "openai/gpt-6.1-sol", "models/gpt-6.1-sol", "openai.responses/gpt-6.1-sol", "gpt-6.1-sol-2026-10-01"} {
		if !nativeGPT61SolModel(model) || !nativeGPTSolModel(model) || nativeGPT6SolModel(model) {
			t.Fatalf("incorrect model recognition: %s", model)
		}
		if nativeModelMatches(model, "gpt-6-sol") || nativeModelMatches(model, "gpt-6-astra") {
			t.Fatalf("older model must not match %s", model)
		}
		payload := map[string]any{"temperature": 0, "top_p": 1, "top_logprobs": 2, "logprobs": true, "max_tokens": 64}
		nativeApplyAstraChatCapabilityControls(model, payload)
		nativeSanitizeOpenAIPayload(ModelAuthenticityRequest{Model: model}, "openai", payload)
		if !reflect.DeepEqual(payload, map[string]any{"reasoning_effort": "medium", "max_tokens": 4096}) {
			t.Fatalf("request controls: %#v", payload)
		}
	}
	for _, model := range []string{"gpt-6-sol", "gpt-6.1-terra", "gpt-6.1-solitaire", "gpt-6.10-sol"} {
		if nativeGPT61SolModel(model) {
			t.Fatalf("unexpected match: %s", model)
		}
	}
	checker := &NativeModelAuthenticityChecker{}
	for _, responses := range []bool{true, false} {
		probes := checker.openAIProbes("gpt-6.1-sol")
		if responses {
			probes = checker.openAIResponsesProbes("gpt-6.1-sol")
		}
		weight := 0
		for _, probe := range probes {
			if strings.Contains(probe.name, "knowledge") || strings.Contains(probe.name, "juice") || strings.Contains(probe.name, "fingerprint") {
				t.Fatalf("uncalibrated identity probe: %s", probe.name)
			}
			if !responses && strings.Contains(probe.name, "function_calling") {
				t.Fatal("Chat Completions cannot require native tool calling")
			}
			if !probe.auxiliary {
				weight += nativeResolvedProbeWeight(probe)
			}
		}
		if weight != 100 {
			t.Fatalf("critical weight=%d", weight)
		}
	}
}

func TestNativeGPT61SolChecks(t *testing.T) {
	for _, protocol := range []string{GenericProtocolOpenAIResponses, "openai"} {
		for _, failure := range []string{"", "model", "reasoning", "structured", "stream", "tool", "validation_502"} {
			if protocol == "openai" && failure == "tool" {
				continue
			}
			t.Run(protocol+"/"+failure, func(t *testing.T) {
				efforts := map[string]bool{}
				server := newNativeGPT61SolServer(t, protocol, failure, efforts)
				defer server.Close()
				checker := &NativeModelAuthenticityChecker{Client: server.Client()}
				result, err := checker.CheckDeep(t.Context(), ModelAuthenticityRequest{
					Endpoint: server.URL, APIKey: "test", Model: "gpt-6.1-sol", Protocol: protocol,
				})
				if err != nil {
					t.Fatal(err)
				}
				if failure == "" || failure == "validation_502" {
					wantScore := 100
					if protocol == GenericProtocolOpenAIResponses {
						wantScore--
					} // Both cache rounds miss.
					if failure == "" {
						wantScore--
					} // none accepted.
					if result.Status != ModelAuthenticityStatusPassed || result.Score != wantScore || result.Checks["precise_score"] != float64(wantScore) {
						t.Fatalf("unexpected failure: %#v", result)
					}
					if result.Checks["identity_verified"] != false || result.Checks["reference_source"] != nativeGPT61SolSource {
						t.Fatalf("missing evidence limitations: %#v", result.Checks)
					}
					for _, effort := range []string{"low", "medium", "high", "xhigh", "max"} {
						if !efforts[effort] {
							t.Errorf("effort %s was not tested", effort)
						}
					}
					// The fixture accepts none and never reports a cache hit. Neither
					// observation changes the overall pass status, but each known mismatch costs one point.
					validation := nativeTestProbeResult(t, result, "reasoning_parameter_validation")
					if validation.Critical || validation.Weight != 0 || validation.Details["scored"] != (failure == "") || (failure == "" && validation.Status != "fail") || (failure == "validation_502" && validation.Status != "error") {
						t.Fatalf("parameter validation must be auxiliary: %#v", validation)
					}
				} else if result.Status != ModelAuthenticityStatusFailed {
					t.Fatalf("%s was not detected: %#v", failure, result)
				}
			})
		}
	}
}

func TestNativeGPT61SolUnsupportedEffortEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"parameter_rejected", 400, `{"error":{"message":"reasoning.effort none is unsupported"}}`, true},
		{"unprocessable_parameter", 422, `{"error":{"param":"reasoning_effort"}}`, true},
		{"unrelated_bad_request", 400, `{"error":{"message":"invalid model"}}`, false},
		{"unrelated_reasoning_error", 400, `{"error":{"message":"reasoning token budget too small"}}`, false},
		{"wrapped_gateway_error", 502, `{"error":{"message":"reasoning.effort none is unsupported"}}`, false},
		{"accepted", 200, `{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			checker := &NativeModelAuthenticityChecker{Client: server.Client()}
			ok, details, err := checker.probeGPT61SolUnsupportedEffort(t.Context(), ModelAuthenticityRequest{
				Endpoint: server.URL, APIKey: "test", Model: "gpt-6.1-sol", Protocol: GenericProtocolOpenAIResponses,
			}, "P0123456789ABCDE")
			if (err != nil) != (tc.status >= 500) || ok != tc.want {
				t.Fatalf("ok=%v details=%#v err=%v", ok, details, err)
			}
			if tc.status >= 500 && details["validation_result"] != "inconclusive" {
				t.Fatalf("gateway errors cannot prove parameter rejection: %#v", details)
			}
		})
	}
}

func TestNativeGPT61SolFixedDeductions(t *testing.T) {
	for _, tc := range []struct {
		name, validationStatus, validationResult string
		first, second                            int
		want, inconclusive                       int
	}{
		{"warm_rejected", "pass", "rejected", 5646, 5646, 0, 0},
		{"warm_accepted", "fail", "accepted", 5646, 5646, 1, 0},
		{"cold_rejected", "pass", "rejected", 0, 0, 1, 0},
		{"cold_accepted", "fail", "accepted", 0, 0, 2, 0},
		{"warm_502", "error", "inconclusive", 5646, 5646, 0, 1},
		{"cold_502", "error", "inconclusive", 0, 0, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cacheStatus := "pass"
			if tc.second == 0 {
				cacheStatus = "fail"
			}
			probes := []nativeAuthenticityProbe{
				{Name: "responses_cache_semantics", Status: cacheStatus, Details: map[string]any{
					"cache_response_valid": true, "cached_usage_valid": true, "first_cached_tokens": tc.first, "second_cached_tokens": tc.second,
				}},
				{Name: "reasoning_parameter_validation", Status: tc.validationStatus, Details: map[string]any{"validation_result": tc.validationResult}},
			}
			points, inconclusive := nativeGPT61SolScoreDeductions(probes)
			if points != tc.want || inconclusive != tc.inconclusive {
				t.Fatalf("points=%d inconclusive=%d probes=%#v", points, inconclusive, probes)
			}
		})
	}
	for _, status := range []string{"error", "skipped", "fail"} {
		probes := []nativeAuthenticityProbe{{Name: "responses_cache_semantics", Status: status}}
		if points, uncertain := nativeGPT61SolScoreDeductions(probes); points != 0 || uncertain != 1 {
			t.Fatalf("missing evidence must not be a known miss: %d/%d", points, uncertain)
		}
	}
}

func TestNativeResponsesCacheHitCounters(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second int
		want          bool
	}{
		{"warm", 5646, 5646, true},
		{"increased", 4096, 8320, true},
		{"decreased_but_hit", 8320, 4096, true},
		{"miss", 0, 0, false},
		{"second_miss", 5646, 0, false},
		{"invalid_negative", -1, 5646, false},
		{"invalid_over_input", 0, 12000, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				cached := tc.first
				if calls > 0 {
					cached = tc.second
				}
				calls++
				response := nativeTestResponsesEnvelope("P0123456789ABCDE")
				response["model"] = "gpt-6.1-sol"
				response["usage"] = map[string]any{"input_tokens": 11131, "output_tokens": 15, "input_tokens_details": map[string]any{"cached_tokens": cached}}
				_ = json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()
			checker := &NativeModelAuthenticityChecker{Client: server.Client()}
			ok, details, err := checker.probeOpenAIResponsesCache(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, Model: "gpt-6.1-sol"}, "P0123456789ABCDE")
			if err != nil || ok != tc.want || calls != 2 {
				t.Fatalf("ok=%v details=%#v calls=%d err=%v", ok, details, calls, err)
			}
		})
	}
}

func newNativeGPT61SolServer(t *testing.T, protocol, failure string, efforts map[string]bool) *httptest.Server {
	return newNativeGPTCapabilityServer(t, "gpt-6.1-sol", protocol, failure, efforts)
}

func newNativeGPTCapabilityServer(t *testing.T, requestedModel, protocol, failure string, efforts map[string]bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			return
		}
		for _, field := range []string{"temperature", "top_p", "top_logprobs", "logprobs"} {
			if _, exists := payload[field]; exists {
				t.Errorf("unsupported field: %s", field)
			}
		}
		encoded, _ := json.Marshal(payload)
		prompt := string(encoded)
		nonce := nativeTestNoncePattern.FindString(prompt)
		content := nonce
		effort, _ := payload["reasoning_effort"].(string)
		if reasoning, ok := payload["reasoning"].(map[string]any); ok {
			effort, _ = reasoning["effort"].(string)
		}
		if effort == "none" && failure == "validation_502" {
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprint(w, `{"error":{"message":"all candidates failed"}}`)
			return
		}
		if nativeGPT62Model(requestedModel) || nativeGPT63Model(requestedModel) {
			if effort == "none" && failure != "none_accepted" {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error":{"param":"reasoning.effort","message":"reasoning effort none is unsupported"}}`)
				return
			}
			if payload["service_tier"] == "flex" && failure != "flex_accepted" {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error":{"param":"service_tier","message":"service_tier flex is not supported"}}`)
				return
			}
		}
		if nativeGPT63Model(requestedModel) {
			if payload["model"] != requestedModel {
				t.Error("requested model was rewritten")
			}
			if reasoning, ok := payload["reasoning"].(map[string]any); ok && reasoning["mode"] == "pro" && failure != "mode_accepted" {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error":{"param":"reasoning.mode","message":"reasoning mode pro is unsupported"}}`)
				return
			}
			if payload["service_tier"] == "ultrafast" && failure != "ultrafast_accepted" {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error":{"param":"service_tier","message":"ultrafast is unsupported"}}`)
				return
			}
		}
		if strings.Contains(prompt, "Solve this arithmetic expression") {
			efforts[effort] = true
			_, content = nativeResponsesReasoningChallenge(nonce)
			if failure == "reasoning" && effort == "xhigh" {
				content = "R=0;N=" + nonce
			}
		}
		if strings.Contains(prompt, "SYSTEM_") {
			content = "SYSTEM_" + nonce
		}
		if strings.Contains(prompt, "CTX_") {
			content = "CTX_" + nonce
		}
		_, responsesSchema := payload["text"]
		_, chatSchema := payload["response_format"]
		if responsesSchema || chatSchema {
			content = fmt.Sprintf(`{"nonce":%q}`, nonce)
			if failure == "structured" {
				content = `{"nonce":"wrong"}`
			}
		}
		model := requestedModel
		if failure == "model" {
			model = "gpt-6-sol"
		}
		if failure == "other_62_model" {
			model = "gpt-6.2-sol"
			if requestedModel == model {
				model = "gpt-6.2-astra"
			}
		}
		if failure == "previous_version" {
			model = "gpt-6.2-astra"
		}
		stream, _ := payload["stream"].(bool)
		if protocol == GenericProtocolOpenAIResponses {
			if r.URL.Path != "/v1/responses" || payload["max_output_tokens"] != float64(4096) {
				t.Errorf("invalid Responses request: path=%s budget=%v", r.URL.Path, payload["max_output_tokens"])
			}
			response := nativeTestResponsesEnvelope(content)
			response["model"] = model
			// A zero reasoning count is permitted; it is not a model fingerprint.
			response["usage"] = map[string]any{"input_tokens": 12, "output_tokens": 8, "output_tokens_details": map[string]any{"reasoning_tokens": 0}, "input_tokens_details": map[string]any{"cached_tokens": 0}}
			if (nativeGPT62Model(requestedModel) || nativeGPT63Model(requestedModel)) && failure != "cache_miss" {
				response["usage"].(map[string]any)["input_tokens_details"] = map[string]any{"cached_tokens": 8}
			}
			if tools, ok := payload["tools"].([]any); ok && failure != "tool" {
				tool := tools[0].(map[string]any)
				response["output"] = []any{map[string]any{"type": "function_call", "call_id": "call_sol", "name": tool["name"], "arguments": fmt.Sprintf(`{"nonce":%q}`, nonce)}}
			}
			if stream {
				w.Header().Set("Content-Type", "text/event-stream")
				events := []map[string]any{{"type": "response.output_text.delta", "delta": content}}
				if failure != "stream" {
					events = append(events, map[string]any{"type": "response.completed", "response": response})
				}
				for _, event := range events {
					data, _ := json.Marshal(event)
					fmt.Fprintf(w, "data: %s\n\n", data)
				}
				return
			}
			_ = json.NewEncoder(w).Encode(response)
			return
		}
		if nativeGPT62Model(requestedModel) || nativeGPT63Model(requestedModel) {
			payload["max_tokens"] = payload["max_completion_tokens"]
		}
		if r.URL.Path != "/v1/chat/completions" || payload["max_tokens"] != float64(4096) {
			t.Errorf("invalid Chat request: path=%s budget=%v", r.URL.Path, payload["max_tokens"])
		}
		if _, exists := payload["tools"]; exists && !nativeGPT63Model(requestedModel) {
			t.Error("Chat must not test native tool calling")
		}
		usage := map[string]any{"prompt_tokens": 12, "completion_tokens": 8, "completion_tokens_details": map[string]any{"reasoning_tokens": 0}}
		if stream {
			chunk := map[string]any{"id": "chatcmpl-sol", "model": model, "object": "chat.completion.chunk", "usage": usage,
				"choices": []any{map[string]any{"delta": map[string]any{"content": content}, "finish_reason": "stop"}}}
			data, _ := json.Marshal(chunk)
			fmt.Fprintf(w, "data: %s\n\n", data)
			if failure != "stream" {
				fmt.Fprint(w, "data: [DONE]\n\n")
			}
			return
		}
		message := map[string]any{"role": "assistant", "content": content}
		finish := "stop"
		if tools, ok := payload["tools"].([]any); ok && nativeGPT63Model(requestedModel) && failure != "tool" {
			function := tools[0].(map[string]any)["function"].(map[string]any)
			message["tool_calls"] = []any{map[string]any{"id": "call_astra", "type": "function", "function": map[string]any{"name": function["name"], "arguments": fmt.Sprintf(`{"nonce":%q}`, nonce)}}}
			finish = "tool_calls"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "chatcmpl-sol", "object": "chat.completion", "model": model, "usage": usage,
			"choices": []any{map[string]any{"finish_reason": finish, "message": message}}})
	}))
}
