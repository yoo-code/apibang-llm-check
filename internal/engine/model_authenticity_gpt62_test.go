package engine

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/apibang/apibang-llm-check/pkg/modelfingerprint"
)

func TestNativeGPT62Selection(t *testing.T) {
	for _, base := range []string{"gpt-6.2-astra", "gpt-6.2-sol"} {
		for _, model := range []string{base, "openai/" + base, "models/" + base, "openai.responses/" + base, base + "-2026-11-25", base + "-xhigh"} {
			if nativeGPT62ModelID(model) != base || !nativeModelMatches(model, base) || !nativeOpenAIResponsesReasoningModel(model) {
				t.Errorf("alias not recognized: %s", model)
			}
			for _, other := range []string{"gpt-6", "gpt-6.2", "gpt-6-astra", "gpt-6-sol", "gpt-6.1-astra", "gpt-6.1-sol", "gpt-6.20-sol", base + "-healthcare"} {
				if nativeModelMatches(model, other) || nativeModelMatches(other, model) {
					t.Errorf("different identity matched: %s / %s", model, other)
				}
			}
			if nativeGPT6AstraModel(model) || nativeGPT6SolModel(model) || nativeGPT61SolModel(model) {
				t.Errorf("6.2 inherited an older model identity: %s", model)
			}
			payload := map[string]any{"temperature": 0, "top_p": 1, "top_logprobs": 2, "logprobs": true, "max_tokens": 64}
			nativeApplyAstraChatCapabilityControls(model, payload)
			nativeSanitizeOpenAIPayload(ModelAuthenticityRequest{Model: model}, "openai", payload)
			if !reflect.DeepEqual(payload, map[string]any{"reasoning_effort": "medium", "max_completion_tokens": 4096}) {
				t.Errorf("request controls for %s: %#v", model, payload)
			}
		}
		checker := &NativeModelAuthenticityChecker{}
		for _, responses := range []bool{false, true} {
			probes := checker.openAIProbes(base)
			if responses {
				probes = checker.openAIResponsesProbes(base)
			}
			weight := 0
			for _, p := range probes {
				if strings.Contains(p.name, "knowledge") || strings.Contains(p.name, "juice") || strings.Contains(p.name, "fingerprint") {
					t.Errorf("uncalibrated identity probe: %s", p.name)
				}
				if !responses && strings.Contains(p.name, "function_calling") {
					t.Error("native tools require Responses")
				}
				if !p.auxiliary {
					weight += nativeResolvedProbeWeight(p)
				}
			}
			if weight != 100 {
				t.Errorf("weight = %d", weight)
			}
		}
		// The independent GPT-6 fingerprint collector must not accept 6.2.
		_, err := checker.CollectOpenAIResponsesFingerprint(t.Context(), ModelAuthenticityRequest{Endpoint: "https://example.invalid", APIKey: "test", Model: base, Protocol: GenericProtocolOpenAIResponses}, GPT6AstraResponsesFingerprintPlan(), modelfingerprint.CollectOptions{})
		if err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Errorf("older fingerprint accepted 6.2: %v", err)
		}
	}
	if nativeModelMatches("gpt-6.2-astra", "gpt-6.2-sol") || nativeGPT62Model("gpt-6.2-solitaire") {
		t.Fatal("Astra and Sol identities must be separate")
	}
}

func TestNativeGPT62Checks(t *testing.T) {
	for _, model := range []string{"gpt-6.2-astra", "gpt-6.2-sol"} {
		for _, protocol := range []string{GenericProtocolOpenAIResponses, "openai"} {
			for _, failure := range []string{"", "model", "other_62_model", "reasoning", "structured", "stream", "tool", "none_accepted", "validation_502", "cache_miss", "flex_accepted"} {
				if protocol == "openai" && (failure == "tool" || failure == "cache_miss" || failure == "flex_accepted") {
					continue
				}
				t.Run(model+"/"+protocol+"/"+failure, func(t *testing.T) {
					efforts := map[string]bool{}
					server := newNativeGPTCapabilityServer(t, model, protocol, failure, efforts)
					defer server.Close()
					checker := &NativeModelAuthenticityChecker{Client: server.Client()}
					input := ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "test", Model: model, Protocol: protocol}
					if failure == "" {
						regular, err := checker.Check(t.Context(), input)
						if err != nil || regular.Status != ModelAuthenticityStatusPassed || regular.Score != 100 {
							t.Fatalf("regular check: %#v err=%v", regular, err)
						}
						if protocol == GenericProtocolOpenAIResponses {
							long := nativeTestProbeResult(t, regular, "responses_long_context")
							if n, _ := nativeDetailInt(long.Details, "context_bytes"); n < nativeGPT6SolLongContextProbeBytes || n >= nativeGPT6SolDeepContextProbeBytes {
								t.Errorf("regular context size: %d", n)
							}
						}
					}
					result, err := checker.CheckDeep(t.Context(), input)
					if err != nil {
						t.Fatal(err)
					}
					wantPass := failure == "" || failure == "none_accepted" || failure == "validation_502" || failure == "cache_miss" || failure == "flex_accepted"
					if (result.Status == ModelAuthenticityStatusPassed) != wantPass {
						t.Fatalf("failure=%s result=%#v", failure, result)
					}
					if wantPass {
						wantScore := 100
						if failure == "none_accepted" || failure == "cache_miss" {
							wantScore--
						}
						if result.Score != wantScore || result.Checks["identity_verified"] != false || result.Checks["reference_source"] != nativeGPT62Source(model) {
							t.Fatalf("score or source mismatch: %#v", result)
						}
						for _, effort := range []string{"low", "medium", "high", "xhigh", "max"} {
							if !efforts[effort] {
								t.Errorf("effort not exercised: %s", effort)
							}
						}
						name := "reasoning_effort"
						if protocol == GenericProtocolOpenAIResponses {
							name = "responses_reasoning_effort"
							long := nativeTestProbeResult(t, result, "responses_long_context")
							if n, _ := nativeDetailInt(long.Details, "context_bytes"); n < nativeGPT6SolDeepContextProbeBytes {
								t.Errorf("deep context too small: %d", n)
							}
						}
						if nativeTestProbeResult(t, result, name).Details["reference_source"] != nativeGPT62Source(model) {
							t.Error("reasoning evidence references older model")
						}
					}
				})
			}
		}
	}
}

func TestNativeGPT62ParameterEvidence(t *testing.T) {
	for _, protocol := range []string{GenericProtocolOpenAIResponses, "openai"} {
		for _, parameter := range []string{"reasoning_effort", "service_tier"} {
			if protocol == "openai" && parameter == "service_tier" {
				continue
			}
			value := "none"
			if parameter == "service_tier" {
				value = "flex"
			}
			for _, tc := range []struct {
				name, body, result string
				status             int
			}{
				{"rejected", fmt.Sprintf(`{"error":{"message":"%s %s is unsupported"}}`, parameter, value), "rejected", 400},
				{"generic400", `{"error":{"message":"invalid model"}}`, "inconclusive", 400},
				{"other_value", fmt.Sprintf(`{"error":{"param":%q,"message":"ultra is unsupported"}}`, parameter), "inconclusive", 400},
				{"gateway", fmt.Sprintf(`{"error":{"message":"%s %s is unsupported"}}`, parameter, value), "inconclusive", 502},
				{"fake_object", `{"object":"response"}`, "inconclusive", 200},
				{"empty", `{}`, "inconclusive", 200},
			} {
				t.Run(protocol+"/"+parameter+"/"+tc.name, func(t *testing.T) {
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						var payload map[string]any
						_ = json.NewDecoder(r.Body).Decode(&payload)
						if parameter == "service_tier" && payload[parameter] != value {
							t.Error("negative-control parameter was lost")
						}
						w.WriteHeader(tc.status)
						fmt.Fprint(w, tc.body)
					}))
					defer server.Close()
					checker := &NativeModelAuthenticityChecker{Client: server.Client()}
					ok, details, _ := checker.probeGPT62UnsupportedParameter(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "test", Model: "gpt-6.2-astra", Protocol: protocol}, "P0123456789ABCDE", parameter, value)
					if ok != (tc.result == "rejected") || details["validation_result"] != tc.result {
						t.Errorf("ok=%v details=%#v", ok, details)
					}
				})
			}
		}
	}
}
