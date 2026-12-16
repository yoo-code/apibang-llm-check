package engine

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"

	lmfpd "github.com/Ikaleio/lm-detector/sdk/go"
)

func TestNativeGPT63Selection(t *testing.T) {
	if !nativeModelMatches("gpt-6.3-astra-2026-12-11", "openai/gpt-6.3-astra-20261211") || nativeModelMatches("gpt-6.3-astra-20270101", "gpt-6.3-astra-20261211") {
		t.Fatal("snapshot dates matched incorrectly")
	}
	for _, model := range []string{"gpt-6.3-astra", "openai/gpt-6.3-astra", "models/gpt-6.3-astra", "openai.responses/gpt-6.3-astra", "gpt-6.3-astra-20261211", "gpt-6.3-astra-2026-12-11", "gpt-6.3-astra-xhigh"} {
		if !nativeGPT63Model(model) || !nativeModelMatches(model, "gpt-6.3-astra") || !nativeOpenAIResponsesReasoningModel(model) {
			t.Errorf("missing capability alias %s", model)
		}
		for _, other := range []string{"gpt-6", "gpt-6-astra", "gpt-6.2-astra", "gpt-6.2-sol", "gpt-6.3", "gpt-6.3-sol", "gpt-6.3-astra-healthcare", "gpt-6.3-astra-fake", "gpt-6.30-astra"} {
			if nativeGPT63Model(other) || nativeModelMatches(model, other) || nativeModelMatches(other, model) {
				t.Errorf("different identity matched %s / %s", model, other)
			}
		}
		payload := map[string]any{"max_tokens": 128, "temperature": 0, "top_p": 1}
		nativeApplyAstraChatCapabilityControls(model, payload)
		nativeSanitizeOpenAIPayload(ModelAuthenticityRequest{Model: model}, "openai", payload)
		if !reflect.DeepEqual(payload, map[string]any{"max_completion_tokens": 4096, "reasoning_effort": "medium"}) {
			t.Errorf("invalid controls %s: %#v", model, payload)
		}
	}
}

func TestNativeGPT63Checks(t *testing.T) {
	for _, protocol := range []string{GenericProtocolOpenAIResponses, "openai"} {
		for _, failure := range []string{"", "previous_version", "reasoning", "structured", "stream", "tool", "none_accepted", "mode_accepted", "ultrafast_accepted", "validation_502", "cache_miss"} {
			t.Run(protocol+"/"+failure, func(t *testing.T) {
				efforts := map[string]bool{}
				server := newNativeGPTCapabilityServer(t, "gpt-6.3-astra", protocol, failure, efforts)
				defer server.Close()
				checker := NativeModelAuthenticityChecker{Client: server.Client()}
				result, err := checker.Check(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "test", Model: "gpt-6.3-astra", Protocol: protocol})
				if err != nil {
					t.Fatal(err)
				}
				wantPass := failure != "previous_version" && failure != "reasoning" && failure != "structured" && failure != "stream" && failure != "tool"
				if (result.Status == ModelAuthenticityStatusPassed) != wantPass || (result.Score == 100) != wantPass {
					t.Fatalf("unexpected capability verdict: %s score=%d", result.Status, result.Score)
				}
				if result.Checks["identity_verified"] != false || result.Checks["reference_source"] != nativeGPT63Source {
					t.Fatal("capability report has wrong scope/source")
				}
				for _, effort := range []string{"low", "medium", "high", "xhigh", "max"} {
					if !efforts[effort] {
						t.Errorf("missing effort %s", effort)
					}
				}
				if protocol == GenericProtocolOpenAIResponses {
					for _, tc := range []struct{ name, accepted string }{{"gpt63_mode_validation", "mode_accepted"}, {"gpt63_tier_validation", "ultrafast_accepted"}} {
						p := nativeTestProbeResult(t, result, tc.name)
						want := "rejected"
						if failure == tc.accepted {
							want = "accepted"
						}
						if p.Details["validation_result"] != want || p.Details["scored"] != false || p.Weight != 0 {
							t.Fatalf("incorrect parameter observation: %+v", p)
						}
					}
				}
			})
		}
	}
}

func TestNativeGPT63ParameterEvidence(t *testing.T) {
	for _, parameter := range []string{"reasoning_effort", "reasoning.mode", "service_tier"} {
		value := map[string]string{"reasoning_effort": "none", "reasoning.mode": "pro", "service_tier": "ultrafast"}[parameter]
		for _, tc := range []struct {
			name, body string
			status     int
			rejected   bool
		}{
			{"explicit", fmt.Sprintf(`{"error":{"param":%q,"message":%q}}`, parameter, value+" is not supported"), 400, true},
			{"unprocessable", fmt.Sprintf(`{"error":{"message":%q}}`, parameter+" "+value+" is invalid"), 422, true},
			{"model_error", `{"error":{"message":"invalid model"}}`, 400, false},
			{"wrong_value", fmt.Sprintf(`{"error":{"param":%q,"message":"other value is unsupported"}}`, parameter), 400, false},
			{"substring", fmt.Sprintf(`{"error":{"param":%q,"message":"invalid prompt with nonevent ultrafastest option"}}`, parameter), 400, false},
			{"rate_limit", fmt.Sprintf(`{"error":{"message":%q}}`, parameter+" "+value+" is unsupported"), 429, false},
			{"auth", `{"error":{"message":"invalid key"}}`, 401, false},
			{"invalid_success", `{"object":"response"}`, 200, false},
		} {
			t.Run(parameter+"/"+tc.name, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var body map[string]any
					_ = json.NewDecoder(r.Body).Decode(&body)
					if parameter == "reasoning.mode" && (body[parameter] != nil || body["reasoning"].(map[string]any)["mode"] != "pro") {
						t.Error("mode must be nested in reasoning")
					}
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
				}))
				defer server.Close()
				c := NativeModelAuthenticityChecker{Client: server.Client()}
				ok, details, _ := c.probeGPTUnsupportedParameter(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "test", Model: "gpt-6.3-astra", Protocol: GenericProtocolOpenAIResponses}, "P0123456789ABCDE", parameter, value, nativeGPT63Source)
				want := "inconclusive"
				if tc.rejected {
					want = "rejected"
				}
				if ok != tc.rejected || details["validation_result"] != want {
					t.Fatalf("incorrect parameter evidence: %v", details)
				}
			})
		}
	}
}

func TestGPT63EnrollmentReplay(t *testing.T) {
	detector, models, err := loadGeneralReference()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/gpt63_reference_samples.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string][]lmfpd.Output
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	samples := fixture["gpt-6.3-astra"]
	for _, sample := range samples {
		analysis, err := detector.Analyze([]lmfpd.Output{sample}, false)
		if err != nil || !validFingerprintSample(analysis) {
			t.Fatalf("invalid public sample: %v", err)
		}
	}
	analysis, err := detector.Analyze(samples, false)
	if err != nil {
		t.Fatal(err)
	}
	agreements := 0
	for _, sample := range samples {
		one, _ := detector.Analyze([]lmfpd.Output{sample}, false)
		if one.Prediction == analysis.Prediction {
			agreements++
		}
	}
	for _, alias := range []string{"gpt-6.3-astra", "openai/gpt-6.3-astra", "models/gpt-6.3-astra-20261211", "openai.responses/gpt-6.3-astra-2026-12-11"} {
		ref, ok := resolveGeneralReference(alias, models)
		if !ok || ref != "gpt-6.3-astra" {
			t.Fatal("missing reference", alias, ref)
		}
		if identity, _ := classifyGeneralFingerprint(ref, analysis, agreements); identity != "matched" {
			t.Fatalf("replayed GPT-6.3: prediction=%s agreements=%d decision=%s", analysis.Prediction, agreements, identity)
		}
	}
	for _, other := range []string{"gpt-6-astra", "gpt-6.2-astra", "gpt-6.2-sol"} {
		if identity, _ := classifyGeneralFingerprint(other, analysis, agreements); identity != "mismatched" {
			t.Error("incorrect alternate claim", other, identity)
		}
	}
	for _, unknown := range []string{"gpt-6.3-astra-healthcare", "gpt-6.3-astra-20270101", "gpt-6.3-astra-max", "other/gpt-6.3-astra", "gpt-6.3-astra-fake"} {
		if ref, ok := resolveGeneralReference(unknown, models); ok {
			t.Error("unregistered reference", unknown, ref)
		}
	}
}
