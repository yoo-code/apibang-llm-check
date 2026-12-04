package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGeminiVersionProfilesAreExact(t *testing.T) {
	for _, tc := range []struct {
		model         string
		levels        int
		budget, cache bool
	}{
		{"google/gemini-3.8-flash", 3, false, true}, {"models/gemini-4-carbon", 3, true, false},
		{"gemini-4-argon-2026-11-28", 3, true, false}, {"gemini-4-neon", 4, true, false}, {"gemini-4-hydrogen-20261128", 4, true, false},
		{"gemini-3.7-flash", 0, false, false},
	} {
		p, ok := geminiVersion(tc.model)
		if !ok || len(p.Levels) != tc.levels || p.LegacyBudget != tc.budget || p.ExplicitCache != tc.cache {
			t.Fatalf("wrong profile %s %+v", tc.model, p)
		}
	}
	for _, model := range []string{"gemini-3.8-flash-cyber", "gemini-3.8-flash-fake", "gemini-4-neon-20261399", "gemini-4.0", "gemini-4-carbon-next", "gemini-4-neon-xhigh"} {
		if _, ok := geminiVersion(model); ok {
			t.Fatal("unverified variant inherited rules", model)
		}
	}
}
func TestGeminiParameterRejectionsRequireSpecificEvidence(t *testing.T) {
	for _, tc := range []struct{ message, want string }{
		{"thinkingLevel minimal is not supported", "thinking_minimal"},
		{"thinking_level XHIGH is not allowed", "thinking_xhigh"},
		{"thinkingBudget and thinkingLevel cannot be set together", "thinking_budget_conflict"},
		{"Required thought_signature missing", "signature_missing"},
		{"Invalid thoughtSignature", "signature_invalid"},
		{"Explicit caching is not supported for this model", "explicit_cache_unsupported"},
		{"Invalid model ID, thinkingLevel minimal is not supported", ""},
		{"Quota exceeded for thinkingLevel minimal", ""},
		{"Request invalid", ""},
		{"Content is required", ""},
	} {
		body, _ := json.Marshal(map[string]any{"error": map[string]any{"status": "INVALID_ARGUMENT", "message": tc.message}})
		for _, status := range []int{400, 401, 403, 404, 429, 500} {
			err := geminiClassifiedHTTP(status, body)
			var upstream *NativeHTTPError
			if !errors.As(err, &upstream) {
				t.Fatal(err)
			}
			want := tc.want
			if status != 400 {
				want = ""
			}
			if upstream.Validation != want {
				t.Errorf("status=%d message=%s got=%s want=%s", status, tc.message, upstream.Validation, want)
			}
		}
	}
}
func TestGeminiThinkingChecksDistinguishAcceptedRejectedAndUnknown(t *testing.T) {
	for _, model := range []string{"gemini-3.8-flash", "gemini-4-carbon", "gemini-4-neon"} {
		for _, fault := range []string{"", "accept_forbidden", "generic_400", "auth", "truncated"} {
			t.Run(model+"/"+fault, func(t *testing.T) {
				profile, _ := geminiVersion(model)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var p map[string]any
					_ = json.NewDecoder(r.Body).Decode(&p)
					raw, _ := json.Marshal(p)
					nonce := nativeTestNoncePattern.FindString(string(raw))
					thinking := p["generationConfig"].(map[string]any)["thinkingConfig"].(map[string]any)
					level, _ := thinking["thinkingLevel"].(string)
					forbidden := false
					for _, v := range profile.RejectLevels {
						forbidden = forbidden || v == level
					}
					if forbidden {
						switch fault {
						case "generic_400":
							w.WriteHeader(400)
							_, _ = w.Write([]byte(`{"error":{"status":"INVALID_ARGUMENT","message":"invalid request"}}`))
							return
						case "auth":
							w.WriteHeader(401)
							return
						case "accept_forbidden":
						case "truncated":
							_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{}})
							return
						default:
							writeGeminiValidation(w, "thinkingLevel "+level+" is not supported")
							return
						}
					}
					_ = json.NewEncoder(w).Encode(geminiTestEnvelope(model, nonce))
				}))
				defer server.Close()
				c := NativeModelAuthenticityChecker{Client: server.Client()}
				in := ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "fixture", Model: model, Protocol: GenericProtocolGemini}
				ok, _, err := c.probeGeminiThinkingLevels(t.Context(), in, nativeProbeNonce())
				if !ok || err != nil {
					t.Fatal("positive control failed", err)
				}
				ok, d, err := c.probeGeminiThinkingValidation(t.Context(), in, nativeProbeNonce())
				want := "matched"
				if fault == "accept_forbidden" {
					want = "conflict"
				} else if fault != "" {
					want = "inconclusive"
				}
				if d["version_assessment"] != want || (err != nil) != (fault == "auth") || ok != (want == "matched") {
					t.Fatalf("bad classification: %+v %v", d, err)
				}
			})
		}
	}
}
func TestGeminiBudgetControlAcceptsLegacyAndRejectsMixed(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var p map[string]any
			_ = json.NewDecoder(r.Body).Decode(&p)
			raw, _ := json.Marshal(p)
			nonce := nativeTestNoncePattern.FindString(string(raw))
			thinking := p["generationConfig"].(map[string]any)["thinkingConfig"].(map[string]any)
			if thinking["thinkingLevel"] != nil && !accepted {
				writeGeminiValidation(w, "thinkingBudget and thinkingLevel cannot be set together")
				return
			}
			_ = json.NewEncoder(w).Encode(geminiTestEnvelope("gemini-4-neon", nonce))
		}))
		c := NativeModelAuthenticityChecker{Client: server.Client()}
		ok, d, err := c.probeGeminiBudgetCompatibility(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, Model: "gemini-4-neon", APIKey: "fixture"}, nativeProbeNonce())
		server.Close()
		want := "matched"
		if accepted {
			want = "conflict"
		}
		if err != nil || d["version_assessment"] != want || ok == accepted {
			t.Fatal(d, err)
		}
	}
}
func TestGeminiSignatureControlsDoNotMutatePositiveHistory(t *testing.T) {
	for _, fault := range []string{"", "accepted", "generic_400", "signature_missing", "bypass"} {
		t.Run(fault, func(t *testing.T) {
			signature := "opaque-secret-signature"
			if fault == "signature_missing" {
				signature = ""
			}
			if fault == "bypass" {
				signature = "skip_thought_signature_validator"
			}
			original := geminiContent{Role: "model", Parts: []geminiPart{{Text: "private reasoning", Thought: true}, {ThoughtSignature: signature}}}
			fixture := &geminiReplayFixture{Payload: map[string]any{"contents": []any{map[string]any{}, original, map[string]any{}}, "generationConfig": map[string]any{}}, PartIndex: 1, Receipt: "receipt"}
			before, _ := json.Marshal(fixture.Payload)
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				var p map[string]any
				_ = json.NewDecoder(r.Body).Decode(&p)
				parts := p["contents"].([]any)[1].(map[string]any)["parts"].([]any)
				if parts[0].(map[string]any)["text"] != "private reasoning" {
					t.Error("unrelated content modified")
				}
				value, _ := parts[1].(map[string]any)["thoughtSignature"].(string)
				if calls == 1 && value != "" {
					t.Error("removal control retained signature")
				}
				if calls == 2 && (len(value) != len(signature) || value == signature) {
					t.Error("tamper control did not preserve signature framing")
				}
				switch fault {
				case "accepted":
					_ = json.NewEncoder(w).Encode(geminiTestEnvelope("gemini-4-neon", "receipt"))
				case "generic_400":
					w.WriteHeader(400)
				default:
					if calls == 1 {
						writeGeminiValidation(w, "Missing thoughtSignature")
					} else {
						writeGeminiValidation(w, "Invalid thoughtSignature")
					}
				}
			}))
			defer server.Close()
			c := NativeModelAuthenticityChecker{Client: server.Client()}
			ok, d, err := c.probeGeminiSignatureValidation(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "fixture", Model: "gemini-4-neon"}, fixture)
			after, _ := json.Marshal(fixture.Payload)
			if string(before) != string(after) {
				t.Fatal("positive history was modified")
			}
			want := "matched"
			if fault == "generic_400" {
				want = "inconclusive"
			} else if fault != "" {
				want = "conflict"
			}
			if err != nil || d["version_assessment"] != want || ok != (want == "matched") {
				t.Fatal(d, err)
			}
			if fault == "signature_missing" || fault == "bypass" {
				if calls != 0 {
					t.Fatal("invalid signature used for controls")
				}
			} else if calls != 2 {
				t.Fatal(calls)
			}
		})
	}
}
func TestGeminiExplicitCacheLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name, model                            string
		reject, cancelUse, failDelete, badName bool
		want                                   string
	}{
		{name: "supported", model: "gemini-3.8-flash", want: "matched"},
		{name: "4 rejects", model: "gemini-4-neon", reject: true, want: "matched"},
		{name: "3.8 refuses", model: "gemini-3.8-flash", reject: true, want: "conflict"},
		{name: "4 unexpectedly creates", model: "gemini-4-neon", want: "conflict"},
		{name: "cancel after create", model: "gemini-3.8-flash", cancelUse: true, want: "inconclusive"},
		{name: "cleanup fails", model: "gemini-3.8-flash", failDelete: true, want: "inconclusive"},
		{name: "malicious resource", model: "gemini-3.8-flash", badName: true, want: "inconclusive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			created, deleted, used := 0, 0, 0
			nonce := nativeProbeNonce()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("x-goog-api-key") != "private-key" || r.URL.RawQuery != "" {
					t.Error("bad cache credentials")
				}
				switch {
				case r.Method == http.MethodDelete:
					deleted++
					if r.URL.Path != "/prefix/v1beta/cachedContents/fixture-cache" {
						t.Error("deleted outside created resource")
					}
					if tc.failDelete {
						w.WriteHeader(503)
					} else {
						w.WriteHeader(204)
					}
				case r.URL.Path == "/prefix/v1beta/cachedContents":
					created++
					var p map[string]any
					_ = json.NewDecoder(r.Body).Decode(&p)
					if p["ttl"] != "60s" || p["model"] != "models/"+tc.model {
						t.Error("wrong TTL or model")
					}
					if tc.reject {
						writeGeminiValidation(w, "Explicit caching is not supported for this model")
						return
					}
					name := "cachedContents/fixture-cache"
					if tc.badName {
						name = "https://private.invalid/other"
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"name": name})
				default:
					used++
					if tc.cancelUse {
						cancel()
						return
					}
					var p map[string]any
					_ = json.NewDecoder(r.Body).Decode(&p)
					if p["cachedContent"] != "cachedContents/fixture-cache" {
						t.Error("cache was not reused")
					}
					data, _ := json.Marshal(p)
					if strings.Contains(string(data), nonce) {
						t.Error("answer leaked into cache read prompt")
					}
					response := geminiTestEnvelope(tc.model, nonce)
					response["usageMetadata"].(map[string]any)["cachedContentTokenCount"] = 6000
					_ = json.NewEncoder(w).Encode(response)
				}
			}))
			defer server.Close()
			c := NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second}
			ok, d, err := c.probeGeminiExplicitCache(ctx, ModelAuthenticityRequest{Endpoint: server.URL + "/prefix/v1", Model: tc.model, APIKey: "private-key"}, nonce)
			if d["version_assessment"] != tc.want || ok != (tc.want == "matched") {
				t.Fatalf("assessment=%v err=%v", d, err)
			}
			if (err != nil) != (tc.cancelUse || tc.failDelete) {
				t.Fatal("wrong error", err)
			}
			if created != 1 {
				t.Fatal(created)
			}
			wantDeletes := 1
			if tc.reject || tc.badName {
				wantDeletes = 0
			}
			if deleted != wantDeletes {
				t.Fatalf("deleted=%d expected=%d", deleted, wantDeletes)
			}
			if tc.model == "gemini-4-neon" && used != 0 {
				t.Fatal("unexpected 4 cache read")
			}
			encoded, _ := json.Marshal(d)
			if strings.Contains(string(encoded), "fixture-cache") || strings.Contains(string(encoded), "private-key") || strings.Contains(string(encoded), "private.invalid") {
				t.Fatal("private cache evidence leaked")
			}
		})
	}
}

func TestGeminiExplicitCacheNoRetryOnUnknownCreation(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(404)
		fmt.Fprint(w, `{"error":{"message":"not found"}}`)
	}))
	defer server.Close()
	c := NativeModelAuthenticityChecker{Client: server.Client()}
	_, d, err := c.probeGeminiExplicitCache(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, Model: "gemini-4-neon", APIKey: "fixture"}, nativeProbeNonce())
	if err != nil || d["version_assessment"] != "inconclusive" || calls != 1 {
		t.Fatal(d, err, calls)
	}
}
