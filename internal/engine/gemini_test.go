package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func geminiTestEnvelope(model, text string) map[string]any {
	return map[string]any{
		"modelVersion": model, "candidates": []any{map[string]any{"index": 0, "finishReason": "STOP", "content": map[string]any{"role": "model", "parts": []any{map[string]any{"text": text}}}}},
		"usageMetadata": map[string]any{"promptTokenCount": 7000, "candidatesTokenCount": 12, "totalTokenCount": 7012},
	}
}
func TestGeminiNativeSuiteAndToolReplay(t *testing.T) {
	for _, cache := range []bool{false, true} {
		t.Run(fmt.Sprint(cache), func(t *testing.T) {
			calls, toolRoundtrips := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Header.Get("x-goog-api-key") != "test-key" || r.Header.Get("Authorization") != "" || r.URL.Query().Has("key") {
					t.Error("wrong native authentication")
				}
				if !strings.HasPrefix(r.URL.Path, "/gateway/v1beta/models/gemini-3.8-flash:") {
					t.Errorf("wrong path %s", r.URL.Path)
				}
				var payload map[string]any
				if json.NewDecoder(r.Body).Decode(&payload) != nil {
					t.Fatal("invalid JSON")
				}
				if payload["model"] != nil || payload["messages"] != nil || payload["stream"] != nil {
					t.Error("OpenAI payload sent to Gemini")
				}

				thinking, _ := payload["generationConfig"].(map[string]any)["thinkingConfig"].(map[string]any)
				if level, _ := thinking["thinkingLevel"].(string); level == "minimal" || level == "xhigh" {
					writeGeminiValidation(w, "thinkingLevel "+level+" is not supported")
					return
				}
				raw, _ := json.Marshal(payload)
				nonce := nativeTestNoncePattern.FindString(string(raw))
				text := nonce
				response := geminiTestEnvelope("gemini-3.8-flash", text)
				contents := payload["contents"].([]any)
				if payload["tools"] != nil {
					config := payload["toolConfig"].(map[string]any)["functionCallingConfig"].(map[string]any)
					if config["mode"] == "ANY" {
						name := config["allowedFunctionNames"].([]any)[0].(string)
						response["candidates"] = []any{map[string]any{"index": 0, "finishReason": "STOP", "content": map[string]any{"role": "model", "parts": []any{map[string]any{"thought": true, "text": "private reasoning"}, map[string]any{"thoughtSignature": "opaque-test-signature", "functionCall": map[string]any{"name": name, "id": "call_test", "args": map[string]any{"nonce": nonce}}}}}}}
					} else {

						parts := contents[1].(map[string]any)["parts"].([]any)
						signature, _ := parts[1].(map[string]any)["thoughtSignature"].(string)
						if signature == "" {
							writeGeminiValidation(w, "Missing required thoughtSignature for function call")
							return
						}
						if signature != "opaque-test-signature" {
							writeGeminiValidation(w, "Invalid thoughtSignature")
							return
						}
						toolRoundtrips++
						if len(contents) != 3 || !strings.Contains(string(raw), "opaque-test-signature") {
							t.Error("thought history not replayed")
						}
						part := contents[2].(map[string]any)["parts"].([]any)[0].(map[string]any)["functionResponse"].(map[string]any)
						if part["id"] != "call_test" {
							t.Error("function call id lost")
						}
						response = geminiTestEnvelope("gemini-3.8-flash", part["response"].(map[string]any)["receipt"].(string))
					}
				}
				config := payload["generationConfig"].(map[string]any)
				if config["responseMimeType"] == "application/json" {
					schema := config["responseJsonSchema"].(map[string]any)
					if schema["additionalProperties"] != false {
						t.Error("schema missing")
					}
					textJSON, _ := json.Marshal(map[string]string{"nonce": nonce})
					response = geminiTestEnvelope("gemini-3.8-flash", string(textJSON))
				}
				if strings.Contains(string(raw), "Stable cache reference") && cache {
					response["usageMetadata"].(map[string]any)["cachedContentTokenCount"] = 6000
				}
				if strings.HasSuffix(r.URL.Path, ":streamGenerateContent") {
					if r.URL.Query().Get("alt") != "sse" {
						t.Error("SSE query missing")
					}
					w.Header().Set("Content-Type", "text/event-stream")
					data, _ := json.Marshal(response)
					fmt.Fprintf(w, "data: %s\n\n", data)
				} else {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(response)
				}
			}))
			defer server.Close()
			checker := NativeModelAuthenticityChecker{Client: server.Client(), Timeout: time.Second * 5, RequestTimeout: time.Second}
			result, err := checker.Check(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL + "/gateway/v1", APIKey: "test-key", Model: "google/gemini-3.8-flash", Protocol: GenericProtocolGemini})
			if err != nil || result.Score != 100 || result.Status != "passed" || calls != 14 || toolRoundtrips != 1 || result.Checks["version_status"] != "passed" {
				t.Fatalf("suite failed: %+v err=%v calls=%d", result, err, calls)
			}
			probes := result.Checks["results"].([]nativeAuthenticityProbe)
			if len(probes) != 8 || probes[7].Details["scored"] != false {
				t.Fatal("missing cache observation")
			}
			want := "unavailable"
			if cache {
				want = "pass"
			}
			if probes[7].Status != want {
				t.Fatal(probes[7])
			}
		})
	}
}
func TestGeminiEndpointsAndReferences(t *testing.T) {
	for _, tc := range []struct{ base, want string }{
		{"https://example.com", "https://example.com/v1beta"},
		{"https://example.com/v1", "https://example.com/v1beta"},
		{"https://example.com/proxy/v1beta", "https://example.com/proxy/v1beta"},
		{"https://example.com/proxy/v1alpha/", "https://example.com/proxy/v1alpha"},
		{"https://example.com/proxy/v1beta/models/old:generateContent", "https://example.com/proxy/v1beta"},
	} {
		target, err := GeminiEndpoint(tc.base, "models/gemini-3.7-flash", true)
		if err != nil || target != tc.want+"/models/gemini-3.7-flash:streamGenerateContent?alt=sse" {
			t.Fatal(target, err)
		}
	}
	for _, model := range []string{"../bad", "gemini-x/bad", "gemini-x?key=bad", "gemini-x:generateContent", "..", "gemini-x#bad"} {
		if _, err := GeminiEndpoint("https://example.com", model, false); err == nil {
			t.Fatalf("unsafe model accepted: %s", model)
		}
	}
	_, models, err := loadGeneralReference()
	if err != nil {
		t.Fatal(err)
	}
	for _, model := range []string{"gemini-3.7-flash", "google/gemini-3.8-flash", "models/gemini-4-carbon", "google/models/gemini-4-neon"} {
		if _, ok := resolveGeneralReference(model, models); !ok {
			t.Fatal("reference alias missing", model)
		}
	}
	for _, model := range []string{"gemini-3.8-flash-fake", "google/gemini-3.8-flash-cyber", "gemini-3.70-flash"} {
		if _, ok := resolveGeneralReference(model, models); ok {
			t.Fatal("invented reference", model)
		}
	}
}
func TestGeminiStreamRequiresTerminalAndIgnoresThoughts(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"complete", `data: {"candidates":[{"index":0,"content":{"role":"model","parts":[{"thought":true,"text":"111 222"},{"text":"answer"}]},"finishReason":"STOP"}]}` + "\n\n", true},
		{"truncated", `data: {"candidates":[{"content":{"role":"model","parts":[{"text":"answer"}]}}]}` + "\n\n", false},
		{"max tokens", `data: {"candidates":[{"content":{"role":"model","parts":[{"text":"answer"}]},"finishReason":"MAX_TOKENS"}]}` + "\n\n", false},
		{"late error", `data: {"candidates":[{"content":{"role":"model","parts":[{"text":"answer"}]},"finishReason":"STOP"}]}` + "\n\ndata: {\"error\":{\"message\":\"secret\"}}\n\n", false},
		{"blocked", `data: {"promptFeedback":{"blockReason":"SAFETY"}}` + "\n\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := parseGeminiStream([]byte(tc.body))
			if (err == nil) != tc.valid {
				t.Fatal(err)
			}
			if tc.valid && geminiText(r) != "answer" {
				t.Fatal("thought content included")
			}
		})
	}
}
func TestNativeSupportClassification(t *testing.T) {
	for _, protocol := range []string{GenericProtocolGemini, GenericProtocolAnthropicMessages} {
		for _, tc := range []struct {
			name         string
			code         int
			body, status string
			wantErr      bool
		}{
			{"explicit", 400, `{"error":{"code":"unsupported_protocol","message":"Native protocol is not supported"}}`, "unsupported", false},
			{"endpoint", 501, `{"error":{"message":"This endpoint is not implemented"}}`, "unsupported", false},
			{"404", 404, `not found`, "unknown", false},
			{"model not found", 404, `{"error":{"message":"model not found for generateContent"}}`, "unknown", false},
			{"parameter", 400, `{"error":{"message":"Unsupported parameter for generateContent"}}`, "unknown", false},
			{"key", 401, `{"error":{"message":"unsupported protocol"}}`, "error", true},
			{"rate", 429, `{"error":{"message":"unsupported protocol"}}`, "error", true},
			{"server", 503, `{"error":{"message":"unsupported protocol"}}`, "error", true},
			{"bad envelope", 200, `{"choices":[]}`, "unknown", false},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.code); _, _ = w.Write([]byte(tc.body)) }))
				defer server.Close()
				checker := NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second}
				result, err := checker.CheckNativeSupport(context.Background(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "test", Model: "gemini-3.8-flash", Protocol: protocol})
				if result.Status != tc.status || (err != nil) != tc.wantErr {
					t.Fatalf("classification: %+v %v", result, err)
				}
			})
		}
	}
}

func writeGeminiValidation(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(400)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"status": "INVALID_ARGUMENT", "message": message}})
}

func TestNativeForbiddenDistinguishesGatewayFromCredentials(t *testing.T) {
	for _, tc := range []struct{ body, kind string }{
		{`{"error":"Forbidden","message":"API access only"}`, "gateway_endpoint_blocked"},
		{`{"error":"Forbidden","message":"Invalid endpoint"}`, "gateway_endpoint_blocked"},
		{`<html>Access denied</html>`, "access_denied"},
		{`{"error":{"status":"PERMISSION_DENIED","message":"blocked by access policy"}}`, "access_denied"},
		{`{"error":{"status":"UNAUTHENTICATED","message":"Invalid API key"}}`, "authentication_failed"},
		{`{"error":{"status":"PERMISSION_DENIED","message":"Insufficient account balance"}}`, "billing_restricted"},
	} {
		err := classifyNativeHTTP(403, []byte(tc.body), GenericProtocolGemini)
		upstream, ok := err.(*NativeHTTPError)
		if !ok || upstream.Kind != tc.kind {
			t.Fatalf("misclassified 403: %v", err)
		}
	}
}
