package detector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestNativeDefaultAndStrictSelection(t *testing.T) {
	for _, tc := range []struct {
		model          string
		protocol, want Protocol
		strict         bool
		mode           Mode
	}{
		{"gemini-3.7-flash", Auto, Gemini, false, Authenticity},
		{"google/gemini-3.8-flash", Auto, Gemini, false, Authenticity},
		{"models/gemini-4-carbon", Auto, Gemini, false, Authenticity},
		{"claude-opus-5-5", Auto, AnthropicMessages, false, Authenticity},
		{"anthropic/claude-opus-5-5", OpenAIChat, AnthropicMessages, true, Authenticity},
		{"gemini-3.8-flash", OpenAIChat, Gemini, true, Authenticity},
		{"gemini-3.8-flash", OpenAIChat, OpenAIChat, false, Authenticity},
		{"gemini-3.8-flash", OpenAIChat, OpenAIChat, true, Connectivity},
	} {
		r := normalize(Request{Model: tc.model, Protocol: tc.protocol, StrictNative: tc.strict, Mode: tc.mode})
		if r.Protocol != tc.want {
			t.Fatalf("%s: %s", tc.model, r.Protocol)
		}
	}
}
func TestNativeGateNeverConfusesErrorsWithStrictFailure(t *testing.T) {
	for _, model := range []string{"gemini-3.8-flash", "claude-opus-5-5"} {
		for _, tc := range []struct {
			name       string
			code       int
			body, want string
			zero       bool
			strict     bool
		}{
			{"unsupported strict", 400, `{"error":{"code":"unsupported_protocol","message":"protocol not supported"}}`, "failed", true, true},
			{"unsupported normal", 400, `{"error":{"code":"unsupported_protocol","message":"protocol not supported"}}`, "unknown", false, false},
			{"unknown 404", 404, `{"error":{"message":"not found"}}`, "unknown", false, true},
			{"missing model", 404, `{"error":{"message":"This model does not support generateContent"}}`, "unknown", false, true},
			{"auth", 401, `{"error":{"message":"secret-test-key https://private.invalid"}}`, "error", false, true},
			{"forbidden", 403, `{}`, "error", false, true},
			{"google invalid key", 400, `{"error":{"status":"INVALID_ARGUMENT","message":"API key not valid","details":[{"reason":"API_KEY_INVALID"}]}}`, "error", false, true},
			{"google quota", 400, `{"error":{"status":"RESOURCE_EXHAUSTED","message":"quota exceeded"}}`, "error", false, true},
			{"rate", 429, `{}`, "error", false, true},
			{"upstream", 502, `{}`, "error", false, true},
			{"malformed", 200, `{"choices":[]}`, "unknown", false, true},
		} {
			t.Run(model+"/"+tc.name, func(t *testing.T) {
				calls := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					if strings.Contains(r.URL.Path, "chat/completions") {
						t.Error("strict route downgraded")
					}
					w.WriteHeader(tc.code)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer server.Close()
				d := New(Config{AllowPrivate: true})
				defer d.Close()
				protocol := Auto
				if tc.strict {
					protocol = OpenAIChat
				}
				result, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "secret-test-key", Model: model, Protocol: protocol, StrictNative: tc.strict})
				if result.Status != tc.want || calls != 1 {
					t.Fatalf("bad verdict: %+v %v calls=%d", result, err, calls)
				}
				if tc.zero {
					if result.Score == nil || *result.Score != 0 || result.VerdictReason != "native_protocol_required" || err != nil {
						t.Fatal("strict zero missing")
					}
				} else if result.Score != nil {
					t.Fatal("error/inconclusive received score")
				}
				data, _ := json.Marshal(result)
				if strings.Contains(string(data), "secret-test-key") || strings.Contains(string(data), "private.invalid") {
					t.Fatal("sensitive evidence leaked")
				}
			})
		}
	}
}
func nativeGeminiFixture(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method == "GET" {
		_, _ = w.Write([]byte(`{"models":[{"name":"models/gemini-3.8-flash","supportedGenerationMethods":["generateContent"]},{"name":"models/embedding-test","supportedGenerationMethods":["embedContent"]}]}`))
		return
	}
	var payload map[string]any
	_ = json.NewDecoder(r.Body).Decode(&payload)
	thinking, _ := payload["generationConfig"].(map[string]any)["thinkingConfig"].(map[string]any)
	if level, _ := thinking["thinkingLevel"].(string); level == "minimal" || level == "xhigh" {
		nativeFixtureValidation(w, "thinkingLevel "+level+" is not supported")
		return
	}
	raw, _ := json.Marshal(payload)
	nonce := regexp.MustCompile(`ACK-[A-Z0-9]+|P[A-Z0-9]{15}`).FindString(string(raw))
	text := nonce
	if nonce == "" {
		text = "1 2 3"
	}
	content := map[string]any{"role": "model", "parts": []any{map[string]any{"text": text}}}
	response := map[string]any{"modelVersion": "gemini-3.8-flash", "candidates": []any{map[string]any{"index": 0, "content": content, "finishReason": "STOP"}}, "usageMetadata": map[string]int{"promptTokenCount": 6000, "candidatesTokenCount": 8, "totalTokenCount": 6008}}
	if payload["tools"] != nil {
		config := payload["toolConfig"].(map[string]any)["functionCallingConfig"].(map[string]any)
		if config["mode"] == "ANY" {
			name := config["allowedFunctionNames"].([]any)[0]
			content["parts"] = []any{map[string]any{"functionCall": map[string]any{"name": name, "args": map[string]any{"nonce": nonce}}, "thoughtSignature": "private-signature"}}
		} else {
			contents := payload["contents"].([]any)
			parts := contents[1].(map[string]any)["parts"].([]any)
			signature, _ := parts[0].(map[string]any)["thoughtSignature"].(string)
			if signature == "" {
				nativeFixtureValidation(w, "Missing required thoughtSignature")
				return
			}
			if signature != "private-signature" {
				nativeFixtureValidation(w, "Invalid thoughtSignature")
				return
			}

			part := contents[2].(map[string]any)["parts"].([]any)[0].(map[string]any)["functionResponse"].(map[string]any)
			content["parts"] = []any{map[string]any{"text": part["response"].(map[string]any)["receipt"]}}
		}
	}
	config := payload["generationConfig"].(map[string]any)
	if config["responseMimeType"] == "application/json" {
		encoded, _ := json.Marshal(map[string]string{"nonce": nonce})
		content["parts"] = []any{map[string]any{"text": string(encoded)}}
	}
	if strings.Contains(string(raw), "pelican riding") {
		content["parts"] = []any{map[string]any{"text": `<svg><circle r="10"/></svg>`}}
	}
	if strings.HasSuffix(r.URL.Path, ":streamGenerateContent") {
		w.Header().Set("Content-Type", "text/event-stream")
		data, _ := json.Marshal(response)
		fmt.Fprintf(w, "data: %s\n\n", data)
	} else {
		_ = json.NewEncoder(w).Encode(response)
	}
}
func TestGeminiPublicFlowsUseNativeProtocol(t *testing.T) {
	paths := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.Header.Get("x-goog-api-key") != "test-key" || r.Header.Get("Authorization") != "" {
			t.Error("wrong auth")
		}
		nativeGeminiFixture(w, r)
	}))
	defer server.Close()
	d := New(Config{AllowPrivate: true})
	defer d.Close()
	input := Request{BaseURL: server.URL + "/v1", APIKey: "test-key", Model: "google/gemini-3.8-flash", StrictNative: true}
	result, err := d.Check(t.Context(), input)
	if err != nil || result.Protocol != Gemini || result.NativeProtocolStatus != "supported" || result.ProtocolStatus != "passed" || result.FingerprintStatus != "unknown" || result.Requests != 18 || result.VersionStatus != "passed" || result.Score != nil {
		t.Fatalf("native combined: %+v %v", result, err)
	}
	raw, _ := json.Marshal(result)
	if strings.Contains(string(raw), "private-signature") {
		t.Fatal("signature leaked")
	}
	for _, path := range paths {
		if !strings.Contains(path, "/v1beta/models/gemini-3.8-flash:") {
			t.Fatal(path)
		}
	}
	for _, mode := range []Mode{Connectivity, Pelican} {
		input.Mode = mode
		result, err = d.Check(t.Context(), input)
		if err != nil || result.Status != "passed" || result.Requests != 1 || result.Score != nil {
			t.Fatalf("mode %s: %+v %v", mode, result, err)
		}
	}
	models, err := d.Models(t.Context(), input)
	if err != nil || len(models) != 1 || models[0] != "gemini-3.8-flash" {
		t.Fatal(models, err)
	}
}
func TestNativeGateTimeoutIsNotZero(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(70 * time.Millisecond) }))
	defer server.Close()
	d := New(Config{AllowPrivate: true, RequestTimeout: 20 * time.Millisecond, Timeout: time.Second})
	defer d.Close()
	result, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "test", Model: "gemini-3.8-flash", StrictNative: true})
	if err == nil || result.Status != "error" || result.Score != nil || result.NativeProtocolStatus == "unsupported" {
		t.Fatalf("timeout became zero: %+v %v", result, err)
	}
}

func TestNativeGateCancellationAndBudgetAreNotZero(t *testing.T) {
	for _, kind := range []string{"cancel", "budget"} {
		t.Run(kind, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(nativeGeminiFixture))
			defer server.Close()
			config := Config{AllowPrivate: true}
			if kind == "budget" {
				config.MaxRequests = 1
			}
			d := New(config)
			defer d.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if kind == "cancel" {
				cancel()
			}
			result, err := d.Check(ctx, Request{BaseURL: server.URL, APIKey: "test", Model: "gemini-3.8-flash", StrictNative: true})
			want := "error"
			if kind == "cancel" {
				want = "cancelled"
			}
			if err == nil || result.Status != want || result.Score != nil || result.VerdictReason != "" {
				t.Fatalf("cancel/budget became strict zero: %+v %v", result, err)
			}
		})
	}
}

func nativeFixtureValidation(w http.ResponseWriter, message string) {
	w.WriteHeader(400)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"status": "INVALID_ARGUMENT", "message": message}})
}

func TestNativeProxyPathRejectionIsNotAuthenticationFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(403)
		_, _ = w.Write([]byte(`{"error":"Forbidden","message":"API access only"}`))
	}))
	defer server.Close()
	d := New(Config{AllowPrivate: true})
	defer d.Close()
	result, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "valid-fixture-key", Model: "gemini-4-carbon", StrictNative: true})
	if err == nil || result.Status != "error" || result.Score != nil || result.NativeProtocolReason != "gateway_endpoint_blocked" || !strings.Contains(result.Error, "/v1beta/") {
		t.Fatalf("wrong proxy diagnosis: %+v %v", result, err)
	}
	if strings.Contains(result.Error, "上游鉴权失败") {
		t.Fatal("proxy rejection described as bad credentials")
	}
}
