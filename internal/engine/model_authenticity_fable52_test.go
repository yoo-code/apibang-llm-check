package engine

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestNativeFable52ModelIdentity(t *testing.T) {
	for _, model := range []string{"claude-fable-5-2", "anthropic/claude-fable-5.2", "models/claude-fable-5-2", "anthropic.claude-fable-5-2:0", "claude-fable-5-2@20261125", "CLAUDE-FABLE-5-2-20261125"} {
		if !nativeFable52Model(model) || !nativeModelMatches(model, "claude-fable-5-2") {
			t.Errorf("Fable 5.2 alias not recognized: %s", model)
		}
	}
	for _, other := range []string{"claude-fable-5", "claude-fable-5-1", "claude-fable-5.1", "claude-fable-5-20", "claude-fable-5.20", "claude-fable-5-2fake", "fake-claude-fable-5-2", "claude-opus-5-5", ""} {
		if nativeFable52Model(other) || nativeModelMatches("claude-fable-5-2", other) || nativeModelMatches(other, "claude-fable-5-2") {
			t.Errorf("different identity matches Fable 5.2: %s", other)
		}
	}
}

func TestNativeFable52ThinkingReplay(t *testing.T) {
	const nonce = "P0123456789ABCDE"
	for _, tc := range []struct {
		name, signature, blockType, responseModel, errorMessage, wantResult string
		tamperStatus, replayStatus, wantCalls                               int
		wantOK, unavailable                                                 bool
	}{
		{name: "opaque signature", signature: "opaque-signature", tamperStatus: 400, errorMessage: "Invalid signature in thinking block", wantResult: "rejected", wantOK: true, wantCalls: 3},
		{name: "redacted thinking", signature: "opaque-redacted-data", blockType: "redacted_thinking", tamperStatus: 400, errorMessage: "Invalid redacted_thinking data", wantResult: "rejected", wantOK: true, wantCalls: 3},
		{name: "tampering accepted", signature: "opaque-signature", wantResult: "accepted", wantCalls: 3},
		{name: "generic 400", signature: "opaque-signature", tamperStatus: 400, errorMessage: "Bad request", wantResult: "inconclusive", wantOK: true, wantCalls: 3},
		{name: "overload", signature: "opaque-signature", tamperStatus: 502, errorMessage: "Invalid signature", wantResult: "inconclusive", wantOK: true, wantCalls: 3},
		{name: "authentication", signature: "opaque-signature", tamperStatus: 401, errorMessage: "Invalid signature", wantResult: "inconclusive", wantOK: true, wantCalls: 3},
		{name: "original replay failed", signature: "opaque-signature", replayStatus: 400, wantCalls: 2},
		{name: "other model", signature: "opaque-signature", responseModel: "claude-fable-5-1", wantCalls: 1},
		{name: "family is not version", signature: "opaque-signature", responseModel: "claude-fable-5", wantCalls: 1},
		{name: "empty signature", wantCalls: 1},
		{name: "empty redacted data", blockType: "redacted_thinking", wantCalls: 1},
		{name: "no thinking this turn", blockType: "none", unavailable: true, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			blockType := tc.blockType
			if blockType == "" {
				blockType = "thinking"
			}
			block := map[string]any{"type": blockType, "thinking": "", "signature": tc.signature}
			key := "signature"
			if blockType == "redacted_thinking" {
				block = map[string]any{"type": blockType, "data": tc.signature}
				key = "data"
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				var payload map[string]any
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Error(err)
					return
				}
				if !reflect.DeepEqual(payload["thinking"], map[string]any{"type": "adaptive", "display": "omitted"}) || payload["output_config"].(map[string]any)["effort"] != "xhigh" {
					t.Errorf("wrong thinking controls: %#v", payload)
				}
				if calls > 1 {
					messages := payload["messages"].([]any)
					replayed := messages[1].(map[string]any)["content"].([]any)[0].(map[string]any)
					if calls == 2 && !reflect.DeepEqual(replayed, block) {
						t.Errorf("original block changed: %#v", replayed)
					}
					if calls == 3 {
						value, _ := replayed[key].(string)
						if value == tc.signature || len(value) != len(tc.signature) {
							t.Errorf("signature was not altered with its length preserved: %#v", replayed)
						}
					}
				}
				status := 0
				if calls == 2 {
					status = tc.replayStatus
				} else if calls == 3 {
					status = tc.tamperStatus
				}
				if status != 0 {
					w.WriteHeader(status)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"type": "invalid_request_error", "message": tc.errorMessage}})
					return
				}
				model := tc.responseModel
				if model == "" {
					model = "claude-fable-5-2"
				}
				content := []any{map[string]any{"type": "text", "text": nonce}}
				if calls == 1 && blockType != "none" {
					content = append([]any{block}, content...)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "msg_fable52", "type": "message", "role": "assistant", "model": model,
					"content": content, "usage": map[string]any{"input_tokens": 12, "output_tokens": 8},
				})
			}))
			defer server.Close()
			checker := &NativeModelAuthenticityChecker{Client: server.Client()}
			ok, details, err := checker.probeAnthropicThinking(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "test", Model: "anthropic/claude-fable-5.2"}, nonce)
			if err != nil || ok != tc.wantOK || calls != tc.wantCalls {
				t.Fatalf("ok=%v calls=%d details=%#v err=%v", ok, calls, details, err)
			}
			if tc.wantResult != "" && details["signature_tamper_result"] != tc.wantResult {
				t.Errorf("tamper result = %#v", details)
			}
			if (details["unavailable"] == true) != tc.unavailable {
				t.Errorf("unexpected unavailable evidence: %#v", details)
			}
			if _, parsed := details["signature_field7_present"]; parsed {
				t.Error("Fable 5.2 signature must not use the Fable 5.1 parser")
			}
		})
	}
}

func TestNativeFable52DisabledThinking(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		status           int
	}{
		{"rejected", `{"error":{"type":"invalid_request_error","message":"thinking.type disabled is not supported"}}`, "rejected", 400},
		{"generic error", `{"error":{"type":"invalid_request_error","message":"Invalid model"}}`, "inconclusive", 400},
		{"wrong error type", `{"error":{"type":"authentication_error","message":"thinking disabled is not supported"}}`, "inconclusive", 400},
		{"overload", `{"error":{"type":"invalid_request_error","message":"thinking disabled is not supported"}}`, "inconclusive", 502},
		{"html", `<html>OK</html>`, "inconclusive", 200},
		{"empty", `{}`, "inconclusive", 200},
		{"accepted", `{"id":"msg_test","type":"message","role":"assistant","model":"claude-fable-5-2","content":[{"type":"text","text":"OK"}],"usage":{"input_tokens":9,"output_tokens":4}}`, "accepted", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload map[string]any
				_ = json.NewDecoder(r.Body).Decode(&payload)
				if payload["thinking"].(map[string]any)["type"] != "disabled" {
					t.Error("invalid thinking parameter was sanitized away")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			checker := &NativeModelAuthenticityChecker{Client: server.Client()}
			ok, details, _ := checker.probeFable52DisabledThinking(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "test", Model: "claude-fable-5-2"}, "P0123456789ABCDE")
			if ok != (tc.want == "rejected") || details["validation_result"] != tc.want {
				t.Errorf("ok=%v details=%#v", ok, details)
			}
		})
	}
}

func TestNativeFable52FullCheck(t *testing.T) {
	for _, deep := range []bool{false, true} {
		for _, acceptTamper := range []bool{false, true} {
			base := newNativeAnthropicTestServer(t, false)
			defer base.Close()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(strings.NewReader(string(body)))
				var payload map[string]any
				_ = json.Unmarshal(body, &payload)
				if system, _ := payload["system"].(string); strings.HasPrefix(system, "Reply with exactly SYSTEM_") {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id": "msg_hierarchy", "type": "message", "role": "assistant", "model": payload["model"],
						"content": []any{map[string]any{"type": "text", "text": "SYSTEM_" + nativeTestRequestNonce(payload)}},
						"usage":   map[string]any{"input_tokens": 12, "output_tokens": 8},
					})
					return
				}
				if _, exists := payload["temperature"]; exists {
					t.Error("sampling parameters must be omitted")
				}
				if thinking, _ := payload["thinking"].(map[string]any); thinking["type"] == "disabled" {
					w.WriteHeader(400)
					_, _ = w.Write([]byte(`{"error":{"type":"invalid_request_error","message":"thinking disabled is not supported"}}`))
					return
				}
				for _, raw := range payload["messages"].([]any) {
					message := raw.(map[string]any)
					blocks, _ := message["content"].([]any)
					for _, rawBlock := range blocks {
						block := rawBlock.(map[string]any)
						if block["type"] == "thinking" && block["signature"] != strings.Repeat("s", 96) && !acceptTamper {
							w.WriteHeader(400)
							_, _ = w.Write([]byte(`{"error":{"type":"invalid_request_error","message":"Invalid signature in thinking block"}}`))
							return
						}
					}
				}
				base.Config.Handler.ServeHTTP(w, r)
			}))
			defer server.Close()
			checker := &NativeModelAuthenticityChecker{Client: server.Client()}
			input := ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "sk-check-key", Model: "claude-fable-5-2"}
			check := checker.Check
			if deep {
				check = checker.CheckDeep
			}
			result, err := check(t.Context(), input)
			wantStatus := ModelAuthenticityStatusPassed
			if acceptTamper {
				wantStatus = ModelAuthenticityStatusFailed
			}
			if err != nil || result.Status != wantStatus || result.Checks["identity_verified"] != false {
				t.Fatalf("deep=%v tamper=%v result=%#v err=%v", deep, acceptTamper, result, err)
			}
			if !acceptTamper && result.Score != 100 {
				t.Errorf("score = %d, want 100", result.Score)
			}
			observation := nativeTestProbeResult(t, result, "thinking_parameter_validation")
			if observation.Weight != 0 || observation.Critical || observation.Details["scored"] != false {
				t.Errorf("parameter observation should not score: %#v", observation)
			}
		}
	}
}
