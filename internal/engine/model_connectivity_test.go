package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// These fixtures omit optional usage/fingerprint metadata. A channel can be
// reachable without implementing every capability tested by authenticity checks.
const connectivityResponses = "data: {\"type\":\"response.output_text.delta\",\"delta\":\"{{prefix}}\"}\n\n" +
	"data: {\"type\":\"response.output_text.delta\",\"delta\":\"{{suffix}}\"}\n\n" +
	"data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"

const connectivityChat = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"{{prefix}}\"},\"finish_reason\":null}]}\n\n" +
	"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"{{suffix}}\"},\"finish_reason\":\"stop\"}]}\n\n" +
	"data: [DONE]\n\n"

const connectivityAnthropic = "event: message_start\ndata: {\"type\":\"message_start\"}\n\n" +
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"{{prefix}}\"}}\n\n" +
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"{{suffix}}\"}}\n\n" +
	"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n" +
	"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

func TestConnectivityStreamOnlyUpstreams(t *testing.T) {
	for _, tc := range []struct {
		model, protocol, path, body string
	}{
		{"gpt-6.2-sol", GenericProtocolOpenAIResponses, "/v1/responses", connectivityResponses},
		{"gpt-6.2-astra", GenericProtocolOpenAIResponses, "/v1/responses", connectivityResponses},
		{"gpt-6.2-sol", GenericProtocolOpenAIChat, "/v1/chat/completions", connectivityChat},
		{"gpt-test", GenericProtocolOpenAIChat, "/v1/chat/completions", connectivityChat},
		{"claude-opus-5-5", GenericProtocolAnthropicMessages, "/v1/messages", connectivityAnthropic},
	} {
		t.Run(tc.model+"/"+tc.protocol, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				var payload map[string]any
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				if payload["stream"] != true {
					http.Error(w, "non-streaming requests are not supported", 400)
					return
				}
				if r.URL.Path != tc.path || r.Header.Get("Accept") != "text/event-stream" || payload["model"] != tc.model {
					t.Errorf("unexpected request: path=%s accept=%s model=%v", r.URL.Path, r.Header.Get("Accept"), payload["model"])
				}
				if _, exists := payload["temperature"]; exists {
					t.Error("connectivity should not require optional sampling parameters")
				}
				if tc.model == "gpt-6.2-sol" && tc.protocol == GenericProtocolOpenAIChat {
					if payload["max_completion_tokens"] != float64(nativeGPT6SolCapabilityMaxTokens) || payload["max_tokens"] != nil || payload["reasoning_effort"] != "medium" {
						t.Error("GPT-6.2 chat must retain model-specific token controls")
					}
				}
				encoded, _ := json.Marshal(payload)
				marker := regexp.MustCompile(`ACK-[A-Z0-9]{8}`).FindString(string(encoded))
				if marker == "" {
					t.Error("missing short ACK marker")
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = fmt.Fprint(w, renderConnectivityFixture(tc.body, marker))
			}))
			defer server.Close()
			checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second}
			if err := checker.CheckConnectivity(t.Context(), ModelAuthenticityRequest{
				Endpoint: server.URL, APIKey: "test-key", Model: tc.model, Protocol: tc.protocol,
			}); err != nil {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Fatalf("got %d calls; connectivity should issue one streaming request", calls)
			}
		})
	}
}

func renderConnectivityFixture(body, marker string) string {
	return strings.NewReplacer("{{marker}}", marker, "{{prefix}}", marker[:4], "{{suffix}}", marker[4:]).Replace(body)
}

func TestConnectivityRejectsIncompleteOrFailedStreams(t *testing.T) {
	for _, tc := range []struct {
		name, protocol, body string
	}{
		{"responses missing terminal", GenericProtocolOpenAIResponses, strings.Split(connectivityResponses, "data: {\"type\":\"response.completed\"")[0]},
		{"responses incomplete", GenericProtocolOpenAIResponses, strings.ReplaceAll(connectivityResponses, "response.completed", "response.incomplete")},
		{"responses failed", GenericProtocolOpenAIResponses, strings.ReplaceAll(connectivityResponses, "response.completed", "response.failed")},
		{"responses invalid completed status", GenericProtocolOpenAIResponses, strings.ReplaceAll(connectivityResponses, `"status":"completed"`, `"status":"incomplete"`)},
		{"responses missing completed response", GenericProtocolOpenAIResponses, strings.ReplaceAll(connectivityResponses, `,"response":{"status":"completed"}`, "")},
		{"responses error after completed", GenericProtocolOpenAIResponses, connectivityResponses + "data: {\"type\":\"error\",\"error\":{}}\n\n"},
		{"responses malformed event", GenericProtocolOpenAIResponses, "data: broken JSON\n\n" + connectivityResponses},
		{"responses wrong marker", GenericProtocolOpenAIResponses, strings.ReplaceAll(connectivityResponses, "{{suffix}}", "WRONG")},
		{"responses JSON instead of SSE", GenericProtocolOpenAIResponses, `{"status":"completed","output_text":"{{marker}}"}`},
		{"chat missing done", "openai", strings.ReplaceAll(connectivityChat, "data: [DONE]\n\n", "")},
		{"chat missing finish", "openai", strings.ReplaceAll(connectivityChat, `"finish_reason":"stop"`, `"finish_reason":null`)},
		{"chat token limit", "openai", strings.ReplaceAll(connectivityChat, `"finish_reason":"stop"`, `"finish_reason":"length"`)},
		{"chat error after done", "openai", connectivityChat + "data: {\"error\":{\"message\":\"failed\"}}\n\n"},
		{"chat only done", "openai", "data: [DONE]\n\n"},
		{"anthropic missing stop", "anthropic", strings.Split(connectivityAnthropic, "event: message_stop")[0]},
		{"anthropic token limit", "anthropic", strings.ReplaceAll(connectivityAnthropic, "end_turn", "max_tokens")},
		{"anthropic error after stop", "anthropic", connectivityAnthropic + "event: error\ndata: {}\n\n"},
		{"anthropic wrong marker", "anthropic", strings.ReplaceAll(connectivityAnthropic, "{{suffix}}", "WRONG")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateConnectivityStream(tc.protocol, []byte(renderConnectivityFixture(tc.body, "ACK-12345678")), "ACK-12345678")
			if !errors.Is(err, ErrModelAuthenticityContract) {
				t.Fatalf("got %v, want incomplete/failed stream rejected", err)
			}
		})
	}
}

func TestConnectivityResponsesAcceptsCompletedOutput(t *testing.T) {
	body := `data: {"type":"response.completed","response":{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"ACK-12345678"}]}]}}` + "\n\n"
	if err := validateConnectivityStream(GenericProtocolOpenAIResponses, []byte(body), "ACK-12345678"); err != nil {
		t.Fatal(err)
	}
}

func TestConnectivityPreservesHTTPAndCancellationErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprint(w, `{"error":{"message":"invalid request"}}`)
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second}
	input := ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "test-key", Model: "gpt-6.2-sol", Protocol: GenericProtocolOpenAIResponses}
	if err := checker.CheckConnectivity(t.Context(), input); err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Fatalf("got %v, want HTTP 400 preserved", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := checker.CheckConnectivity(ctx, input); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context canceled", err)
	}
}
