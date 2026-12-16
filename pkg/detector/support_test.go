package detector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestCoverageForRequestedFamilies(t *testing.T) {
	for _, id := range []string{"deepseek-v4-pro", "deepseek-v4-flash", "deepseek-v4.1-flash", "glm-5.3", "glm-5.3-flash", "glm-5.3-flashx", "glm-5.4", "kimi-k3", "kimi-k3.1-pro", "qwen3.8-max", "qwen3.8-flash", "qwen4-max", "minimax-m3.1-flash", "muse-spark-1.2", "muse-spark-1.3", "muse-ember", "muse-wonder"} {
		s, err := ModelSupport(id, Auto)
		if err != nil || s.Level != "supported" || s.ReferenceModel == "" || s.Profile == "" {
			t.Fatalf("unsupported requested ID %s %+v %v", id, s, err)
		}
	}
	for _, id := range []string{"minimax-m3", "kimi-k3.1-pro-highspeed", "deepseek-v4-flash-vision-exp", "qwen3.8-2.4t-a95b"} {
		s, err := ModelSupport(id, Auto)
		if err != nil || s.Level != "partial" || s.Reason != "reference_missing" {
			t.Fatal(id, s, err)
		}
	}
	s, err := ModelSupport("qwen4-max", Gemini)
	if err != nil || s.ProtocolSupported || s.Reason != "profile_protocol_not_supported" {
		t.Fatal(s, err)
	}
	for _, id := range []string{"glm-5.4-future", "qwen4-random", "muse-spark-unknown"} {
		s, err := ModelSupport(id, Auto)
		if err != nil || s.Level != "unsupported" {
			t.Fatal(id, s, err)
		}
	}
}
func TestUnsupportedModelsAndProtocolsMakeNoUpstreamCalls(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unsupported check called upstream") }))
	defer server.Close()
	d := New(Config{AllowPrivate: true})
	defer d.Close()
	for _, tc := range []struct {
		model    string
		protocol Protocol
	}{{"unknown-route", Auto}, {"qwen4-max", OpenAIResponses}, {"minimax-m3", Gemini}, {"gpt-6.3-astra-healthcare", Auto}, {"gpt-6.3-astra", Gemini}, {"gpt-6.3-astra", AnthropicMessages}} {
		result, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "test-key", Model: tc.model, Protocol: tc.protocol})
		if err != nil || result.Status != "unknown" || result.Requests != 0 || result.Score != nil || result.Scope != "unsupported" {
			t.Fatal(result, err)
		}
	}
}

func TestGPT63Coverage(t *testing.T) {
	for _, model := range []string{"gpt-6.3-astra", "openai/gpt-6.3-astra", "models/gpt-6.3-astra-20261211", "openai.responses/gpt-6.3-astra-2026-12-11"} {
		if r := normalize(Request{Model: model}); r.Protocol != OpenAIResponses || r.Model != model {
			t.Fatal("automatic protocol or routed model changed", r)
		}
		for _, protocol := range []Protocol{Auto, OpenAIResponses, OpenAIChat} {
			s, err := ModelSupport(model, protocol)
			if err != nil || s.Level != "supported" || s.ReferenceModel != "gpt-6.3-astra" || s.Profile != "gpt-6.3-astra-v1" || s.Protocol != OpenAIResponses || !s.ProtocolSupported {
				t.Fatal(model, protocol, s, err)
			}
		}
	}
	for _, model := range []string{"gpt-6.3-astra-20270101", "gpt-6.3-astra-high"} {
		s, err := ModelSupport(model, Auto)
		if err != nil || s.Level != "partial" || s.ReferenceModel != "" || s.Reason != "reference_missing" {
			t.Fatal("unregistered reference scored", model, s, err)
		}
	}
	for _, protocol := range []Protocol{AnthropicMessages, Gemini} {
		s, err := ModelSupport("gpt-6.3-astra", protocol)
		if err != nil || s.ProtocolSupported || s.Reason != "profile_protocol_not_supported" || !strings.Contains(s.Description, "Responses") {
			t.Fatal("wrong protocol coverage", s, err)
		}
	}
}
func TestPartialModelShowsCapabilitiesWithoutAuthenticityScore(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var p map[string]any
		_ = json.NewDecoder(r.Body).Decode(&p)
		raw, _ := json.Marshal(p)
		nonce := regexp.MustCompile(`P[A-Z0-9]{15}`).FindString(string(raw))
		message := map[string]any{"role": "assistant", "content": nonce, "reasoning_content": "fixture reasoning"}
		finish := "stop"
		if thinking, ok := p["thinking"].(map[string]any); ok && thinking["type"] == "disabled" {
			message["reasoning_content"] = ""
		}
		if p["tools"] != nil {
			history := p["messages"].([]any)
			if len(history) == 1 {
				function := p["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)
				args, _ := json.Marshal(map[string]string{"nonce": nonce})
				message["tool_calls"] = []any{map[string]any{"id": "native-call", "type": "function", "function": map[string]any{"name": function["name"], "arguments": string(args)}}}
				finish = "tool_calls"
			} else {
				message["content"] = history[2].(map[string]any)["content"]
			}
		}
		if p["response_format"] != nil {
			value, _ := json.Marshal(map[string]string{"nonce": nonce})
			message["content"] = string(value)
		}
		response := map[string]any{"object": "chat.completion", "model": "minimax-m3", "choices": []any{map[string]any{"index": 0, "message": message, "finish_reason": finish}}, "usage": map[string]int{"prompt_tokens": 6000, "completion_tokens": 10}}
		if p["stream"] == true {
			w.Header().Set("Content-Type", "text/event-stream")
			response["object"] = "chat.completion.chunk"
			response["choices"] = []any{map[string]any{"index": 0, "delta": map[string]any{"content": nonce}, "finish_reason": "stop"}}
			body, _ := json.Marshal(response)
			fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", body)
		} else {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(response)
		}
	}))
	defer server.Close()
	d := New(Config{AllowPrivate: true})
	defer d.Close()
	result, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "private-key", Model: "minimax-m3"})
	if err != nil || result.ProtocolStatus != "passed" || result.Status != "unknown" || result.Score != nil || result.VerdictReason != "reference_missing" || result.Requests != 9 || calls != 9 {
		t.Fatalf("partial coverage scored: %+v %v", result, err)
	}
	raw, _ := json.Marshal(result)
	for _, secret := range []string{"private-key", "fixture reasoning", server.URL} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("report leaked sensitive data")
		}
	}
}
