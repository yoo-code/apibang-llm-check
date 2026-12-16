package engine

import (
	"context"
	"encoding/json"
	"fmt"
	lmfpd "github.com/Ikaleio/lm-detector/sdk/go"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGeneralReferenceLoadsOfflineOnce(t *testing.T) {
	d, models, err := loadGeneralReference()
	if err != nil {
		t.Fatal(err)
	}
	if len(models) < 60 || d.BuiltAt() == "" {
		t.Fatal("incomplete reference bank")
	}
	if models[referenceModelKey("claude-opus-4-6")] != "claude-opus-4.6" {
		t.Fatal("version separator alias failed")
	}
	if _, ok := models[referenceModelKey("gpt-6-astra-fake")]; ok {
		t.Fatal("unsafe prefix alias")
	}
	again, _, err := loadGeneralReference()
	if err != nil || d != again {
		t.Fatal("reference reloaded per request")
	}
}
func TestGeneralFingerprintConservativeClassification(t *testing.T) {
	high, runner := .98, .01
	makeAnalysis := func() *lmfpd.Analysis {
		return &lmfpd.Analysis{Decision: "scored", UsedOutputs: 3, Prediction: "deepseek-v3.2", Probability: &high, Results: []lmfpd.AnalysisResult{{Model: "deepseek-v3.2", Probability: &high}, {Model: "gemini-2.5-pro", Probability: &runner}}}
	}
	a := makeAnalysis()
	state, score := classifyGeneralFingerprint("deepseek-v3.2", a, 3)
	if state != "matched" || score != 100 {
		t.Fatal(state, score)
	}
	state, score = classifyGeneralFingerprint("gemini-2.5-pro", a, 3)
	if state != "mismatched" || score != 0 {
		t.Fatal(state, score)
	}
	for _, mutate := range []func(*lmfpd.Analysis){func(a *lmfpd.Analysis) { a.Decision = "partial" }, func(a *lmfpd.Analysis) { a.Decision = "not_model" }, func(a *lmfpd.Analysis) { a.UsedOutputs = 2 }, func(a *lmfpd.Analysis) { a.Probability = nil }, func(a *lmfpd.Analysis) { v := .6; a.Probability = &v }, func(a *lmfpd.Analysis) { v := .85; a.Results[1].Probability = &v }} {
		a := makeAnalysis()
		mutate(a)
		if state, score := classifyGeneralFingerprint("deepseek-v3.2", a, 3); state != "inconclusive" || score != 0 {
			t.Fatal("uncertain evidence produced score", state, score)
		}
	}
	if state, _ := classifyGeneralFingerprint("deepseek-v3.2", makeAnalysis(), 1); state != "inconclusive" {
		t.Fatal("unstable samples scored")
	}
}
func TestGeneralFingerprintUsesGuardedTransportAcrossProtocols(t *testing.T) {
	var output []string
	seed := uint32(93281)
	for i := 0; i < 332; i++ {
		seed ^= seed << 13
		seed ^= seed >> 17
		seed ^= seed << 5
		output = append(output, fmt.Sprint(seed%355+1))
	}
	numbers := strings.Join(output, " ")
	for _, tc := range []struct{ model, protocol, path string }{
		{"gpt-6.2-astra", "openai_responses", "/v1/responses"},
		{"gpt-6.3-astra", "openai_responses", "/v1/responses"},
		{"openai/gpt-6.3-astra-20261211", "openai_responses", "/v1/responses"},
		{"gpt-6.3-astra", "openai_chat", "/v1/chat/completions"},
		{"openai/gpt-6.2-sol-20261117", "openai_responses", "/v1/responses"},
		{"gpt-6.2-sol", "openai_chat", "/v1/chat/completions"},
		{"gpt-6.2-astra", "openai_chat", "/v1/chat/completions"},
		{"kimi-k3", "openai_chat", "/v1/chat/completions"},
		{"qwen3.8-max", "openai_chat", "/v1/chat/completions"},
		{"deepseek-v3.2", "openai_chat", "/v1/chat/completions"},
		{"gpt-4o", "openai_responses", "/v1/responses"},
		{"claude-opus-4-6", "anthropic_messages", "/v1/messages"},
		{"claude-fable-5-2", "anthropic_messages", "/v1/messages"},
		{"anthropic/claude-fable-5.2", "openai_chat", "/v1/chat/completions"},
		{"claude-fable-5-2-20261109", "openai_responses", "/v1/responses"},
	} {
		t.Run(tc.model+"/"+tc.protocol, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != tc.path {
					t.Errorf("wrong path %s", r.URL.Path)
				}
				var body map[string]any
				json.NewDecoder(r.Body).Decode(&body)
				if tc.model == "kimi-k3" {
					if body["thinking"] != nil || body["reasoning_effort"] != "low" {
						t.Error("Kimi numeric probe must use supported low effort without disabling thinking")
					}
				} else if nativeFable52Model(tc.model) || (gpt62ReferenceID(tc.model) != "" || gpt63ReferenceID(tc.model) != "") {
					if body["temperature"] != nil || body["top_p"] != nil || body["top_k"] != nil {
						t.Error("unexpected sampling controls for low-effort reference")
					}
					switch tc.protocol {
					case "anthropic_messages":
						if body["thinking"].(map[string]any)["type"] != "adaptive" || body["output_config"].(map[string]any)["effort"] != "low" {
							t.Error("Fable adaptive/low contract missing")
						}
					case "openai_responses":
						if body["reasoning"].(map[string]any)["effort"] != "low" {
							t.Error("Responses effort differs from reference")
						}
					default:
						if body["reasoning_effort"] != "low" {
							t.Error("Chat effort differs from reference")
						}
					}
				} else if body["thinking"] != nil {
					t.Error("unexpected thinking override")
				}
				if body["model"] != tc.model || body["stream"] != true {
					t.Error("wrong request")
				}
				if tc.protocol == "openai_responses" {
					if body["max_output_tokens"] != float64(2048) {
						t.Error("missing token cap")
					}
				} else if gpt62ReferenceID(tc.model) != "" || gpt63ReferenceID(tc.model) != "" {
					if body["max_completion_tokens"] != float64(2048) || body["max_tokens"] != nil {
						t.Error("invalid GPT-6.2 Chat token cap")
					}
				} else if body["max_tokens"] != float64(2048) {
					t.Error("missing token cap")
				}
				w.Header().Set("Content-Type", "application/json")
				switch tc.protocol {
				case "openai_chat":
					json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": numbers}}}})
				case "openai_responses":
					json.NewEncoder(w).Encode(map[string]any{"output": []any{map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": numbers}}}}})
				default:
					json.NewEncoder(w).Encode(map[string]any{"content": []any{map[string]any{"type": "text", "text": numbers}}})
				}
			}))
			defer server.Close()
			c := NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second, GeneralFingerprintTimeout: 5 * time.Second, GeneralFingerprintMaxTokens: 2048}
			input := ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "test-secret", Model: tc.model, Protocol: tc.protocol}
			if tc.protocol == "anthropic_messages" {
				input.AuthScheme = "x_api_key"
			}
			result, err := c.CheckAdaptive(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			if calls.Load() != 3 || result.Checks["strategy"] != "numeric_fingerprint" || result.Checks["identity_verified"] != false {
				t.Fatalf("request budget/strategy mismatch: %d %#v", calls.Load(), result)
			}
			probes := result.Checks["results"].([]nativeAuthenticityProbe)
			if len(probes) != 4 || probes[3].Name != "numeric_fingerprint" {
				t.Fatal("missing per-check descriptions")
			}
			if nativeFable52Model(tc.model) {
				if result.Checks["reference_model"] != "claude-fable-5.2" || result.Checks["sampling_profile"] != "fable-5.2-low-numeric-v1" {
					t.Fatal("Fable reference was not selected", result.Checks)
				}
			}
			if id := gpt62ReferenceID(tc.model); id != "" && (result.Checks["reference_model"] != id || result.Checks["reasoning_effort"] != "low") {
				t.Fatalf("incorrect GPT-6.2 reference: %v", result.Checks)
			}
			if id := gpt63ReferenceID(tc.model); id != "" && (result.Checks["reference_model"] != id || result.Checks["sampling_profile"] != "gpt-6.3-low-numeric-v1") {
				t.Fatalf("incorrect GPT-6.3 reference/profile: %v", result.Checks)
			}
			if tc.model == "qwen3.8-max" {
				if result.Checks["reference_model"] != "qwen3.8-max-0902" || result.Checks["requested_model"] != tc.model || result.Checks["reference_alias"] != true {
					t.Fatal("comparison reference mapping missing")
				}
				if !strings.Contains(probes[3].Details["description"].(string), "本次参照 qwen3.8-max-0902 检测") {
					t.Fatal("reference version missing from displayed description")
				}
			}
		})
	}
}
func TestGeneralFingerprintUnsupportedAndErrorBudgets(t *testing.T) {
	var calls atomic.Int32
	fail := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if fail {
			w.WriteHeader(502)
			return
		}
		var body struct {
			Stream   bool
			Messages []struct{ Content string }
		}
		json.NewDecoder(r.Body).Decode(&body)
		if !body.Stream || r.Header.Get("Accept") != "text/event-stream" {
			t.Error("connectivity fallback must stream")
		}
		prompt := body.Messages[0].Content
		marker := strings.TrimSuffix(strings.TrimPrefix(prompt, "Reply with exactly "), " and no other text.")
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, renderConnectivityFixture(connectivityChat, marker))
	}))
	defer server.Close()
	c := NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second}
	result, err := c.CheckAdaptive(context.Background(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "secret", Model: "unknown-model", Protocol: "openai_chat"})
	if err != nil || result.Status != "unknown" || result.Score != 0 || calls.Load() != 1 {
		t.Fatalf("unknown model scored or overprobed: %#v %v %d", result, err, calls.Load())
	}
	fail = true
	calls.Store(0)
	result, err = c.CheckAdaptive(context.Background(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "secret", Model: "deepseek-v3.2", Protocol: "openai_chat"})
	if err == nil || result.Status != "error" || calls.Load() != 3 {
		t.Fatal("failure exceeded one retry and two consecutive failed samples")
	}
	calls.Store(0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = c.CheckAdaptive(ctx, ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "secret", Model: "deepseek-v3.2", Protocol: "openai_chat"})
	if err == nil || calls.Load() != 0 {
		t.Fatal("cancelled test made requests")
	}
}

func BenchmarkGeneralFingerprintScore(b *testing.B) {
	detector, _, err := loadGeneralReference()
	if err != nil {
		b.Fatal(err)
	}
	values := []string{}
	seed := uint32(798347)
	for i := 0; i < 300; i++ {
		seed ^= seed << 13
		seed ^= seed >> 17
		seed ^= seed << 5
		values = append(values, fmt.Sprint(seed%355+1))
	}
	text := strings.Join(values, " ")
	outputs := []lmfpd.Output{{Text: text, ExpectedCount: 300}, {Text: text, ExpectedCount: 300}, {Text: text, ExpectedCount: 300}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := detector.Analyze(outputs, false); err != nil {
			b.Fatal(err)
		}
	}
}

func TestFingerprintStreamingParsers(t *testing.T) {
	cases := []struct{ protocol, body, want string }{
		{"openai", "data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"999\",\"content\":\"10 20 \"}}]}\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"30\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n", "10 20 30"},
		{"anthropic", "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"999\"}}\n\ndata: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"text\",\"text\":\"10 \"}}\n\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"20\"}}\n\ndata: {\"type\":\"message_stop\"}\n\n", "10 20"},
		{GenericProtocolOpenAIResponses, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"10 20\"}\n\ndata: {\"type\":\"response.completed\"}\n\n", "10 20"},
	}
	for _, tc := range cases {
		got, err := fingerprintResponseText([]byte(tc.body), tc.protocol)
		if err != nil || got != tc.want {
			t.Fatalf("%s got %q err %v", tc.protocol, got, err)
		}
	}
	for _, body := range []string{"data: {\"choices\":[{\"delta\":{\"content\":\"10\"}}]}\n\n", "data: {\"error\":{\"message\":\"failed\"}}\n\n", "data: not-json\n\n"} {
		if _, err := fingerprintResponseText([]byte(body), "openai"); err == nil {
			t.Fatal("incomplete/error stream accepted")
		}
	}
}
func TestFingerprintGenerationOutlivesConnectivityTimeout(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, ": connected\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			return
		case <-time.After(80 * time.Millisecond):
		}
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"10 20 30\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 30 * time.Millisecond
	c := NativeModelAuthenticityChecker{Client: client, RequestTimeout: 30 * time.Millisecond, GeneralFingerprintTimeout: 3 * time.Second}
	result, err := c.CheckAdaptive(context.Background(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "secret", Model: "kimi-k3", Protocol: "openai_chat"})
	if err != nil || calls.Load() != 3 || result.Status != "unknown" {
		t.Fatalf("stream wrongly hit short connectivity timeout: calls=%d result=%s err=%v", calls.Load(), result.Status, err)
	}
	if client.Timeout != 30*time.Millisecond || c.RequestTimeout != 30*time.Millisecond {
		t.Fatal("mutated shared connectivity timeout")
	}
	c.GeneralFingerprintTimeout = 40 * time.Millisecond
	calls.Store(0)
	_, err = c.CheckAdaptive(context.Background(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "secret", Model: "kimi-k3", Protocol: "openai_chat"})
	if err == nil || calls.Load() != 1 {
		t.Fatal("total fingerprint budget ignored")
	}
}

func TestFingerprintStopsAfterCompleteNumbers(t *testing.T) {
	reader, writer := io.Pipe()
	defer reader.Close()
	go func() {
		defer writer.Close()
		fmt.Fprint(writer, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"12 34 5\"}}]}\n\n")
		time.Sleep(20 * time.Millisecond)
		fmt.Fprint(writer, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"6 \"}}]}\n\n")
		time.Sleep(200 * time.Millisecond)
	}()
	start := time.Now()
	text, err := readFingerprintStream(reader, "openai", 3)
	if err != nil || strings.TrimSpace(text) != "12 34 56" {
		t.Fatalf("partial final digit counted: %q %v", text, err)
	}
	if time.Since(start) > 150*time.Millisecond {
		t.Fatal("waited for unnecessary end of stream")
	}
}

func TestFingerprintRetriesOnlyTransientHTTPAndPreservesSamples(t *testing.T) {
	var calls atomic.Int32
	prompts := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		options, ok := body["stream_options"].(map[string]any)
		if !ok || options["include_usage"] != true {
			t.Error("stream usage not requested")
		}
		message := body["messages"].([]any)[0].(map[string]any)["content"].(string)
		prompts = append(prompts, message)
		if n == 2 {
			w.WriteHeader(502)
			fmt.Fprint(w, `{"error":"temporary"}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"10 20 30\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer server.Close()
	c := NativeModelAuthenticityChecker{Client: server.Client(), GeneralFingerprintTimeout: 10 * time.Second}
	result, err := c.CheckAdaptive(context.Background(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "secret", Model: "kimi-k3", Protocol: "openai_chat"})
	if err != nil || result.Status != "unknown" || calls.Load() != 4 {
		t.Fatalf("retry failed: %v %#v %d", err, result, calls.Load())
	}
	if prompts[1] != prompts[2] || prompts[0] == prompts[1] {
		t.Fatal("successful sample repeated or retry changed challenge")
	}
	probes := result.Checks["results"].([]nativeAuthenticityProbe)
	if probes[0].Details["attempt_count"] != 1 || probes[1].Details["attempt_count"] != 2 || probes[2].Details["attempt_count"] != 1 {
		t.Fatal("attempt audit missing")
	}
	if !strings.Contains(probes[1].Details["description"].(string), "重试") {
		t.Fatal("recovered error hidden")
	}
}
func TestFingerprintRetryBudgetAndStatusRules(t *testing.T) {
	for _, status := range []int{400, 401, 403, 404, 500} {
		if _, ok := fingerprintRetryDelay(&fingerprintHTTPError{Status: status}); ok {
			t.Fatal("unexpected retry", status)
		}
	}
	for _, status := range []int{429, 502, 503, 504} {
		if _, ok := fingerprintRetryDelay(&fingerprintHTTPError{Status: status}); !ok {
			t.Fatal("missing transient", status)
		}
	}
	if _, ok := fingerprintRetryDelay(context.DeadlineExceeded); ok {
		t.Fatal("uncertain timeout retried")
	}
	now := time.Now().UTC().Truncate(time.Second)
	if parseFingerprintRetryAfter("3", now) != 3*time.Second || parseFingerprintRetryAfter(now.Add(4*time.Second).Format(http.TimeFormat), now) != 4*time.Second {
		t.Fatal("retry-after ignored")
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(429)
	}))
	defer server.Close()
	c := NativeModelAuthenticityChecker{Client: server.Client()}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	used := false
	_, attempts, err := c.fingerprintSampleWithRetry(ctx, ModelAuthenticityRequest{Endpoint: server.URL, Model: "kimi-k3", APIKey: "secret", Protocol: "openai_chat"}, "same prompt", 1024, 300, &used)
	if err == nil || calls.Load() != 1 || len(attempts) != 1 || used {
		t.Fatal("ignored remaining deadline or long Retry-After")
	}
}

func TestGeneralFingerprintWeightedResults(t *testing.T) {
	high, runner := .9995, .0002
	full := func() *lmfpd.Analysis {
		return &lmfpd.Analysis{Decision: "scored", UsedOutputs: 3, Prediction: "glm-5.3", Probability: &high, Results: []lmfpd.AnalysisResult{{Model: "glm-5.3", Probability: &high}, {Model: "glm-5.3-flash", Probability: &runner}}}
	}
	for _, tc := range []struct {
		name             string
		samples          int
		reference        string
		analysis         *lmfpd.Analysis
		agreements       int
		runErr           error
		want             int
		status, identity string
	}{
		{"all passed", 3, "glm-5.3", full(), 3, nil, 100, "passed", "matched"},
		{"two of three agree", 3, "glm-5.3", full(), 2, nil, 100, "passed", "matched"},
		{"different model", 3, "kimi-k3", full(), 3, nil, 60, "failed", "mismatched"},
		{"unstable", 3, "glm-5.3", full(), 1, nil, 60, "unknown", "inconclusive"},
		{"two samples", 2, "glm-5.3", &lmfpd.Analysis{Decision: "partial", UsedOutputs: 2, Prediction: "glm-5.3"}, 2, nil, 40, "unknown", "inconclusive"},
		{"transport failure preserves samples", 2, "glm-5.3", nil, 0, context.DeadlineExceeded, 40, "error", "inconclusive"},
		{"one sample", 1, "glm-5.3", nil, 0, nil, 20, "unknown", "inconclusive"},
		{"no samples", 0, "glm-5.3", nil, 0, context.Canceled, 0, "error", "inconclusive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := ModelAuthenticityResult{Checks: map[string]any{}}
			probes := make([]nativeAuthenticityProbe, 3)
			for i := range probes {
				probes[i] = nativeAuthenticityProbe{Name: fmt.Sprintf("fingerprint_sample_%d", i+1), Weight: 20, Status: "fail"}
				if i < tc.samples {
					probes[i].Status = "pass"
					probes[i].Score = 100
				}
			}
			finishGeneralFingerprint(&result, tc.reference, tc.analysis, tc.agreements, probes, tc.runErr)
			if result.Score != tc.want || result.Status != tc.status || result.Checks["identity_status"] != tc.identity {
				t.Fatalf("got %#v", result)
			}
			items := result.Checks["results"].([]nativeAuthenticityProbe)
			weight := 0
			for _, item := range items {
				weight += item.Weight
			}
			if len(items) != 4 || weight != 100 || result.Checks["score_available"] != true {
				t.Fatal("missing scoring breakdown")
			}
		})
	}
}

func TestGeneralFingerprintPartialTransportKeepsWeightedScore(t *testing.T) {
	// Alternate independently generated low/high values to form SDK-accepted samples.
	values := []string{}
	seed := uint32(93281)
	for i := 0; i < 332; i++ {
		seed ^= seed << 13
		seed ^= seed >> 17
		seed ^= seed << 5
		n := int(seed%120) + 1
		if i%2 == 1 {
			n += 220
		}
		values = append(values, fmt.Sprint(n))
	}
	numbers := strings.Join(values, " ")
	for _, tc := range []struct {
		name              string
		failing           []int
		code, calls, want int
	}{
		{"isolated 502 continues", []int{2, 3}, 502, 4, 40},
		{"authentication stops", []int{2}, 401, 2, 20},
		{"rate limit stops", []int{2, 3}, 429, 3, 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := int(calls.Add(1))
				for _, fail := range tc.failing {
					if n == fail {
						w.WriteHeader(tc.code)
						return
					}
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": numbers}}}})
			}))
			defer server.Close()
			c := NativeModelAuthenticityChecker{Client: server.Client(), GeneralFingerprintTimeout: 10 * time.Second}
			result, err := c.CheckAdaptive(context.Background(), ModelAuthenticityRequest{Endpoint: server.URL, Model: "glm-5.3", APIKey: "test", Protocol: "openai_chat"})
			if err == nil || result.Status != "error" || result.Score != tc.want || int(calls.Load()) != tc.calls {
				t.Fatalf("score=%d status=%s calls=%d err=%v", result.Score, result.Status, calls.Load(), err)
			}
			probes := result.Checks["results"].([]nativeAuthenticityProbe)
			if len(probes) != 4 || probes[0].Details["earned_points"] != 20 || probes[1].Details["earned_points"] != 0 {
				t.Fatal("partial scoring detail missing")
			}
		})
	}
}

func TestQwenGeneralReferenceMapping(t *testing.T) {
	_, models, err := loadGeneralReference()
	if err != nil {
		t.Fatal(err)
	}
	for _, model := range []string{"qwen3.8-max", "qwen3-8-max", " QWEN3.8-MAX ", "qwen3.8-max-0902"} {
		reference, ok := resolveGeneralReference(model, models)
		if !ok || reference != "qwen3.8-max-0902" {
			t.Fatalf("%s resolved to %q (%v)", model, reference, ok)
		}
	}
	for _, model := range []string{"qwen3.8-max-fake", "qwen3.8-max-1231", "qwen3-max"} {
		if _, ok := resolveGeneralReference(model, models); ok {
			t.Fatalf("unapproved alias accepted: %s", model)
		}
	}
	if _, ok := resolveGeneralReference("qwen3.8-max", map[string]string{}); ok {
		t.Fatal("missing reference accepted")
	}
	withExact := map[string]string{referenceModelKey("qwen3.8-max"): "qwen3.8-max", referenceModelKey("qwen3.8-max-0902"): "qwen3.8-max-0902"}
	if reference, _ := resolveGeneralReference("qwen3.8-max", withExact); reference != "qwen3.8-max" {
		t.Fatal("exact reference did not take precedence")
	}
	high, runner := .99, .005
	analysis := &lmfpd.Analysis{Decision: "scored", UsedOutputs: 3, Prediction: "qwen3.8-max-0902", Probability: &high, Results: []lmfpd.AnalysisResult{{Model: "qwen3.8-max-0902", Probability: &high}, {Model: "qwen3.8-flash", Probability: &runner}}}
	reference, _ := resolveGeneralReference("qwen3.8-max", models)
	if state, score := classifyGeneralFingerprint(reference, analysis, 3); state != "matched" || score != 100 {
		t.Fatal("mapped reference did not qualify for match points")
	}
}

func TestFable52ReferenceIdentity(t *testing.T) {
	_, models, err := loadGeneralReference()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"claude-fable-5-2", "claude-fable-5.2", "anthropic/claude-fable-5.2", "claude-fable-5-2-20261109"} {
		if !nativeFable52Model(name) || UsesSpecializedAuthenticity(name) {
			t.Fatalf("wrong Fable 5.2 route: %s", name)
		}
		reference, ok := resolveGeneralReference(name, models)
		if !ok || reference != "claude-fable-5.2" {
			t.Fatal(name, reference, ok)
		}
	}
	for _, name := range []string{"claude-fable-5-20", "claude-fable-5-2-fake", "claude-fable-5-2-20261399", "claude-fable-5-1", "fake-claude-fable-5-2"} {
		if nativeFable52Model(name) {
			t.Fatal("unsafe version match", name)
		}
	}
	if !UsesSpecializedAuthenticity("claude-fable-5-1") {
		t.Fatal("Fable 5.1 strategy changed")
	}
	high, low := .98, .01
	wrong := &lmfpd.Analysis{Decision: "scored", UsedOutputs: 3, Prediction: "claude-fable-5.1", Probability: &high, Results: []lmfpd.AnalysisResult{{Model: "claude-fable-5.1", Probability: &high}, {Model: "claude-fable-5.2", Probability: &low}}}
	state, score := classifyGeneralFingerprint("claude-fable-5.2", wrong, 3)
	if state != "mismatched" || score != 0 {
		t.Fatal("Fable 5.1 accepted as 5.2", state, score)
	}
}

// Replay consecutive upstream enrollment samples, applying the runtime quality gate.
// This checks scorer/data compatibility rather than estimating detection accuracy.
func TestGPT62EnrollmentReplay(t *testing.T) {
	detector, models, err := loadGeneralReference()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/gpt62_reference_samples.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string][]lmfpd.Output
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"gpt-6.2-astra", "gpt-6.2-sol"} {
		t.Run(id, func(t *testing.T) {
			ref, ok := resolveGeneralReference("openai/"+id+"-20261117", models)
			if !ok || ref != id {
				t.Fatal("incorrect reference", ref)
			}
			var valid []lmfpd.Output
			var predictions []string
			for _, sample := range fixture[id] {
				one, err := detector.Analyze([]lmfpd.Output{sample}, false)
				if err != nil {
					t.Fatal(err)
				}
				if validFingerprintSample(one) {
					valid = append(valid, sample)
					predictions = append(predictions, one.Prediction)
				}
			}
			if len(valid) != 3 {
				t.Fatalf("got %d valid samples, want 3", len(valid))
			}
			analysis, err := detector.Analyze(valid, false)
			if err != nil {
				t.Fatal(err)
			}
			agreements := 0
			for _, prediction := range predictions {
				if prediction == analysis.Prediction {
					agreements++
				}
			}
			if identity, _ := classifyGeneralFingerprint(ref, analysis, agreements); identity != "matched" {
				t.Fatalf("replayed %s: prediction=%s, agreements=%d, decision=%s", id, analysis.Prediction, agreements, identity)
			}
			other := "gpt-6.2-astra"
			if id == other {
				other = "gpt-6.2-sol"
			}
			if identity, _ := classifyGeneralFingerprint(other, analysis, agreements); identity != "mismatched" {
				t.Errorf("incorrectly accepted alternate claim %s", other)
			}
		})
	}
	for _, invalid := range []string{"gpt-6.2-astra-fake", "gpt-6.2-sol-20261199", "other/gpt-6.2-sol", "gpt-6.20-sol"} {
		if _, ok := resolveGeneralReference(invalid, models); ok {
			t.Errorf("unregistered model accepted: %s", invalid)
		}
	}
}
