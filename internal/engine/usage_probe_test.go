package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/apibang/apibang-llm-check/pkg/usageaudit"
)

func usageReply(protocol, marker string, input, read int, invalid bool) string {
	switch protocol {
	case "anthropic":
		usage := fmt.Sprintf(`{"input_tokens":%d,"cache_creation_input_tokens":0,"cache_read_input_tokens":%d,"output_tokens":1}`, input-read, read)
		if invalid {
			usage = `{"input_tokens":-10,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":1}`
		}
		return "event: message_start\ndata: " + `{"type":"message_start","message":{"model":"fixture","usage":` + usage + `}}` + "\n\nevent: content_block_delta\ndata: " + `{"type":"content_block_delta","delta":{"type":"text_delta","text":"` + marker + `"}}` + "\n\nevent: message_delta\ndata: " + `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":20}}` + "\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	case GenericProtocolGemini:
		if invalid {
			read = input + 1
		}
		return fmt.Sprintf("data: {\"modelVersion\":\"fixture\",\"candidates\":[{\"index\":0,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":%q}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":%d,\"candidatesTokenCount\":20,\"thoughtsTokenCount\":80,\"totalTokenCount\":%d,\"cachedContentTokenCount\":%d}}\n\n", marker, input, input+100, read)
	case GenericProtocolOpenAIResponses:
		if invalid {
			read = input + 1
		}
		return fmt.Sprintf("data: {\"type\":\"response.output_text.delta\",\"delta\":%q}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"fixture\",\"status\":\"completed\",\"usage\":{\"input_tokens\":%d,\"output_tokens\":20,\"total_tokens\":%d,\"input_tokens_details\":{\"cached_tokens\":%d}}}}\n\n", marker, input, input+20, read)
	default:
		if invalid {
			read = input + 1
		}
		return fmt.Sprintf("data: {\"model\":\"fixture\",\"choices\":[{\"index\":0,\"delta\":{\"content\":%q},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":%d,\"completion_tokens\":20,\"total_tokens\":%d,\"prompt_tokens_details\":{\"cached_tokens\":%d}}}\n\ndata: [DONE]\n\n", marker, input, input+20, read)
	}
}
func TestUsageStreamingSnapshotsAndArithmeticAllProtocols(t *testing.T) {
	for _, protocol := range []string{"anthropic", "openai", GenericProtocolOpenAIResponses, GenericProtocolGemini} {
		for _, invalid := range []bool{false, true} {
			u, model, err := parseUsageResponse(protocol, "text/event-stream", []byte(usageReply(protocol, "ACK-MARKER", 6000, 5000, invalid)), "ACK-MARKER")
			if err != nil || model != "fixture" || u.Output == nil || *u.Output != 20 {
				t.Fatalf("%s: %+v %s %v", protocol, u, model, err)
			}
			if !invalid && (u.Input == nil || *u.Input != 6000 || len(u.Issues) > 0) {
				t.Fatalf("double counted stream or cache: %+v", u)
			}
			if invalid && len(u.Issues) == 0 {
				t.Fatal("invalid usage discarded instead of audited")
			}
		}
	}
	body := usageReply("openai", "ACK-MARKER", 6000, 0, false) + "data: {\"error\":{\"message\":\"private-key\"}}\n\n"
	if _, _, err := parseUsageResponse("openai", "text/event-stream", []byte(body), "ACK-MARKER"); err == nil {
		t.Fatal("late error accepted")
	}
}
func TestUsageJSONFallbackAndInvalidCounters(t *testing.T) {
	body := `{"choices":[{"finish_reason":"stop","message":{"content":"ACK-MARKER"}}],"model":"fixture","usage":{"prompt_tokens":1000,"completion_tokens":20,"total_tokens":1020,"prompt_tokens_details":{"cached_tokens":"100"}}}`
	u, _, err := parseUsageResponse("openai", "application/json", []byte(body), "ACK-MARKER")
	if err != nil || len(u.Issues) != 1 || u.Input == nil {
		t.Fatal("noninteger not audited", u, err)
	}
	body = strings.Replace(body, `"finish_reason":"stop"`, `"finish_reason":"length"`, 1)
	if _, _, err := parseUsageResponse("openai", "application/json", []byte(body), "ACK-MARKER"); err == nil {
		t.Fatal("truncated response accepted")
	}
}
func TestUsageChallengesAreControlledAndRandom(t *testing.T) {
	a, err := usageChallenges()
	if err != nil {
		t.Fatal(err)
	}
	b, err := usageChallenges()
	if err != nil {
		t.Fatal(err)
	}
	if a[0].System == b[0].System || a[0].System[:32] == a[2].System[:32] || len(a[0].System) >= len(a[2].System) {
		t.Fatal("length-gradient controls not independently randomized")
	}
	for pair := 0; pair < 3; pair++ {
		if a[pair*2].System != a[pair*2+1].System || a[pair*2].User != a[pair*2+1].User {
			t.Fatal("warm pair mutated")
		}
	}
	if !strings.HasPrefix(a[4].System, a[2].System) {
		t.Fatal("extension changed base prefix")
	}
	for i, ch := range a {
		estimate := usageaudit.EstimateControlledInput(usageaudit.CountInput{System: ch.System, User: ch.User})
		if estimate == nil || estimate.Words != []int64{1024, 1024, 3072, 3072, 6144, 6144}[i] {
			t.Fatal("generated probe lacks valid local estimate", i, estimate)
		}
	}

}
func TestUsageAuditSixRequestsUsesGuardedClient(t *testing.T) {
	for _, protocol := range []string{GenericProtocolAnthropicMessages, GenericProtocolOpenAIChat, GenericProtocolOpenAIResponses, GenericProtocolGemini} {
		t.Run(protocol, func(t *testing.T) {
			bodies := [][]byte{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var p map[string]any
				_ = json.NewDecoder(r.Body).Decode(&p)
				raw, _ := json.Marshal(p)
				bodies = append(bodies, raw)
				if p["tools"] != nil {
					t.Error("audit includes tool definitions")
				}
				marker := regexp.MustCompile(`ACK-[A-Z0-9]+`).FindString(string(raw))
				if marker == "" {
					t.Fatal("missing challenge")
				}
				input := 6000
				if len(bodies) > 4 {
					input = 9000
				}
				internalProtocol := protocol
				if protocol == GenericProtocolAnthropicMessages {
					internalProtocol = "anthropic"
				}
				if protocol == GenericProtocolOpenAIChat {
					internalProtocol = "openai"
				}
				if protocol == GenericProtocolGemini && r.Header.Get("x-goog-api-key") != "fixture-secret" {
					t.Error("wrong Gemini auth")
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte(usageReply(internalProtocol, marker, input, 5000, false)))
			}))
			defer server.Close()
			checker := NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second}
			report := checker.AuditUsage(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "fixture-secret", Model: "fixture", Protocol: protocol}, nil, 20)
			if len(bodies) != 6 || report.Deduction != 0 || report.Status != "no_anomaly_observed" {
				t.Fatalf("audit: %+v requests=%d", report, len(bodies))
			}
			for i := 0; i < 6; i += 2 {
				if !reflect.DeepEqual(bodies[i], bodies[i+1]) {
					t.Fatal("same pair sends different payload")
				}
			}
			encoded, _ := json.Marshal(report)
			for _, s := range []string{"fixture-secret", server.URL, "Reference text follows", "ACK-"} {
				if strings.Contains(string(encoded), s) {
					t.Fatal("sensitive probe data exported")
				}
			}
		})
	}
}
func TestUsageAuditIndependentCounterIsOptionalAndBounded(t *testing.T) {
	countCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		_ = json.NewDecoder(r.Body).Decode(&p)
		raw, _ := json.Marshal(p)
		marker := regexp.MustCompile(`ACK-[A-Z0-9]+`).FindString(string(raw))
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(usageReply("openai", marker, 50000, 0, false)))
	}))
	defer server.Close()
	checker := NativeModelAuthenticityChecker{Client: server.Client()}
	counter := func(ctx context.Context, in usageaudit.CountInput) (usageaudit.TokenRange, error) {
		countCalls++
		if in.System == "" || in.User == "" {
			t.Error("counter did not receive complete generated context")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("counter has no deadline")
		}
		return usageaudit.TokenRange{Lower: 5900, Upper: 6100, Source: "independently-calibrated"}, nil
	}
	report := checker.AuditUsage(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "fixture", Model: "fixture", Protocol: GenericProtocolOpenAIChat}, counter, 20)
	if report.Deduction != 10 || countCalls != 3 || report.Samples[0].BaselineUpper == nil {
		t.Fatal("counter comparison failed", report, countCalls)
	}
}
func TestUsageAuditCancellationAndHTTPFailureDoNotDeduct(t *testing.T) {
	for _, status := range []int{401, 429, 503} {
		calls := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(status) }))
		checker := NativeModelAuthenticityChecker{Client: server.Client()}
		report := checker.AuditUsage(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "fixture", Model: "fixture", Protocol: GenericProtocolOpenAIChat}, nil, 20)
		server.Close()
		if report.Deduction != 0 || report.Status != "inconclusive" || calls > 2 {
			t.Fatal(report, calls)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	report := (&NativeModelAuthenticityChecker{}).AuditUsage(ctx, ModelAuthenticityRequest{}, nil, 20)
	if report.Deduction != 0 {
		t.Fatal("cancel scored")
	}
}

func TestAnthropicCacheAcceptsWarmFirstReadAndEviction(t *testing.T) {
	for _, reads := range [][]int{{1600, 1600, 0, 1600, 0}, {0, 0, 0, 0, 0}} {
		calls := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			read := reads[calls]
			calls++
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "msg_fixture", "type": "message", "role": "assistant", "model": "claude-opus-5-5", "content": []any{map[string]any{"type": "text", "text": "P0123456789ABCDE"}}, "usage": map[string]int{"input_tokens": 1609 - read, "output_tokens": 10, "cache_read_input_tokens": read, "cache_creation_input_tokens": 0}})
		}))
		c := NativeModelAuthenticityChecker{Client: server.Client()}
		ok, d, err := c.probeAnthropicCache(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "fixture", Model: "claude-opus-5-5"}, "P0123456789ABCDE")
		server.Close()
		if err != nil {
			t.Fatal(err)
		}
		if reads[0] > 0 {
			if !ok || d["cache_creation_observed"] != false || d["cache_read_monotonic"] != false {
				t.Fatal("legitimate reuse/eviction rejected", d)
			}
		} else if ok || d["unavailable"] != true {
			t.Fatal("miss incorrectly treated as failed capability", d)
		}
	}
}

func TestUsageAuditLocalEstimatesDetectInflationWithoutOfficialAPI(t *testing.T) {
	for _, protocol := range []string{GenericProtocolAnthropicMessages, GenericProtocolOpenAIChat, GenericProtocolOpenAIResponses, GenericProtocolGemini} {
		t.Run(protocol, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != "POST" || strings.Contains(r.URL.Path, "count") {
					t.Error("unexpected official/count request")
				}
				var p map[string]any
				_ = json.NewDecoder(r.Body).Decode(&p)
				var system, user string
				wire := protocol
				switch protocol {
				case GenericProtocolAnthropicMessages:
					wire = "anthropic"
					system = p["system"].([]any)[0].(map[string]any)["text"].(string)
					user = p["messages"].([]any)[0].(map[string]any)["content"].(string)
				case GenericProtocolGemini:
					system = p["systemInstruction"].(map[string]any)["parts"].([]any)[0].(map[string]any)["text"].(string)
					user = p["contents"].([]any)[0].(map[string]any)["parts"].([]any)[0].(map[string]any)["text"].(string)
				case GenericProtocolOpenAIResponses:
					system = p["instructions"].(string)
					user = p["input"].(string)
				default:
					wire = "openai"
					messages := p["messages"].([]any)
					system = messages[0].(map[string]any)["content"].(string)
					user = messages[1].(map[string]any)["content"].(string)
				}
				estimate := usageaudit.EstimateControlledInput(usageaudit.CountInput{System: system, User: user})
				if estimate == nil {
					t.Error("invalid controlled input")
					w.WriteHeader(400)
					return
				}
				input := int(estimate.Words*2 + 100)
				// Anthropic input is partitioned between ordinary/write/read; OpenAI and
				// Gemini cache reads are already included in total input. Both must detect.
				read := 0
				if calls%2 == 0 {
					read = input - 100
				}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte(usageReply(wire, regexp.MustCompile(`ACK-[A-Z0-9]+`).FindString(user), input, read, false)))
			}))
			defer server.Close()
			checker := NativeModelAuthenticityChecker{Client: server.Client()}
			report := checker.AuditUsage(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "fixture-secret", Model: "claude-opus-5-5", Protocol: protocol}, nil, 20)
			if calls != 6 || report.Deduction != 10 || report.Status != "anomaly" || report.EstimationMethod != usageaudit.EstimateVersion || len(report.InputGrowth) != 2 {
				t.Fatalf("local estimate absent: %+v calls=%d", report, calls)
			}
			found := false
			for _, f := range report.Findings {
				if f.Code == "estimated_input_inflation" {
					found = true
					if f.Status != "suspected" {
						t.Fatal("heuristic treated as proof")
					}
				}
			}
			if !found {
				t.Fatal("missing inflation finding")
			}
		})
	}
}
