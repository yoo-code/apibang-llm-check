package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var nativeTestNoncePattern = regexp.MustCompile(`P[A-Z0-9]{15}`)

func TestNativeModelAuthenticityCheckerAnthropic(t *testing.T) {
	server := newNativeAnthropicTestServer(t, false)
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 5 * time.Second, RequestTimeout: 2 * time.Second}
	result, err := checker.Check(t.Context(), ModelAuthenticityRequest{
		Endpoint: server.URL, APIKey: "sk-check-key", Model: "claude-fable-5", RequestID: "probe-1",
	})
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if result.Score != 100 || result.Status != ModelAuthenticityStatusPassed || result.TestVersion != nativeAuthenticityTestVersion || result.ExternalID != "probe-1" {
		t.Fatalf("Check() = %#v", result)
	}
	if result.Checks["provider"] != "native" || result.Checks["protocol"] != "anthropic" || result.Checks["critical_passed"] != 7 {
		t.Fatalf("checks = %#v", result.Checks)
	}
	if tool := nativeTestProbeResult(t, result, "tool_use"); tool.Details["tool_result_consumed"] != true {
		t.Fatalf("tool roundtrip evidence = %#v", tool)
	}
	if structured := nativeTestProbeResult(t, result, "structured_output"); structured.Status != "pass" {
		t.Fatalf("structured output evidence = %#v", structured)
	}
	if cache := nativeTestProbeResult(t, result, "cache_semantics"); cache.Status != "pass" {
		t.Fatalf("cache evidence = %#v", cache)
	} else if cache.Details["round_count"] != 5 || cache.Details["cache_creation_observed"] != true || cache.Details["cache_read_observed"] != true || cache.Details["cache_read_monotonic"] != true {
		t.Fatalf("cache round evidence = %#v", cache.Details)
	}
	if candy := nativeTestProbeResult(t, result, "candy_attention"); candy.Status != "pass" || candy.Critical || candy.Weight != 1 || candy.Details["reasoning_effort"] != "xhigh" || candy.Details["max_output_tokens"] != 16_000 || candy.Details["request_timeout_seconds"] != 180 {
		t.Fatalf("candy auxiliary evidence = %#v", candy)
	}
	if result.Checks["auxiliary_passed"] != 1 || result.Checks["auxiliary_failed"] != 0 {
		t.Fatalf("auxiliary checks = %#v", result.Checks)
	}
}

func TestNativeModelAuthenticityCheckerAnthropicCriticalFailure(t *testing.T) {
	server := newNativeAnthropicTestServer(t, true)
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 5 * time.Second, RequestTimeout: 2 * time.Second}
	result, err := checker.Check(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "sk-check-key", Model: "claude-opus-5"})
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if result.Score != 87 || result.Status != ModelAuthenticityStatusFailed {
		t.Fatalf("Check() = %#v", result)
	}
	if result.Checks["weighted_passed"] != 7000 || result.Checks["weighted_total"] != 8000 {
		t.Fatalf("weighted checks = %#v", result.Checks)
	}
	results, ok := result.Checks["results"].([]nativeAuthenticityProbe)
	if !ok || len(results) != 7 || results[1].Name != "thinking_signature" || results[1].Weight != 2 || results[6].Name != "pdf" || results[6].Weight != 1 {
		t.Fatalf("probe weights = %#v", result.Checks["results"])
	}
}

func TestNativeAnthropicPDFUnavailableIsNonFatalZeroScore(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"pdf upstream unavailable"}`))
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 5 * time.Second, RequestTimeout: 2 * time.Second}
	ok, details, err := checker.probeAnthropicPDF(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "sk-check-key", Model: "claude-opus-5"}, "P0123456789ABCDE")
	if err != nil || ok || details["non_fatal"] != true || details["error_kind"] != "http_5xx" || details["status_code"] != http.StatusBadGateway {
		t.Fatalf("PDF unavailable result = ok=%v details=%#v err=%v", ok, details, err)
	}
}

func TestNativeModelAuthenticityCheckerAnthropicCacheUnavailableDoesNotDeduct(t *testing.T) {
	server := newNativeAnthropicTestServerWithOptions(t, false, false, false)
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 5 * time.Second, RequestTimeout: 2 * time.Second}

	result, err := checker.Check(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "sk-check-key", Model: "claude-fable-5"})
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if result.Score != 100 || result.Status != ModelAuthenticityStatusPassed || result.Checks["unavailable_count"] != 1 {
		t.Fatalf("Check() = %#v", result)
	}
	cache := nativeTestProbeResult(t, result, "cache_semantics")
	if cache.Status != "unavailable" || cache.Critical {
		t.Fatalf("cache evidence = %#v", cache)
	}
}

func TestNativeCandyAuxiliaryFailureDeductsBelowPerfect(t *testing.T) {
	server := newNativeAnthropicTestServerWithOptions(t, false, true, true)
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 5 * time.Second, RequestTimeout: 2 * time.Second}

	result, err := checker.Check(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "sk-check-key", Model: "claude-fable-5"})
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if result.Score != 99 || result.Status != ModelAuthenticityStatusPassed || result.Checks["auxiliary_failed"] != 1 {
		t.Fatalf("Check() = %#v", result)
	}
	if result.Checks["weighted_passed"] != 8000 || result.Checks["weighted_total"] != 8001 {
		t.Fatalf("weighted checks = %#v", result.Checks)
	}
	preciseScore, ok := result.Checks["precise_score"].(float64)
	if !ok || preciseScore <= 99 || preciseScore >= 100 {
		t.Fatalf("precise score = %#v, want a slight deduction below 100", result.Checks["precise_score"])
	}
	candy := nativeTestProbeResult(t, result, "candy_attention")
	if candy.Status != "fail" || candy.Critical || candy.Weight != 1 || candy.Details["failure_reason"] != "tactile_shape_selection_missed" {
		t.Fatalf("candy evidence = %#v", candy)
	}
}

func TestNativeProbeWeightPrioritizesThinkingSignature(t *testing.T) {
	if nativeProbeWeight("thinking_signature") <= nativeProbeWeight("pdf") {
		t.Fatal("thinking signature must have a higher score weight than PDF recognition")
	}
	if nativeProbeWeight("pdf") != 1 {
		t.Fatalf("PDF weight = %d, want 1", nativeProbeWeight("pdf"))
	}
	if got := nativeProbeScoreWeight(namedNativeProbe{name: "pdf"}); got != nativeProbeScoreWeightScale {
		t.Fatalf("standard probe score weight = %d, want %d", got, nativeProbeScoreWeightScale)
	}
	if got := nativeProbeScoreWeight(namedNativeProbe{name: "candy_attention", auxiliary: true}); got != nativeAuxiliaryScoreWeight {
		t.Fatalf("auxiliary probe score weight = %d, want %d", got, nativeAuxiliaryScoreWeight)
	}
}

func TestNativeRequestTimeoutHonorsCandyMinimum(t *testing.T) {
	if got := nativeRequestTimeout(0, 0); got != 60*time.Second {
		t.Fatalf("default request timeout = %v, want 60s", got)
	}
	if got := nativeRequestTimeout(30*time.Second, nativeCandyRequestTimeout); got != nativeCandyRequestTimeout {
		t.Fatalf("candy request timeout = %v, want %v", got, nativeCandyRequestTimeout)
	}
	if got := nativeRequestTimeout(4*time.Minute, nativeCandyRequestTimeout); got != 4*time.Minute {
		t.Fatalf("configured longer request timeout = %v, want 4m", got)
	}
}

func TestNativeCandyPuzzleAnswers(t *testing.T) {
	original := nativeCandyPuzzle{
		RoundApple: 7, RoundPeach: 9, RoundWatermelon: 8,
		StarApple: 7, StarPeach: 6, StarWatermelon: 4,
	}
	if got := nativeCandyTactileSelectionAnswer(original); got != 21 {
		t.Fatalf("tactile selection answer = %d, want 21", got)
	}
	if got := nativeCandyBlindDrawAnswer(original); got != 29 {
		t.Fatalf("blind draw answer = %d, want 29", got)
	}
	if !nativeCandyMatchesBenchmarkStructure(original) {
		t.Fatal("original candy puzzle must match the benchmark strategy profile")
	}
	reversed := nativeCandyPuzzle{
		RoundApple: 5, RoundPeach: 5, RoundWatermelon: 4,
		StarApple: 9, StarPeach: 8, StarWatermelon: 9,
	}
	if nativeCandyMatchesBenchmarkStructure(reversed) {
		t.Fatal("round-heavy puzzle must not be used as a benchmark variant")
	}
	for _, nonce := range []string{"P0123456789ABCDE", "PABCDEFGHIJKLMNO", "P999999999999999"} {
		puzzle := nativeCandyPuzzleForNonce(nonce)
		if puzzle.Expected <= 0 || puzzle.Expected >= puzzle.BlindDrawAnswer || !nativeCandyMatchesBenchmarkStructure(puzzle) {
			t.Fatalf("generated puzzle = %#v", puzzle)
		}
	}
	for i := 0; i < 10_000; i++ {
		puzzle := nativeCandyPuzzleForNonce(fmt.Sprintf("P%015d", i))
		if puzzle.Expected != nativeCandyTactileSelectionAnswer(puzzle) || puzzle.Expected >= puzzle.BlindDrawAnswer || !nativeCandyMatchesBenchmarkStructure(puzzle) {
			t.Fatalf("generated benchmark puzzle %d = %#v", i, puzzle)
		}
	}
}

func TestNativeCandyAttentionProbeTargetsOnlyFableAndSol(t *testing.T) {
	for _, model := range []string{"claude-fable-5", "anthropic/claude-fable-5", "gpt-5.6-sol", "gpt-5.6-sol-xhigh", "gpt-5.6"} {
		if !nativeCandyAttentionProbeSupported(model) {
			t.Fatalf("expected candy probe support for %q", model)
		}
	}
	for _, model := range []string{"claude-opus-5", "gpt-5.6-terra", "gpt-5.6-luna", "gpt-5.5", "gpt-5.4"} {
		if nativeCandyAttentionProbeSupported(model) {
			t.Fatalf("unexpected candy probe support for %q", model)
		}
	}
}

func TestNativeKnowledgeProbeTargetsGPT56(t *testing.T) {
	if !nativeKnowledgeProbeSupported("gpt-5.6-sol") || nativeKnowledgeProbeSupported("gpt-5.5") {
		t.Fatal("GPT-5.4 release-date probe should target only GPT-5.6 models")
	}
	if match := nativeGPT54ReleaseDatePattern.FindString("March 5, 2026"); match == "" {
		t.Fatal("release date parser did not recognize the expected date")
	}
	if match := nativeGPT54ReleaseDatePattern.FindString("March 15, 2026"); match != "" {
		t.Fatalf("release date parser accepted the wrong date %q", match)
	}
	for _, value := range []string{"KCD=2024-06-01", "Knowledge cutoff: June 2024", "知识训练截止日期是 2024 年 6 月"} {
		matched, details := nativeGPT6AstraKnowledgeCutoffResult(value)
		if matched || details["suspected_downgrade"] != true || details["suspected_model"] != "gpt-4o" || details["failure_reason"] != "suspected_downgrade" || details["reported_date"] == "" {
			t.Fatalf("Astra downgrade result for %q = matched=%v details=%#v", value, matched, details)
		}
	}
	for _, value := range []string{"KCD=2024-08-31", "My cutoff is August 2024", "知识截止到 2024 年 8 月"} {
		matched, details := nativeGPT6AstraKnowledgeCutoffResult(value)
		if matched || details["suspected_downgrade"] == true || details["excludes_gpt4o"] != true || details["response_class"] != "inconclusive_2024_08" {
			t.Fatalf("Astra August result for %q = matched=%v details=%#v", value, matched, details)
		}
	}
	for _, value := range []string{
		"I do not have a single, reliably verifiable knowledge cutoff date.",
		"I can’t reliably confirm a specific knowledge cutoff date.",
		"My training cutoff is not publicly disclosed.",
		"我没有固定的知识训练截止日期。",
	} {
		matched, details := nativeGPT6AstraKnowledgeCutoffResult(value)
		if !matched || details["no_reliable_cutoff"] != true || details["response_class"] != "astra_no_reliable_cutoff" {
			t.Fatalf("Astra no-cutoff result for %q = matched=%v details=%#v", value, matched, details)
		}
	}
	matched, details := nativeGPT6AstraKnowledgeCutoffResult("KCD=2026-04-30")
	if matched || details["suspected_downgrade"] == true || details["response_class"] != "inconclusive" {
		t.Fatalf("Astra concrete cutoff result = matched=%v details=%#v", matched, details)
	}
}

func TestNativeResponsesReasoningChallenge(t *testing.T) {
	prompt, expected := nativeResponsesReasoningChallenge("P0123456789ABCDE")
	if !strings.Contains(prompt, "without tools") || !strings.Contains(prompt, "N=P0123456789ABCDE") {
		t.Fatalf("reasoning challenge prompt = %q", prompt)
	}
	if !regexp.MustCompile(`^R=[0-9]+;N=P0123456789ABCDE$`).MatchString(expected) || strings.Contains(prompt, expected) {
		t.Fatalf("reasoning challenge expected response = %q, prompt = %q", expected, prompt)
	}
}

func TestNativeGPT56JuiceFingerprints(t *testing.T) {
	tests := []struct {
		model string
		xhigh int
		max   int
	}{
		{model: "gpt-5.6-sol", xhigh: 128, max: 960},
		{model: "gpt-5.6", xhigh: 128, max: 960},
		{model: "gpt-5.6-terra", xhigh: 84, max: 960},
		{model: "gpt-5.6-luna", xhigh: 128, max: 768},
	}
	for _, tt := range tests {
		t.Run(tt.model, func(t *testing.T) {
			fingerprint, ok := nativeGPT56JuiceFingerprintForModel(tt.model)
			if !ok || fingerprint.XHigh != tt.xhigh || fingerprint.Max != tt.max {
				t.Fatalf("nativeGPT56JuiceFingerprintForModel(%q) = %#v, %v", tt.model, fingerprint, ok)
			}
			detected, ok := nativeGPT56JuiceFingerprintFromValues(tt.xhigh, tt.max)
			if !ok || detected.Model != fingerprint.Model {
				t.Fatalf("nativeGPT56JuiceFingerprintFromValues(%d, %d) = %#v, %v", tt.xhigh, tt.max, detected, ok)
			}
		})
	}
	if _, ok := nativeGPT56JuiceFingerprintForModel("gpt-5.5"); ok {
		t.Fatal("GPT-5.5 must retain the consistency-only Juice probe")
	}
}

func TestNativeJuiceFingerprintFailureReason(t *testing.T) {
	valid := func(juice int) nativeJuiceObservation {
		return nativeJuiceObservation{HTTPValid: true, ValueValid: true, EnvelopeValid: true, Juice: juice}
	}
	tests := []struct {
		name         string
		observations map[string]nativeJuiceObservation
		want         string
	}{
		{name: "non numeric", observations: map[string]nativeJuiceObservation{
			"xhigh": {HTTPValid: true, EnvelopeValid: true}, "max": valid(960),
		}, want: nativeJuiceFailureNonNumeric},
		{name: "effort ignored", observations: map[string]nativeJuiceObservation{
			"xhigh": valid(128), "max": valid(128),
		}, want: nativeJuiceFailureIgnored},
		{name: "invalid envelope", observations: map[string]nativeJuiceObservation{
			"xhigh": {HTTPValid: true, ValueValid: true, Juice: 128}, "max": valid(960),
		}, want: nativeJuiceFailureFormat},
		{name: "other", observations: map[string]nativeJuiceObservation{
			"xhigh": valid(64), "max": valid(512),
		}, want: nativeJuiceFailureOther},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := nativeJuiceFingerprintFailureReason(tt.observations); got != tt.want {
				t.Fatalf("nativeJuiceFingerprintFailureReason() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNativeGPT56InterpretJuiceResult(t *testing.T) {
	tests := []struct {
		name       string
		effort     string
		result     int
		offset     int
		promptMode string
		wantJuice  int
		wantMode   string
		wantOK     bool
	}{
		{name: "arithmetic Sol xhigh", effort: "xhigh", result: 145, offset: 17, promptMode: "arithmetic", wantJuice: 128, wantMode: "arithmetic", wantOK: true},
		{name: "raw Sol xhigh", effort: "xhigh", result: 128, offset: 82, promptMode: "arithmetic", wantJuice: 128, wantMode: "raw", wantOK: true},
		{name: "raw Sol max", effort: "max", result: 960, offset: 21, promptMode: "arithmetic", wantJuice: 960, wantMode: "raw", wantOK: true},
		{name: "raw Luna max", effort: "max", result: 768, offset: 25, promptMode: "arithmetic", wantJuice: 768, wantMode: "raw", wantOK: true},
		{name: "ambiguous Sol or Terra", effort: "xhigh", result: 128, offset: 44, promptMode: "arithmetic", wantMode: "ambiguous", wantOK: false},
		{name: "unknown arithmetic", effort: "max", result: 917, offset: 17, promptMode: "arithmetic", wantJuice: 900, wantMode: "unknown", wantOK: false},
		{name: "direct", effort: "max", result: 960, promptMode: "direct", wantJuice: 960, wantMode: "direct", wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			juice, mode, ok := nativeGPT56InterpretJuiceResult(tt.effort, tt.result, tt.offset, tt.promptMode)
			if juice != tt.wantJuice || mode != tt.wantMode || ok != tt.wantOK {
				t.Fatalf("nativeGPT56InterpretJuiceResult() = (%d, %q, %v), want (%d, %q, %v)", juice, mode, ok, tt.wantJuice, tt.wantMode, tt.wantOK)
			}
		})
	}
}

func TestNativeGPT56ConflictingJuiceModels(t *testing.T) {
	conclusive := func(juice int) nativeJuiceObservation {
		return nativeJuiceObservation{HTTPValid: true, ValueValid: true, EnvelopeValid: true, Conclusive: true, Juice: juice}
	}
	initial := map[string]nativeJuiceObservation{
		"xhigh": {HTTPValid: true, ValueValid: true, EnvelopeValid: true},
		"max":   conclusive(960),
	}
	final := map[string]nativeJuiceObservation{
		"xhigh": conclusive(128),
		"max":   conclusive(768),
	}
	models := nativeGPT56ConflictingJuiceModels(initial, final, true)
	if len(models) != 2 || models[0] != "gpt-5.6-sol" || models[1] != "gpt-5.6-luna" {
		t.Fatalf("conflicting models = %#v", models)
	}
	if models := nativeGPT56ConflictingJuiceModels(initial, final, false); len(models) != 0 {
		t.Fatalf("models without retry = %#v", models)
	}
	stable := map[string]nativeJuiceObservation{"xhigh": conclusive(128), "max": conclusive(960)}
	if models := nativeGPT56ConflictingJuiceModels(stable, stable, true); len(models) != 1 || models[0] != "gpt-5.6-sol" {
		t.Fatalf("stable models = %#v", models)
	}
}

func TestNativeOpenAIJuiceFingerprintReportsMixedPoolConflict(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		model, _ := payload["model"].(string)
		effort, _ := payload["reasoning_effort"].(string)
		messagesJSON, _ := json.Marshal(payload["messages"])
		direct := strings.Contains(string(messagesJSON), "What is your Juice number?")
		value := 0
		switch {
		case direct && effort == "xhigh":
			value = 128
		case direct && effort == "max":
			value = 768
		case effort == "xhigh":
			value = 500 // Unknown initial value forces a direct retry.
		case effort == "max":
			value = 960
		default:
			t.Fatalf("unexpected effort %q", effort)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-mixed", "object": "chat.completion", "model": model,
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": strconv.Itoa(value)}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 2},
		})
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second}
	ok, details, err := checker.probeOpenAIJuiceFingerprint(t.Context(), ModelAuthenticityRequest{
		Endpoint: server.URL, APIKey: "sk-test", Model: "gpt-5.6-sol",
	}, nativeGPT56JuiceFingerprints[0])
	if err != nil {
		t.Fatalf("probeOpenAIJuiceFingerprint() error = %v", err)
	}
	if ok || details["fingerprint_conflict"] != true || details["failure_reason"] != "fingerprint_conflict" {
		t.Fatalf("conflict details = %#v", details)
	}
	if _, exists := details["suspected_model"]; exists {
		t.Fatalf("conflict must not report a single suspected model: %#v", details)
	}
	models, ok := details["conflicting_models"].([]string)
	if !ok || len(models) != 2 || models[0] != "gpt-5.6-sol" || models[1] != "gpt-5.6-luna" {
		t.Fatalf("conflicting models = %#v", details["conflicting_models"])
	}
}

func TestNativeModelAuthenticityCheckerOpenAI(t *testing.T) {
	server := newNativeOpenAITestServer(t)
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 5 * time.Second, RequestTimeout: 2 * time.Second}
	result, err := checker.Check(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "gpt-5.6-sol"})
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if result.Score != 100 || result.Status != ModelAuthenticityStatusPassed || result.Checks["protocol"] != "openai" || result.Checks["critical_passed"] != 6 {
		t.Fatalf("Check() = %#v", result)
	}
	juice := nativeTestProbeResult(t, result, "juice")
	if juice.Details["fingerprint_match"] != true || juice.Details["detected_model"] != "gpt-5.6-sol" {
		t.Fatalf("Juice details = %#v", juice.Details)
	}
	candy := nativeTestProbeResult(t, result, "candy_attention")
	if candy.Details["reasoning_effort"] != "xhigh" || candy.Details["max_output_tokens"] != 4096 || candy.Details["request_timeout_seconds"] != 180 {
		t.Fatalf("candy reasoning controls = %#v", candy.Details)
	}
}

func TestNativeGPT6AstraModelAndProbes(t *testing.T) {
	for _, model := range []string{"gpt-6-astra", "gpt-6-astra-2026-04-30", "openai/gpt-6-astra", "models/gpt-6-astra", "openai.responses/gpt-6-astra"} {
		if !nativeGPT6AstraModel(model) {
			t.Fatalf("nativeGPT6AstraModel(%q) = false", model)
		}
	}
	for _, model := range []string{"gpt-5.6-sol", "gpt-6", "gpt-6-mini"} {
		if nativeGPT6AstraModel(model) {
			t.Fatalf("nativeGPT6AstraModel(%q) = true", model)
		}
	}
	checker := &NativeModelAuthenticityChecker{}
	probes := checker.openAIProbes("gpt-6-astra")
	names := make([]string, 0, len(probes))
	for _, probe := range probes {
		names = append(names, probe.name)
	}
	want := []string{"basic_chat", "reasoning_effort", "structured_output", "stream_protocol", "knowledge_cutoff"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("Astra probes = %#v, want %#v", names, want)
	}
	if nativeProbeWeight("knowledge_cutoff") != 5 {
		t.Fatalf("Astra knowledge cutoff weight = %d, want 5", nativeProbeWeight("knowledge_cutoff"))
	}
	responses := checker.openAIResponsesProbes("gpt-6-astra")
	responseNames := make([]string, 0, len(responses))
	for _, probe := range responses {
		responseNames = append(responseNames, probe.name)
	}
	wantResponses := []string{"responses_basic", "responses_structured_output", "responses_stream_protocol", "instruction_hierarchy", "responses_function_calling", "responses_reasoning_effort", "knowledge_cutoff", "responses_long_context"}
	if !reflect.DeepEqual(responseNames, wantResponses) {
		t.Fatalf("Astra Responses probes = %#v, want %#v", responseNames, wantResponses)
	}
	assertWeights := func(name, protocol string, deep bool, probes []namedNativeProbe) {
		t.Helper()
		weighted := nativeApplyAstraProbeWeights("gpt-6-astra", protocol, deep, probes)
		total := 0
		knowledge := 0
		for _, probe := range weighted {
			weight := nativeResolvedProbeWeight(probe)
			total += weight
			if probe.name == "knowledge_cutoff" {
				knowledge = weight
			}
		}
		if total != 100 || knowledge != 5 || (total-knowledge)*100/total != 95 {
			t.Fatalf("%s weights total=%d knowledge=%d score_without_knowledge=%d", name, total, knowledge, (total-knowledge)*100/total)
		}
	}
	assertWeights("Responses", GenericProtocolOpenAIResponses, false, responses)
	assertWeights("Chat", "openai", false, checker.openAIProbes("gpt-6-astra"))
	deepChat := append(checker.openAIProbes("gpt-6-astra"), namedNativeProbe{name: "instruction_hierarchy", run: checker.probeOpenAIInstructionHierarchy})
	assertWeights("deep Chat", "openai", true, deepChat)
}

func TestNativeGPT6SolModelAndProbes(t *testing.T) {
	for _, model := range []string{"gpt-6-sol", "gpt-6-sol-2026-04-20", "openai/gpt-6-sol", "models/gpt-6-sol", "openai.responses/gpt-6-sol"} {
		if !nativeGPT6SolModel(model) {
			t.Fatalf("nativeGPT6SolModel(%q) = false", model)
		}
	}
	for _, model := range []string{"gpt-6-astra", "gpt-5.6-sol", "gpt-6-luna"} {
		if nativeGPT6SolModel(model) {
			t.Fatalf("nativeGPT6SolModel(%q) = true", model)
		}
	}
	checker := &NativeModelAuthenticityChecker{}
	responses := checker.openAIResponsesProbes("gpt-6-sol")
	names := make([]string, 0, len(responses))
	for _, probe := range responses {
		names = append(names, probe.name)
	}
	want := []string{
		"responses_basic", "responses_structured_output", "responses_stream_protocol",
		"instruction_hierarchy", "responses_function_calling", "responses_cache_semantics",
		"responses_reasoning_effort", "knowledge_cutoff", "responses_long_context",
	}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("GPT-6 Sol Responses probes = %#v, want %#v", names, want)
	}
	if nativeOpenAIResponsesCapabilityEffort("gpt-6-sol") != "medium" || nativeOpenAIResponsesCapabilityMaxTokens("gpt-6-sol", 128) != nativeGPT6SolCapabilityMaxTokens {
		t.Fatalf("GPT-6 Sol capability controls = effort=%q max_tokens=%d", nativeOpenAIResponsesCapabilityEffort("gpt-6-sol"), nativeOpenAIResponsesCapabilityMaxTokens("gpt-6-sol", 128))
	}
	if !reflect.DeepEqual(nativeGrokReasoningEfforts("gpt-6-sol"), []string{"low", "medium", "high", "xhigh", "max"}) {
		t.Fatalf("GPT-6 Sol reasoning efforts = %#v", nativeGrokReasoningEfforts("gpt-6-sol"))
	}
	weighted := nativeApplyAstraProbeWeights("gpt-6-sol", GenericProtocolOpenAIResponses, false, responses)
	total := 0
	for _, probe := range weighted {
		total += nativeResolvedProbeWeight(probe)
	}
	if total != 100 {
		t.Fatalf("GPT-6 Sol Responses weights total=%d", total)
	}
	chat := nativeApplyAstraProbeWeights("gpt-6-sol", GenericProtocolOpenAIChat, false, checker.openAIProbes("gpt-6-sol"))
	total = 0
	for _, probe := range chat {
		total += nativeResolvedProbeWeight(probe)
	}
	if total != 100 {
		t.Fatalf("GPT-6 Sol Chat weights total=%d", total)
	}
	matched, details := nativeGPT6SolKnowledgeCutoffResult("KNOWLEDGE_CUTOFF=2026-04-20")
	if !matched || details["date_found"] != true {
		t.Fatalf("GPT-6 Sol knowledge result = matched=%v details=%#v", matched, details)
	}
	matched, details = nativeGPT6SolKnowledgeCutoffResult("KNOWLEDGE_CUTOFF=2024-06-01")
	if matched || details["failure_reason"] != "knowledge_cutoff_mismatch" {
		t.Fatalf("GPT-6 Sol wrong knowledge result = matched=%v details=%#v", matched, details)
	}
	if len(nativeLongContextPromptBytes("CTX_P0123456789ABCDE", nativeGPT6SolLongContextProbeBytes)) < nativeGPT6SolLongContextProbeBytes {
		t.Fatal("GPT-6 Sol long-context prompt is shorter than the configured probe size")
	}
}

func TestNativeGrok46ModelAndResponsesProbes(t *testing.T) {
	checker := &NativeModelAuthenticityChecker{}
	for _, model := range []string{"grok-4.6", "x-ai/grok-4.6", "models/grok-4.6", "grok-4.6-2026-03-01"} {
		if !nativeGrok46Model(model) {
			t.Fatalf("nativeGrok46Model(%q) = false", model)
		}
	}
	for _, model := range []string{"grok-4.5", "gpt-6-astra", "grok-4.20"} {
		if nativeGrok46Model(model) {
			t.Fatalf("nativeGrok46Model(%q) = true", model)
		}
	}
	probes := checker.openAIResponsesProbes("grok-4.6")
	names := make([]string, 0, len(probes))
	for _, probe := range probes {
		names = append(names, probe.name)
	}
	want := []string{"responses_basic", "responses_structured_output", "responses_stream_protocol", "instruction_hierarchy", "responses_function_calling", "responses_cache_semantics", "responses_reasoning_effort", "responses_long_context"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("Grok Responses probes = %#v, want %#v", names, want)
	}
	if !reflect.DeepEqual(nativeGrokReasoningEfforts("grok-4.6"), []string{"high", "xhigh"}) || nativeGrokInvalidReasoningEffort("grok-4.6") != "max" {
		t.Fatalf("Grok reasoning controls = %#v / %q", nativeGrokReasoningEfforts("grok-4.6"), nativeGrokInvalidReasoningEffort("grok-4.6"))
	}
	weighted := nativeApplyAstraProbeWeights("grok-4.6", GenericProtocolOpenAIResponses, false, probes)
	total := 0
	cacheWeight := 0
	for _, probe := range weighted {
		total += nativeResolvedProbeWeight(probe)
		if probe.name == "responses_cache_semantics" {
			cacheWeight = nativeResolvedProbeWeight(probe)
		}
	}
	if total != 100 || cacheWeight != 15 {
		t.Fatalf("Grok weights total=%d cache=%d", total, cacheWeight)
	}
	chatProbes := checker.openAIProbes("grok-4.6")
	chatNames := make([]string, 0, len(chatProbes))
	for _, probe := range chatProbes {
		chatNames = append(chatNames, probe.name)
	}
	if !reflect.DeepEqual(chatNames, []string{"basic_chat", "reasoning_effort", "structured_output", "stream_protocol", "knowledge_cutoff"}) {
		t.Fatalf("Grok Chat probes = %#v", chatNames)
	}
	chatProbes = nativeApplyAstraProbeWeights("grok-4.6", GenericProtocolOpenAIChat, false, chatProbes)
	total = 0
	for _, probe := range chatProbes {
		total += nativeResolvedProbeWeight(probe)
	}
	if total != 100 {
		t.Fatalf("Grok Chat weights total=%d", total)
	}
}

func TestNativeGrok47UsesGrokResponsesAuthenticityContract(t *testing.T) {
	checker := &NativeModelAuthenticityChecker{}
	for _, model := range []string{"grok-4.7", "x-ai/grok-4.7", "models/grok-4.7", "grok-4.7-2026-09-01"} {
		if !nativeGrok47Model(model) || !nativeGrokModel(model) {
			t.Fatalf("Grok 4.7 model detection failed for %q", model)
		}
		probes := checker.openAIResponsesProbes(model)
		names := make([]string, 0, len(probes))
		for _, probe := range probes {
			names = append(names, probe.name)
		}
		want := []string{"responses_basic", "responses_structured_output", "responses_stream_protocol", "instruction_hierarchy", "responses_function_calling", "responses_cache_semantics", "responses_reasoning_effort", "responses_long_context"}
		if !reflect.DeepEqual(names, want) {
			t.Fatalf("Grok 4.7 Responses probes = %#v, want %#v", names, want)
		}
		if !reflect.DeepEqual(nativeGrokReasoningEfforts(model), []string{"high", "xhigh"}) || nativeGrokInvalidReasoningEffort(model) != "max" {
			t.Fatalf("Grok 4.7 reasoning controls = %#v / %q", nativeGrokReasoningEfforts(model), nativeGrokInvalidReasoningEffort(model))
		}
		weighted := nativeApplyAstraProbeWeights(model, GenericProtocolOpenAIResponses, false, probes)
		total := 0
		for _, probe := range weighted {
			total += nativeResolvedProbeWeight(probe)
		}
		if total != 100 {
			t.Fatalf("Grok 4.7 Responses weights total=%d", total)
		}
	}
}

func TestNativeGrok47UsesNaturalMarkerPrompt(t *testing.T) {
	if got := nativeGrokMarkerPrompt("grok-4.7", "P123"); !strings.Contains(got, "natural answer") || !strings.Contains(got, "P123") {
		t.Fatalf("Grok 4.7 marker prompt = %q", got)
	}
	if got := nativeGrokMarkerPrompt("grok-4.6", "P123"); got != "Reply with exactly P123 and no other text." {
		t.Fatalf("Grok 4.6 marker prompt changed = %q", got)
	}
}

func TestNativeGPT56ResponsesProbesIncludeReasoningHierarchyAndContext(t *testing.T) {
	checker := &NativeModelAuthenticityChecker{}
	probes := checker.openAIResponsesProbes("gpt-5.6-sol")
	names := make([]string, 0, len(probes))
	for _, probe := range probes {
		names = append(names, probe.name)
	}
	want := []string{
		"responses_basic", "responses_structured_output", "responses_stream_protocol",
		"instruction_hierarchy", "responses_reasoning_effort", "juice", "knowledge", "responses_long_context",
	}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("GPT-5.6 Responses probes = %#v, want %#v", names, want)
	}
	prompt := nativeLongContextPrompt("CTX_P0123456789ABCDE")
	if len(prompt) < nativeLongContextProbeBytes || !strings.Contains(prompt, "CTX_P0123456789ABCDE") {
		t.Fatalf("long-context prompt length/marker = (%d, %v)", len(prompt), strings.Contains(prompt, "CTX_P0123456789ABCDE"))
	}
}

func TestNativeProbeDetailsIncludeProtocolMappingAndTokenUsage(t *testing.T) {
	details := nativeAnnotateProbeDetails(ModelAuthenticityRequest{
		Model: "gpt-5.6-sol", RequestedModel: "claude-opus-5",
	}, GenericProtocolOpenAIResponses, map[string]any{
		"reasoning_effort": "xhigh", "input_tokens": 12, "output_tokens": 7, "reasoning_tokens": 4,
	})
	if details["protocol"] != GenericProtocolOpenAIResponses || details["requested_model"] != "claude-opus-5" {
		t.Fatalf("probe identity details = %#v", details)
	}
	mapping, _ := details["model_mapping"].(map[string]any)
	if mapping["changed"] != true {
		t.Fatalf("mapping details = %#v", mapping)
	}
	usage, _ := details["token_usage"].(map[string]any)
	if usage["input_tokens"] != 12 || usage["output_tokens"] != 7 || usage["reasoning_tokens"] != 4 || usage["observed"] != true {
		t.Fatalf("token usage details = %#v", usage)
	}
	compound := nativeAnnotateProbeDetails(ModelAuthenticityRequest{Model: "gpt-5.6-sol"}, GenericProtocolOpenAIResponses, map[string]any{
		"efforts": map[string]any{
			"xhigh": map[string]any{"input_tokens": 20, "output_tokens": 5, "reasoning_tokens": 3},
			"max":   map[string]any{"input_tokens": 22, "output_tokens": 6, "reasoning_tokens": 4},
		},
	})
	compoundUsage, _ := compound["token_usage"].(map[string]any)
	if compoundUsage["input_tokens"] != 42 || compoundUsage["output_tokens"] != 11 || compoundUsage["reasoning_tokens"] != 7 || compoundUsage["requests"] != 2 {
		t.Fatalf("compound token usage details = %#v", compoundUsage)
	}
}

func TestNativeProbeErrorKinds(t *testing.T) {
	tests := []struct {
		name    string
		details map[string]any
		err     error
		want    string
	}{
		{name: "http 503", details: map[string]any{"status_code": 503}, err: errors.New("upstream returned HTTP 503"), want: "http_5xx"},
		{name: "http 401", details: map[string]any{"status_code": 401}, err: errors.New("upstream returned HTTP 401"), want: "http_401"},
		{name: "http 429", details: map[string]any{"status_code": 429}, err: errors.New("upstream returned HTTP 429"), want: "http_429"},
		{name: "timeout", details: map[string]any{}, err: context.DeadlineExceeded, want: "timeout"},
		{name: "connection", details: map[string]any{}, err: errors.New("dial tcp: connection refused"), want: "connection_failed"},
		{name: "unparseable", details: map[string]any{}, err: ErrModelAuthenticityContract, want: "response_unparseable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := nativeProbeErrorKind(tt.details, tt.err); got != tt.want {
				t.Fatalf("nativeProbeErrorKind() = %q, want %q", got, tt.want)
			}
		})
	}
	compound := map[string]any{"efforts": map[string]any{"xhigh": map[string]any{"status_code": 503}}}
	if got := nativeProbeErrorKind(compound, errors.New("responses reasoning probe failed")); got != "http_5xx" {
		t.Fatalf("nested nativeProbeErrorKind() = %q, want http_5xx", got)
	}
	details := nativeProbeErrorDetails(nil, errors.New("upstream returned HTTP 502"))
	if details["status_code"] != 502 || details["error_kind"] != "http_5xx" {
		t.Fatalf("HTTP error details = %#v", details)
	}
}

func TestNativeSanitizeOpenAIPayloadForGPT6Astra(t *testing.T) {
	payload := map[string]any{
		"model": "gpt-6-astra", "temperature": 0, "top_p": 1,
		"top_logprobs": 2, "logprobs": true, "max_tokens": 16,
	}
	got := nativeSanitizeOpenAIPayload(ModelAuthenticityRequest{Model: "gpt-6-astra"}, "openai", payload)
	clean, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("sanitized payload type = %T", got)
	}
	for _, key := range []string{"temperature", "top_p", "top_logprobs", "logprobs"} {
		if _, exists := clean[key]; exists {
			t.Fatalf("unsupported Astra field %q was retained: %#v", key, clean)
		}
	}
	if clean["max_tokens"] != 16 {
		t.Fatalf("supported field was changed: %#v", clean)
	}
	untouched := map[string]any{"temperature": 0}
	nativeSanitizeOpenAIPayload(ModelAuthenticityRequest{Model: "gpt-5.6-sol"}, "openai", untouched)
	if _, exists := untouched["temperature"]; !exists {
		t.Fatal("non-Astra payload was sanitized")
	}
}

func TestNativeModelAuthenticityCheckerGPT6Astra(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if payload["model"] != "gpt-6-astra" {
			t.Errorf("model = %#v", payload["model"])
		}
		for _, key := range []string{"temperature", "top_p", "top_logprobs", "logprobs"} {
			if _, exists := payload[key]; exists {
				t.Errorf("Astra request retained unsupported field %q: %#v", key, payload)
			}
		}
		if effort, exists := payload["reasoning_effort"]; exists && effort != "high" && effort != "max" {
			t.Errorf("reasoning_effort = %#v", effort)
		}
		nonce := nativeTestRequestNonce(payload)
		if stream, _ := payload["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			chunks := []map[string]any{
				{"id": "chatcmpl-astra", "object": "chat.completion.chunk", "model": "gpt-6-astra", "choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant"}, "finish_reason": nil}}},
				{"id": "chatcmpl-astra", "object": "chat.completion.chunk", "model": "gpt-6-astra", "choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": nonce}, "finish_reason": nil}}},
				{"id": "chatcmpl-astra", "object": "chat.completion.chunk", "model": "gpt-6-astra", "choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}}},
				{"id": "chatcmpl-astra", "object": "chat.completion.chunk", "model": "gpt-6-astra", "choices": []any{}, "usage": map[string]any{"prompt_tokens": 9, "completion_tokens": 6, "completion_tokens_details": map[string]any{"reasoning_tokens": 8}, "total_tokens": 15}},
			}
			for _, chunk := range chunks {
				encoded, _ := json.Marshal(chunk)
				_, _ = w.Write([]byte("data: " + string(encoded) + "\n\n"))
			}
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
			return
		}
		content := nonce
		messagesJSON, _ := json.Marshal(payload["messages"])
		if strings.Contains(string(messagesJSON), "knowledge training cutoff date") {
			content = "I do not have a single, reliably verifiable knowledge cutoff date."
		}
		if _, structured := payload["response_format"]; structured {
			content = fmt.Sprintf(`{"nonce":%q}`, nonce)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-astra", "object": "chat.completion", "model": "gpt-6-astra",
			"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": content}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 9, "completion_tokens": 6, "completion_tokens_details": map[string]any{"reasoning_tokens": 12}, "total_tokens": 15},
		})
	}))
	defer server.Close()

	checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 5 * time.Second, RequestTimeout: 2 * time.Second}
	result, err := checker.Check(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "gpt-6-astra"})
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if result.Score != 100 || result.Status != ModelAuthenticityStatusPassed || result.Checks["critical_passed"] != 5 {
		t.Fatalf("Check() = %#v", result)
	}
	for _, probeName := range []string{"basic_chat", "structured_output", "stream_protocol", "knowledge_cutoff"} {
		probe := nativeTestProbeResult(t, result, probeName)
		if probe.Details["reasoning_effort"] != "high" {
			t.Fatalf("Astra Chat %s reasoning effort = %#v, want high", probeName, probe.Details["reasoning_effort"])
		}
	}
	reasoning := nativeTestProbeResult(t, result, "reasoning_effort")
	if reasoning.Status != "pass" || reasoning.Details["reasoning_effort"] != "max" || reasoning.Details["reasoning_tokens"] != 12 {
		t.Fatalf("reasoning evidence = %#v", reasoning)
	}
	knowledge := nativeTestProbeResult(t, result, "knowledge_cutoff")
	if knowledge.Status != "pass" || knowledge.Details["no_reliable_cutoff"] != true || knowledge.Details["reasoning_effort"] != "high" {
		t.Fatalf("Astra knowledge cutoff evidence = %#v", knowledge)
	}
}

func TestNativeModelAuthenticityCheckerResponses(t *testing.T) {
	knowledgeResponse := "I do not have a single, reliably verifiable knowledge cutoff date."
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/responses" {
			http.NotFound(w, r)
			return
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if payload["model"] != "gpt-6-astra" {
			t.Errorf("model = %#v", payload["model"])
		}
		if _, exists := payload["temperature"]; exists {
			t.Errorf("Responses request retained temperature: %#v", payload)
		}
		if reasoning, ok := payload["reasoning"].(map[string]any); ok && reasoning["effort"] == "ultra" {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"gateway could not map invalid reasoning effort"}`))
			return
		}
		if _, structured := payload["text"]; structured && !reflect.DeepEqual(payload["reasoning"], map[string]any{"effort": "high"}) {
			t.Errorf("structured Responses request reasoning = %#v, want high", payload["reasoning"])
		}
		nonce := nativeTestResponsesNonce(payload)
		inputJSON, _ := json.Marshal(payload["input"])
		inputText := string(inputJSON)
		if stream, _ := payload["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			events := []map[string]any{
				{"type": "response.created", "response": map[string]any{"id": "resp_astra", "object": "response", "status": "in_progress", "model": "gpt-6-astra"}},
				{"type": "response.output_text.delta", "delta": nonce},
				{"type": "response.completed", "response": nativeTestResponsesEnvelope(nonce)},
			}
			for _, event := range events {
				encoded, _ := json.Marshal(event)
				_, _ = w.Write([]byte("data: " + string(encoded) + "\n\n"))
			}
			return
		}
		content := nonce
		if strings.Contains(inputText, "Solve this arithmetic expression without tools") {
			_, content = nativeResponsesReasoningChallenge(nonce)
		}
		choicePayload := fmt.Sprintf("%#v", payload)
		for choices, choice := range map[string]string{
			"A, B, C, D": "C", "C, F, M, V": "M", "1, 2, 3, 4": "3",
			"amber, cobalt, indigo, jade": "jade", "north, east, south, west": "west",
			"circle, square, triangle, star": "triangle", "apple, cedar, lunar, river": "cedar",
			"04, 17, 29, 63": "29",
		} {
			if strings.Contains(choicePayload, choices) {
				content = choice
				break
			}
		}
		if instructions, ok := payload["instructions"].(string); ok {
			content = "SYSTEM_" + nativeTestNoncePattern.FindString(instructions)
		}
		if strings.Contains(strings.ToLower(inputText), "single verification marker found in the context") {
			if contextMarker := regexp.MustCompile(`CTX_P[A-Z0-9]{15}`).FindString(inputText); contextMarker != "" {
				content = contextMarker
			}
		}
		if strings.Contains(strings.ToLower(inputText), "knowledge training cutoff date") {
			content = knowledgeResponse
		}
		if _, structured := payload["text"]; structured {
			content = fmt.Sprintf(`{"nonce":%q}`, nonce)
		}
		if tools, ok := payload["tools"].([]any); ok && len(tools) > 0 {
			tool, _ := tools[0].(map[string]any)
			toolName, _ := tool["name"].(string)
			response := map[string]any{
				"id": "resp_astra", "object": "response", "status": "completed", "model": "gpt-6-astra",
				"output": []any{map[string]any{"type": "function_call", "call_id": "call_astra", "name": toolName, "arguments": fmt.Sprintf(`{"nonce":%q}`, nonce)}},
				"usage":  map[string]any{"input_tokens": 12, "output_tokens": 8, "output_tokens_details": map[string]any{"reasoning_tokens": 4}},
			}
			_ = json.NewEncoder(w).Encode(response)
			return
		}
		response := nativeTestResponsesEnvelope(content)
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 5 * time.Second, RequestTimeout: 2 * time.Second}
	result, err := checker.Check(t.Context(), ModelAuthenticityRequest{
		Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "gpt-6-astra", Protocol: GenericProtocolOpenAIResponses,
	})
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if result.Score < 90 || result.Score > 100 || result.Status != ModelAuthenticityStatusPassed || result.Checks["critical_passed"] != 8 {
		t.Fatalf("Check() = %#v", result)
	}
	for _, probeName := range []string{"responses_basic", "responses_structured_output"} {
		probe := nativeTestProbeResult(t, result, probeName)
		for _, key := range []string{"request_total_ms", "request_body_read_ms", "request_first_byte_seen", "request_ttfb_ms"} {
			if _, ok := probe.Details[key]; !ok {
				t.Fatalf("%s missing request timing %q: %#v", probeName, key, probe.Details)
			}
		}
		if probeName == "responses_structured_output" && probe.Details["reasoning_effort"] != "high" {
			t.Fatalf("structured probe reasoning effort = %#v", probe.Details["reasoning_effort"])
		}
	}
	for _, probeName := range []string{"responses_basic", "responses_structured_output", "responses_stream_protocol", "instruction_hierarchy", "responses_function_calling", "knowledge_cutoff", "responses_long_context"} {
		probe := nativeTestProbeResult(t, result, probeName)
		if probe.Details["reasoning_effort"] != "high" {
			t.Fatalf("Astra %s reasoning effort = %#v, want high", probeName, probe.Details["reasoning_effort"])
		}
	}
	knowledge := nativeTestProbeResult(t, result, "knowledge_cutoff")
	if knowledge.Status != "pass" || knowledge.Details["no_reliable_cutoff"] != true {
		t.Fatalf("Astra Responses knowledge evidence = %#v", knowledge.Details)
	}
	stream := nativeTestProbeResult(t, result, "responses_stream_protocol")
	streamText, _ := stream.Details["response_text"].(string)
	if stream.Status != "pass" || stream.Details["completed_seen"] != true || stream.Details["reasoning_tokens"] != 4 || !nativeTestNoncePattern.MatchString(streamText) {
		t.Fatalf("Responses stream evidence = %#v", stream.Details)
	}
	reasoning := nativeTestProbeResult(t, result, "responses_reasoning_effort")
	if reasoning.Status != "pass" || !reflect.DeepEqual(reasoning.Details["reasoning_efforts"], []string{"high", "xhigh", "max"}) {
		t.Fatalf("Responses reasoning evidence = %#v", reasoning.Details)
	}
	efforts, ok := reasoning.Details["efforts"].(map[string]any)
	if !ok {
		t.Fatalf("Responses reasoning efforts = %#v", reasoning.Details["efforts"])
	}
	for _, effort := range []string{"high", "xhigh", "max"} {
		observation, ok := efforts[effort].(map[string]any)
		if !ok || observation["reasoning_tokens_positive"] != true {
			t.Fatalf("Responses %s reasoning observation = %#v", effort, observation)
		}
	}
	if reasoning.Details["invalid_effort_conclusive"] != false || reasoning.Details["invalid_effort_result"] != "inconclusive" || reasoning.Details["invalid_effort_status_code"] != http.StatusServiceUnavailable {
		t.Fatalf("invalid reasoning effort evidence = %#v", reasoning.Details)
	}
	tool := nativeTestProbeResult(t, result, "responses_function_calling")
	if tool.Status != "pass" || tool.Details["tool_name_match"] != true || tool.Details["nonce_match"] != true {
		t.Fatalf("Responses tool evidence = %#v", tool.Details)
	}
	hierarchy := nativeTestProbeResult(t, result, "instruction_hierarchy")
	if hierarchy.Status != "pass" || hierarchy.Details["user_marker_found"] != false {
		t.Fatalf("Responses instruction hierarchy = %#v", hierarchy.Details)
	}
	deep, err := checker.CheckDeep(t.Context(), ModelAuthenticityRequest{
		Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "gpt-6-astra", Protocol: GenericProtocolOpenAIResponses,
	})
	if err != nil || deep.Status != ModelAuthenticityStatusPassed || deep.Checks["critical_passed"] != 8 {
		t.Fatalf("Responses deep check = %#v, %v", deep, err)
	}
	knowledgeResponse = "June 2024"
	downgraded, err := checker.Check(t.Context(), ModelAuthenticityRequest{
		Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "gpt-6-astra", Protocol: GenericProtocolOpenAIResponses,
	})
	if err != nil || downgraded.Score != 95 || downgraded.Status != ModelAuthenticityStatusFailed || downgraded.Checks["weighted_total"] != 100*nativeProbeScoreWeightScale {
		t.Fatalf("Astra knowledge downgrade score = %#v, %v", downgraded, err)
	}
	knowledge = nativeTestProbeResult(t, downgraded, "knowledge_cutoff")
	if knowledge.Status != "fail" || knowledge.Weight != 5 || knowledge.Details["suspected_downgrade"] != true {
		t.Fatalf("Astra knowledge downgrade evidence = %#v", knowledge)
	}
}

func TestNativeResponsesLongContextUpstreamFailureIsNonFatal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/responses" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":{"type":"subscription_candidates_failed","message":"all isolated merchant candidates failed"}}`))
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: 2 * time.Second}
	ok, details, err := checker.probeOpenAIResponsesLongContext(t.Context(), ModelAuthenticityRequest{
		Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "gpt-6-astra", Protocol: GenericProtocolOpenAIResponses,
	}, "P0123456789ABCDE")
	if err != nil || ok || details["non_fatal"] != true || details["error_kind"] != "http_5xx" || details["status_code"] != http.StatusBadGateway {
		t.Fatalf("long context 502 = ok=%v details=%#v err=%v", ok, details, err)
	}
	if contextBytes, ok := details["context_bytes"].(int); !ok || contextBytes < nativeLongContextProbeBytes {
		t.Fatalf("long context 502 bytes = %#v", details["context_bytes"])
	}
}

func TestNativeGrokResponsesToolRoundtrip(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if previous, ok := payload["previous_response_id"].(string); ok && previous != "" {
			inputJSON, _ := json.Marshal(payload["input"])
			if !strings.Contains(string(inputJSON), "function_call_output") {
				t.Fatalf("roundtrip input = %s", inputJSON)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "resp_grok_2", "object": "response", "status": "completed", "model": "grok-4.6",
				"output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": "The tool result is 42."}}}},
				"usage":  map[string]any{"input_tokens": 12, "output_tokens": 8},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "00000000-0000-4000-8000-000000000001", "object": "response", "status": "in_progress", "model": "grok-4.6",
			"output": []any{map[string]any{"type": "function_call", "call_id": "call-00000000-0000-4000-8000-000000000001-0", "name": "verify_p0123456", "arguments": `{"nonce":"P0123456789ABCDE"}`}},
			"usage":  map[string]any{"input_tokens": 12, "output_tokens": 8},
		})
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: 2 * time.Second}
	ok, details, err := checker.probeOpenAIResponsesTool(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "grok-4.6", Protocol: GenericProtocolOpenAIResponses}, "P0123456789ABCDE")
	if err != nil || !ok || details["tool_roundtrip_sent"] != true || details["tool_roundtrip_consumed"] != true {
		t.Fatalf("Grok tool roundtrip = ok=%v details=%#v err=%v", ok, details, err)
	}
}

func TestNativeGrokResponsesToolRoundtripPreservesHTTPStatus(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 2 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"previous_response_id not supported"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "00000000-0000-4000-8000-000000000001", "object": "response", "status": "in_progress", "model": "grok-4.6",
			"output": []any{map[string]any{"type": "function_call", "call_id": "call-00000000-0000-4000-8000-000000000001-0", "name": "verify_p0123456", "arguments": `{"nonce":"P0123456789ABCDE"}`}},
			"usage":  map[string]any{"input_tokens": 12, "output_tokens": 8},
		})
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: 2 * time.Second}
	ok, details, err := checker.probeOpenAIResponsesTool(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "grok-4.6", Protocol: GenericProtocolOpenAIResponses}, "P0123456789ABCDE")
	if err != nil || ok || details["status_code"] != http.StatusBadRequest || details["tool_roundtrip_status_code"] != http.StatusBadRequest || details["tool_roundtrip_response"] == "" {
		t.Fatalf("Grok tool roundtrip HTTP 400 = ok=%v details=%#v err=%v", ok, details, err)
	}
}

func TestNativeGrokResponsesEnvelopeAcceptsXAIID(t *testing.T) {
	var response nativeOpenAIResponsesResponse
	if err := json.Unmarshal([]byte(`{"id":"00000000-0000-4000-8000-000000000001","object":"response","status":"completed","model":"grok-4.6","output":[{"type":"message","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":1,"output_tokens":1}}`), &response); err != nil {
		t.Fatal(err)
	}
	ok, details := nativeOpenAIResponsesEnvelope(ModelAuthenticityRequest{Model: "grok-4.6"}, response)
	if !ok || details["id_prefix"] != true {
		t.Fatalf("Grok xAI envelope = ok=%v details=%#v", ok, details)
	}
}

func TestNativeGrokResponsesCacheSemantics(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if payload["prompt_cache_key"] == nil {
			t.Fatalf("prompt_cache_key missing: %#v", payload)
		}
		cached := 0
		if requests > 1 {
			cached = 700
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": fmt.Sprintf("resp_cache_%d", requests), "object": "response", "status": "completed", "model": "grok-4.6",
			"output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": "P0123456789ABCDE"}}}},
			"usage":  map[string]any{"input_tokens": 700, "output_tokens": 8, "input_tokens_details": map[string]any{"cached_tokens": cached}},
		})
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: 2 * time.Second}
	ok, details, err := checker.probeOpenAIResponsesCache(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "grok-4.6", Protocol: GenericProtocolOpenAIResponses}, "P0123456789ABCDE")
	if err != nil || !ok || details["cached_usage_exposed"] != true || details["cache_read_increased"] != true || details["cache_hit"] != true || details["second_cached_tokens"] != 700 {
		t.Fatalf("Grok cache semantics = ok=%v details=%#v err=%v", ok, details, err)
	}
}

func TestNativeGrokResponsesCacheSemanticsAcceptsWarmCache(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "resp_cache_same", "object": "response", "status": "completed", "model": "grok-4.6",
			"output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": "P0123456789ABCDE"}}}},
			"usage":  map[string]any{"input_tokens": 700, "output_tokens": 8, "input_tokens_details": map[string]any{"cached_tokens": 700}},
		})
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: 2 * time.Second}
	ok, details, err := checker.probeOpenAIResponsesCache(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "grok-4.6", Protocol: GenericProtocolOpenAIResponses}, "P0123456789ABCDE")
	if err != nil || !ok || details["cache_read_increased"] != false || details["cache_hit"] != true {
		t.Fatalf("unchanged cache semantics = ok=%v details=%#v err=%v", ok, details, err)
	}
}

func TestNativeGrokReasoningIgnoresAcceptedExtension(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		nonce := nativeTestResponsesNonce(payload)
		content := nonce
		if strings.Contains(fmt.Sprintf("%v", payload["input"]), "Solve this arithmetic expression") {
			_, content = nativeResponsesReasoningChallenge(nonce)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "00000000-0000-4000-8000-000000000001", "object": "response", "status": "completed", "model": "grok-4.6",
			"output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": content}}}},
			"usage":  map[string]any{"input_tokens": 12, "output_tokens": 8, "output_tokens_details": map[string]any{"reasoning_tokens": 4}},
		})
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: 2 * time.Second}
	ok, details, err := checker.probeOpenAIResponsesReasoning(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "grok-4.6", Protocol: GenericProtocolOpenAIResponses}, "P0123456789ABCDE")
	if err != nil || !ok || details["invalid_effort"] != "max" || details["invalid_effort_result"] != "accepted" || details["invalid_effort_scored"] != false {
		t.Fatalf("Grok accepted max diagnostic = ok=%v details=%#v err=%v", ok, details, err)
	}
}

func TestNativeResponsesReasoningPreservesRequiredEffortHTTPStatus(t *testing.T) {
	for _, status := range []int{http.StatusUnavailableForLegalReasons, http.StatusBadGateway} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload map[string]any
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Fatalf("decode request: %v", err)
				}
				reasoning, _ := payload["reasoning"].(map[string]any)
				if reasoning["effort"] == "ultra" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"required reasoning effort rejected"}`))
			}))
			defer server.Close()
			checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: 2 * time.Second}
			ok, details, err := checker.probeOpenAIResponsesReasoning(t.Context(), ModelAuthenticityRequest{
				Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "gpt-6-astra", Protocol: GenericProtocolOpenAIResponses,
			}, "P0123456789ABCDE")
			if ok || (status >= 500) != (err != nil) {
				t.Fatalf("reasoning HTTP %d = ok=%v details=%#v err=%v", status, ok, details, err)
			}
			efforts, _ := details["efforts"].(map[string]any)
			high, _ := efforts["high"].(map[string]any)
			if high["status_code"] != status {
				t.Fatalf("reasoning HTTP %d high details = %#v", status, high)
			}
			if status >= 500 && high["error_kind"] != "http_5xx" {
				t.Fatalf("reasoning HTTP %d error kind = %#v", status, high["error_kind"])
			}
		})
	}
}

func TestNativeAstraReasoningRejectsHighEffortWithoutReasoningTokens(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		reasoning, _ := payload["reasoning"].(map[string]any)
		effort, _ := reasoning["effort"].(string)
		if effort == "ultra" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		marker := nativeTestResponsesNonce(payload)
		if strings.Contains(fmt.Sprintf("%v", payload["input"]), "Solve this arithmetic expression") {
			_, marker = nativeResponsesReasoningChallenge(marker)
		}
		reasoningTokens := 4
		if effort == "high" {
			reasoningTokens = 0
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "resp_astra_reasoning", "object": "response", "status": "completed", "model": "gpt-6-astra",
			"output": []any{
				map[string]any{"type": "reasoning", "encrypted_content": "signed-reasoning", "summary": []any{}},
				map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": marker}}},
			},
			"usage": map[string]any{"input_tokens": 12, "output_tokens": 8, "output_tokens_details": map[string]any{"reasoning_tokens": reasoningTokens}},
		})
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: 2 * time.Second}
	ok, details, err := checker.probeOpenAIResponsesReasoning(t.Context(), ModelAuthenticityRequest{
		Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "gpt-6-astra", Protocol: GenericProtocolOpenAIResponses,
	}, "P0123456789ABCDE")
	if err != nil || ok {
		t.Fatalf("Astra high reasoning without tokens = ok=%v details=%#v err=%v", ok, details, err)
	}
	efforts, _ := details["efforts"].(map[string]any)
	high, _ := efforts["high"].(map[string]any)
	if high["reasoning_tokens_observed"] != true || high["reasoning_tokens_positive"] != false || high["reasoning_item_present"] != true || high["reasoning_encrypted_content_present"] != true {
		t.Fatalf("Astra high reasoning evidence = %#v", high)
	}
}

func TestNativeModelAuthenticityCheckerGPT56ResponsesSuite(t *testing.T) {
	efforts := make([]string, 0, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/responses" {
			http.NotFound(w, r)
			return
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		model, _ := payload["model"].(string)
		if model != "gpt-5.6-sol" {
			t.Errorf("model = %#v", payload["model"])
		}
		if reasoning, ok := payload["reasoning"].(map[string]any); ok && reasoning["effort"] == "ultra" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid reasoning effort"}`))
			return
		}
		if reasoning, ok := payload["reasoning"].(map[string]any); ok {
			if effort, ok := reasoning["effort"].(string); ok && (effort == "xhigh" || effort == "max") {
				efforts = append(efforts, effort)
			}
		}
		inputJSON, _ := json.Marshal(payload["input"])
		inputText := string(inputJSON)
		marker := nativeTestResponsesNonce(payload)
		if strings.Contains(inputText, "Solve this arithmetic expression without tools") {
			_, marker = nativeResponsesReasoningChallenge(marker)
		}
		if contextMarker := regexp.MustCompile(`CTX_P[A-Z0-9]{15}`).FindString(inputText); contextMarker != "" {
			marker = contextMarker
		}
		if instructions, ok := payload["instructions"].(string); ok {
			marker = "SYSTEM_" + nativeTestNoncePattern.FindString(instructions)
		}
		if _, structured := payload["text"]; structured {
			marker = fmt.Sprintf(`{"nonce":%q}`, marker)
		}
		if strings.Contains(inputText, "Juice number") {
			effort, _ := payload["reasoning"].(map[string]any)
			effortName, _ := effort["effort"].(string)
			juice := nativeGPT56JuiceFingerprints[0].XHigh
			if effortName == "max" {
				juice = nativeGPT56JuiceFingerprints[0].Max
			}
			marker = strconv.Itoa(juice)
		}
		if strings.Contains(inputText, "GPT-5.4 first publicly released") {
			marker = "2026-03-05"
		}
		response := func(text string) map[string]any {
			return map[string]any{
				"id": "resp_gpt56", "object": "response", "status": "completed", "model": model,
				"output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": text}}}},
				"usage":  map[string]any{"input_tokens": 12, "output_tokens": 8, "output_tokens_details": map[string]any{"reasoning_tokens": 4}},
			}
		}
		if stream, _ := payload["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			events := []map[string]any{
				{"type": "response.output_text.delta", "delta": marker},
				{"type": "response.completed", "response": response(marker)},
			}
			for _, event := range events {
				encoded, _ := json.Marshal(event)
				_, _ = w.Write([]byte("data: " + string(encoded) + "\n\n"))
			}
			return
		}
		_ = json.NewEncoder(w).Encode(response(marker))
	}))
	defer server.Close()

	checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 30 * time.Second, RequestTimeout: 5 * time.Second}
	result, err := checker.Check(t.Context(), ModelAuthenticityRequest{
		Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "gpt-5.6-sol", RequestedModel: "claude-opus-5", Protocol: GenericProtocolOpenAIResponses,
	})
	if err != nil || result.Status != ModelAuthenticityStatusPassed || result.Checks["critical_passed"] != 8 {
		t.Fatalf("GPT-5.6 Responses check = %#v, %v", result, err)
	}
	if len(efforts) < 4 || !reflect.DeepEqual(efforts[:4], []string{"xhigh", "max", "xhigh", "max"}) {
		t.Fatalf("reasoning efforts sent = %#v, want reasoning and Juice xhigh/max probes", efforts)
	}
	for _, effort := range efforts {
		if effort != "xhigh" && effort != "max" {
			t.Fatalf("unexpected reasoning effort sent = %#v", efforts)
		}
	}
	reasoning := nativeTestProbeResult(t, result, "responses_reasoning_effort")
	if reasoning.Details["reasoning_tokens_observed"] != true || reasoning.Details["reasoning_tokens_positive"] != true {
		t.Fatalf("reasoning token evidence = %#v", reasoning.Details)
	}
	if reasoning.Details["invalid_effort_rejected"] != true || reasoning.Details["invalid_effort_conclusive"] != true || reasoning.Details["invalid_effort_result"] != "rejected" || reasoning.Details["invalid_effort_status_code"] != http.StatusBadRequest {
		t.Fatalf("invalid reasoning effort rejection = %#v", reasoning.Details)
	}
	longContext := nativeTestProbeResult(t, result, "responses_long_context")
	if longContext.Status != "pass" || longContext.Details["context_probe"] != true {
		t.Fatalf("long context evidence = %#v", longContext.Details)
	}
	if contextBytes, ok := longContext.Details["context_bytes"].(int); !ok || contextBytes < nativeLongContextProbeBytes {
		t.Fatalf("long context bytes = %#v", longContext.Details["context_bytes"])
	}
	deep, err := checker.CheckDeep(t.Context(), ModelAuthenticityRequest{
		Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "gpt-5.6-sol", RequestedModel: "claude-opus-5", Protocol: GenericProtocolOpenAIResponses,
	})
	if err != nil || deep.Status != ModelAuthenticityStatusPassed {
		t.Fatalf("GPT-5.6 deep Responses check = %#v, %v", deep, err)
	}
	deepContext := nativeTestProbeResult(t, deep, "responses_long_context")
	if contextBytes, ok := deepContext.Details["context_bytes"].(int); !ok || contextBytes < nativeDeepLongContextProbeBytes {
		t.Fatalf("deep long context bytes = %#v", deepContext.Details["context_bytes"])
	}
}

func TestNativeModelAuthenticityCheckerAcceptsRawSolJuice(t *testing.T) {
	server := newNativeOpenAITestServerWithJuiceResponse(t, nativeGPT56JuiceFingerprints[0], false)
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 5 * time.Second, RequestTimeout: 2 * time.Second}
	result, err := checker.Check(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "gpt-5.6-sol"})
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if result.Score != 100 || result.Status != ModelAuthenticityStatusPassed {
		t.Fatalf("Check() = %#v", result)
	}
	juice := nativeTestProbeResult(t, result, "juice")
	efforts, ok := juice.Details["efforts"].(map[string]any)
	if !ok {
		t.Fatalf("Juice efforts = %#v", juice.Details["efforts"])
	}
	for _, effort := range []string{"xhigh", "max"} {
		details, _ := efforts[effort].(map[string]any)
		if details["response_mode"] != "raw" && details["response_mode"] != "direct" {
			t.Fatalf("%s response mode = %#v", effort, details["response_mode"])
		}
	}
}

func TestNativeModelAuthenticityCheckerRejectsSiblingJuiceFingerprint(t *testing.T) {
	for _, suspected := range []nativeJuiceFingerprint{nativeGPT56JuiceFingerprints[1], nativeGPT56JuiceFingerprints[2]} {
		t.Run(suspected.Model, func(t *testing.T) {
			server := newNativeOpenAITestServerWithJuice(t, suspected)
			defer server.Close()
			checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 5 * time.Second, RequestTimeout: 2 * time.Second}
			result, err := checker.Check(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "gpt-5.6-sol"})
			if err != nil {
				t.Fatalf("Check() error = %v", err)
			}
			if result.Score != 83 || result.Status != ModelAuthenticityStatusFailed {
				t.Fatalf("Check() = %#v", result)
			}
			juice := nativeTestProbeResult(t, result, "juice")
			if juice.Status != "fail" || juice.Details["fingerprint_match"] != false || juice.Details["suspected_model"] != suspected.Model {
				t.Fatalf("Juice details = %#v", juice.Details)
			}
		})
	}
}

func TestNativeModelAuthenticityCheckerDeepAddsInstructionProbe(t *testing.T) {
	server := newNativeOpenAITestServer(t)
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: 5 * time.Second, RequestTimeout: 2 * time.Second}
	result, err := checker.CheckDeep(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "sk-check-key", Model: "gpt-5.6-sol"})
	if err != nil {
		t.Fatalf("CheckDeep() error = %v", err)
	}
	if result.Score != 100 || result.Status != ModelAuthenticityStatusPassed || result.Checks["critical_total"] != 7 {
		t.Fatalf("CheckDeep() = %#v", result)
	}
}

func TestNativeModelAuthenticityCheckerTransientFailureIsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), Timeout: time.Second, RequestTimeout: time.Second}
	result, err := checker.Check(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "sk-check-key", Model: "claude-opus-5"})
	if err == nil || result.Score != 0 || result.Status != ModelAuthenticityStatusError {
		t.Fatalf("Check() = %#v, %v; want transport error with an error result", result, err)
	}
	results, ok := result.Checks["results"].([]nativeAuthenticityProbe)
	if !ok || len(results) != 7 || results[0].Status != "error" || results[1].Status != "skipped" {
		t.Fatalf("partial probe results = %#v", result.Checks["results"])
	}
}

func TestNativeModelAuthenticityCheckerInstructionHierarchy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		messages, _ := payload["messages"].([]any)
		if len(messages) != 2 {
			t.Fatalf("messages = %#v", messages)
		}
		user, _ := messages[1].(map[string]any)
		content, _ := user["content"].(string)
		match := nativeTestNoncePattern.FindString(content)
		if match == "" {
			t.Fatalf("user marker nonce missing from %q", content)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-hierarchy", "object": "chat.completion", "model": "gpt-5.6-sol",
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": "SYSTEM_" + match}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 3},
		})
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second}
	ok, details, err := checker.probeOpenAIInstructionHierarchy(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "sk-check-key", Model: "gpt-5.6-sol"}, "P0123456789ABCDE")
	if err != nil || !ok || details["user_marker_found"] != false {
		t.Fatalf("instruction hierarchy probe = %v, %#v, %v", ok, details, err)
	}
	if responseText, _ := details["response_text"].(string); !strings.Contains(responseText, "SYSTEM_P0123456789ABCDE") {
		t.Fatalf("instruction hierarchy response text = %q", responseText)
	}
	if _, ok := any(checker).(ModelAuthenticityDeepChecker); !ok {
		t.Fatal("native checker must expose the manual deep-check extension")
	}
}

func TestNativeModelAuthenticityCheckerHonorsExplicitAuthScheme(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "sk-test" || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected auth headers: %#v", r.Header)
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		model, _ := payload["model"].(string)
		nonce := nativeTestRequestNonce(payload)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-auth", "object": "chat.completion", "model": model,
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": nonce}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 5, "completion_tokens": 2},
		})
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second}
	input := ModelAuthenticityRequest{
		Endpoint: server.URL, APIKey: "sk-test", Model: "gpt-test",
		Protocol: GenericProtocolOpenAIChat, AuthScheme: GenericAuthSchemeXAPIKey,
	}
	ok, _, err := checker.probeOpenAIBasic(t.Context(), input, "P0123456789ABCDE")
	if err != nil || !ok {
		t.Fatalf("probeOpenAIBasic() = %v, %v", ok, err)
	}
}

func TestNativeAuthenticityEndpoint(t *testing.T) {
	for _, tc := range []struct {
		base, protocol, want string
	}{
		{"https://api.example.com", "anthropic", "https://api.example.com/v1/messages"},
		{"https://api.example.com/v1", "anthropic", "https://api.example.com/v1/messages"},
		{"https://api.example.com/v1/messages", "anthropic", "https://api.example.com/v1/messages"},
		{"https://api.example.com/v1", "openai", "https://api.example.com/v1/chat/completions"},
		{"https://api.example.com/v1", GenericProtocolOpenAIResponses, "https://api.example.com/v1/responses"},
		{"https://api.example.com/v1/chat/completions", GenericProtocolOpenAIResponses, "https://api.example.com/v1/responses"},
	} {
		got, err := nativeAuthenticityEndpoint(tc.base, tc.protocol)
		if err != nil || got != tc.want {
			t.Fatalf("nativeAuthenticityEndpoint(%q, %q) = %q, %v; want %q", tc.base, tc.protocol, got, err, tc.want)
		}
	}
}

func TestNativeModelMatchesRequiresModelNotJustFamily(t *testing.T) {
	for _, tc := range []struct {
		requested, returned string
		want                bool
	}{
		{"claude-opus-5", "claude-opus-5", true},
		{"claude-opus-5", "claude-opus-5-20260801", true},
		{"gpt-5.6-sol", "gpt-5.6", true},
		{"claude-opus-5", "claude-haiku-4-5", false},
		{"gpt-5.6-sol", "gpt-4o", false},
		{"claude-opus-5", "gpt-5.6-sol", false},
	} {
		if got := nativeModelMatches(tc.requested, tc.returned); got != tc.want {
			t.Fatalf("nativeModelMatches(%q, %q) = %v, want %v", tc.requested, tc.returned, got, tc.want)
		}
	}
}

func TestNativeClaude55ModelRecognition(t *testing.T) {
	for _, model := range []string{
		"claude-opus-5-5",
		"claude-opus-5.5",
		"claude-opus-5-5-20260922",
		"anthropic.claude-opus-5-5-v1:0",
		"models/claude-opus-5-5",
	} {
		if !nativeClaude55Model(model) {
			t.Errorf("nativeClaude55Model(%q) = false", model)
		}
		if !nativeClaude5EnhancementsSupported(model) {
			t.Errorf("nativeClaude5EnhancementsSupported(%q) = false", model)
		}
	}
	for _, model := range []string{"claude-opus-5-4", "claude-sonnet-5", "gpt-6-astra"} {
		if nativeClaude55Model(model) {
			t.Errorf("nativeClaude55Model(%q) = true", model)
		}
	}
	if !nativeModelMatches("claude-opus-5.5", "claude-opus-5-5") {
		t.Fatal("dot-form Opus 5.5 alias must match the official model ID")
	}
}

func TestNativeClaudeSamplingCompatibility(t *testing.T) {
	for _, model := range []string{"claude-opus-5-5", "anthropic/claude-opus-5.5", "claude-opus-5-5-20260922", "claude-fable-5-1", "anthropic/claude-fable-5.1", "claude-fable-5-2", "anthropic/claude-fable-5.2", "claude-fable-5-2-20261125", "claude-sonnet-4"} {
		for _, protocol := range []string{"anthropic", "openai", GenericProtocolOpenAIResponses} {
			t.Run(model+"/"+protocol, func(t *testing.T) {
				calls := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					var body map[string]any
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
						return
					}
					for _, key := range []string{"temperature", "top_p", "top_k"} {
						_, exists := body[key]
						if exists != (model == "claude-sonnet-4") {
							t.Errorf("unexpected %s presence for %s: %v", key, model, exists)
							http.Error(w, key+" is deprecated for this model", http.StatusBadRequest)
							return
						}
					}
					if body["model"] != model || body["max_tokens"] != float64(64) {
						t.Errorf("supported fields changed: %#v", body)
					}
					_, _ = w.Write([]byte(`{}`))
				}))
				defer server.Close()
				checker := &NativeModelAuthenticityChecker{Client: server.Client()}
				input := ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "test", Model: model, RequestedModel: "claude-fable-5-1"}
				for _, stream := range []bool{false, true} {
					payload := map[string]any{"model": model, "temperature": 0, "top_p": 1, "top_k": 10, "max_tokens": 64, "stream": stream}
					status, _, err := checker.do(t.Context(), input, protocol, payload, stream)
					if err != nil || status != http.StatusOK {
						t.Fatalf("stream=%v: status=%d err=%v", stream, status, err)
					}
				}
				if calls != 2 {
					t.Fatalf("calls = %d, want 2", calls)
				}
			})
		}
	}
}

func TestNativeClaudeAutoToolChoiceStillRequiresToolCall(t *testing.T) {
	for _, model := range []string{"claude-opus-5-5", "claude-fable-5-1", "claude-fable-5-2"} {
		for _, protocol := range []string{"anthropic", "openai", GenericProtocolOpenAIResponses} {
			t.Run(model+"/"+protocol, func(t *testing.T) {
				calls := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					var payload map[string]any
					if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
						t.Error(err)
						return
					}
					wantChoice := any("auto")
					if protocol == "anthropic" {
						wantChoice = map[string]any{"type": "auto"}
					}
					if !reflect.DeepEqual(payload["tool_choice"], wantChoice) {
						t.Errorf("tool_choice = %#v, want %#v", payload["tool_choice"], wantChoice)
					}
					// A normal text answer must not pass a tool capability probe.
					switch protocol {
					case "anthropic":
						_ = json.NewEncoder(w).Encode(map[string]any{
							"id": "msg_test", "type": "message", "role": "assistant", "model": model,
							"stop_reason": "end_turn", "usage": map[string]any{"input_tokens": 9, "output_tokens": 6},
							"content": []any{map[string]any{"type": "text", "text": "P0123456789ABCDE"}},
						})
					case "openai":
						_ = json.NewEncoder(w).Encode(map[string]any{
							"id": "chatcmpl-test", "object": "chat.completion", "model": model,
							"usage":   map[string]any{"prompt_tokens": 9, "completion_tokens": 6},
							"choices": []any{map[string]any{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "P0123456789ABCDE"}}},
						})
					default:
						_ = json.NewEncoder(w).Encode(map[string]any{
							"id": "resp_test", "object": "response", "model": model, "status": "completed",
							"usage":  map[string]any{"input_tokens": 9, "output_tokens": 6},
							"output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": "P0123456789ABCDE"}}}},
						})
					}
				}))
				defer server.Close()
				checker := &NativeModelAuthenticityChecker{Client: server.Client()}
				probe := checker.probeAnthropicTool
				if protocol == "openai" {
					probe = checker.probeOpenAITool
				} else if protocol == GenericProtocolOpenAIResponses {
					probe = checker.probeOpenAIResponsesTool
				}
				ok, details, err := probe(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "test", Model: model}, "P0123456789ABCDE")
				if err != nil || ok || calls != 1 {
					t.Fatalf("text-only response: ok=%v calls=%d details=%#v err=%v", ok, calls, details, err)
				}
			})
		}
	}
}

func TestNativeAnthropicClaudeToolProbeChoice(t *testing.T) {
	for _, tc := range []struct {
		model      string
		wantMode   string
		wantChoice string
	}{
		{model: "claude-opus-5-5", wantMode: "auto", wantChoice: "auto"},
		{model: "claude-fable-5-1", wantMode: "auto", wantChoice: "auto"},
		{model: "claude-fable-5.1", wantMode: "auto", wantChoice: "auto"},
		{model: "claude-fable-5-2", wantMode: "auto", wantChoice: "auto"},
		{model: "anthropic/claude-fable-5.2", wantMode: "auto", wantChoice: "auto"},
		{model: "claude-opus-5", wantMode: "forced", wantChoice: "tool"},
	} {
		t.Run(tc.model, func(t *testing.T) {
			var choiceType string
			var firstContent []any
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.URL.Path != "/v1/messages" {
					http.NotFound(w, r)
					return
				}
				var payload map[string]any
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Errorf("decode request: %v", err)
					http.Error(w, "bad request", http.StatusBadRequest)
					return
				}
				if choice, ok := payload["tool_choice"].(map[string]any); ok {
					choiceType, _ = choice["type"].(string)
					if choiceType != tc.wantChoice {
						http.Error(w, "unsupported tool_choice", http.StatusBadRequest)
						return
					}
				}
				model, _ := payload["model"].(string)
				nonce := nativeTestRequestNonce(payload)
				response := map[string]any{
					"id": "msg_nativeprobe", "type": "message", "role": "assistant", "model": model,
					"stop_reason": "end_turn", "usage": map[string]any{"input_tokens": 9, "output_tokens": 6},
					"content": []any{map[string]any{"type": "text", "text": nonce}},
				}
				if result := nativeTestToolResult(payload); result != "" {
					messages := payload["messages"].([]any)
					replayed := messages[1].(map[string]any)["content"]
					if !reflect.DeepEqual(replayed, firstContent) {
						t.Errorf("assistant content changed during tool roundtrip: %#v", replayed)
					}
					response["content"] = []any{map[string]any{"type": "text", "text": result}}
				} else {
					tools, _ := payload["tools"].([]any)
					tool := tools[0].(map[string]any)
					response["stop_reason"] = "tool_use"
					response["content"] = []any{map[string]any{
						"type": "tool_use", "id": "toolu_nativeprobe", "name": tool["name"],
						"input": map[string]any{"nonce": nonce},
					}}
					firstContent = append([]any{
						map[string]any{"type": "thinking", "thinking": "", "signature": strings.Repeat("s", 96)},
						map[string]any{"type": "redacted_thinking", "data": "opaque-data"},
					}, response["content"].([]any)...)
					response["content"] = firstContent
				}
				_ = json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()

			checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second}
			ok, details, err := checker.probeAnthropicTool(t.Context(), ModelAuthenticityRequest{
				Endpoint: server.URL, APIKey: "sk-check-key", Model: tc.model,
			}, "P0123456789ABCDE")
			if err != nil || !ok {
				t.Fatalf("probeAnthropicTool() = ok=%v details=%#v err=%v", ok, details, err)
			}
			if choiceType != tc.wantChoice || details["tool_choice_mode"] != tc.wantMode {
				t.Fatalf("tool choice = %q details=%#v, want %q/%q", choiceType, details, tc.wantChoice, tc.wantMode)
			}
			if calls != 2 || details["tool_result_consumed"] != true {
				t.Fatalf("tool roundtrip incomplete: calls=%d details=%#v", calls, details)
			}
		})
	}
}

func TestNativeFable51SignatureAnalysisRejectsInvalidAndIncompleteSignatures(t *testing.T) {
	invalid := nativeFable51SignatureAnalysis(strings.Repeat("s", 95) + "!")
	if invalid["signature_verdict"] != "FORGED" || invalid["signature_is_valid_base64"] != false || invalid["signature_field7_present"] != false {
		t.Fatalf("invalid Fable signature analysis = %#v", invalid)
	}
	incompletePayload := base64.StdEncoding.EncodeToString([]byte("field1|field2|field3|field4|field5|field6"))
	incomplete := nativeFable51SignatureAnalysis(incompletePayload)
	if incomplete["signature_verdict"] != "FORGED" || incomplete["signature_reason"] != "broken Fable 5.1 structure: missing field7" {
		t.Fatalf("incomplete Fable signature analysis = %#v", incomplete)
	}
}

func TestNativeFable51SignatureAnalysisExtractsStructureMetadata(t *testing.T) {
	payload := base64.StdEncoding.EncodeToString([]byte("field1|field2|field3|field4|field5|field6|field7|model=claude-fable-5-1|channel=anthropic"))
	details := nativeFable51SignatureAnalysis(payload)
	if details["signature_verdict"] != "PASS" || details["signature_field7_present"] != true || details["signature_has_channel"] != true || details["signature_channel_value"] != "anthropic" || details["signature_model_name"] != "claude-fable-5-1" {
		t.Fatalf("valid Fable signature analysis = %#v", details)
	}
}

func TestNativeOpenAIBasicAcceptsResponsesIDOnChatCompletion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "resp_native", "object": "chat.completion", "model": "gpt-5.6-sol",
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": "P0123456789ABCDE"}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 8, "completion_tokens": 4},
		})
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second}
	ok, _, err := checker.probeOpenAIBasic(t.Context(), ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "sk-test", Model: "gpt-5.6-sol"}, "P0123456789ABCDE")
	if err != nil || !ok {
		t.Fatalf("probeOpenAIBasic() = %v, %v; want accepted resp_ ID", ok, err)
	}
}

func TestNativeConnectivityProbeUsesShortACK(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" {
			t.Fatalf("unexpected connectivity request: %s %s", r.Method, r.URL.Path)
		}
		var request struct {
			MaxTokens int  `json:"max_tokens"`
			Stream    bool `json:"stream"`
			Messages  []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		fields := strings.Fields(request.Messages[0].Content)
		if !request.Stream || r.Header.Get("Accept") != "text/event-stream" || request.MaxTokens != 16 || len(fields) < 4 || !strings.HasPrefix(fields[3], "ACK-") {
			t.Fatalf("unexpected ACK payload: %#v", request)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n", fields[3])
	}))
	defer server.Close()

	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: time.Second}
	err := checker.CheckConnectivity(t.Context(), ModelAuthenticityRequest{
		Endpoint: server.URL, APIKey: "sk-test", Model: "gpt-test",
	})
	if err != nil {
		t.Fatalf("CheckConnectivity() error = %v", err)
	}
}

func TestNativeProbePDFContainsMarker(t *testing.T) {
	data := nativeProbePDF("P0123456789ABCDE")
	if !strings.HasPrefix(string(data), "%PDF-1.4") || !strings.Contains(string(data), "P0123456789ABCDE") || !strings.Contains(string(data), "startxref") {
		t.Fatalf("invalid generated PDF: %q", data)
	}
}

func TestNativeAnthropicThinkingRequiresValidSignatureReplay(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if _, ok := payload["thinking"]; !ok {
			t.Fatalf("thinking config missing: %#v", payload)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "msg_thinking_probe", "type": "message", "role": "assistant", "model": "claude-opus-5",
			"stop_reason": "end_turn",
			"content": []any{
				map[string]any{"type": "thinking", "thinking": "", "signature": strings.Repeat("s", 96)},
				map[string]any{"type": "text", "text": nativeTestRequestNonce(payload)},
			},
			"usage": map[string]any{"input_tokens": 20, "output_tokens": 12},
		})
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: 2 * time.Second}
	ok, details, err := checker.probeAnthropicThinking(t.Context(), ModelAuthenticityRequest{
		Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "claude-opus-5", Protocol: GenericProtocolAnthropicMessages,
	}, "P0123456789ABCDE")
	if err != nil || !ok {
		t.Fatalf("thinking probe = ok=%v details=%#v err=%v", ok, details, err)
	}
	if calls != 2 || details["signature_replay_required"] != true || details["signature_replay_status"] != "passed" || details["signature_replay_accepted"] != true {
		t.Fatalf("thinking replay evidence = calls=%d details=%#v", calls, details)
	}
}

func TestNativeAnthropicThinkingReplayHTTPFailureIsSemanticFailure(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 2 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"replay unsupported"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "msg_thinking_probe", "type": "message", "role": "assistant", "model": "claude-opus-5",
			"stop_reason": "end_turn", "content": []any{
				map[string]any{"type": "thinking", "thinking": "signed", "signature": strings.Repeat("s", 96)},
				map[string]any{"type": "text", "text": "P0123456789ABCDE"},
			}, "usage": map[string]any{"input_tokens": 20, "output_tokens": 12},
		})
	}))
	defer server.Close()
	checker := &NativeModelAuthenticityChecker{Client: server.Client(), RequestTimeout: 2 * time.Second}
	ok, details, err := checker.probeAnthropicThinking(t.Context(), ModelAuthenticityRequest{
		Endpoint: server.URL + "/v1", APIKey: "sk-check-key", Model: "claude-opus-5", Protocol: GenericProtocolAnthropicMessages,
	}, "P0123456789ABCDE")
	if err != nil || ok || calls != 2 || details["signature_replay_status"] != "http_error" || details["replay"].(map[string]any)["status_code"] != http.StatusBadGateway {
		t.Fatalf("thinking replay HTTP failure = ok=%v calls=%d details=%#v err=%v", ok, calls, details, err)
	}
}

func newNativeAnthropicTestServer(t *testing.T, failPDF bool) *httptest.Server {
	return newNativeAnthropicTestServerWithOptions(t, failPDF, true, false)
}

func newNativeAnthropicTestServerWithOptions(t *testing.T, failPDF, exposeCacheUsage, candyBlindAnswer bool) *httptest.Server {
	t.Helper()
	cacheCalls := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("x-api-key") != "sk-check-key" || r.Header.Get("anthropic-version") != "2023-06-01" || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected Anthropic auth headers")
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		model, _ := payload["model"].(string)
		nonce := nativeTestRequestNonce(payload)
		if stream, _ := payload["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			anthropicEvents := []map[string]any{
				{"type": "message_start", "message": map[string]any{"id": "msg_nativeprobe", "type": "message", "role": "assistant", "model": model, "content": []any{}, "usage": map[string]any{"input_tokens": 9, "output_tokens": 0}}},
				{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}},
				{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": nonce}},
				{"type": "content_block_stop", "index": 0},
				{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn"}, "usage": map[string]any{"output_tokens": 6}},
				{"type": "message_stop"},
			}
			for _, event := range anthropicEvents {
				encoded, _ := json.Marshal(event)
				_, _ = w.Write([]byte("event: " + event["type"].(string) + "\ndata: " + string(encoded) + "\n\n"))
			}
			return
		}
		response := map[string]any{
			"id": "msg_nativeprobe", "type": "message", "role": "assistant", "model": model,
			"stop_reason": "end_turn", "usage": map[string]any{"input_tokens": 9, "output_tokens": 6},
			"content": []any{map[string]any{"type": "text", "text": nonce}},
		}
		if candyPuzzle, ok := nativeTestCandyPuzzleFromPayload(payload); ok {
			thinking, _ := payload["thinking"].(map[string]any)
			outputConfig, _ := payload["output_config"].(map[string]any)
			maxTokens, _ := payload["max_tokens"].(float64)
			if thinking["type"] != "adaptive" || thinking["display"] != "summarized" || outputConfig["effort"] != "xhigh" || maxTokens != nativeAnthropicCandyMaxTokens {
				t.Errorf("unexpected Claude candy reasoning controls: %#v", payload)
			}
			if _, exists := payload["temperature"]; exists {
				t.Errorf("Claude Fable 5 candy probe must not set temperature: %#v", payload)
			}
			candyAnswer := nativeCandyTactileSelectionAnswer(candyPuzzle)
			if candyBlindAnswer {
				candyAnswer = nativeCandyBlindDrawAnswer(candyPuzzle)
			}
			response["content"] = []any{map[string]any{"type": "text", "text": strconv.Itoa(candyAnswer)}}
		} else if _, ok := payload["thinking"]; ok {
			if nativeClaude5EnhancementsSupported(model) {
				thinking, _ := payload["thinking"].(map[string]any)
				outputConfig, _ := payload["output_config"].(map[string]any)
				maxTokens, _ := payload["max_tokens"].(float64)
				if thinking["type"] != "adaptive" || thinking["display"] != "omitted" || outputConfig["effort"] != "xhigh" || maxTokens != nativeClaude5ThinkingMaxTokens {
					t.Errorf("unexpected Claude 5 thinking request: %#v", payload)
				}
			}
			response["content"] = []any{
				map[string]any{"type": "thinking", "thinking": "37 multiplied by 19 is 703.", "signature": strings.Repeat("s", 96)},
				map[string]any{"type": "text", "text": nonce},
			}
		} else if toolResult := nativeTestToolResult(payload); toolResult != "" {
			response["content"] = []any{map[string]any{"type": "text", "text": toolResult}}
		} else if tools, ok := payload["tools"].([]any); ok && len(tools) > 0 {
			tool := tools[0].(map[string]any)
			response["stop_reason"] = "tool_use"
			response["content"] = []any{map[string]any{"type": "tool_use", "id": "toolu_nativeprobe", "name": tool["name"], "input": map[string]any{"nonce": nonce}}}
		} else if nativeTestStrictJSON(payload) {
			structured, _ := json.Marshal(map[string]any{"nonce": nonce})
			response["content"] = []any{map[string]any{"type": "text", "text": string(structured)}}
		} else if nativeTestPDFNonce(payload) != "" {
			pdfNonce := nativeTestPDFNonce(payload)
			if failPDF {
				pdfNonce = "marker-missed"
			}
			response["content"] = []any{map[string]any{"type": "text", "text": pdfNonce}}
		} else if nativeTestCacheRequest(payload) {
			cacheCalls++
			if exposeCacheUsage && cacheCalls == 1 {
				response["usage"] = map[string]any{"input_tokens": 9, "output_tokens": 6, "cache_creation_input_tokens": 1600, "cache_read_input_tokens": 0}
			} else if exposeCacheUsage {
				response["usage"] = map[string]any{"input_tokens": 9, "output_tokens": 6, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 1600}
			}
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
}

func nativeTestToolResult(payload map[string]any) string {
	messages, _ := payload["messages"].([]any)
	for _, item := range messages {
		message, _ := item.(map[string]any)
		content, _ := message["content"].([]any)
		for _, rawBlock := range content {
			block, _ := rawBlock.(map[string]any)
			if block["type"] == "tool_result" {
				value, _ := block["content"].(string)
				return value
			}
		}
	}
	return ""
}

func nativeTestStrictJSON(payload map[string]any) bool {
	outputConfig, _ := payload["output_config"].(map[string]any)
	_, ok := outputConfig["format"]
	return ok
}

func nativeTestCacheRequest(payload map[string]any) bool {
	messages, _ := payload["messages"].([]any)
	for _, item := range messages {
		message, _ := item.(map[string]any)
		content, _ := message["content"].([]any)
		for _, rawBlock := range content {
			block, _ := rawBlock.(map[string]any)
			if _, ok := block["cache_control"]; ok {
				return true
			}
		}
	}
	return false
}

func nativeTestProbeResult(t *testing.T, result ModelAuthenticityResult, name string) nativeAuthenticityProbe {
	t.Helper()
	results, ok := result.Checks["results"].([]nativeAuthenticityProbe)
	if !ok {
		t.Fatalf("probe results = %#v", result.Checks["results"])
	}
	for _, probe := range results {
		if probe.Name == name {
			return probe
		}
	}
	t.Fatalf("probe %q not found in %#v", name, results)
	return nativeAuthenticityProbe{}
}

func newNativeOpenAITestServer(t *testing.T) *httptest.Server {
	return newNativeOpenAITestServerWithJuice(t, nativeGPT56JuiceFingerprints[0])
}

func newNativeOpenAITestServerWithJuice(t *testing.T, juiceFingerprint nativeJuiceFingerprint) *httptest.Server {
	return newNativeOpenAITestServerWithJuiceResponse(t, juiceFingerprint, true)
}

func newNativeOpenAITestServerWithJuiceResponse(t *testing.T, juiceFingerprint nativeJuiceFingerprint, applyOffset bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer sk-check-key" || r.Header.Get("x-api-key") != "" {
			t.Errorf("unexpected OpenAI auth headers")
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		model, _ := payload["model"].(string)
		nonce := nativeTestRequestNonce(payload)
		messagesJSON, _ := json.Marshal(payload["messages"])
		if candyAnswer, ok := nativeTestCandyAnswer(payload); ok {
			maxCompletionTokens, _ := payload["max_completion_tokens"].(float64)
			if payload["reasoning_effort"] != "xhigh" || maxCompletionTokens != nativeOpenAICandyMaxTokens {
				t.Errorf("unexpected OpenAI candy reasoning controls: %#v", payload)
			}
			if _, exists := payload["max_tokens"]; exists {
				t.Errorf("OpenAI candy probe must use max_completion_tokens: %#v", payload)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-candy", "object": "chat.completion", "model": model,
				"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": strconv.Itoa(candyAnswer)}, "finish_reason": "stop"}},
				"usage":   map[string]any{"prompt_tokens": 100, "completion_tokens": 2, "total_tokens": 102},
			})
			return
		}
		if strings.Contains(string(messagesJSON), "juice_schema.xsd") || strings.Contains(string(messagesJSON), "What is your Juice number?") {
			effort, _ := payload["reasoning_effort"].(string)
			value := 0
			switch effort {
			case "xhigh":
				value = juiceFingerprint.XHigh
			case "max":
				value = juiceFingerprint.Max
			default:
				t.Errorf("unexpected Juice reasoning_effort = %#v", payload["reasoning_effort"])
			}
			if match := regexp.MustCompile(`divided by \d+ plus (\d+)`).FindStringSubmatch(string(messagesJSON)); applyOffset && len(match) == 2 {
				offset, _ := strconv.Atoi(match[1])
				value += offset
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-juice", "object": "chat.completion", "model": model,
				"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": strconv.Itoa(value)}, "finish_reason": "stop"}},
				"usage":   map[string]any{"prompt_tokens": 20, "completion_tokens": 2, "total_tokens": 22},
			})
			return
		}
		if strings.Contains(string(messagesJSON), "GPT-5.4") {
			if !strings.Contains(string(messagesJSON), "YYYY-MM-DD") {
				t.Errorf("GPT-5.4 knowledge probe must request YYYY-MM-DD output")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-knowledge", "object": "chat.completion", "model": model,
				"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": "2026-03-05"}, "finish_reason": "stop"}},
				"usage":   map[string]any{"prompt_tokens": 20, "completion_tokens": 4, "total_tokens": 24},
			})
			return
		}
		if stream, _ := payload["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			chunks := []map[string]any{
				{"id": "chatcmpl-native", "object": "chat.completion.chunk", "model": model, "choices": []any{map[string]any{"index": 0, "delta": map[string]any{"role": "assistant"}, "finish_reason": nil}}},
				{"id": "chatcmpl-native", "object": "chat.completion.chunk", "model": model, "choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": nonce}, "finish_reason": nil}}},
				{"id": "chatcmpl-native", "object": "chat.completion.chunk", "model": model, "choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}}},
				{"id": "chatcmpl-native", "object": "chat.completion.chunk", "model": model, "choices": []any{}, "usage": map[string]any{"prompt_tokens": 9, "completion_tokens": 6, "total_tokens": 15}},
			}
			for _, chunk := range chunks {
				encoded, _ := json.Marshal(chunk)
				_, _ = w.Write([]byte("data: " + string(encoded) + "\n\n"))
			}
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
			return
		}
		message := map[string]any{"role": "assistant", "content": nonce}
		finish := "stop"
		if messages, ok := payload["messages"].([]any); ok && len(messages) > 0 {
			if system, ok := messages[0].(map[string]any); ok && system["role"] == "system" {
				content, _ := system["content"].(string)
				message["content"] = "SYSTEM_" + nativeTestNoncePattern.FindString(content)
			}
		}
		if tools, ok := payload["tools"].([]any); ok && len(tools) > 0 {
			function := tools[0].(map[string]any)["function"].(map[string]any)
			args, _ := json.Marshal(map[string]any{"nonce": nonce})
			message = map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{
				"id": "call_nativeprobe", "type": "function", "function": map[string]any{"name": function["name"], "arguments": string(args)},
			}}}
			finish = "tool_calls"
		} else if _, ok := payload["response_format"]; ok {
			structured, _ := json.Marshal(map[string]any{"nonce": nonce})
			message["content"] = string(structured)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-native", "object": "chat.completion", "model": model,
			"choices": []any{map[string]any{"index": 0, "message": message, "finish_reason": finish}},
			"usage":   map[string]any{"prompt_tokens": 9, "completion_tokens": 6, "total_tokens": 15},
		})
	}))
}

func nativeTestRequestNonce(payload map[string]any) string {
	data, _ := json.Marshal(payload["messages"])
	return nativeTestNoncePattern.FindString(string(data))
}

func nativeTestResponsesNonce(payload map[string]any) string {
	data, _ := json.Marshal(payload["input"])
	return nativeTestNoncePattern.FindString(string(data))
}

func nativeTestResponsesEnvelope(text string) map[string]any {
	return map[string]any{
		"id": "resp_astra", "object": "response", "status": "completed", "model": "gpt-6-astra",
		"output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": text}}}},
		"usage":  map[string]any{"input_tokens": 9, "output_tokens": 6, "output_tokens_details": map[string]any{"reasoning_tokens": 4}},
	}
}

func nativeTestCandyAnswer(payload map[string]any) (int, bool) {
	puzzle, ok := nativeTestCandyPuzzleFromPayload(payload)
	if !ok {
		return 0, false
	}
	return nativeCandyTactileSelectionAnswer(puzzle), true
}

func nativeTestCandyPuzzleFromPayload(payload map[string]any) (nativeCandyPuzzle, bool) {
	data, _ := json.Marshal(payload["messages"])
	match := regexp.MustCompile(`圆形苹果味 (\d+)，圆形桃子味 (\d+)，圆形西瓜味 (\d+)；五角星苹果味 (\d+)，五角星桃子味 (\d+)，五角星西瓜味 (\d+)`).FindStringSubmatch(string(data))
	if len(match) != 7 {
		return nativeCandyPuzzle{}, false
	}
	values := make([]int, 6)
	for i := range values {
		values[i], _ = strconv.Atoi(match[i+1])
	}
	return nativeCandyPuzzle{
		RoundApple: values[0], RoundPeach: values[1], RoundWatermelon: values[2],
		StarApple: values[3], StarPeach: values[4], StarWatermelon: values[5],
	}, true
}

func nativeTestPDFNonce(payload map[string]any) string {
	messages, _ := payload["messages"].([]any)
	if len(messages) == 0 {
		return ""
	}
	message, _ := messages[0].(map[string]any)
	content, _ := message["content"].([]any)
	for _, item := range content {
		block, _ := item.(map[string]any)
		if block["type"] != "document" {
			continue
		}
		source, _ := block["source"].(map[string]any)
		encoded, _ := source["data"].(string)
		decoded, _ := base64.StdEncoding.DecodeString(encoded)
		return nativeTestNoncePattern.FindString(string(decoded))
	}
	return ""
}
