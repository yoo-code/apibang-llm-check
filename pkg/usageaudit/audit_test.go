package usageaudit

import (
	"encoding/json"
	"strings"
	"testing"
)

func n(v int64) *int64 { return &v }
func TestProtocolCountersDoNotDoubleCountCachedInput(t *testing.T) {
	for _, tc := range []struct {
		protocol, raw string
		input, output int64
		issues        int
	}{
		{"anthropic_messages", `{"input_tokens":100,"cache_creation_input_tokens":400,"cache_read_input_tokens":500,"output_tokens":10}`, 1000, 10, 0},
		{"openai_chat", `{"prompt_tokens":1000,"completion_tokens":100,"total_tokens":1100,"prompt_tokens_details":{"cached_tokens":900},"completion_tokens_details":{"reasoning_tokens":90}}`, 1000, 100, 0},
		{"openai_responses", `{"input_tokens":1000,"output_tokens":100,"total_tokens":1100,"input_tokens_details":{"cached_tokens":600,"cache_write_tokens":400}}`, 1000, 100, 0},
		{"gemini", `{"promptTokenCount":1000,"candidatesTokenCount":10,"thoughtsTokenCount":90,"totalTokenCount":1100,"cachedContentTokenCount":800}`, 1000, 10, 0},
		{"gemini", `{"promptTokenCount":1000,"candidatesTokenCount":10,"thoughtsTokenCount":90,"totalTokenCount":1010}`, 1000, 10, 1},
		{"anthropic_messages", `{"input_tokens":100,"cache_creation_input_tokens":1000,"cache_read_input_tokens":0,"output_tokens":10,"cache_creation":{"ephemeral_5m_input_tokens":400,"ephemeral_1h_input_tokens":600}}`, 1100, 10, 0},
		{"anthropic_messages", `{"input_tokens":100,"cache_creation_input_tokens":1500,"cache_read_input_tokens":0,"output_tokens":10,"cache_creation":{"ephemeral_5m_input_tokens":400,"ephemeral_1h_input_tokens":600}}`, 1600, 10, 1},
	} {
		t.Run(tc.protocol+tc.raw[:20], func(t *testing.T) {
			u := Decode(tc.protocol, json.RawMessage(tc.raw))
			if u.Input == nil || *u.Input != tc.input || u.Output == nil || *u.Output != tc.output || len(u.Issues) != tc.issues {
				t.Fatalf("bad normalization: %+v", u)
			}
		})
	}
	for _, raw := range []string{`{"input_tokens":-1}`, `{"input_tokens":1.5}`, `{"input_tokens":"1000"}`, `{"input_tokens":90000000000000000000000}`} {
		u := Decode("anthropic", json.RawMessage(raw))
		if len(u.Issues) != 1 || u.Input != nil {
			t.Fatal("invalid count normalized", u)
		}
	}
	if u := Decode("openai_chat", json.RawMessage(`{}`)); u.Input != nil || u.CacheRead != nil {
		t.Fatal("missing counts invented")
	}
}
func cleanSamples() []Sample {
	out := []Sample{}
	for i, name := range []string{"cold_a", "warm_a", "cold_b", "warm_b", "extended", "extended_repeat"} {
		input := int64(6000)
		if i >= 4 {
			input = 9000
		}
		out = append(out, Sample{Name: name, Pair: i / 2, Status: "success", ResponseModel: "fixture-model", InputBytes: 20000, Usage: Usage{Input: n(input), Output: n(20), CacheRead: n(5000), CacheWrite: n(0), CacheFields: true}})
	}
	return out
}
func TestNoFalsePenaltyForColdHitsOrCacheVariation(t *testing.T) {
	s := cleanSamples()
	s[1].Usage.CacheRead = n(0)
	s[3].Usage.CacheRead = n(3000)
	report := Evaluate(s, 20)
	if report.Deduction != 0 || report.Status != "no_anomaly_observed" {
		t.Fatal(report)
	}
	cold := false
	for _, f := range report.Findings {
		if f.Code == "fresh_prefix_cache_read" {
			cold = true
			if f.Points != 0 {
				t.Fatal("cold cache scored")
			}
		}
	}
	if !cold {
		t.Fatal("cold observation missing")
	}
}
func TestRepeatedContradictionsDeduplicateAndRespectCap(t *testing.T) {
	s := cleanSamples()
	s[0].Usage.Issues = []string{"cache_exceeds_input", "total_component_mismatch"}
	s[1].Usage.Issues = []string{"cache_exceeds_input"}
	for i := range s {
		s[i].Expected = &TokenRange{Lower: 1000, Upper: 1200, Source: "trusted"}
	}
	report := Evaluate(s, 20)
	if report.Deduction != 10 {
		t.Fatalf("same inflation charged twice: %+v", report)
	}
	s[2].Usage.Input = n(4000)
	s[3].Usage.Input = n(8000)
	s[4].Usage.Input = n(9000)
	s[5].Usage.Input = n(12000)
	report = Evaluate(s, 15)
	if report.Deduction != 15 {
		t.Fatal(report)
	}
	points := 0
	for _, f := range report.Findings {
		points += f.Points
	}
	if points != 15 {
		t.Fatal("breakdown differs from deduction")
	}
}
func TestAnomalyNeedsReplicationAndCompleteEvidence(t *testing.T) {
	s := cleanSamples()
	s[0].Usage.Issues = []string{"invalid_counter"}
	s[2].Usage.Input = n(4000)
	if r := Evaluate(s, 20); r.Deduction != 0 {
		t.Fatal("single evidence deducted", r)
	}
	s[0].Usage.Issues = nil
	s[0].Usage.Input = n(3000)
	if r := Evaluate(s, 20); r.Deduction != 10 {
		t.Fatal("two pairs not detected", r)
	}
	s[1].ResponseModel = "other-model"
	if r := Evaluate(s, 20); r.Deduction != 0 {
		t.Fatal("model routing difference penalized", r)
	}
	s[0].Status = "error"
	s[0].Usage.Issues = []string{"invalid_counter"}
	s[1].Status = "error"
	s[1].Usage.Issues = []string{"invalid_counter"}
	if r := Evaluate(s, 20); r.Deduction != 0 {
		t.Fatal("error bodies scored", r)
	}
}
func TestTrustedRangeOnlyEstablishesReplicatedInputExcess(t *testing.T) {
	s := cleanSamples()
	for i := range s {
		s[i].Usage.Input = n(50000)
	}
	if r := Evaluate(s, 20); r.Deduction != 0 {
		t.Fatal("raw byte estimate used for penalty")
	}
	for i := range s {
		s[i].Expected = &TokenRange{Lower: 5900, Upper: 6100, Source: "trusted-counter"}
	}
	report := Evaluate(s, 20)
	if report.Deduction != 10 {
		t.Fatal("independent excess missing", report)
	}
	raw, _ := json.Marshal(report)
	if strings.Contains(string(raw), "trusted-counter") || strings.Contains(string(raw), "fixture-model") {
		t.Fatal("private counter or upstream identity exported")
	}
}

func TestPartialCacheFieldPresenceCannotCreateInstabilityPenalty(t *testing.T) {
	s := cleanSamples()
	for i := range s {
		s[i].Usage.CacheFields = false
		s[i].Usage.CacheWrite = nil
		if i%2 == 0 {
			s[i].Usage.Input = n(2000)
			s[i].Usage.CacheRead = nil
		}
	}
	if r := Evaluate(s, 20); r.Deduction != 0 {
		t.Fatal("incompatible partial usage shapes compared", r)
	}
}
