package usageaudit

import (
	"math"
	"strings"
	"testing"
)

func controlled(words int) CountInput {
	return CountInput{System: strings.Repeat("a", 32) + ReferenceHeader + strings.Repeat("apple ", words), User: "Reply with exactly ACK-ABC123ABC123 and no other text."}
}
func TestControlledEstimateValidatesCorpusAndFrames(t *testing.T) {
	in := controlled(1024)
	e := EstimateControlledInput(in)
	if e == nil || e.Words != 1024 || e.MinTokens < 800 || e.MaxTokens < 1600 || e.Method != EstimateVersion {
		t.Fatal(e)
	}
	in.System += ExtensionHeader + strings.Repeat("river ", 2048)
	if e := EstimateControlledInput(in); e == nil || e.Words != 3072 {
		t.Fatal(e)
	}
	for _, bad := range []CountInput{
		{System: "arbitrary Chinese 中文", User: "test"},
		{System: strings.Repeat("a", 32) + ReferenceHeader + strings.Repeat("randomIdentifier$123 ", 1024), User: in.User},
		{System: in.System, User: "different instruction"},
		{System: strings.Replace(in.System, "apple", "苹果", 1), User: in.User},
		controlled(1), controlled(17000),
	} {
		if EstimateControlledInput(bad) != nil {
			t.Fatal("uncontrolled corpus received scoreable estimate")
		}
	}
}
func estimatedSamples(rate, offset float64) []Sample {
	out := []Sample{}
	for i, name := range []string{"cold_a", "warm_a", "cold_b", "warm_b", "extended", "extended_repeat"} {
		words := []int{1024, 3072, 6144}[i/2]
		e := EstimateControlledInput(controlled(words))
		out = append(out, Sample{Name: name, Pair: i / 2, Status: "success", ResponseModel: "claude-opus-5-5", Estimate: e, Usage: Usage{Input: n(int64(math.Round(float64(words)*rate + offset))), Output: n(10), CacheRead: n(0), CacheWrite: n(0), CacheFields: true}})
	}
	return out
}
func hasFinding(r Report, code string) bool {
	for _, f := range r.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}
func TestLocalEstimateDetectsStableInflationWithoutCounter(t *testing.T) {
	for _, rate := range []float64{2, 2.6, 3, 4} {
		s := estimatedSamples(rate, 120)
		r := Evaluate(s, 20)
		if r.Deduction != 10 || r.Status != "anomaly" || !hasFinding(r, "estimated_input_inflation") || len(r.InputGrowth) != 2 {
			t.Fatalf("rate=%.1f not detected: %+v", rate, r)
		}
		for _, g := range r.InputGrowth {
			if !g.ExceedsRange || g.MinFactor < 1 || g.MaxFactor < g.MinFactor {
				t.Fatal("invalid estimate range", g)
			}
		}
		if r.EstimationMethod != EstimateVersion || hasFinding(r, "independent_counter_unavailable") || hasFinding(r, "local_input_estimate") {
			t.Fatal("local mode not active")
		}
	}
}
func TestLocalEstimateToleratesTokenizersAndNormalFraming(t *testing.T) {
	for _, rate := range []float64{.8, 1, 1.3, 1.6, 1.7} {
		for _, offset := range []float64{0, 64, 128, 500, 640} {
			r := Evaluate(estimatedSamples(rate, offset), 20)
			if r.Deduction != 0 {
				t.Fatalf("rate %.1f normal offset %.0f falsely penalized: %+v", rate, offset, r)
			}
		}
	}
}
func TestFixedContextOnlyDeductsTwoPoints(t *testing.T) {
	for _, rate := range []float64{.8, 1, 1.3, 1.6} {
		for _, extra := range []float64{1024, 5000, 20000} {
			r := Evaluate(estimatedSamples(rate, 128+extra), 20)
			if r.Deduction != 2 || r.Status != "anomaly" || hasFinding(r, "estimated_input_inflation") {
				t.Fatalf("fixed overhead rate=%.1f extra=%.0f: %+v", rate, extra, r)
			}
			found := false
			for _, f := range r.Findings {
				if f.Code == "estimated_fixed_injection" {
					found = true
					if f.Points != 2 || f.Status != "suspected" || f.EstimatedExtraMin == nil || f.EstimatedExtraMax == nil || *f.EstimatedExtraMin > int64(extra) || *f.EstimatedExtraMax < int64(extra) {
						t.Fatalf("invalid fixed estimate: %+v", f)
					}
				}
			}
			if !found {
				t.Fatal("fixed overhead not detected")
			}
		}
	}
	// A slope outside the controlled-corpus range is not explained away as a
	// cheap fixed addition merely because it missed the inflation threshold.
	if r := Evaluate(estimatedSamples(1.7, 5000), 20); hasFinding(r, "estimated_fixed_injection") {
		t.Fatal("non-normal slope called fixed context")
	}
}
func TestLocalEstimateRequiresBothSegmentsAndReplicatedCompleteInputs(t *testing.T) {
	for _, change := range []func([]Sample){
		func(s []Sample) {
			s[4].Usage.Input = n(*s[2].Usage.Input + 3500)
			s[5].Usage.Input = n(*s[4].Usage.Input)
		},
		func(s []Sample) { s[3].Status = "error" },
		func(s []Sample) { s[2].ResponseModel = "different-upstream" },
		func(s []Sample) { s[0].Usage.CacheRead = nil },
		func(s []Sample) { s[0].Usage.Input = nil },
		func(s []Sample) { s[0].Estimate = nil },
		func(s []Sample) { s[1].Usage.Input = n(*s[0].Usage.Input + 1000) },
	} {
		s := estimatedSamples(2.5, 100)
		change(s)
		r := Evaluate(s, 20)
		if hasFinding(r, "estimated_input_inflation") || r.Deduction != 0 {
			t.Fatalf("partial/inconsistent evidence scored: %+v", r)
		}
	}
}
func TestLocalInflationDoesNotAddToTrustedOrArithmeticDeduction(t *testing.T) {
	s := estimatedSamples(2.5, 100)
	for i := range s {
		s[i].Expected = &TokenRange{Lower: *s[i].Usage.Input - 50, Upper: *s[i].Usage.Input + 50, Source: "trusted-counter"}
	}
	r := Evaluate(s, 20)
	if r.Deduction != 0 || hasFinding(r, "estimated_input_inflation") || !hasFinding(r, "local_estimate_deviation") {
		t.Fatal("heuristic overrode trusted counter", r)
	}
	for i := range s {
		s[i].Expected = &TokenRange{Lower: 1000, Upper: 2000, Source: "trusted-counter"}
	}
	if r := Evaluate(s, 20); r.Deduction != 10 {
		t.Fatal("independent excess double deducted", r)
	}
	for i := range s {
		s[i].Expected = nil
		s[i].Usage.Issues = []string{"total_component_mismatch"}
	}
	if r := Evaluate(s, 20); r.Deduction != 10 || hasFinding(r, "estimated_input_inflation") {
		t.Fatal("arithmetic evidence double deducted", r)
	}
	r = Evaluate(estimatedSamples(2.5, 100), 5)
	sum := 0
	for _, f := range r.Findings {
		sum += f.Points
	}
	if r.Deduction != 5 || sum != 5 {
		t.Fatal("cap or breakdown not respected")
	}
}

func TestFixedContextNeedsStableLinearEvidence(t *testing.T) {
	for _, change := range []func([]Sample){
		func(s []Sample) { s[0].Status = "error" },
		func(s []Sample) { s[1].Usage.Input = nil },
		func(s []Sample) { s[2].ResponseModel = "other-route" },
		func(s []Sample) { s[0].Usage.CacheRead = nil },
		func(s []Sample) { s[0].Usage.Issues = []string{"invalid_counter"} },
		func(s []Sample) {
			s[2].Usage.Input = n(*s[2].Usage.Input + 1000)
			s[3].Usage.Input = n(*s[3].Usage.Input + 1000)
		},
		func(s []Sample) { s[1].Usage.Input = n(*s[0].Usage.Input + 1000) },
	} {
		s := estimatedSamples(1.3, 1152)
		change(s)
		r := Evaluate(s, 20)
		if hasFinding(r, "estimated_fixed_injection") {
			t.Fatalf("unsupported fixed inference: %+v", r)
		}
	}
}
func TestFixedContextDoesNotDoubleDeductOrOverrideTrustedCounts(t *testing.T) {
	s := estimatedSamples(1.3, 1152)
	for i := range s {
		s[i].Expected = &TokenRange{Lower: *s[i].Usage.Input - 10, Upper: *s[i].Usage.Input + 10, Source: "trusted"}
	}
	r := Evaluate(s, 20)
	if r.Deduction != 0 || hasFinding(r, "estimated_fixed_injection") {
		t.Fatal("trusted counts overridden", r)
	}
	for i := range s {
		s[i].Expected = &TokenRange{Lower: 500, Upper: 600, Source: "trusted"}
	}
	r = Evaluate(s, 20)
	if r.Deduction != 10 {
		t.Fatal("fixed context double deducted", r)
	}
	points := 0
	for _, f := range r.Findings {
		points += f.Points
	}
	if points != r.Deduction {
		t.Fatal("deduction breakdown mismatch")
	}
	r = Evaluate(estimatedSamples(1.3, 1152), 1)
	if r.Deduction != 1 {
		t.Fatal("cap ignored", r)
	}
	for _, f := range r.Findings {
		if f.Points > 1 {
			t.Fatal("finding cap ignored")
		}
	}
}
func TestProportionalInflationUsesShortDescriptionAndWinsOverFixedOffset(t *testing.T) {
	r := Evaluate(estimatedSamples(2.5, 1152), 20)
	if r.Deduction != 10 || hasFinding(r, "estimated_fixed_injection") {
		t.Fatal("proportional and fixed findings overlap", r)
	}
	for _, f := range r.Findings {
		if f.Code == "estimated_input_inflation" {
			if !strings.HasPrefix(f.Description, "Token 消耗疑似按比例膨胀约 ") || !strings.HasSuffix(f.Description, " 倍") || strings.Contains(f.Description, "；") {
				t.Fatal("unexpected lengthy description", f.Description)
			}
		}
	}
}
