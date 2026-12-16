package detector

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/apibang/apibang-llm-check/internal/engine"
)

func TestGPT63ParameterPresentation(t *testing.T) {
	for _, tc := range []struct{ evidence, status string }{{"rejected", "pass"}, {"accepted", "fail"}, {"inconclusive", "unavailable"}, {"private-upstream-data", "unavailable"}} {
		for _, name := range []string{"gpt63_effort_validation", "gpt63_mode_validation", "gpt63_tier_validation"} {
			raw := engine.ModelAuthenticityResult{Status: "passed", Score: 100, Checks: map[string]any{
				"results": []any{map[string]any{"name": name, "status": "fail", "details": map[string]any{
					"validation_result": tc.evidence, "scored": false, "response_text": "private-upstream-data", "unsupported_value": "private-upstream-data",
				}}},
			}}
			var result Result
			summarize(&result, raw)
			if len(result.Checks) != 1 || result.Checks[0].Status != tc.status || result.Checks[0].Details["scored"] != false {
				t.Fatalf("parameter result was misrepresented: %+v", result.Checks)
			}
			data, _ := json.Marshal(result)
			if strings.Contains(string(data), "private-upstream-data") {
				t.Fatal("upstream text leaked into report")
			}
		}
	}
}
