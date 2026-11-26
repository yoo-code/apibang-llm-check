package detector

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/apibang/apibang-llm-check/internal/engine"
)

func TestFingerprintReportExplainsOutcome(t *testing.T) {
	for _, tc := range []struct {
		name, probe, runStatus, status, wantStatus, reason, text string
		details                                                  map[string]any
	}{
		{"missing reference", "numeric_fingerprint", "unknown", "unavailable", "unknown", "reference_missing", "未执行指纹采样", map[string]any{"reason": "reference_missing"}},
		{"partial samples", "numeric_fingerprint", "unknown", "unavailable", "unknown", "insufficient_valid_samples", "有效样本不足三组", map[string]any{"used_samples": 2}},
		{"no valid samples", "numeric_fingerprint", "unknown", "unavailable", "unknown", "insufficient_valid_samples", "有效样本不足三组", nil},
		{"ambiguous", "numeric_fingerprint", "unknown", "unavailable", "unknown", "ambiguous_match", "候选模型区分度或样本间一致性不足", map[string]any{"used_samples": 3}},
		{"sampling error", "numeric_fingerprint", "error", "unavailable", "error", "sampling_error", "采样或分析发生错误", nil},
		{"skipped", "numeric_fingerprint", "unknown", "skipped", "skipped", "comparison_skipped", "未执行", nil},
		{"matched", "numeric_fingerprint", "passed", "pass", "pass", "", "参考指纹一致", map[string]any{"used_samples": 3}},
		{"mismatch", "numeric_fingerprint", "failed", "fail", "fail", "reference_mismatch", "另一模型", map[string]any{"used_samples": 3}},
		{"invalid sample", "fingerprint_sample_1", "unknown", "fail", "fail", "sample_quality_rejected", "未满足数字数量", nil},
		{"valid sample", "fingerprint_sample_1", "unknown", "pass", "pass", "", "已纳入模型指纹比对", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			details := tc.details
			if details == nil {
				details = map[string]any{}
			}
			details["description"] = "unsafe-provider-text"
			raw := engine.ModelAuthenticityResult{Status: tc.runStatus, Checks: map[string]any{
				"strategy": "numeric_fingerprint",
				"results":  []any{map[string]any{"name": tc.probe, "status": tc.status, "details": details}},
			}}
			var out Result
			summarize(&out, raw)
			check := out.Checks[0]
			if check.Status != tc.wantStatus || !strings.Contains(check.Description, tc.text) {
				t.Fatalf("misleading report: %+v", check)
			}
			if tc.reason != "" && check.Details["reason"] != tc.reason {
				t.Fatalf("missing reason: %+v", check)
			}
			encoded, _ := json.Marshal(out)
			if strings.Contains(string(encoded), "unsafe-provider-text") {
				t.Fatal("raw description escaped allowlist")
			}
			if out.Status != tc.runStatus {
				t.Fatalf("overall verdict changed: %s", out.Status)
			}
		})
	}
}
