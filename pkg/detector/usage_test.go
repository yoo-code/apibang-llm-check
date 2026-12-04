package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/apibang/apibang-llm-check/internal/engine"
	"github.com/apibang/apibang-llm-check/pkg/usageaudit"
)

func TestUsageDeductionIsAppliedOnceAndDoesNotInventBaseScore(t *testing.T) {
	for _, deduction := range []int{2, 10} {
		for _, base := range []int{100, 5, -1} {
			result := Result{Status: "passed", Checks: []Check{}}
			if base >= 0 {
				b := base
				result.BaseScore = &b
				result.Score = &b
			} else {
				result.Status = "unknown"
			}
			report := usageaudit.Report{Status: "anomaly", Deduction: deduction, Findings: []usageaudit.Finding{{Code: "usage_counter_contradiction", Status: "anomaly", Points: deduction}}}
			applyUsageReport(&result, report)
			applyUsageReport(&result, report)
			if base < 0 {
				if result.Score != nil || result.BaseScore != nil || result.Status != "unknown" {
					t.Fatal("unknown authenticity gained score")
				}
			} else if result.Score == nil || *result.Score != max(0, base-deduction) || *result.BaseScore != base {
				t.Fatal("score calculation failed", result)
			}
		}
	}
}
func TestOptionalUsageAuditCannotInvalidateExistingEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer server.Close()
	d := New(Config{AllowPrivate: true})
	defer d.Close()
	budget := &budgetTransport{base: d.client.Transport, limit: 6}
	client := *d.client
	client.Transport = budget
	checker := engine.NativeModelAuthenticityChecker{Client: &client}
	base := 100
	result := Result{Status: "passed", Scope: "protocol_and_fingerprint", BaseScore: &base, Score: &base}
	d.runUsageAudit(t.Context(), &checker, engine.ModelAuthenticityRequest{Endpoint: server.URL, APIKey: "fixture", Model: "fixture", Protocol: "openai_chat"}, budget, &result, nil)
	if result.UsageAudit == nil || result.UsageAudit.Status != "inconclusive" || result.Status != "passed" || *result.Score != 100 || result.UsageDeduction != 0 {
		t.Fatalf("optional failure destroyed base evidence: %+v", result)
	}
	if result.UsageAudit.Requests != 1 {
		t.Fatal("incorrect audit request count")
	}
}
func TestUsageAuditInsufficientBudgetDoesNotSendRequests(t *testing.T) {
	d := New(Config{})
	defer d.Close()
	budget := &budgetTransport{limit: 5}
	base := 100
	result := Result{Status: "passed", Scope: "protocol_and_fingerprint", BaseScore: &base, Score: &base}
	d.runUsageAudit(context.Background(), nil, engine.ModelAuthenticityRequest{}, budget, &result, nil)
	if result.UsageAudit.Status != "skipped" || *result.Score != 100 || budget.count.Load() != 0 {
		t.Fatal(result)
	}
}

func TestUsageAuditToggleControlsExtraRequests(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			total, audits := 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				total++
				raw, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(raw))
				if strings.Contains(string(raw), "Reference text follows") {
					audits++
					var p map[string]any
					_ = json.Unmarshal(raw, &p)
					marker := regexp.MustCompile(`ACK-[A-Z0-9]+`).FindString(string(raw))
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprintf(w, "data: {\"model\":\"hy4\",\"choices\":[{\"index\":0,\"delta\":{\"content\":%q},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":6000,\"completion_tokens\":20,\"total_tokens\":6020,\"prompt_tokens_details\":{\"cached_tokens\":7000}}}\n\ndata: [DONE]\n\n", marker)
					return
				}
				mockChatProtocol(w, r)
			}))
			defer server.Close()
			d := New(Config{AllowPrivate: true})
			defer d.Close()
			report, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "fixture", Model: "hy4", UsageAudit: enabled})
			if err != nil {
				t.Fatal(err)
			}
			if enabled {
				if audits != 6 || total != 13 || report.UsageAudit.Requests != 6 || report.UsageDeduction != 10 || report.Score != nil {
					t.Fatalf("bad audit integration: %+v audits=%d", report, audits)
				}
			} else if audits != 0 || total != 7 || report.UsageAudit != nil || report.UsageDeduction != 0 {
				t.Fatal("disabled audit sent requests")
			}
		})
	}
}
