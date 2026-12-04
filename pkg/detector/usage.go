package detector

import (
	"context"
	"github.com/apibang/apibang-llm-check/internal/engine"
	"github.com/apibang/apibang-llm-check/pkg/usageaudit"
)

func (d *Detector) runUsageAudit(ctx context.Context, checker *engine.NativeModelAuthenticityChecker, in engine.ModelAuthenticityRequest, budget *budgetTransport, out *Result, primaryErr error) {
	skipped := func(reason string) {
		out.UsageAudit = &usageaudit.Report{Version: usageaudit.Version, Status: "skipped", Source: "upstream_reported_unverified", MaxDeduction: d.config.MaxUsageDeduction, Samples: []usageaudit.Sample{}, Findings: []usageaudit.Finding{{Code: "audit_skipped", Status: "observation", Description: reason}}}
	}
	if primaryErr != nil || ctx.Err() != nil {
		skipped("前序请求失败或任务已停止，用量异常检测未执行。")
		return
	}
	if out.Scope != "protocol_and_fingerprint" || out.NativeProtocolStatus == "unsupported" || out.NativeProtocolStatus == "error" || out.NativeProtocolStatus == "unknown" {
		skipped("原生协议尚未确认可用，用量异常检测未执行。")
		return
	}
	if budget.Available() < usageaudit.Requests {
		skipped("剩余请求预算不足 6 次，用量异常检测未执行，不扣分。")
		return
	}
	before := budget.count.Load()
	report := checker.AuditUsage(ctx, in, d.config.UsageTokenCounter, d.config.MaxUsageDeduction)
	report.Requests = budget.count.Load() - before
	applyUsageReport(out, report)
}
func applyUsageReport(out *Result, report usageaudit.Report) {
	out.UsageAudit = &report
	out.UsageDeduction = report.Deduction
	if out.BaseScore != nil {
		score := max(0, *out.BaseScore-report.Deduction)
		out.Score = &score
	}
	for _, finding := range report.Findings {
		status := "unknown"
		if finding.Status == "anomaly" || finding.Status == "suspected" {
			status = "fail"
		}
		details := map[string]any{"deduction": finding.Points, "samples": finding.Samples}
		if finding.EstimatedExtraMin != nil && finding.EstimatedExtraMax != nil {
			details["estimated_extra_min_tokens"] = *finding.EstimatedExtraMin
			details["estimated_extra_max_tokens"] = *finding.EstimatedExtraMax
		}
		out.Checks = append(out.Checks, Check{Category: "usage", Name: finding.Code, Status: status, Description: finding.Description, Details: details})
	}
}
