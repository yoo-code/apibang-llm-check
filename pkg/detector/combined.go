package detector

import (
	"context"
	"errors"

	"github.com/apibang/apibang-llm-check/internal/engine"
)

func combinedCheck(ctx context.Context, checker *engine.NativeModelAuthenticityChecker, in engine.ModelAuthenticityRequest, budget *budgetTransport, out *Result) error {
	if proceed, err := nativeGate(ctx, checker, in, out); !proceed {
		return err
	}
	// Reserve part of the overall time limit for fingerprint collection, so a
	// slow protocol probe cannot silently turn this into a protocol-only run.
	protocolChecker := *checker
	protocolChecker.Timeout -= min(checker.GeneralFingerprintTimeout, checker.Timeout/3)
	protocol, protocolErr := protocolChecker.Check(ctx, in)
	var fingerprint engine.ModelAuthenticityResult
	var fingerprintErr error
	if ctx.Err() != nil || budget.count.Load() >= budget.limit {
		fingerprintErr = ctx.Err()
		if fingerprintErr == nil {
			fingerprintErr = ErrRequestBudget
		}
		fingerprint = engine.ModelAuthenticityResult{
			Status: "unknown", TestVersion: "general-fingerprint-v2",
			Checks: map[string]any{"strategy": "numeric_fingerprint", "identity_status": "inconclusive", "results": []any{map[string]any{"name": "numeric_fingerprint", "status": "skipped"}}},
		}
	} else {
		fingerprint, fingerprintErr = checker.CheckFingerprint(ctx, in)
	}
	mergeEvidence(out, protocol, fingerprint)
	if out.Support != nil && out.Support.ReferenceModel == "" && out.Status != "error" {
		out.Status = "unknown"
		out.Score = nil
		out.VerdictReason = "reference_missing"
		out.IdentityStatus = "unsupported"
	}
	return errors.Join(protocolErr, fingerprintErr)
}

func mergeEvidence(out *Result, protocol, fingerprint engine.ModelAuthenticityResult) {
	p, f := Result{}, Result{}
	summarize(&p, protocol)
	summarize(&f, fingerprint)
	out.Scope = "protocol_and_fingerprint"
	out.TestVersion = "combined-v1/" + p.TestVersion + "/" + f.TestVersion
	out.ProtocolStatus, out.FingerprintStatus = p.Status, f.Status
	out.IdentityStatus, out.ReferenceModel = f.IdentityStatus, f.ReferenceModel
	out.VersionStatus = p.VersionStatus
	for _, stage := range []struct {
		category string
		report   Result
	}{{"protocol", p}, {"fingerprint", f}} {
		for _, check := range stage.report.Checks {
			check.Category = stage.category
			out.Checks = append(out.Checks, check)
		}
	}
	out.Status, out.Score = "unknown", nil
	switch {
	case p.Status == "error" || f.Status == "error":
		out.Status = "error"
	case p.Status == "failed" || f.Status == "failed":
		out.Status = "failed"
	case p.Status == "passed" && f.Status == "passed":
		out.Status = "passed"
	}
	// One score, with fixed weights. Missing evidence never receives the
	// remaining stage's weight; protocol success alone cannot verify identity.
	if (out.Status == "passed" || out.Status == "failed") && p.Score != nil && f.Score != nil {
		score := (*p.Score*40 + *f.Score*60) / 100
		out.Score = &score
	}
}
