package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/apibang/apibang-llm-check/pkg/modelfingerprint"
)

const (
	nativeFingerprintResponsesTransport = "behavioral-choice-v1"
	nativeFingerprintMaxOutputTokens    = 64
	nativeFingerprintReasoningEffort    = "low"
)

// GPT6AstraResponsesFingerprintPlan returns the stable behavioral contract used
// by the Responses adapter and the embedded Astra reference package.
func GPT6AstraResponsesFingerprintPlan() modelfingerprint.Plan {
	return modelfingerprint.GPT6AstraChoicePlan(modelfingerprint.RequestProfile{
		Transport: nativeFingerprintResponsesTransport,
		Parameters: map[string]string{
			"probe_set":   "gpt-6-astra-choice-v1",
			"answer_mode": "exact_choice_v1",
			"sampling":    "independent-single-turn",
		},
	})
}

// CollectOpenAIResponsesFingerprint executes one plan through an OpenAI
// Responses-compatible upstream. It is intentionally separate from Check:
// no uncalibrated collection can change the existing authenticity score.
func (c *NativeModelAuthenticityChecker) CollectOpenAIResponsesFingerprint(
	ctx context.Context,
	input ModelAuthenticityRequest,
	plan modelfingerprint.Plan,
	options modelfingerprint.CollectOptions,
) (modelfingerprint.Collection, error) {
	if strings.TrimSpace(input.Endpoint) == "" || strings.TrimSpace(input.APIKey) == "" || strings.TrimSpace(input.Model) == "" {
		return modelfingerprint.Collection{}, errors.New("Responses fingerprint collection requires endpoint, API key, and model")
	}
	if nativeAuthenticityRequestProtocol(input) != GenericProtocolOpenAIResponses {
		return modelfingerprint.Collection{}, errors.New("Responses fingerprint collection requires the openai_responses protocol")
	}
	if err := plan.Validate(); err != nil {
		return modelfingerprint.Collection{}, err
	}
	if !nativeGPT6AstraModel(input.Model) || !nativeGPT6AstraModel(plan.Model.PublicID) {
		return modelfingerprint.Collection{}, fmt.Errorf("fingerprint plan model %q does not match requested model %q", plan.Model.PublicID, input.Model)
	}
	maxOutputTokens, reasoningEffort, err := nativeFingerprintRequestProfile(plan.RequestProfile)
	if err != nil {
		return modelfingerprint.Collection{}, err
	}
	return modelfingerprint.Collect(ctx, plan, options, func(sampleCtx context.Context, probe modelfingerprint.ProbeDefinition) (modelfingerprint.Sample, error) {
		return c.collectOpenAIResponsesFingerprintSample(sampleCtx, input, probe.Prompt, maxOutputTokens, reasoningEffort)
	})
}

func nativeAstraFingerprintBaseline() (*modelfingerprint.Package, error) {
	return nil, errors.New("no public calibrated choice baseline; supply FingerprintPackage explicitly")
}

func (c *NativeModelAuthenticityChecker) probeOpenAIResponsesFingerprint(ctx context.Context, input ModelAuthenticityRequest, _ string) (bool, map[string]any, error) {
	pkg := c.FingerprintPackage
	var err error
	if pkg == nil {
		pkg, err = nativeAstraFingerprintBaseline()
	}
	if err != nil {
		return false, map[string]any{"fingerprint_status": "inconclusive", "reason": "baseline_invalid", "error": err.Error()}, nil
	}
	fingerprintTimeout := c.FingerprintTimeout
	if fingerprintTimeout <= 0 {
		fingerprintTimeout = 90 * time.Second
	}
	fingerprintCtx, cancel := context.WithTimeout(ctx, fingerprintTimeout)
	defer cancel()
	plan := GPT6AstraResponsesFingerprintPlan()
	// Most third-party relays share a small upstream concurrency bucket. Two
	// workers keeps the audit below the common three-request ceiling while
	// still avoiding the multi-minute serial timeout failure mode.
	options := modelfingerprint.CollectOptions{SamplesPerProbe: 5, MaxConcurrency: 2, RequestTimeout: min(c.RequestTimeout, 30*time.Second)}
	if options.RequestTimeout <= 0 {
		options.RequestTimeout = 30 * time.Second
	}
	collection, collectErr := c.CollectOpenAIResponsesFingerprint(fingerprintCtx, input, plan, options)
	details := map[string]any{"fingerprint_status": modelfingerprint.AssessmentInconclusive, "reference_source": pkg.Source, "samples_per_probe": options.SamplesPerProbe, "concurrency": options.MaxConcurrency}
	failedSamples := fingerprintCollectionFailures(collection)
	if collectErr != nil || len(failedSamples) > 0 {
		details["reason"] = "collection_incomplete"
		if collectErr != nil {
			details["error"] = collectErr.Error()
		}
		if len(failedSamples) == 0 {
			failedSamples = append(failedSamples, "collection:inconclusive")
		}
		details["failed_probes"] = failedSamples
		details["sample_failures"] = fingerprintCollectionFailureDetails(collection)
		return false, details, fmt.Errorf("behavioral fingerprint sampling incomplete: %s", strings.Join(failedSamples, ", "))
	}
	if collection.StartedAt.IsZero() {
		details["reason"] = "collection_failed"
		details["error"] = "fingerprint collection did not start"
		return false, details, errors.New("behavioral fingerprint collection did not start")
	}
	assessment, assessErr := modelfingerprint.Assess(*pkg, collection)
	if assessErr != nil {
		details["reason"] = "assessment_failed"
		details["error"] = assessErr.Error()
		return false, details, nil
	}
	details["fingerprint_status"] = assessment.Status
	details["similarity"] = assessment.Similarity
	details["probe_results"] = assessment.ProbeResults
	failed := make([]string, 0)
	for _, probe := range assessment.ProbeResults {
		if probe.Status != modelfingerprint.AssessmentMatched {
			failed = append(failed, probe.ID+":"+probe.Status)
		}
	}
	if len(failed) > 0 {
		details["failed_probes"] = failed
	}
	if collectErr != nil {
		details["collection_error"] = collectErr.Error()
	}
	return assessment.Status == modelfingerprint.AssessmentMatched, details, nil
}

func fingerprintCollectionFailures(collection modelfingerprint.Collection) []string {
	failed := make([]string, 0)
	for _, probe := range collection.Probes {
		if probe.ErrorSamples > 0 || probe.InvalidSamples > 0 || probe.SkippedSamples > 0 {
			failed = append(failed, probe.ID+":inconclusive")
		}
	}
	return failed
}

func fingerprintCollectionFailureDetails(collection modelfingerprint.Collection) []string {
	details := make([]string, 0)
	for _, probe := range collection.Probes {
		if probe.ErrorSamples > 0 || probe.InvalidSamples > 0 || probe.SkippedSamples > 0 {
			details = append(details, fmt.Sprintf("%s:valid=%d/errors=%d/invalid=%d/skipped=%d", probe.ID, probe.ValidSamples, probe.ErrorSamples, probe.InvalidSamples, probe.SkippedSamples))
		}
	}
	return details
}

func nativeFingerprintRequestProfile(profile modelfingerprint.RequestProfile) (int, string, error) {
	if profile.Transport != nativeFingerprintResponsesTransport {
		return 0, "", fmt.Errorf("unsupported fingerprint transport %q", profile.Transport)
	}
	if len(profile.Parameters) != 3 || profile.Parameters["probe_set"] != "gpt-6-astra-choice-v1" || profile.Parameters["answer_mode"] != "exact_choice_v1" || profile.Parameters["sampling"] != "independent-single-turn" {
		return 0, "", errors.New("Responses fingerprint profile must disable streaming")
	}
	return nativeFingerprintMaxOutputTokens, nativeFingerprintReasoningEffort, nil
}

func (c *NativeModelAuthenticityChecker) collectOpenAIResponsesFingerprintSample(
	ctx context.Context,
	input ModelAuthenticityRequest,
	prompt string,
	maxOutputTokens int,
	reasoningEffort string,
) (modelfingerprint.Sample, error) {
	payload := map[string]any{
		"model":             input.Model,
		"max_output_tokens": maxOutputTokens,
		"stream":            false,
		"store":             false,
		"input": []any{map[string]any{
			"role": "user", "content": prompt,
		}},
		"reasoning": map[string]any{"effort": reasoningEffort},
	}
	var response nativeOpenAIResponsesResponse
	status, _, err := c.post(ctx, input, GenericProtocolOpenAIResponses, payload, &response)
	sample := modelfingerprint.Sample{Usage: modelfingerprint.Usage{
		ReportedInputTokens: int64(response.Usage.InputTokens), ReportedOutputTokens: int64(response.Usage.OutputTokens),
	}}
	if err != nil {
		return sample, err
	}
	if status < 200 || status >= 300 {
		return sample, fmt.Errorf("fingerprint upstream returned HTTP %d", status)
	}
	envelopeOK, _ := nativeOpenAIResponsesEnvelope(input, response)
	if !envelopeOK {
		return sample, ErrModelAuthenticityContract
	}
	for _, item := range response.Output {
		if item.Type != "message" && item.Type != "reasoning" {
			return sample, ErrModelAuthenticityContract
		}
	}
	sample.Text = nativeOpenAIResponsesText(response)
	return sample, nil
}
