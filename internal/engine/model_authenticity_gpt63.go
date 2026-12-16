package engine

import (
	"context"
	"regexp"
	"strings"
)

const nativeGPT63Source = "https://developers.openai.com/api/docs/models/gpt-6.3-astra"
const nativeGPT63GuideSource = "https://developers.openai.com/api/docs/guides/latest-model/gpt-6.3-astra"

// Capability aliases do not enroll arbitrary snapshots into the reference bank.
// Healthcare and future variants are separate products, not suffix aliases.
var nativeGPT63IDPattern = regexp.MustCompile(`^gpt-6\.3-astra(?:-(?:\d{8}|\d{4}-\d{2}-\d{2}))?(?:-(?:low|medium|high|xhigh|max))?$`)

func nativeGPT63Model(model string) bool {
	return nativeGPT63IDPattern.MatchString(nativeComparableModelID(model))
}

// The public enrollment recorded only the base ID and December 11 snapshot.
func gpt63ReferenceID(model string) string {
	name := strings.ToLower(strings.TrimSpace(model))
	for _, prefix := range []string{"openai/", "models/", "openai.responses/"} {
		if strings.HasPrefix(name, prefix) {
			name = strings.TrimPrefix(name, prefix)
			break
		}
	}
	switch name {
	case "gpt-6.3-astra", "gpt-6.3-astra-20261211", "gpt-6.3-astra-2026-12-11":
		return "gpt-6.3-astra"
	}
	return ""
}

func (c *NativeModelAuthenticityChecker) gpt63Probes(responses bool) []namedNativeProbe {
	if !responses {
		return []namedNativeProbe{
			{name: "basic_chat", run: c.probeOpenAIBasic, weight: 15},
			{name: "function_calling", run: c.probeOpenAITool, weight: 20},
			{name: "reasoning_effort", run: c.probeGPT63Reasoning, weight: 25},
			{name: "structured_output", run: c.probeOpenAIStructured, weight: 20},
			{name: "stream_protocol", run: c.probeOpenAIStream, weight: 20},
			{name: "gpt63_effort_validation", run: c.probeGPT63UnsupportedEffort, auxiliary: true, observationOnly: true},
		}
	}
	return []namedNativeProbe{
		{name: "responses_basic", run: c.probeOpenAIResponsesBasic, weight: 10},
		{name: "responses_structured_output", run: c.probeOpenAIResponsesStructured, weight: 15},
		{name: "responses_stream_protocol", run: c.probeOpenAIResponsesStream, weight: 10},
		{name: "instruction_hierarchy", run: c.probeOpenAIResponsesInstructionHierarchy, weight: 10},
		{name: "responses_function_calling", run: c.probeOpenAIResponsesTool, weight: 20},
		{name: "responses_reasoning_effort", run: c.probeGPT63Reasoning, weight: 25},
		{name: "responses_cache_semantics", run: c.probeOpenAIResponsesCache, auxiliary: true, observationOnly: true},
		{name: "gpt63_effort_validation", run: c.probeGPT63UnsupportedEffort, auxiliary: true, observationOnly: true},
		{name: "gpt63_mode_validation", run: c.probeGPT63UnsupportedMode, auxiliary: true, observationOnly: true},
		{name: "gpt63_tier_validation", run: c.probeGPT63UnsupportedTier, auxiliary: true, observationOnly: true},
		{name: "responses_long_context", run: c.probeOpenAIResponsesLongContext, weight: 10},
	}
}

func (c *NativeModelAuthenticityChecker) probeGPT63Reasoning(ctx context.Context, input ModelAuthenticityRequest, _ string) (bool, map[string]any, error) {
	return c.probeGPTReasoningLevels(ctx, input, []string{"low", "medium", "high", "xhigh", "max"}, nativeGPT63Source)
}

func (c *NativeModelAuthenticityChecker) probeGPT63UnsupportedEffort(ctx context.Context, input ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	return c.probeGPTUnsupportedParameter(ctx, input, nonce, "reasoning_effort", "none", nativeGPT63Source)
}

func (c *NativeModelAuthenticityChecker) probeGPT63UnsupportedMode(ctx context.Context, input ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	return c.probeGPTUnsupportedParameter(ctx, input, nonce, "reasoning.mode", "pro", nativeGPT63GuideSource)
}

func (c *NativeModelAuthenticityChecker) probeGPT63UnsupportedTier(ctx context.Context, input ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	return c.probeGPTUnsupportedParameter(ctx, input, nonce, "service_tier", "ultrafast", nativeGPT63GuideSource)
}
