package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

const nativeGPT62GuideSource = "https://developers.openai.com/api/docs/guides/latest-model"

// Accept provider aliases, dated snapshots and known effort suffixes, but not
// separate products such as gpt-6.2-astra-healthcare or a future 6.20 model.
var nativeGPT62IDPattern = regexp.MustCompile(`^(gpt-6\.2-(?:astra|sol))(?:-\d{4}-\d{2}-\d{2})?(?:-(?:low|medium|high|xhigh|max))?$`)

func nativeGPT62ModelID(model string) string {
	match := nativeGPT62IDPattern.FindStringSubmatch(nativeComparableModelID(model))
	if len(match) == 0 {
		return ""
	}
	return match[1]
}

func nativeGPT62Model(model string) bool { return nativeGPT62ModelID(model) != "" }

func nativeGPT62Source(model string) string {
	return "https://developers.openai.com/api/docs/models/" + nativeGPT62ModelID(model)
}

// Shared request controls do not expand GPT-6 Astra's fingerprint eligibility.
func nativeGPTCapabilityModel(model string) bool {
	return nativeGPT6AstraModel(model) || nativeGPTSolModel(model) || nativeGPT62Model(model) || nativeGPT63Model(model)
}

func (c *NativeModelAuthenticityChecker) gpt62Probes(responses bool) []namedNativeProbe {
	if !responses {
		return []namedNativeProbe{
			{name: "basic_chat", run: c.probeOpenAIBasic, weight: 20},
			{name: "reasoning_effort", run: c.probeGPT62Reasoning, weight: 40},
			{name: "structured_output", run: c.probeOpenAIStructured, weight: 20},
			{name: "stream_protocol", run: c.probeOpenAIStream, weight: 20},
			{name: "reasoning_parameter_validation", run: c.probeGPT62UnsupportedEffort, auxiliary: true, observationOnly: true},
		}
	}
	return []namedNativeProbe{
		{name: "responses_basic", run: c.probeOpenAIResponsesBasic, weight: 10},
		{name: "responses_structured_output", run: c.probeOpenAIResponsesStructured, weight: 15},
		{name: "responses_stream_protocol", run: c.probeOpenAIResponsesStream, weight: 10},
		{name: "instruction_hierarchy", run: c.probeOpenAIResponsesInstructionHierarchy, weight: 10},
		{name: "responses_function_calling", run: c.probeOpenAIResponsesTool, weight: 20},
		{name: "responses_reasoning_effort", run: c.probeGPT62Reasoning, weight: 25},
		{name: "responses_cache_semantics", run: c.probeOpenAIResponsesCache, auxiliary: true, observationOnly: true},
		{name: "reasoning_parameter_validation", run: c.probeGPT62UnsupportedEffort, auxiliary: true, observationOnly: true},
		{name: "service_tier_validation", run: c.probeGPT62UnsupportedTier, auxiliary: true, observationOnly: true},
		{name: "responses_long_context", run: c.probeOpenAIResponsesLongContext, weight: 10},
	}
}

func (c *NativeModelAuthenticityChecker) probeGPT62Reasoning(ctx context.Context, input ModelAuthenticityRequest, _ string) (bool, map[string]any, error) {
	return c.probeGPTReasoningLevels(ctx, input, []string{"low", "medium", "high", "xhigh", "max"}, nativeGPT62Source(input.Model))
}

func (c *NativeModelAuthenticityChecker) probeGPT62UnsupportedEffort(ctx context.Context, input ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	return c.probeGPT62UnsupportedParameter(ctx, input, nonce, "reasoning_effort", "none")
}

func (c *NativeModelAuthenticityChecker) probeGPT62UnsupportedTier(ctx context.Context, input ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	return c.probeGPT62UnsupportedParameter(ctx, input, nonce, "service_tier", "flex")
}

// A relay may validate or normalize parameters before reaching a model. Keep
// explicit rejection, valid acceptance and unrelated failures distinguishable.
func (c *NativeModelAuthenticityChecker) probeGPT62UnsupportedParameter(ctx context.Context, input ModelAuthenticityRequest, nonce, parameter, value string) (bool, map[string]any, error) {
	return c.probeGPTUnsupportedParameter(ctx, input, nonce, parameter, value, nativeGPT62GuideSource)
}

func (c *NativeModelAuthenticityChecker) probeGPTUnsupportedParameter(ctx context.Context, input ModelAuthenticityRequest, nonce, parameter, value, source string) (bool, map[string]any, error) {
	protocol := nativeAuthenticityRequestProtocol(input)
	payload := map[string]any{"model": input.Model}
	effort := "medium"
	if parameter == "reasoning_effort" {
		effort = value
	} else if parameter != "reasoning.mode" {
		payload[parameter] = value
	}
	if protocol == GenericProtocolOpenAIResponses {
		payload["input"] = noncePrompt(nonce)
		payload["max_output_tokens"] = nativeGPT6SolCapabilityMaxTokens
		payload["reasoning"] = map[string]any{"effort": effort}
		if parameter == "reasoning.mode" {
			payload["reasoning"].(map[string]any)["mode"] = value
		}
	} else {
		payload["messages"] = []any{map[string]any{"role": "user", "content": noncePrompt(nonce)}}
		payload["max_tokens"] = nativeGPT6SolCapabilityMaxTokens
		payload["reasoning_effort"] = effort
	}
	status, body, err := c.do(ctx, input, protocol, payload, false)
	details := nativeHTTPFailureDetails(status, body)
	var envelope struct {
		Error struct {
			Param   string `json:"param"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &envelope)
	param := strings.ToLower(envelope.Error.Param)
	message := strings.ToLower(envelope.Error.Message)
	nameMentioned := param == parameter || strings.Contains(message, parameter)
	if parameter == "reasoning_effort" {
		nameMentioned = nameMentioned || param == "reasoning.effort" || strings.Contains(message, "reasoning") || strings.Contains(message, "effort")
	}
	if parameter == "reasoning.mode" {
		nameMentioned = nameMentioned || (strings.Contains(message, "reasoning") && strings.Contains(message, "mode"))
	}
	rejectionMentioned := strings.Contains(message, "unsupported") || strings.Contains(message, "not support") || strings.Contains(message, "invalid") || strings.Contains(message, "not allowed")
	valueMentioned := regexp.MustCompile(`\b` + regexp.QuoteMeta(value) + `\b`).MatchString(message)
	rejected := (status == http.StatusBadRequest || status == http.StatusUnprocessableEntity) && nameMentioned && valueMentioned && rejectionMentioned
	result := "inconclusive"
	if rejected {
		result = "rejected"
	} else if err == nil && status >= 200 && status < 300 {
		valid := false
		if protocol == GenericProtocolOpenAIResponses {
			var response nativeOpenAIResponsesResponse
			if json.Unmarshal(body, &response) == nil {
				valid, _ = nativeOpenAIResponsesEnvelope(input, response)
				valid = valid && strings.TrimSpace(nativeOpenAIResponsesText(response)) == nonce
			}
		} else {
			var response nativeOpenAIResponse
			if json.Unmarshal(body, &response) == nil {
				valid, _ = nativeOpenAIEnvelope(input, response)
				valid = valid && len(response.Choices) > 0 && strings.TrimSpace(nativeOpenAIContent(response.Choices[0].Message.Content)) == nonce
			}
		}
		if valid {
			result = "accepted"
		}
	}
	details["validation_result"] = result
	details["parameter_rejected"] = rejected
	details["unsupported_parameter"] = parameter
	details["unsupported_value"] = value
	if parameter == "reasoning_effort" {
		details["unsupported_effort"] = value
	}
	details["conclusive"] = result != "inconclusive"
	details["evidence_scope"] = "gateway_parameter_validation"
	details["reference_source"] = source
	return rejected, details, err
}
