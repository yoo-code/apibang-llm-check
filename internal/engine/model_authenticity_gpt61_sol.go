package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

const nativeGPT61SolSource = "https://developers.openai.com/api/docs/models/gpt-6.1-sol"

// These explicit point deductions measure channel behavior. Inconclusive
// transport errors are not evidence that the model accepted or rejected none.
func nativeGPT61SolScoreDeductions(results []nativeAuthenticityProbe) (int, int) {
	deductions, inconclusive := 0, 0
	for i := range results {
		probe := &results[i]
		if probe.Name != "responses_cache_semantics" && probe.Name != "reasoning_parameter_validation" {
			continue
		}
		if probe.Details == nil {
			probe.Details = map[string]any{}
		}
		details := probe.Details
		penalty := false
		conclusive := probe.Status == "pass"
		if probe.Name == "reasoning_parameter_validation" {
			penalty = probe.Status == "fail" && details["validation_result"] == "accepted"
			conclusive = conclusive || penalty
		} else if probe.Status == "fail" && details["cache_response_valid"] == true && details["cached_usage_valid"] == true {
			first, firstOK := nativeDetailInt(details, "first_cached_tokens")
			second, secondOK := nativeDetailInt(details, "second_cached_tokens")
			penalty = firstOK && secondOK && first == 0 && second == 0
			conclusive = firstOK && secondOK
		}
		details["score_deduction"] = 0
		details["scored"] = conclusive
		details["conclusive"] = conclusive
		if penalty {
			deductions++
			details["score_deduction"] = 1
		} else if !conclusive {
			inconclusive++
		}
	}
	return deductions, inconclusive
}

func nativeGPT61SolModel(model string) bool {
	model = nativeComparableModelID(model)
	return model == "gpt-6.1-sol" || strings.HasPrefix(model, "gpt-6.1-sol-")
}

// Shared transport controls do not imply shared identity or fingerprints.
func nativeGPTSolModel(model string) bool {
	return nativeGPT6SolModel(model) || nativeGPT61SolModel(model) || nativeGPT62ModelID(model) == "gpt-6.2-sol"
}

func (c *NativeModelAuthenticityChecker) gpt61SolProbes(responses bool) []namedNativeProbe {
	if !responses {
		return []namedNativeProbe{
			{name: "basic_chat", run: c.probeOpenAIBasic, weight: 20},
			{name: "reasoning_effort", run: c.probeGPT61SolReasoning, weight: 40},
			{name: "structured_output", run: c.probeOpenAIStructured, weight: 20},
			{name: "stream_protocol", run: c.probeOpenAIStream, weight: 20},
			{name: "reasoning_parameter_validation", run: c.probeGPT61SolUnsupportedEffort, auxiliary: true, observationOnly: true},
		}
	}
	return []namedNativeProbe{
		{name: "responses_basic", run: c.probeOpenAIResponsesBasic, weight: 10},
		{name: "responses_structured_output", run: c.probeOpenAIResponsesStructured, weight: 15},
		{name: "responses_stream_protocol", run: c.probeOpenAIResponsesStream, weight: 10},
		{name: "instruction_hierarchy", run: c.probeOpenAIResponsesInstructionHierarchy, weight: 10},
		{name: "responses_function_calling", run: c.probeOpenAIResponsesTool, weight: 20},
		{name: "responses_reasoning_effort", run: c.probeGPT61SolReasoning, weight: 25},
		{name: "responses_cache_semantics", run: c.probeOpenAIResponsesCache, auxiliary: true, observationOnly: true},
		{name: "reasoning_parameter_validation", run: c.probeGPT61SolUnsupportedEffort, auxiliary: true, observationOnly: true},
		{name: "responses_long_context", run: c.probeOpenAIResponsesLongContext, weight: 10},
	}
}

// Test the documented effort choices with fresh arithmetic challenges. Usage
// is reported as evidence, not a fixed or monotonic model fingerprint: the
// API does not promise positive reasoning tokens on every simple task.
func (c *NativeModelAuthenticityChecker) probeGPT61SolReasoning(ctx context.Context, input ModelAuthenticityRequest, _ string) (bool, map[string]any, error) {
	return c.probeGPTReasoningLevels(ctx, input, nativeGrokReasoningEfforts(input.Model), nativeGPT61SolSource)
}

func (c *NativeModelAuthenticityChecker) probeGPTReasoningLevels(ctx context.Context, input ModelAuthenticityRequest, efforts []string, source string) (bool, map[string]any, error) {
	protocol := nativeAuthenticityRequestProtocol(input)
	observations := make(map[string]any, len(efforts))
	allPassed := true
	for _, effort := range efforts {
		prompt, expected := nativeResponsesReasoningChallenge(nativeProbeNonce())
		var ok bool
		var details map[string]any
		var err error
		if protocol == GenericProtocolOpenAIResponses {
			ok, details, err = c.probeOpenAIResponsesTextWithPrompt(ctx, input, prompt, expected, effort, nativeGPT6SolCapabilityMaxTokens)
		} else {
			payload := map[string]any{
				"model": input.Model, "max_tokens": nativeGPT6SolCapabilityMaxTokens,
				"reasoning_effort": effort,
				"messages":         []any{map[string]any{"role": "user", "content": prompt}},
			}
			var response nativeOpenAIResponse
			var status int
			var body []byte
			status, body, err = c.post(ctx, input, "openai", payload, &response)
			if err == nil && status >= 200 && status < 300 {
				ok, details = nativeOpenAIEnvelope(input, response)
				text := ""
				if len(response.Choices) > 0 {
					text = nativeOpenAIContent(response.Choices[0].Message.Content)
				}
				details["response_text"] = text
			} else {
				details = nativeHTTPFailureDetails(status, body)
			}
		}
		if details == nil {
			details = map[string]any{}
		}
		text, _ := details["response_text"].(string)
		answerOK := strings.TrimSpace(text) == expected
		tokens, observed := nativeDetailInt(details, "reasoning_tokens")
		details["reasoning_effort"] = effort
		details["expected_response"] = expected
		details["answer_match"] = answerOK
		details["marker_found"] = answerOK
		details["reasoning_tokens_required"] = false
		details["reasoning_tokens_observed"] = observed
		details["reasoning_tokens_positive"] = observed && tokens > 0
		observations[effort] = details
		if err != nil {
			return false, map[string]any{"efforts": observations}, err
		}
		allPassed = allPassed && ok && answerOK && (!observed || tokens >= 0)
	}
	return allPassed, map[string]any{
		"efforts": observations, "reasoning_efforts": efforts,
		"reference_source": source,
		"evidence_scope":   "capability_and_protocol", "reasoning_tokens_required": false,
	}, nil
}

// A relay may normalize unsupported options. Record its validation behavior
// separately; an HTTP error alone cannot establish model identity.
func (c *NativeModelAuthenticityChecker) probeGPT61SolUnsupportedEffort(ctx context.Context, input ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	protocol := nativeAuthenticityRequestProtocol(input)
	payload := map[string]any{"model": input.Model}
	if protocol == GenericProtocolOpenAIResponses {
		payload["input"] = noncePrompt(nonce)
		payload["max_output_tokens"] = nativeGPT6SolCapabilityMaxTokens
		payload["reasoning"] = map[string]any{"effort": "none"}
	} else {
		payload["messages"] = []any{map[string]any{"role": "user", "content": noncePrompt(nonce)}}
		payload["max_tokens"] = nativeGPT6SolCapabilityMaxTokens
		payload["reasoning_effort"] = "none"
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
	parameterMentioned := param == "reasoning.effort" || param == "reasoning_effort" ||
		((strings.Contains(message, "reasoning") || strings.Contains(message, "effort")) && strings.Contains(message, "none") &&
			(strings.Contains(message, "unsupported") || strings.Contains(message, "not support") || strings.Contains(message, "invalid") || strings.Contains(message, "not allowed")))
	rejected := (status == http.StatusBadRequest || status == http.StatusUnprocessableEntity) && parameterMentioned
	result := "inconclusive"
	if rejected {
		result = "rejected"
	} else if err == nil && status >= 200 && status < 300 && json.Valid(body) {
		// HTTP success with a response envelope establishes acceptance of the
		// request, not which effort the relay actually executed.
		var response map[string]any
		_ = json.Unmarshal(body, &response)
		if response["error"] == nil && (response["object"] == "response" || response["object"] == "chat.completion") {
			result = "accepted"
		}
	}
	details["unsupported_effort"] = "none"
	details["parameter_rejected"] = rejected
	details["validation_result"] = result
	details["evidence_scope"] = "gateway_parameter_validation"
	return rejected, details, err
}
