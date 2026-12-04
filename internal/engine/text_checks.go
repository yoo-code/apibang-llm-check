package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type textMessage struct {
	Role      string          `json:"role"`
	Content   any             `json:"content"`
	Reasoning string          `json:"reasoning_content,omitempty"`
	Encrypted json.RawMessage `json:"encrypted_content,omitempty"`
	ToolCalls []struct {
		ID       string `json:"id"`
		Type     string `json:"type"`
		Function struct {
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls,omitempty"`
}
type textResponse struct {
	Object  string `json:"object"`
	Model   string `json:"model"`
	Choices []struct {
		Index   int         `json:"index"`
		Message textMessage `json:"message"`
		Finish  string      `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		Prompt     int  `json:"prompt_tokens"`
		Completion int  `json:"completion_tokens"`
		Cached     *int `json:"prompt_cache_hit_tokens"`
		Details    *struct {
			Cached *int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
	} `json:"usage"`
	Error json.RawMessage `json:"error"`
}

func textEnvelope(in ModelAuthenticityRequest, r textResponse) bool {
	return r.Object == "chat.completion" && canonicalTextModel(r.Model) == canonicalTextModel(in.Model) && len(r.Choices) == 1 && r.Choices[0].Index == 0 && r.Choices[0].Message.Role == "assistant" && r.Usage.Prompt > 0 && r.Usage.Completion > 0 && (r.Choices[0].Finish == "stop" || r.Choices[0].Finish == "tool_calls") && (len(r.Error) == 0 || string(r.Error) == "null")
}
func textPayload(in ModelAuthenticityRequest, prompt string) map[string]any {
	payload := map[string]any{"model": in.Model, "messages": []any{map[string]any{"role": "user", "content": prompt}}}
	p, _ := textProfileFor(in.Model)
	textControls(p, payload)
	return payload
}
func (c *NativeModelAuthenticityChecker) textRequest(ctx context.Context, in ModelAuthenticityRequest, payload map[string]any) (textResponse, error) {
	var r textResponse
	status, _, err := c.post(ctx, in, "openai", payload, &r)
	if err != nil {
		return r, err
	}
	if status < 200 || status >= 300 {
		return r, &NativeHTTPError{StatusCode: status, Kind: "request_rejected"}
	}
	if len(r.Error) != 0 && string(r.Error) != "null" {
		return r, ErrModelAuthenticityContract
	}
	return r, nil
}
func (c *NativeModelAuthenticityChecker) checkTextModel(ctx context.Context, in ModelAuthenticityRequest) (ModelAuthenticityResult, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 9 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	profile, _ := textProfileFor(in.Model)
	probes := []struct {
		name        string
		run         nativeProbeFunc
		observation bool
	}{
		{"text_basic", c.probeTextBasic, false}, {"text_function_calling", c.probeTextTool, false}, {"text_json_output", c.probeTextJSON, false}, {"text_stream_protocol", c.probeTextStream, false},
	}
	if profile.Family != "muse" {
		probes = append(probes, struct {
			name        string
			run         nativeProbeFunc
			observation bool
		}{"text_reasoning", c.probeTextReasoning, true})
	}
	probes = append(probes, struct {
		name        string
		run         nativeProbeFunc
		observation bool
	}{"text_cache_semantics", c.probeTextCache, true})
	result := ModelAuthenticityResult{Status: "passed", TestVersion: profile.Family + "-native-chat-v1", Checks: map[string]any{"results": []nativeAuthenticityProbe{}}}
	results := []nativeAuthenticityProbe{}
	var runErr error
	version := "not_applicable"
	for _, p := range probes {
		item := nativeAuthenticityProbe{Name: p.name, Status: "skipped", Weight: 25, Critical: !p.observation}
		if p.observation {
			item.Weight = 0
		}
		if runErr == nil && ctx.Err() == nil {
			start := time.Now()
			ok, details, err := p.run(ctx, in, nativeProbeNonce())
			item.DurationMS = time.Since(start).Milliseconds()
			item.Details = details
			item.Status = "fail"
			if ok {
				item.Status = "pass"
				item.Score = 100
				if !p.observation {
					result.Score += 25
				}
			}
			if p.observation {
				details["scored"] = false
				if details["unavailable"] == true && err == nil {
					item.Status = "unavailable"
				}
			}
			if assessment, exists := details["version_assessment"]; exists {
				switch assessment {
				case "matched":
					version = "passed"
				case "conflict":
					version = "failed"
				default:
					version = "unknown"
					item.Status = "unknown"
				}
			}
			if err != nil {
				item.Status = "error"
				runErr = err
				result.Status = "error"
			} else if !p.observation && !ok {
				result.Status = "failed"
			}
		} else if runErr == nil {
			runErr = ctx.Err()
			result.Status = "error"
		}
		results = append(results, item)
	}
	if result.Status != "error" {
		if version == "failed" {
			result.Status = "failed"
		} else if version == "unknown" && result.Status == "passed" {
			result.Status = "unknown"
		}
	}
	if version == "failed" || version == "unknown" {
		result.Checks["score_available"] = false
	}
	result.Checks["version_status"] = version
	result.Checks["results"] = results
	return result, runErr
}
func (c *NativeModelAuthenticityChecker) probeTextBasic(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	r, err := c.textRequest(ctx, in, textPayload(in, noncePrompt(nonce)))
	valid := textEnvelope(in, r)
	text := ""
	if len(r.Choices) > 0 {
		text = nativeOpenAIContent(r.Choices[0].Message.Content)
	}
	return valid && strings.TrimSpace(text) == nonce, map[string]any{"model_match": canonicalTextModel(r.Model) == canonicalTextModel(in.Model), "envelope_valid": valid}, err
}
func (c *NativeModelAuthenticityChecker) probeTextJSON(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	payload := textPayload(in, "Return only a JSON object with key nonce and value "+nonce+".")
	payload["response_format"] = map[string]any{"type": "json_object"}
	r, err := c.textRequest(ctx, in, payload)
	details := map[string]any{}
	if err != nil {
		return false, details, err
	}
	if !textEnvelope(in, r) {
		return false, details, nil
	}
	var value map[string]any
	parseErr := json.Unmarshal([]byte(nativeOpenAIContent(r.Choices[0].Message.Content)), &value)
	details["valid_json"] = parseErr == nil
	details["nonce_match"] = value["nonce"] == nonce
	return parseErr == nil && value["nonce"] == nonce, details, nil
}
func (c *NativeModelAuthenticityChecker) probeTextTool(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	name := "verify_" + strings.ToLower(nonce[:8])
	payload := textPayload(in, "Call "+name+" with nonce "+nonce+". After receiving its result, return only its receipt.")
	payload["tools"] = []any{map[string]any{"type": "function", "function": map[string]any{"name": name, "description": "Returns a verification receipt.", "parameters": map[string]any{"type": "object", "properties": map[string]any{"nonce": map[string]any{"type": "string"}}, "required": []string{"nonce"}}}}}
	payload["tool_choice"] = "auto"
	r, err := c.textRequest(ctx, in, payload)
	details := map[string]any{}
	if err != nil || !textEnvelope(in, r) {
		return false, details, err
	}
	message := r.Choices[0].Message
	if len(message.ToolCalls) != 1 || r.Choices[0].Finish != "tool_calls" {
		return false, details, nil
	}
	call := message.ToolCalls[0]
	var args map[string]any
	if call.Type != "function" || call.ID == "" || call.Function.Name != name || json.Unmarshal([]byte(call.Function.Arguments), &args) != nil || args["nonce"] != nonce {
		return false, details, nil
	}
	receipt := "RECEIPT-" + nativeProbeNonce()
	// Return the complete assistant message, including interleaved reasoning.
	payload["messages"] = append(payload["messages"].([]any), message, map[string]any{"role": "tool", "tool_call_id": call.ID, "content": receipt})
	payload["tool_choice"] = "none"
	next, err := c.textRequest(ctx, in, payload)
	ok := textEnvelope(in, next) && len(next.Choices) > 0 && strings.TrimSpace(nativeOpenAIContent(next.Choices[0].Message.Content)) == receipt
	details["reasoning_preserved"] = message.Reasoning != ""
	details["tool_call_valid"] = true
	details["tool_roundtrip_valid"] = ok
	return ok, details, err
}
func (c *NativeModelAuthenticityChecker) probeTextStream(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	payload := textPayload(in, noncePrompt(nonce))
	payload["stream"] = true
	payload["stream_options"] = map[string]any{"include_usage": true}
	status, body, err := c.postStream(ctx, in, "openai", payload)
	details := map[string]any{}
	if err != nil {
		return false, details, err
	}
	if status < 200 || status >= 300 {
		return false, details, &NativeHTTPError{StatusCode: status, Kind: "request_rejected"}
	}
	events, err := parseNativeSSE(body)
	if err != nil {
		return false, details, err
	}
	modelSeen := false
	for _, event := range events {
		if string(event.Data) == "[DONE]" {
			continue
		}
		var chunk struct {
			Model  string `json:"model"`
			Object string `json:"object"`
		}
		if json.Unmarshal(event.Data, &chunk) != nil {
			return false, details, ErrModelAuthenticityContract
		}
		if chunk.Model != "" {
			if canonicalTextModel(chunk.Model) != canonicalTextModel(in.Model) {
				return false, details, nil
			}
			modelSeen = true
		}
		if chunk.Object != "" && chunk.Object != "chat.completion.chunk" {
			return false, details, nil
		}
	}
	err = validateConnectivityStream("openai", body, nonce)
	details["model_match"] = modelSeen
	details["stream_complete"] = err == nil
	return modelSeen && err == nil, details, err
}
func (c *NativeModelAuthenticityChecker) probeTextReasoning(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	profile, _ := textProfileFor(in.Model)
	payload := textPayload(in, "Calculate 37 times 19, then return only this verification marker: "+nonce)
	r, err := c.textRequest(ctx, in, payload)
	details := map[string]any{"scored": false}
	if err != nil {
		return false, details, err
	}
	valid := textEnvelope(in, r) && strings.TrimSpace(nativeOpenAIContent(r.Choices[0].Message.Content)) == nonce
	if !valid {
		details["unavailable"] = true
		return false, details, nil
	}
	details["reasoning_present"] = strings.TrimSpace(r.Choices[0].Message.Reasoning) != ""
	if !textCanDisable(profile) && !textRejectsDisable(profile) {
		details["unavailable"] = details["reasoning_present"] != true
		return details["reasoning_present"] == true, details, nil
	}
	if details["reasoning_present"] != true {
		details["version_assessment"] = "inconclusive"
		return false, details, nil
	}
	payload["thinking"] = map[string]any{"type": "disabled"}
	delete(payload, "reasoning_effort")
	var response textResponse
	status, body, err := c.post(ctx, in, "openai", payload, &response)
	if err != nil {
		return false, details, err
	}
	observed := "inconclusive"
	if status >= 200 && status < 300 && textEnvelope(in, response) && strings.TrimSpace(nativeOpenAIContent(response.Choices[0].Message.Content)) == nonce {
		observed = "accepted"
		if textCanDisable(profile) && response.Choices[0].Message.Reasoning != "" {
			observed = "inconclusive"
		}
	} else if status == 400 || status == 422 {
		var envelope struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(body, &envelope)
		msg := strings.ToLower(envelope.Error.Message)
		unrelated := false
		for _, term := range []string{"api key", "api_key", "quota", "rate limit", "permission", "unauthor", "not found", "invalid model", "unknown model"} {
			unrelated = unrelated || strings.Contains(msg, term)
		}

		if !unrelated && strings.Contains(msg, "thinking") && strings.Contains(msg, "disabled") && (strings.Contains(msg, "not support") || strings.Contains(msg, "cannot") || strings.Contains(msg, "not allowed") || strings.Contains(msg, "invalid") || strings.Contains(msg, "requires")) {
			observed = "rejected"
		}
	}
	details["thinking_disabled_control"] = observed
	assessment := "inconclusive"
	if observed != "inconclusive" {
		assessment = "matched"
		if textRejectsDisable(profile) && observed != "rejected" || textCanDisable(profile) && observed != "accepted" {
			assessment = "conflict"
		}
	}
	details["version_assessment"] = assessment
	return assessment == "matched", details, nil
}
func (c *NativeModelAuthenticityChecker) probeTextCache(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	prompt := noncePrompt(nonce) + "\n" + strings.Repeat("Stable reference apple river mountain forest. ", 600) + "\n" + noncePrompt(nonce)
	details := map[string]any{"scored": false, "cache_rounds": 2}
	reported, hit := false, false
	for i := 0; i < 2; i++ {
		r, err := c.textRequest(ctx, in, textPayload(in, prompt))
		if err != nil {
			return false, details, err
		}
		if !textEnvelope(in, r) || strings.TrimSpace(nativeOpenAIContent(r.Choices[0].Message.Content)) != nonce {
			details["observation_reason"] = "cache_response_invalid"
			return false, details, nil
		}
		cached := r.Usage.Cached
		if cached == nil && r.Usage.Details != nil {
			cached = r.Usage.Details.Cached
		}
		if cached != nil {
			reported = true
			if *cached < 0 || *cached > r.Usage.Prompt {
				details["observation_reason"] = "cache_usage_invalid"
				return false, details, nil
			}
			hit = hit || *cached > 0
			details[fmt.Sprintf("cached_tokens_round_%d", i+1)] = *cached
		}
	}
	details["cached_usage_exposed"], details["cache_hit"] = reported, hit
	if !hit {
		details["unavailable"] = true
		details["observation_reason"] = "cache_not_observed"
		if !reported {
			details["observation_reason"] = "cache_usage_not_exposed"
		}
	}
	return hit, details, nil
}
