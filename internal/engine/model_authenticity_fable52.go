package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

const (
	nativeFable52Source         = "https://platform.claude.com/docs/en/models/fable-5-2/overview"
	nativeFable52ThinkingSource = "https://platform.claude.com/docs/en/build-with-claude/thinking#thinking-encryption"
)

func nativeFable52Model(model string) bool {
	model = nativeComparableModelID(model)
	if model == "claude-fable-5-2" || model == "claude-fable-5-2:0" {
		return true
	}
	model = strings.Replace(model, "claude-fable-5-2@", "claude-fable-5-2-", 1)
	suffix := strings.TrimPrefix(model, "claude-fable-5-2-")
	if suffix == model || len(suffix) != 8 {
		return false
	}
	_, err := time.Parse("20060102", suffix)
	return err == nil
}

// Reject only explicit parameter/signature errors. Authentication failures,
// overloaded servers and generic bad requests do not establish validation.
func nativeFable52ValidationError(status int, body []byte, signature bool) bool {
	if status != http.StatusBadRequest && status != http.StatusUnprocessableEntity {
		return false
	}
	var response struct {
		Error struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &response) != nil || response.Error.Type != "invalid_request_error" {
		return false
	}
	message := strings.ToLower(response.Error.Message)
	if signature {
		return (strings.Contains(message, "signature") || strings.Contains(message, "redacted_thinking")) &&
			(strings.Contains(message, "invalid") || strings.Contains(message, "verification failed") || strings.Contains(message, "could not verify"))
	}
	return strings.Contains(message, "thinking") && strings.Contains(message, "disabled") &&
		(strings.Contains(message, "not support") || strings.Contains(message, "unsupported") || strings.Contains(message, "not allowed") || strings.Contains(message, "invalid") || strings.Contains(message, "cannot"))
}

// This is a gateway observation, not a model fingerprint: a relay can strip
// or reject the parameter independently of the model it actually runs.
func (c *NativeModelAuthenticityChecker) probeFable52DisabledThinking(ctx context.Context, input ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	payload := map[string]any{
		"model": input.Model, "max_tokens": 256,
		"thinking": map[string]any{"type": "disabled"},
		"messages": []any{map[string]any{"role": "user", "content": noncePrompt(nonce)}},
	}
	status, body, err := c.do(ctx, input, "anthropic", payload, false)
	details := nativeHTTPFailureDetails(status, body)
	rejected := nativeFable52ValidationError(status, body, false)
	result := "inconclusive"
	if rejected {
		result = "rejected"
	} else if err == nil && status >= 200 && status < 300 {
		var response nativeAnthropicResponse
		if json.Unmarshal(body, &response) == nil {
			if valid, _ := nativeAnthropicEnvelope(input, response); valid {
				result = "accepted"
			}
		}
	}
	details["validation_result"] = result
	details["parameter_rejected"] = rejected
	details["unsupported_thinking_type"] = "disabled"
	details["conclusive"] = result != "inconclusive"
	details["evidence_scope"] = "gateway_parameter_validation"
	details["reference_source"] = nativeFable52Source
	return rejected, details, err
}

// Run only after the unmodified history has been accepted. Alter the opaque
// signature/data without parsing it, preserving all other request fields.
// A valid answer to the altered history exposes missing signature validation.
// Unrelated errors remain inconclusive and do not erase the positive replay.
func (c *NativeModelAuthenticityChecker) probeFable52TamperedThinking(ctx context.Context, input ModelAuthenticityRequest, thinking map[string]any, messages []any, nonce string) (bool, map[string]any) {
	modified := append([]any(nil), messages...)
	assistant := messages[1].(map[string]any)
	content := assistant["content"].([]any)
	blocks := make([]any, len(content))
	for i, raw := range content {
		block := raw.(map[string]any)
		copyBlock := make(map[string]any, len(block))
		for key, value := range block {
			copyBlock[key] = value
		}
		key := "signature"
		if block["type"] == "redacted_thinking" {
			key = "data"
		}
		if value, ok := block[key].(string); ok && value != "" {
			// Change a byte near the middle to preserve length and ordinary
			// base64 framing, including any trailing padding.
			bytes := []byte(value)
			index := len(bytes) / 2
			if bytes[index] == 'A' {
				bytes[index] = 'B'
			} else {
				bytes[index] = 'A'
			}
			copyBlock[key] = string(bytes)
		}
		blocks[i] = copyBlock
	}
	modified[1] = map[string]any{"role": "assistant", "content": blocks}
	payload := map[string]any{
		"model": input.Model, "max_tokens": nativeClaude5ThinkingMaxTokens,
		"thinking": thinking, "output_config": map[string]any{"effort": "xhigh"}, "messages": modified,
	}
	status, body, err := c.do(ctx, input, "anthropic", payload, false)
	rejected := nativeFable52ValidationError(status, body, true)
	result := "inconclusive"
	if rejected {
		result = "rejected"
	} else if err == nil && status >= 200 && status < 300 {
		var response nativeAnthropicResponse
		if json.Unmarshal(body, &response) == nil {
			valid, _ := nativeAnthropicEnvelope(input, response)
			if valid && strings.Contains(nativeAnthropicText(response), nonce) {
				result = "accepted"
			}
		}
	}
	details := map[string]any{
		"signature_tamper_result": result, "signature_tamper_rejected": rejected,
		"signature_tamper_conclusive": result != "inconclusive", "signature_tamper_status_code": status,
		"signature_validation_verified": rejected, "evidence_scope": "signature_replay_and_gateway_validation",
	}
	if result == "inconclusive" {
		failure := nativeHTTPFailureDetails(status, body)
		if err != nil {
			failure = nativeProbeErrorDetails(failure, err)
		}
		details["signature_tamper_error"] = failure
	}
	return result != "accepted", details
}
