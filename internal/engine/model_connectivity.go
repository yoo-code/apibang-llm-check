package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// CheckConnectivity uses the streaming transport supported by channel probes.
// Availability requires a generated marker and a normal terminal event; the
// separate authenticity probes still test non-streaming and metadata contracts.
func (c *NativeModelAuthenticityChecker) CheckConnectivity(ctx context.Context, input ModelAuthenticityRequest) error {
	if input.Protocol == GenericProtocolGemini {
		return c.geminiConnectivity(ctx, input)
	}
	marker := "ACK-" + nativeProbeNonce()[1:9]
	protocol := nativeAuthenticityRequestProtocol(input)
	payload := map[string]any{
		"model": input.Model, "max_tokens": 16, "stream": true,
		"messages": []any{map[string]any{"role": "user", "content": noncePrompt(marker)}},
	}
	switch protocol {
	case GenericProtocolOpenAIResponses:
		payload = map[string]any{
			"model": input.Model, "stream": true,
			"max_output_tokens": nativeOpenAIResponsesCapabilityMaxTokens(input.Model, 128),
			"input":             []any{map[string]any{"role": "user", "content": nativeGrokMarkerPrompt(input.Model, marker)}},
		}
		if nativeOpenAIResponsesReasoningModel(input.Model) {
			payload["reasoning"] = map[string]any{"effort": nativeOpenAIResponsesCapabilityEffort(input.Model)}
		}
	case "openai":
		nativeApplyAstraChatCapabilityControls(input.Model, payload)
	}
	if p, ok := textProfileFor(input.Model); ok && protocol == "openai" {
		textControls(p, payload)
	}
	status, body, err := c.postStream(ctx, input, protocol, payload)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("connectivity probe returned HTTP %d", status)
	}
	return validateConnectivityStream(protocol, body, marker)
}

func validateConnectivityStream(protocol string, body []byte, marker string) error {
	events, err := parseNativeSSE(body)
	if err != nil {
		return fmt.Errorf("%w: invalid connectivity stream", ErrModelAuthenticityContract)
	}
	var text strings.Builder
	finished, terminal := false, false
	for _, event := range events {
		if string(event.Data) == "[DONE]" {
			if protocol == "openai" {
				if !finished || terminal {
					return ErrModelAuthenticityContract
				}
				terminal = true
			} else if protocol != GenericProtocolOpenAIResponses || !terminal {
				return ErrModelAuthenticityContract
			}
			continue
		}
		var item struct {
			Type     string                         `json:"type"`
			Error    json.RawMessage                `json:"error"`
			Delta    json.RawMessage                `json:"delta"`
			Response *nativeOpenAIResponsesResponse `json:"response"`
			Choices  []struct {
				Index        int    `json:"index"`
				FinishReason string `json:"finish_reason"`
				Delta        struct {
					Content any `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal(event.Data, &item) != nil || event.Event == "error" || item.Type == "error" ||
			(len(item.Error) > 0 && string(item.Error) != "null") {
			return ErrModelAuthenticityContract
		}
		switch protocol {
		case GenericProtocolOpenAIResponses:
			switch item.Type {
			case "response.output_text.delta":
				var delta string
				if terminal || json.Unmarshal(item.Delta, &delta) != nil {
					return ErrModelAuthenticityContract
				}
				text.WriteString(delta)
			case "response.completed":
				if terminal || item.Response == nil || item.Response.Status != "completed" || item.Response.IncompleteDetails != nil {
					return ErrModelAuthenticityContract
				}
				if finalText := nativeOpenAIResponsesText(*item.Response); finalText != "" {
					text.Reset()
					text.WriteString(finalText)
				}
				terminal = true
			case "response.failed", "response.incomplete", "response.cancelled":
				return ErrModelAuthenticityContract
			}
		case "anthropic":
			var delta struct {
				Type       string `json:"type"`
				Text       string `json:"text"`
				StopReason string `json:"stop_reason"`
			}
			if len(item.Delta) > 0 && json.Unmarshal(item.Delta, &delta) != nil {
				return ErrModelAuthenticityContract
			}
			switch item.Type {
			case "content_block_delta":
				if finished || terminal {
					return ErrModelAuthenticityContract
				}
				if delta.Type == "text_delta" {
					text.WriteString(delta.Text)
				}
			case "message_delta":
				if terminal || (delta.StopReason != "end_turn" && delta.StopReason != "stop_sequence") {
					return ErrModelAuthenticityContract
				}
				finished = true
			case "message_stop":
				if !finished || terminal {
					return ErrModelAuthenticityContract
				}
				terminal = true
			}
		case "openai":
			for _, choice := range item.Choices {
				if choice.Index != 0 {
					continue
				}
				if terminal || finished {
					return ErrModelAuthenticityContract
				}
				text.WriteString(nativeOpenAIContent(choice.Delta.Content))
				if choice.FinishReason != "" {
					if choice.FinishReason != "stop" {
						return ErrModelAuthenticityContract
					}
					finished = true
				}
			}
		}
	}
	markerOK := strings.TrimSpace(text.String()) == marker
	if protocol == GenericProtocolOpenAIResponses {
		markerOK = strings.Contains(text.String(), marker)
	}
	if !terminal || !markerOK {
		return ErrModelAuthenticityContract
	}
	return nil
}
