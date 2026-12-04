package engine

import (
	"context"
	"fmt"
	"strings"
	"time"
)

const PelicanPrompt = "Generate an SVG of a pelican riding a bicycle. Reply with the SVG code only."

// Pelican is a visual output test, not an authenticity score.
func (c *NativeModelAuthenticityChecker) Pelican(ctx context.Context, input ModelAuthenticityRequest) (string, error) {
	if input.Protocol == GenericProtocolGemini {
		return c.geminiPelican(ctx, input)
	}
	// The original test allows 180 seconds for drawing generation. Preserve that
	// budget on the client as well as the per-request context.
	clone := *c
	if c.Client != nil {
		client := *c.Client
		client.Timeout = max(client.Timeout, 180*time.Second)
		clone.Client = &client
	}
	protocol := nativeAuthenticityRequestProtocol(input)
	payload := map[string]any{"model": input.Model, "messages": []any{map[string]any{"role": "user", "content": PelicanPrompt}}, "max_tokens": 16384, "stream": false}
	if protocol == GenericProtocolOpenAIResponses {
		payload = map[string]any{"model": input.Model, "input": PelicanPrompt, "max_output_tokens": 16384, "stream": false, "store": false}
	}
	if p, ok := textProfileFor(input.Model); ok && protocol == "openai" {
		textControls(p, payload)
		if p.Family == "minimax" {
			payload["max_completion_tokens"] = 16384
		} else {
			payload["max_tokens"] = 16384
		}
	}
	var response map[string]any
	status, _, err := clone.postWithMinimumRequestTimeout(ctx, input, protocol, payload, &response, 180*time.Second)
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("pelican request returned HTTP %d", status)
	}
	text := pelicanText(protocol, response)
	if strings.TrimSpace(text) == "" {
		return "", fmt.Errorf("模型没有返回可展示的文本")
	}
	return text, nil
}
func pelicanText(protocol string, r map[string]any) string {
	var parts []string
	switch protocol {
	case "anthropic":
		blocks, _ := r["content"].([]any)
		for _, v := range blocks {
			b, _ := v.(map[string]any)
			if b["type"] == "text" {
				t, _ := b["text"].(string)
				parts = append(parts, t)
			}
		}
	case GenericProtocolOpenAIResponses:
		blocks, _ := r["output"].([]any)
		for _, v := range blocks {
			b, _ := v.(map[string]any)
			content, _ := b["content"].([]any)
			for _, v := range content {
				c, _ := v.(map[string]any)
				if c["type"] == "output_text" {
					t, _ := c["text"].(string)
					parts = append(parts, t)
				}
			}
		}
	default:
		choices, _ := r["choices"].([]any)
		if len(choices) > 0 {
			choice, _ := choices[0].(map[string]any)
			message, _ := choice["message"].(map[string]any)
			if t, ok := message["content"].(string); ok {
				parts = append(parts, t)
			} else {
				blocks, _ := message["content"].([]any)
				for _, v := range blocks {
					b, _ := v.(map[string]any)
					t, _ := b["text"].(string)
					parts = append(parts, t)
				}
			}
		}
	}
	return strings.Join(parts, "\n")
}
