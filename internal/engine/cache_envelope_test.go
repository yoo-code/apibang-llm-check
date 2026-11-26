package engine

import (
	"encoding/json"
	"testing"
)

func TestAnthropicEnvelopeCountsCachedInput(t *testing.T) {
	for _, tc := range []struct {
		read, created int
		want          bool
	}{{1600, 0, true}, {0, 1600, true}, {0, 0, false}, {-1, 1600, false}} {
		raw, _ := json.Marshal(map[string]any{"id": "msg_test", "type": "message", "role": "assistant", "model": "claude-opus-5-5", "content": []any{map[string]any{"type": "text", "text": "ok"}}, "usage": map[string]any{"input_tokens": 0, "output_tokens": 2, "cache_read_input_tokens": tc.read, "cache_creation_input_tokens": tc.created}})
		var response nativeAnthropicResponse
		if err := json.Unmarshal(raw, &response); err != nil {
			t.Fatal(err)
		}
		got, _ := nativeAnthropicEnvelope(ModelAuthenticityRequest{Model: "claude-opus-5-5"}, response)
		if got != tc.want {
			t.Fatalf("cached=%d created=%d: envelope=%v", tc.read, tc.created, got)
		}
	}
}
