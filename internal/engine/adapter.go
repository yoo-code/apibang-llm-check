package engine

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
)

const GenericProtocolOpenAIResponses = "openai_responses"
const GenericProtocolOpenAIChat = "openai_chat"
const GenericProtocolAnthropicMessages = "anthropic_messages"

func randomID() string { var b [16]byte; _, _ = rand.Read(b[:]); return hex.EncodeToString(b[:]) }

const GenericAuthSchemeXAPIKey = "x_api_key"

func splitOpenAIReasoningEffortModel(model string) (string, string, bool) {
	for _, effort := range []string{"xhigh", "medium", "minimal", "high", "low", "none", "max"} {
		suffix := "-" + effort
		if strings.HasSuffix(model, suffix) {
			return strings.TrimSuffix(model, suffix), effort, true
		}
	}
	return model, "", false
}
