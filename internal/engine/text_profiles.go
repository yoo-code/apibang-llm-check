package engine

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed text_profiles.json
var textProfilesJSON []byte

type textProfile struct {
	ID     string `json:"id"`
	Family string `json:"family"`
}

var textProfiles = func() map[string]textProfile {
	var rows []textProfile
	if err := json.Unmarshal(textProfilesJSON, &rows); err != nil {
		panic(err)
	}
	out := map[string]textProfile{}
	for _, row := range rows {
		out[row.ID] = row
	}
	return out
}()

func canonicalTextModel(model string) string {
	model = strings.ToLower(strings.TrimSpace(model))
	// Provider prefixes are accepted only for the corresponding known family.
	for _, p := range []struct{ prefix, family string }{{"deepseek/", "deepseek"}, {"z-ai/", "glm"}, {"zai/", "glm"}, {"zhipu/", "glm"}, {"moonshot/", "kimi"}, {"moonshotai/", "kimi"}, {"qwen/", "qwen"}, {"minimax/", "minimax"}, {"meta/", "muse"}} {
		if strings.HasPrefix(model, p.prefix) {
			rest := strings.TrimPrefix(model, p.prefix)
			if profile, ok := textProfiles[rest]; ok && profile.Family == p.family {
				return rest
			}
			return model
		}
	}
	if strings.HasPrefix(model, "models/") {
		rest := strings.TrimPrefix(model, "models/")
		if _, ok := textProfiles[rest]; ok {
			return rest
		}
	}
	return model
}
func textProfileFor(model string) (textProfile, bool) {
	p, ok := textProfiles[canonicalTextModel(model)]
	return p, ok
}
func textControls(p textProfile, payload map[string]any) {
	// No temperature=0 or forced json_schema: native vendors differ on sampling
	// controls and JSON schema. Keep official wire parameters at top level.
	delete(payload, "temperature")
	delete(payload, "top_p")
	delete(payload, "top_k")
	payload["max_tokens"] = 8192
	switch p.Family {
	case "deepseek":
		payload["thinking"] = map[string]any{"type": "enabled"}
		payload["reasoning_effort"] = "low"
	case "glm":
		payload["thinking"] = map[string]any{"type": "enabled", "clear_thinking": false}
	case "kimi":
		if p.ID != "kimi-k3.1-pro-highspeed" {
			payload["reasoning_effort"] = "low"
		}
	case "qwen":
		if p.ID != "qwen4-max" {
			payload["enable_thinking"] = true
		}
		payload["reasoning_effort"] = "low"
	case "minimax":
		payload["thinking"] = map[string]any{"type": "adaptive"}
		if p.ID == "minimax-m3.1-flash" {
			payload["reasoning_effort"] = "low"
		}
		payload["max_completion_tokens"] = 8192
		delete(payload, "max_tokens")
	}
}
func textCanDisable(p textProfile) bool { return p.Family == "deepseek" || p.ID == "minimax-m3" }
func textRejectsDisable(p textProfile) bool {
	return p.ID == "minimax-m3.1-flash" || p.ID == "glm-5.3" || p.ID == "glm-5.3-flash" || p.ID == "glm-5.3-flashx"
}

// DetectionSupport is static, local coverage metadata. Provider availability
// and authenticity verdicts require actual probes; wildcard families never
// enroll arbitrary versions into an existing reference.
type DetectionSupport struct {
	Level             string `json:"level"`
	Profile           string `json:"profile,omitempty"`
	Reference         string `json:"reference_model,omitempty"`
	Protocol          string `json:"recommended_protocol"`
	ProtocolSupported bool   `json:"protocol_supported"`
	Reason            string `json:"reason,omitempty"`
}

func LookupDetectionSupport(model, protocol string) (DetectionSupport, error) {
	_, models, err := loadGeneralReference()
	if err != nil {
		return DetectionSupport{}, err
	}
	reference, found := resolveGeneralReference(model, models)
	s := DetectionSupport{Level: "unsupported", Protocol: "openai_chat", ProtocolSupported: true, Reason: "model_not_supported"}
	if p, ok := textProfileFor(model); ok {
		s.Profile = p.Family + "-native-chat-v1"
		s.Level = "partial"
		s.Reason = "reference_missing"
		s.ProtocolSupported = protocol == "" || protocol == "auto" || protocol == GenericProtocolOpenAIChat
	} else {
		lower := strings.ToLower(GeminiModelID(model))
		if strings.HasPrefix(lower, "gpt-") || strings.HasPrefix(lower, "openai/gpt-") {
			s.Protocol = GenericProtocolOpenAIResponses
		}
		if strings.HasPrefix(lower, "gemini-") {
			s.Protocol = GenericProtocolGemini
		}
		if strings.HasPrefix(strings.ToLower(model), "claude-") || strings.HasPrefix(strings.ToLower(model), "anthropic/claude-") {
			s.Protocol = GenericProtocolAnthropicMessages
		}
		if nativeGPT63Model(model) || nativeGPT62Model(model) || nativeGPT61SolModel(model) || UsesSpecializedAuthenticity(model) {
			s.Profile = "native-model-probes"
			s.Level = "partial"
			s.Reason = "reference_missing"
		}
		if nativeGPT63Model(model) {
			s.Profile = "gpt-6.3-astra-v1"
			s.Protocol = GenericProtocolOpenAIResponses
			s.ProtocolSupported = protocol == "" || protocol == "auto" || protocol == GenericProtocolOpenAIChat || protocol == GenericProtocolOpenAIResponses
		}
		if _, ok := geminiVersion(model); ok {
			s.Profile = "gemini-native-v2"
			s.Level = "partial"
			s.Reason = "reference_missing"
		}
	}
	if found {
		s.Reference = reference
		s.Level = "supported"
		s.Reason = ""
		if s.Profile == "" {
			s.Profile = "reference-and-protocol"
		}
	}
	if !s.ProtocolSupported {
		s.Level = "partial"
		s.Reason = "profile_protocol_not_supported"
	}
	return s, nil
}
