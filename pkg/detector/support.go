package detector

import (
	"errors"
	"strings"
	"unicode"

	"github.com/apibang/apibang-llm-check/internal/engine"
)

type Support struct {
	Level             string   `json:"level"`
	Profile           string   `json:"profile,omitempty"`
	ReferenceModel    string   `json:"reference_model,omitempty"`
	Protocol          Protocol `json:"recommended_protocol"`
	ProtocolSupported bool     `json:"protocol_supported"`
	Reason            string   `json:"reason,omitempty"`
	Description       string   `json:"description"`
}

// ModelSupport reads local rules and pinned references. It sends no upstream
// request and requires no endpoint or credential.
func ModelSupport(model string, protocol Protocol) (Support, error) {
	model = strings.TrimSpace(model)
	if model == "" || len(model) > 240 || strings.IndexFunc(model, unicode.IsControl) >= 0 {
		return Support{}, errors.New("invalid model ID")
	}
	r := normalize(Request{Model: model, Protocol: protocol})
	switch r.Protocol {
	case OpenAIChat, OpenAIResponses, AnthropicMessages, Gemini:
	default:
		return Support{}, errors.New("invalid protocol")
	}
	coverage, err := engine.LookupDetectionSupport(model, string(r.Protocol))
	if err != nil {
		return Support{}, errors.New("model reference is unavailable")
	}
	s := Support{Level: coverage.Level, Profile: coverage.Profile, ReferenceModel: coverage.Reference, Protocol: Protocol(coverage.Protocol), ProtocolSupported: coverage.ProtocolSupported, Reason: coverage.Reason}
	switch s.Level {
	case "supported":
		s.Description = "已实现模型协议检查，并有对应指纹基线，可执行联合检测。"
	case "partial":
		s.Description = "已实现该型号的能力检查，但缺少独立指纹基线；可查看检查明细，暂不生成真实性通过结论或总分。"
	default:
		s.Description = "当前模型 ID 尚无可用的真实性检测规则或指纹基线；不会调用上游或计分，可改用连通测试。"
	}
	if !s.ProtocolSupported {
		s.Description = "该型号的专用检测使用 OpenAI Chat 协议，请切换请求协议后检测。"
		if s.Protocol == OpenAIResponses {
			s.Description = "该型号的专用检测支持 OpenAI Responses 和 Chat 协议，推荐切换为 Responses 后检测。"
		}
	}
	return s, nil
}
func unsupportedResult(out *Result, s Support) {
	out.Scope = "unsupported"
	out.Status = "unknown"
	out.IdentityStatus = "unsupported"
	out.ProtocolStatus = "not_checked"
	out.FingerprintStatus = "unknown"
	out.TestVersion = "coverage-v1"
	out.VerdictReason = s.Reason
	out.Checks = []Check{{Category: "coverage", Name: "model_support", Status: "unavailable", Description: s.Description, Details: map[string]any{"reason": s.Reason}}}
}
