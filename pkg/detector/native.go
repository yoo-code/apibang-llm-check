package detector

import (
	"context"
	"strings"

	"github.com/apibang/apibang-llm-check/internal/engine"
)

func modelNativeProtocol(model string) Protocol {
	model = strings.ToLower(strings.TrimSpace(model))
	for range 2 {
		for _, prefix := range []string{"google/", "anthropic/", "models/"} {
			model = strings.TrimPrefix(model, prefix)
		}
	}
	switch {
	case strings.HasPrefix(model, "gemini-"):
		return Gemini
	case strings.HasPrefix(model, "claude-"):
		return AnthropicMessages
	default:
		return ""
	}
}
func nativeReasonDescription(reason string) string {
	switch reason {
	case "native_protocol_unsupported":
		return "上游明确表示不支持该原生协议或端点。"
	case "authentication_failed":
		return "上游鉴权失败，请检查 API Key 和访问权限。"
	case "gateway_endpoint_blocked":
		return "API 网关拒绝了原生接口路径，请检查反向代理是否放行 /v1beta/ 或 /v1/messages；这不是密钥校验失败。"
	case "access_denied":
		return "请求被上游或网关拒绝（403），请检查 API 路径、访问策略和分组权限；不能仅据此认定 API Key 错误。"
	case "billing_restricted":
		return "上游余额或套餐额度不足，请检查账号及套餐计费状态。"
	case "rate_limited":
		return "上游触发限流或配额限制，请稍后重试。"
	case "timeout", "upstream_timeout":
		return "原生协议请求超时，无法确认支持情况。"
	case "endpoint_or_model_not_found":
		return "未找到端点或模型，请检查 API 地址和模型 ID；暂不判定为协议不支持。"
	case "request_rejected":
		return "上游拒绝请求，请检查协议、地址和参数；暂不判定为协议不支持。"
	case "native_response_unverifiable":
		return "响应不符合预期的原生协议或未完整结束，暂时无法确认支持情况。"
	case "upstream_error":
		return "上游服务暂时出错，无法确认原生协议支持情况。"
	case "cancelled":
		return "原生协议检查已取消。"
	default:
		return "原生协议请求失败，无法确认支持情况。"
	}
}

func nativeGate(ctx context.Context, c *engine.NativeModelAuthenticityChecker, in engine.ModelAuthenticityRequest, out *Result) (bool, error) {
	native := modelNativeProtocol(in.Model)
	if native == "" {
		return true, nil
	}
	out.NativeProtocol = native
	if Protocol(in.Protocol) != native {
		out.NativeProtocolStatus = "not_checked"
		return true, nil
	}
	observation, err := c.CheckNativeSupport(ctx, in)
	out.NativeProtocolStatus, out.NativeProtocolReason = observation.Status, observation.Reason
	status, description := "pass", "原生协议请求成功，开始检查模型能力与指纹。"
	if observation.Status != "supported" {
		status = "unknown"
		description = nativeReasonDescription(observation.Reason)
		if err != nil {
			status = "error"
		}
		if observation.Status == "unsupported" {
			status = "unavailable"
		}
	}
	details := map[string]any{"scored": false}
	if observation.HTTPStatus != 0 {
		details["status_code"] = observation.HTTPStatus
	}
	if observation.Reason != "" {
		details["reason"] = observation.Reason
	}
	out.Checks = append(out.Checks, Check{Category: "protocol", Name: "native_protocol", Status: status, Description: description, DurationMS: observation.DurationMS, Details: details})
	if observation.Status == "supported" {
		return true, nil
	}
	out.Scope, out.TestVersion = "protocol_and_fingerprint", "native-gate-v1"
	out.Status, out.ProtocolStatus, out.FingerprintStatus = "unknown", "unknown", "unknown"
	out.IdentityStatus = "inconclusive"
	if err != nil {
		out.Status, out.ProtocolStatus = "error", "error"
	}
	if observation.Status == "unsupported" && out.StrictNative {
		zero := 0
		out.Score = &zero
		out.Status, out.ProtocolStatus = "failed", "failed"
		out.VerdictReason = "native_protocol_required"
		out.Checks[0].Status = "fail"
		out.Checks[0].Description = "上游明确不支持该原生协议；未满足严格验收要求，总分为 0。"
	}
	out.Checks = append(out.Checks, Check{Category: "fingerprint", Name: "numeric_fingerprint", Status: "skipped", Description: "原生协议检查未通过，指纹采样未执行。", Details: map[string]any{"reason": "native_protocol_gate"}})
	return false, err
}
func geminiCacheDescription(status string, details map[string]any) string {
	if status == "error" {
		return "缓存观察请求失败，无法确认缓存行为。"
	}
	switch details["observation_reason"] {
	case "cache_not_observed":
		return "两次重复前缀请求未观察到缓存命中；隐式缓存不保证命中，本项不计分。"
	case "cache_usage_not_exposed":
		return "上游未返回缓存用量字段，本次无法确认缓存语义；本项不计分。"
	case "cache_usage_invalid":
		return "上游缓存用量计数不合理，建议核查计费与返回字段；本项不计分。"
	case "cache_response_invalid":
		return "缓存观察请求的响应未通过格式或内容校验；本项不计分。"
	default:
		if status == "pass" {
			return "重复前缀请求观察到缓存命中，缓存用量计数有效；本项为观察结果，不计分。"
		}
		return describe(status)
	}
}

func textReasoningDescription(status string, d map[string]any) string {
	if status == "error" {
		return "推理参数检查请求失败，无法确认本次行为。"
	}
	switch d["version_assessment"] {
	case "matched":
		return "正常推理请求通过，关闭思考的处理符合该型号的参数规则。"
	case "conflict":
		return "关闭思考的处理与该型号的参数规则不一致，建议复测并核查渠道。"
	case "inconclusive":
		return "未取得充分的推理行为或参数校验证据，暂时无法判定。"
	}
	if d["reasoning_present"] == true {
		return "已观察到独立的推理内容字段，工具调用会保留该内容；本项不单独计分。"
	}
	return "本次未观察到可验证的推理字段；不据此认定接口或模型不支持。"
}
