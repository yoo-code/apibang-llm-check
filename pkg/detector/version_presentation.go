package detector

import "strings"

func versionDescription(name, status string, details map[string]any) string {
	if status == "skipped" {
		return "前序请求失败或任务已停止，本项版本检查未执行。"
	}
	if status == "error" {
		if details["cleanup_succeeded"] == false {
			return "临时缓存删除失败；本次创建请求设置了 60 秒过期时间，请留意上游缓存资源。"
		}
		return "版本检查请求失败，无法形成结论；已完成的对照结果保留。"
	}
	assessment, _ := details["version_assessment"].(string)
	if assessment == "matched" {
		switch name {
		case "gemini_signature_validation":
			return "正常签名回传成功，删除和篡改签名均被明确拒绝。"
		case "gemini_thinking_levels":
			return "该型号支持的推理档位均完成了有效响应。"
		case "gemini_thinking_validation":
			return "正常推理档位可用，不支持的档位均被明确拒绝，符合该型号的参数规则。"
		case "gemini_budget_compatibility":
			return "单独使用旧预算参数可完成请求，同时指定预算和推理档位被明确拒绝，符合 Gemini 4 的兼容规则。"
		case "gemini_explicit_cache":
			if details["cache_create_control"] == "rejected" {
				return "显式缓存创建被明确拒绝，符合该 Gemini 4 型号的缓存规则。"
			}
			return "显式缓存已创建、读取并删除，符合该型号的缓存规则。"
		}
	}
	if assessment == "conflict" {
		switch name {
		case "gemini_signature_validation":
			if details["signature_present"] == false {
				return "函数调用响应缺少该版本要求的思考签名，版本特征存在冲突。"
			}
			if details["signature_bypass_value"] == true {
				return "上游返回了跳过签名校验的占位值，无法提供有效签名校验证据。"
			}
			return "正常签名可回传，但删除或篡改签名后仍得到有效响应，签名校验行为存在冲突。"
		case "gemini_thinking_levels":
			return "该型号声明支持的推理档位被明确拒绝，版本特征存在冲突。"
		case "gemini_thinking_validation":
			return "该型号不支持的推理档位被接受并产生有效响应，版本特征存在冲突。"
		case "gemini_budget_compatibility":
			return "旧预算与推理档位的处理不符合 Gemini 4 的参数兼容规则。"
		case "gemini_explicit_cache":
			return "显式缓存的支持情况与声明型号不一致，版本特征存在冲突。"
		}
	}
	if details["positive_control"] == "not_confirmed" {
		return "正常请求尚未通过对应校验，未继续发送异常对照请求。"
	}
	return "返回结果不足以确认版本特征；普通参数错误、响应不完整或缺失关键字段不计为符合。"
}

func appendVersionDetails(dst, src map[string]any) {
	for _, key := range []string{"signature_bypass_value", "cache_resource_valid", "cache_read_valid", "cleanup_succeeded", "cache_ttl_seconds"} {
		switch v := src[key].(type) {
		case bool:
			dst[key] = v
		case float64:
			dst[key] = v
		}
	}
	for _, key := range []string{"version_assessment", "positive_control", "signature_removed", "signature_tampered", "level_low", "level_medium", "level_high", "level_xhigh", "level_minimal", "legacy_budget_control", "combined_budget_control", "cache_create_control"} {
		if value, ok := src[key].(string); ok {
			switch value {
			case "accepted", "rejected", "inconclusive", "matched", "conflict", "not_confirmed", "not_run":
				dst[key] = value
			}
		}
	}
	if profile, ok := src["version_profile"].(string); ok && strings.HasPrefix(profile, "gemini-") {
		switch profile {
		case "gemini-3.7-flash", "gemini-3.8-flash", "gemini-4-carbon", "gemini-4-argon", "gemini-4-neon", "gemini-4-hydrogen":
			dst["version_profile"] = profile
		}
	}
}
func isVersionCheck(name string) bool {
	switch name {
	case "gemini_signature_validation", "gemini_thinking_levels", "gemini_thinking_validation", "gemini_budget_compatibility", "gemini_explicit_cache":
		return true
	}
	return false
}
