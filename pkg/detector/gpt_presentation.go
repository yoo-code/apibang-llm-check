package detector

func gpt63ParameterPresentation(name, status string, src, dst map[string]any) (string, string) {
	label := ""
	switch name {
	case "gpt63_effort_validation":
		label = "none 推理档位"
	case "gpt63_mode_validation":
		label = "Pro 推理模式"
	case "gpt63_tier_validation":
		label = "Ultrafast 服务等级"
	default:
		return status, describe(status)
	}
	// Only fixed enums reach reports. Upstream errors and response bodies stay private.
	switch src["validation_result"] {
	case "rejected":
		dst["validation_result"] = "rejected"
		return "pass", "接口明确拒绝 " + label + "，符合 GPT-6.3 Astra 的参数规则。"
	case "accepted":
		dst["validation_result"] = "accepted"
		return "fail", "接口接受了 " + label + "，与 GPT-6.3 Astra 的参数规则不一致；此项仅观察，不单独扣分。"
	default:
		dst["validation_result"] = "inconclusive"
		if status == "error" || status == "skipped" {
			return status, "未能完成 " + label + " 校验，不单独扣分。"
		}
		return "unavailable", "未获得针对 " + label + " 的明确结果，不单独扣分。"
	}
}
