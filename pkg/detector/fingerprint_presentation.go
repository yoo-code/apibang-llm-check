package detector

import "strings"

// Use application-owned messages instead of copying upstream text into reports.
// The engine uses unavailable for several different fingerprint outcomes;
// preserve their actual meaning at the public reporting boundary.
func fingerprintPresentation(name, status, runStatus string, details map[string]any) (string, string, string) {
	if strings.HasPrefix(name, "fingerprint_sample_") {
		switch status {
		case "pass":
			return status, "本组采样有效，已纳入模型指纹比对。", ""
		case "fail":
			return status, "本组输出未满足数字数量、范围或分布质量要求，未纳入指纹比对。", "sample_quality_rejected"
		case "error":
			return status, "本组指纹采样请求或样本分析失败，未取得有效样本。", "sampling_error"
		case "skipped":
			return status, "采样已停止或运行预算耗尽，本组未执行。", "sampling_stopped"
		}
	}
	if name != "numeric_fingerprint" {
		return status, describe(status), ""
	}
	if status == "skipped" {
		return status, "任务已取消、超时或请求次数达到上限，模型指纹比对未执行。", "comparison_skipped"
	}
	if details["reason"] == "reference_missing" {
		return "unknown", "参考库未找到该模型 ID 对应的指纹基线，本次未执行指纹采样与比对；这不表示上游接口不支持。", "reference_missing"
	}
	if runStatus == "error" || status == "error" {
		return "error", "指纹采样或分析发生错误，无法完成本次比对；请查看前面的采样明细。", "sampling_error"
	}
	switch status {
	case "pass":
		return status, "综合三组有效样本，比对结果与声明模型的参考指纹一致。", ""
	case "fail":
		return status, "三组有效样本更接近参考库中的另一模型，建议复测并核查渠道路由。", "reference_mismatch"
	}
	used, _ := details["used_samples"].(float64)
	if used < 3 {
		return "unknown", "已尝试指纹采样，但有效样本不足三组，无法形成比对结论；请查看前面的采样明细。", "insufficient_valid_samples"
	}
	return "unknown", "已有三组有效样本，但候选模型区分度或样本间一致性不足，暂时无法判定。", "ambiguous_match"
}
