package usageaudit

func Evaluate(samples []Sample, maxDeduction int) Report {
	maxDeduction = max(0, min(100, maxDeduction))
	report := Report{Version: Version, Status: "inconclusive", Source: "upstream_reported_unverified", MaxDeduction: maxDeduction, Samples: samples, Findings: []Finding{}}
	structural := []string{}
	successful := 0
	withInput := 0
	baseline := []string{}
	for _, s := range samples {
		if s.Status != "success" {
			continue
		}
		successful++
		if len(s.Usage.Issues) > 0 {
			structural = append(structural, s.Name)
		}
		if s.Usage.Input == nil {
			continue
		}
		withInput++
		if s.Expected != nil && s.Expected.Lower > 0 && s.Expected.Upper >= s.Expected.Lower && s.Expected.Upper <= 1_000_000_000 {
			// Counter bounds already include tokenizer uncertainty. Add a conservative
			// 10% / 128-token allowance on top before considering an over-report.
			ceiling := s.Expected.Upper + max(128, s.Expected.Upper/10)
			if *s.Usage.Input > ceiling {
				baseline = append(baseline, s.Name)
			}
		}
	}
	add := func(code, status string, points int, description string, names []string) {
		report.Findings = append(report.Findings, Finding{Code: code, Status: status, Points: points, Description: description, Samples: names})
	}
	// Arithmetic errors and independently demonstrated inflation belong to one
	// accounting category. Never deduct twice for their overlapping symptoms.
	accountingPoints := 0
	if len(structural) >= 2 {
		accountingPoints = 10
		add("usage_counter_contradiction", "anomaly", 10, "至少两次有效响应的用量字段存在负数、非整数或组成关系矛盾。", structural)
	} else if len(structural) > 0 {
		add("usage_counter_contradiction", "observation", 0, "一次响应的用量字段存在计数矛盾，尚未达到重复异常扣分条件。", structural)
	}
	// Replicate inflation across independent prompt sizes/prefixes, not just the
	// same cached response returned twice. Baseline is an injected trusted counter.
	groups := map[int]bool{}
	for _, s := range samples {
		for _, name := range baseline {
			if s.Name == name {
				groups[s.Pair] = true
			}
		}
	}
	if len(groups) >= 2 {
		points := 10 - accountingPoints
		accountingPoints = 10
		add("independent_input_excess", "anomaly", points, "至少两组受控输入的报告量超过独立计数上界及容差。与计数矛盾归为同一扣分类，避免重复扣分。", baseline)
	} else if len(baseline) > 0 {
		add("independent_input_excess", "observation", 0, "独立计数与上游报告存在差异，但重复证据不足，暂不扣分。", baseline)
	}
	unstable := []string{}
	for pair := 0; pair < 3; pair++ {
		var group []Sample
		for _, s := range samples {
			if s.Pair == pair {
				group = append(group, s)
			}
		}
		if len(group) != 2 {
			continue
		}
		a, b := group[0], group[1]
		if a.Status != "success" || b.Status != "success" || a.Usage.Input == nil || b.Usage.Input == nil || len(a.Usage.Issues) > 0 || len(b.Usage.Issues) > 0 || a.ResponseModel == "" || a.ResponseModel != b.ResponseModel || a.Usage.CacheFields != b.Usage.CacheFields || (a.Usage.CacheRead == nil) != (b.Usage.CacheRead == nil) || (a.Usage.CacheWrite == nil) != (b.Usage.CacheWrite == nil) {
			continue
		}
		low, high := min(*a.Usage.Input, *b.Usage.Input), max(*a.Usage.Input, *b.Usage.Input)
		if high-low > max(128, low/10) {
			unstable = append(unstable, a.Name, b.Name)
		}
	}
	stabilityPoints := 0
	if len(unstable) >= 4 {
		stabilityPoints = 10
		add("identical_input_instability", "anomaly", 10, "至少两组完全相同请求的总输入计数差异超过 10% 且超过 128 tokens；相同返回模型下用量不稳定，需核查网关计量或隐藏上下文。", unstable)
	} else if len(unstable) > 0 {
		add("identical_input_instability", "observation", 0, "一组重复请求的总输入计数有明显差异，可能存在路由或隐藏上下文变化，暂不扣分。", unstable)
	}
	cold := []string{}
	for _, s := range samples {
		if (s.Name == "cold_a" || s.Name == "cold_b") && s.Status == "success" && s.Usage.CacheRead != nil && s.Usage.Input != nil && *s.Usage.Input > 0 && float64(*s.Usage.CacheRead)/float64(*s.Usage.Input) > .8 && *s.Usage.CacheRead > 1024 {
			cold = append(cold, s.Name)
		}
	}
	if len(cold) > 0 {
		add("fresh_prefix_cache_read", "observation", 0, "随机新前缀首次请求报告较高缓存读取比例；可能存在共享或隐藏前缀，仅记录观察，不按首轮命中扣分。", cold)
	}
	hasLocal := false
	for _, s := range samples {
		if s.Estimate != nil {
			hasLocal = true
		}
	}
	if hasLocal {
		report.EstimationMethod = EstimateVersion
		growth, finding := localGrowth(samples)
		report.InputGrowth = growth
		if finding != nil {
			trustedCoverage := len(samples) == Requests
			for _, s := range samples {
				trustedCoverage = trustedCoverage && s.Status == "success" && s.Expected != nil
				if s.Expected != nil {
					trustedCoverage = trustedCoverage && ValidRange(*s.Expected)
				}
			}
			if finding.Status == "suspected" && trustedCoverage {
				finding = &Finding{Code: "local_estimate_deviation", Status: "observation", Description: "本地启发式估算与已接入的独立计数器存在差异，使用独立计数器判断，不叠加估算扣分。"}
			}
			if finding.Status == "suspected" {
				points := finding.Points
				finding.Points = max(0, points-accountingPoints)
				accountingPoints = max(accountingPoints, points)
			}
			report.Findings = append(report.Findings, *finding)
		}
	}
	// Preserve the non-positive extension observation without treating it as
	// evidence of inflation.
	if len(samples) == 6 && samples[2].Usage.Input != nil && samples[4].Usage.Input != nil && samples[2].Status == "success" && samples[4].Status == "success" {
		delta := *samples[4].Usage.Input - *samples[2].Usage.Input
		if delta <= 0 {
			add("extension_not_reflected", "observation", 0, "追加长后缀后报告的总输入量未增加；可能存在截断、复用或估算，需进一步核查，不直接扣分。", []string{samples[2].Name, samples[4].Name})
		}
	}
	report.Deduction = min(maxDeduction, accountingPoints+stabilityPoints)
	remaining := report.Deduction
	for i := range report.Findings {
		p := min(remaining, report.Findings[i].Points)
		report.Findings[i].Points = p
		remaining -= p
	}
	if accountingPoints+stabilityPoints > 0 {
		report.Status = "anomaly"
	} else if successful == Requests && withInput == Requests {
		report.Status = "no_anomaly_observed"
	}
	return report
}

func ValidRange(r TokenRange) bool {
	return r.Lower > 0 && r.Upper >= r.Lower && r.Upper <= 1_000_000_000 && r.Source != ""
}
