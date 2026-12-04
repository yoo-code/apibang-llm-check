package usageaudit

import (
	"fmt"
	"math"
	"regexp"
	"strings"
)

const EstimateVersion = "controlled-english-range-v1"
const ProbeWords = "apple river stone forest meadow cloud orange paper silver green window bridge garden quiet bread winter yellow summer market water music small large happy simple chair ocean earth road flower house morning"
const ReferenceHeader = "\nReference text follows. Do not summarize it.\n"
const ExtensionHeader = "\nAdditional reference:\n"

var noncePattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var replyPattern = regexp.MustCompile(`^Reply with exactly ACK-[A-F0-9]{12} and no other text\.$`)
var probeVocabulary = func() map[string]bool {
	out := map[string]bool{}
	for _, s := range strings.Fields(ProbeWords) {
		out[s] = true
	}
	return out
}()

// Estimate is a heuristic range for our controlled English probes, NOT a model
// tokenizer count or a calibrated confidence interval. Do not apply its rates
// to arbitrary multilingual text, code, images or tool definitions.
type Estimate struct {
	Method    string `json:"method"`
	Words     int64  `json:"words"`
	MinTokens int64  `json:"min_tokens"`
	MaxTokens int64  `json:"max_tokens"`
}
type InputGrowth struct {
	From         string  `json:"from"`
	To           string  `json:"to"`
	WordDelta    int64   `json:"word_delta"`
	EstimatedMin int64   `json:"estimated_min_tokens"`
	EstimatedMax int64   `json:"estimated_max_tokens"`
	ReportedMin  int64   `json:"reported_min_tokens"`
	ReportedMax  int64   `json:"reported_max_tokens"`
	MinFactor    float64 `json:"estimated_factor_min"`
	MaxFactor    float64 `json:"estimated_factor_max"`
	ExceedsRange bool    `json:"exceeds_range"`
}

// EstimateControlledInput validates the exact generated corpus before applying
// broad per-word bounds (0.8–1.6) plus 64–512 tokens for framing and fixed text.
// Bounds are conservative design assumptions, not vendor-supplied tokenizers.
func EstimateControlledInput(in CountInput) *Estimate {
	head, rest, ok := strings.Cut(in.System, ReferenceHeader)
	if !ok || !noncePattern.MatchString(head) || !replyPattern.MatchString(in.User) {
		return nil
	}
	parts := strings.Split(rest, ExtensionHeader)
	if len(parts) > 2 {
		return nil
	}
	count := int64(0)
	for _, part := range parts {
		for _, word := range strings.Fields(part) {
			if !probeVocabulary[word] {
				return nil
			}
			count++
		}
	}
	if count < 512 || count > 16384 {
		return nil
	}
	return &Estimate{Method: EstimateVersion, Words: count, MinTokens: count*8/10 + 64, MaxTokens: (count*16+9)/10 + 512}
}

type estimatePair struct {
	samples   []Sample
	low, high int64
	estimate  Estimate
}

func localGrowth(samples []Sample) ([]InputGrowth, *Finding) {
	pairs := make([]estimatePair, 3)
	absoluteExcess := 0
	names := []string{}
	var model string
	var hasRead, hasWrite bool
	for i := range pairs {
		for _, s := range samples {
			if s.Pair == i {
				pairs[i].samples = append(pairs[i].samples, s)
			}
		}
		group := pairs[i].samples
		if len(group) != 2 {
			return nil, nil
		}
		for _, s := range group {
			if s.Status != "success" || s.Usage.Input == nil || s.Estimate == nil || s.Estimate.Method != EstimateVersion || len(s.Usage.Issues) > 0 || s.ResponseModel == "" {
				return nil, nil
			}
			if model == "" {
				model = s.ResponseModel
				hasRead = s.Usage.CacheRead != nil
				hasWrite = s.Usage.CacheWrite != nil
			}
			if s.ResponseModel != model || (s.Usage.CacheRead != nil) != hasRead || (s.Usage.CacheWrite != nil) != hasWrite {
				return nil, nil
			}
		}
		if *group[0].Estimate != *group[1].Estimate {
			return nil, nil
		}
		low, high := min(*group[0].Usage.Input, *group[1].Usage.Input), max(*group[0].Usage.Input, *group[1].Usage.Input)
		// A drifting route or inconsistent reporting is handled by the existing
		// stability finding, not claimed as a stable inflation multiplier.
		if high-low > max(128, low/10) {
			return nil, nil
		}
		pairs[i].low, pairs[i].high, pairs[i].estimate = low, high, *group[0].Estimate
		if low > group[0].Estimate.MaxTokens+max(256, group[0].Estimate.MaxTokens/10) {
			absoluteExcess++
			names = append(names, group[0].Name, group[1].Name)
		}
	}
	growth := []InputGrowth{}
	excessSegments := 0
	for i := 1; i < 3; i++ {
		before, after := pairs[i-1], pairs[i]
		words := after.estimate.Words - before.estimate.Words
		if words < 1024 {
			return nil, nil
		}
		// Fixed wrapper costs cancel in deltas. Retain 128 tokens for nonce,
		// separators and framing differences; never subtract two uncertain total
		// bounds and call the resulting point estimate an exact tokenizer result.
		lo, hi := max(1, words*8/10-128), (words*16+9)/10+128
		observedLo, observedHi := after.low-before.high, after.high-before.low
		excess := observedLo > hi+max(256, hi*15/100)
		if excess {
			excessSegments++
		}
		factor := func(v int64, den int64) float64 { return math.Round(float64(max(0, v))/float64(den)*100) / 100 }
		growth = append(growth, InputGrowth{From: before.samples[0].Name, To: after.samples[0].Name, WordDelta: words, EstimatedMin: lo, EstimatedMax: hi, ReportedMin: observedLo, ReportedMax: observedHi, MinFactor: factor(observedLo, hi), MaxFactor: factor(observedHi, lo), ExceedsRange: excess})
	}
	if excessSegments == 2 && absoluteExcess >= 2 {
		low := min(growth[0].MinFactor, growth[1].MinFactor)
		high := max(growth[0].MaxFactor, growth[1].MaxFactor)
		return growth, &Finding{Code: "estimated_input_inflation", Status: "suspected", Points: 10, Description: fmt.Sprintf("Token 消耗疑似按比例膨胀约 %.2f–%.2f 倍", low, high), Samples: names}
	}
	if excessSegments == 0 {
		if fixed := fixedInputOffset(pairs); fixed != nil {
			return growth, fixed
		}
	}
	if absoluteExcess >= 2 {
		return growth, &Finding{Code: "estimated_input_excess", Status: "observation", Description: "报告总输入高于本地估算范围，但两段增量没有同时呈现持续放大；可能包含固定附加上下文，暂不按膨胀扣分。", Samples: names}
	}
	if excessSegments > 0 {
		return growth, &Finding{Code: "estimated_input_excess", Status: "observation", Description: "一段输入增量偏高，但未在两段长度梯度中重复确认，暂不扣分。"}
	}
	return growth, nil
}

// Fit a feasible interval for y = slope*words + intercept across all repeated
// inputs. Deriving the slope from both length increments avoids interpreting
// ordinary tokenizer differences as injected context. The intercept still
// cannot distinguish a hidden prompt from a fixed billing addition.
func fixedInputOffset(pairs []estimatePair) *Finding {
	const jitter = 128.0
	slopeMin, slopeMax := 0.8, 1.6
	for i := 0; i < len(pairs); i++ {
		for j := i + 1; j < len(pairs); j++ {
			delta := float64(pairs[j].estimate.Words - pairs[i].estimate.Words)
			if delta <= 0 {
				return nil
			}
			slopeMin = max(slopeMin, (float64(pairs[j].low-pairs[i].high)-2*jitter)/delta)
			slopeMax = min(slopeMax, (float64(pairs[j].high-pairs[i].low)+2*jitter)/delta)
		}
	}
	if slopeMin > slopeMax {
		return nil
	}
	interceptMin, interceptMax := math.Inf(-1), math.Inf(1)
	names := []string{}
	for _, p := range pairs {
		interceptMin = max(interceptMin, float64(p.low)-jitter-slopeMax*float64(p.estimate.Words))
		interceptMax = min(interceptMax, float64(p.high)+jitter-slopeMin*float64(p.estimate.Words))
		for _, s := range p.samples {
			names = append(names, s.Name)
		}
	}
	// Leave the existing 64–512-token framing allowance intact and require
	// another 128 tokens above its upper end before assigning the small penalty.
	if interceptMin <= 512+jitter || interceptMax < interceptMin {
		return nil
	}
	lo, hi := int64(math.Floor(interceptMin-512)), int64(math.Ceil(interceptMax-64))
	return &Finding{Code: "estimated_fixed_injection", Status: "suspected", Points: 2,
		Description: fmt.Sprintf("疑似固定提示词注入，每次额外约 %d–%d Token", lo, hi), Samples: names,
		EstimatedExtraMin: &lo, EstimatedExtraMax: &hi}
}
