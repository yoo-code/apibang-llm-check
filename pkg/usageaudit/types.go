// Package usageaudit normalizes provider token accounting and evaluates bounded
// synthetic request observations. It does not infer intent or bill amounts.
package usageaudit

import "context"

const Version = "usage-audit-v3"
const Requests = 6

// CountInput contains only generated test text, never endpoint or credentials.
// A counter must be independent of the tested provider, calibrated for Model,
// and include message framing in its lower/upper bounds.
type CountInput struct{ Model, Protocol, System, User string }
type TokenRange struct {
	Lower, Upper int64
	Source       string
}
type TokenCounter func(context.Context, CountInput) (TokenRange, error)

type Usage struct {
	Input       *int64   `json:"input_tokens,omitempty"`
	Output      *int64   `json:"output_tokens,omitempty"`
	CacheRead   *int64   `json:"cache_read_tokens,omitempty"`
	CacheWrite  *int64   `json:"cache_write_tokens,omitempty"`
	Reasoning   *int64   `json:"reasoning_tokens,omitempty"`
	Total       *int64   `json:"total_tokens,omitempty"`
	CacheFields bool     `json:"cache_fields_available"`
	Issues      []string `json:"issues,omitempty"`
}
type Sample struct {
	Name          string      `json:"name"`
	Pair          int         `json:"pair"`
	InputBytes    int         `json:"input_bytes"`
	DurationMS    int64       `json:"duration_ms"`
	Status        string      `json:"status"`
	Error         string      `json:"error,omitempty"`
	Usage         Usage       `json:"usage"`
	Expected      *TokenRange `json:"-"`
	BaselineLower *int64      `json:"baseline_min_tokens,omitempty"`
	BaselineUpper *int64      `json:"baseline_max_tokens,omitempty"`
	Estimate      *Estimate   `json:"local_estimate,omitempty"`
	// Model is compared internally; never exported from the upstream response.
	ResponseModel string `json:"-"`
}
type Finding struct {
	Code              string   `json:"code"`
	Status            string   `json:"status"`
	Points            int      `json:"points"`
	Description       string   `json:"description"`
	Samples           []string `json:"samples,omitempty"`
	EstimatedExtraMin *int64   `json:"estimated_extra_min_tokens,omitempty"`
	EstimatedExtraMax *int64   `json:"estimated_extra_max_tokens,omitempty"`
}
type Report struct {
	Version          string        `json:"version"`
	Status           string        `json:"status"`
	Source           string        `json:"usage_source"`
	Deduction        int           `json:"deduction"`
	MaxDeduction     int           `json:"max_deduction"`
	Requests         int64         `json:"requests"`
	DurationMS       int64         `json:"duration_ms"`
	Samples          []Sample      `json:"samples"`
	Findings         []Finding     `json:"findings"`
	EstimationMethod string        `json:"estimation_method,omitempty"`
	InputGrowth      []InputGrowth `json:"input_growth,omitempty"`
}
