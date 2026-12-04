package engine

import (
	"context"
	"errors"
	"strings"
)

const (
	ModelAuthenticityStatusUnknown = "unknown"
	ModelAuthenticityStatusPassed  = "passed"
	ModelAuthenticityStatusFailed  = "failed"
	ModelAuthenticityStatusError   = "error"
	ModelAuthenticityStatusExpired = "expired"
)

var (
	ErrModelAuthenticityUnavailable = errors.New("authenticity checker is not configured")
	ErrModelAuthenticityContract    = errors.New("authenticity checker returned an invalid response")
)

type ModelAuthenticityRequest struct {
	Endpoint       string `json:"endpoint"`
	APIKey         string `json:"-"`
	Model          string `json:"model"`
	RequestedModel string `json:"requested_model,omitempty"`
	RequestID      string `json:"request_id"`
	Protocol       string `json:"protocol,omitempty"`
	AuthScheme     string `json:"auth_scheme,omitempty"`
	DeepChecks     bool   `json:"deep_checks,omitempty"`
}

type ModelAuthenticityResult struct {
	Score       int            `json:"score"`
	Status      string         `json:"status"`
	Checks      map[string]any `json:"checks"`
	TestVersion string         `json:"test_version"`
	ExternalID  string         `json:"external_id"`
}

type ModelAuthenticityChecker interface {
	Check(context.Context, ModelAuthenticityRequest) (ModelAuthenticityResult, error)
	ProviderName() string
}

// ModelConnectivityChecker performs one lightweight request without changing
// persisted authenticity evidence or scores.
type ModelConnectivityChecker interface {
	CheckConnectivity(context.Context, ModelAuthenticityRequest) error
}

type ProxyAwareModelAuthenticityChecker interface {
	ModelAuthenticityChecker
	WithProxyURL(string) (ModelAuthenticityChecker, error)
}

// ModelAuthenticityDeepChecker is an optional manual-only extension. Deep
// checks may add expensive behavioral probes without changing automation.
type ModelAuthenticityDeepChecker interface {
	ModelAuthenticityChecker
	CheckDeep(context.Context, ModelAuthenticityRequest) (ModelAuthenticityResult, error)
}

type UnconfiguredModelAuthenticityChecker struct{}

func (UnconfiguredModelAuthenticityChecker) Check(context.Context, ModelAuthenticityRequest) (ModelAuthenticityResult, error) {
	return ModelAuthenticityResult{}, ErrModelAuthenticityUnavailable
}

func (UnconfiguredModelAuthenticityChecker) ProviderName() string { return "unconfigured" }

func normalizeAuthenticityStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", "completed", "complete", "done", "success", "succeeded", ModelAuthenticityStatusPassed:
		return ModelAuthenticityStatusPassed
	case "failure", ModelAuthenticityStatusFailed:
		return ModelAuthenticityStatusFailed
	case ModelAuthenticityStatusError:
		return ModelAuthenticityStatusError
	case ModelAuthenticityStatusExpired:
		return ModelAuthenticityStatusExpired
	default:
		return ModelAuthenticityStatusUnknown
	}
}
