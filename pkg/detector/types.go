// Package detector runs bounded model probes without a database or application framework.
package detector

import (
	"github.com/apibang/apibang-llm-check/pkg/usageaudit"
	"net/http"
	"time"
)

type Protocol string

const (
	Auto              Protocol = "auto"
	OpenAIChat        Protocol = "openai_chat"
	OpenAIResponses   Protocol = "openai_responses"
	AnthropicMessages Protocol = "anthropic_messages"
	Gemini            Protocol = "gemini"
)

type Mode string

const (
	Authenticity Mode = "authenticity"
	Pelican      Mode = "pelican"
	// Deprecated: these older names all run the unified authenticity check.
	Adaptive     Mode = "adaptive"
	Connectivity Mode = "connectivity"
	ProtocolOnly Mode = "protocol"
	Fingerprint  Mode = "fingerprint"
)

// Request credentials are intentionally omitted from JSON and formatted logs.
type Request struct {
	BaseURL      string   `json:"-"`
	APIKey       string   `json:"-"`
	Model        string   `json:"model"`
	Protocol     Protocol `json:"protocol"`
	Mode         Mode     `json:"mode"`
	StrictNative bool     `json:"strict_native"`
	DeepChecks   bool     `json:"deep_checks"`
	UsageAudit   bool     `json:"usage_audit"`
}

func (Request) String() string     { return "detector.Request{credentials omitted}" }
func (r Request) GoString() string { return r.String() }

type Config struct {
	// HTTPClient supplies an application-owned network boundary (proxy, SSRF
	// checks and request accounting). It is retained for every detection mode.
	// The caller controls transport timeouts; Close does not close this client.
	HTTPClient                 *http.Client
	FingerprintMaxOutputTokens int
	AllowPrivate               bool
	// AllowFakeIP permits hostname DNS answers in 198.18.0.0/15 for a trusted
	// local proxy. It does not allow HTTP, literal Fake-IPs or other private IPs.
	AllowFakeIP        bool
	Timeout            time.Duration
	RequestTimeout     time.Duration
	FingerprintTimeout time.Duration
	// MaxUsageDeduction: zero selects 20; negative disables deductions.
	MaxUsageDeduction int
	UsageTokenCounter usageaudit.TokenCounter
	MaxRequests       int
}

type Check struct {
	Category    string         `json:"category"`
	Name        string         `json:"name"`
	Status      string         `json:"status"`
	DurationMS  int64          `json:"duration_ms"`
	Description string         `json:"description"`
	Details     map[string]any `json:"details,omitempty"`
}

// Result contains safe diagnostic evidence. Pelican Output contains only a
// sanitized generated image, never the provider envelope. Score is nil when
// either evidence stage is inconclusive, and for connectivity/pelican checks.
// Strict native admission may return zero for an explicitly unsupported native
// protocol, with VerdictReason=native_protocol_required.
type Result struct {
	BaseScore            *int               `json:"base_score"`
	UsageDeduction       int                `json:"usage_deduction"`
	UsageAudit           *usageaudit.Report `json:"usage_audit,omitempty"`
	Support              *Support           `json:"support,omitempty"`
	VersionStatus        string             `json:"version_status,omitempty"`
	DeepChecks           bool               `json:"deep_checks"`
	Version              string             `json:"version"`
	Model                string             `json:"model"`
	Protocol             Protocol           `json:"protocol"`
	Mode                 Mode               `json:"mode"`
	Status               string             `json:"status"`
	Score                *int               `json:"score"`
	StrictNative         bool               `json:"strict_native"`
	NativeProtocol       Protocol           `json:"native_protocol,omitempty"`
	NativeProtocolStatus string             `json:"native_protocol_status,omitempty"`
	NativeProtocolReason string             `json:"native_protocol_reason,omitempty"`
	VerdictReason        string             `json:"verdict_reason,omitempty"`
	IdentityVerified     bool               `json:"identity_verified"`
	Scope                string             `json:"scope"`
	IdentityStatus       string             `json:"identity_status"`
	ProtocolStatus       string             `json:"protocol_status,omitempty"`
	FingerprintStatus    string             `json:"fingerprint_status,omitempty"`
	ReferenceModel       string             `json:"reference_model,omitempty"`
	TestVersion          string             `json:"test_version"`
	StartedAt            time.Time          `json:"started_at"`
	DurationMS           int64              `json:"duration_ms"`
	Requests             int64              `json:"requests"`
	Checks               []Check            `json:"checks"`
	Error                string             `json:"error,omitempty"`
	Output               string             `json:"output,omitempty"`
}
