// Package detector runs bounded model probes without a database or application framework.
package detector

import "time"

type Protocol string

const (
	Auto              Protocol = "auto"
	OpenAIChat        Protocol = "openai_chat"
	OpenAIResponses   Protocol = "openai_responses"
	AnthropicMessages Protocol = "anthropic_messages"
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
	BaseURL  string   `json:"-"`
	APIKey   string   `json:"-"`
	Model    string   `json:"model"`
	Protocol Protocol `json:"protocol"`
	Mode     Mode     `json:"mode"`
}

func (Request) String() string     { return "detector.Request{credentials omitted}" }
func (r Request) GoString() string { return r.String() }

type Config struct {
	AllowPrivate bool
	// AllowFakeIP permits hostname DNS answers in 198.18.0.0/15 for a trusted
	// local proxy. It does not allow HTTP, literal Fake-IPs or other private IPs.
	AllowFakeIP        bool
	Timeout            time.Duration
	RequestTimeout     time.Duration
	FingerprintTimeout time.Duration
	MaxRequests        int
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
type Result struct {
	Version           string    `json:"version"`
	Model             string    `json:"model"`
	Protocol          Protocol  `json:"protocol"`
	Mode              Mode      `json:"mode"`
	Status            string    `json:"status"`
	Score             *int      `json:"score"`
	IdentityVerified  bool      `json:"identity_verified"`
	Scope             string    `json:"scope"`
	IdentityStatus    string    `json:"identity_status"`
	ProtocolStatus    string    `json:"protocol_status,omitempty"`
	FingerprintStatus string    `json:"fingerprint_status,omitempty"`
	ReferenceModel    string    `json:"reference_model,omitempty"`
	TestVersion       string    `json:"test_version"`
	StartedAt         time.Time `json:"started_at"`
	DurationMS        int64     `json:"duration_ms"`
	Requests          int64     `json:"requests"`
	Checks            []Check   `json:"checks"`
	Error             string    `json:"error,omitempty"`
	Output            string    `json:"output,omitempty"`
}
