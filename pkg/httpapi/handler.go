// Package httpapi exposes the detector as a framework-neutral http.Handler.
package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apibang/apibang-llm-check/pkg/detector"
)

type Checker interface {
	Check(context.Context, detector.Request) (detector.Result, error)
	Models(context.Context, detector.Request) ([]string, error)
}
type Config struct {
	Token         string
	MaxConcurrent int
	Timeout       time.Duration
}
type handler struct {
	checker Checker
	config  Config
	slots   chan struct{}
}

// New serves /api/v1/check, /api/v1/models and /api/v1/meta. An empty Token
// delegates access control to the embedding application; use only on loopback
// or mount behind the host application's authenticated administrator routes.
func New(checker Checker, c Config) http.Handler {
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = 2
	}
	if c.Timeout <= 0 {
		c.Timeout = 9 * time.Minute
	}
	h := &handler{checker: checker, config: c, slots: make(chan struct{}, c.MaxConcurrent)}
	return http.HandlerFunc(h.serve)
}
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, message string) {
	respond(w, status, map[string]string{"error": message})
}

func (h *handler) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Prevent cross-site browser requests even on unauthenticated localhost.
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host != r.Host || (u.Scheme != "http" && u.Scheme != "https") {
			fail(w, 403, "cross-origin requests are disabled")
			return
		}
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		fail(w, 403, "cross-site requests are disabled")
		return
	}
	if r.URL.Path == "/api/v1/meta" && r.Method == http.MethodGet {
		respond(w, 200, map[string]any{"version": detector.Version, "auth_required": h.config.Token != ""})
		return
	}
	if r.URL.Path == "/api/v1/support" && r.Method == http.MethodGet {
		coverage, err := detector.ModelSupport(r.URL.Query().Get("model"), detector.Protocol(r.URL.Query().Get("protocol")))
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		respond(w, 200, coverage)
		return
	}
	if h.config.Token != "" {
		provided := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(provided), []byte(h.config.Token)) != 1 {
			fail(w, 401, "invalid service token")
			return
		}
	}
	if r.URL.Path != "/api/v1/check" && r.URL.Path != "/api/v1/models" {
		fail(w, 404, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(w, 405, "POST is required")
		return
	}
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if kind != "application/json" {
		fail(w, 415, "application/json is required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var in struct {
		BaseURL      string            `json:"base_url"`
		APIKey       string            `json:"api_key"`
		Model        string            `json:"model"`
		Protocol     detector.Protocol `json:"protocol"`
		Mode         detector.Mode     `json:"mode"`
		StrictNative bool              `json:"strict_native"`
		DeepChecks   bool              `json:"deep_checks"`
		UsageAudit   bool              `json:"usage_audit"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(&struct{}{}) != io.EOF {
		fail(w, 400, "invalid or oversized JSON body")
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.Header().Set("Retry-After", "5")
		fail(w, 429, "detector is busy; retry later")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.config.Timeout)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(h.config.Timeout + 5*time.Second))
	req := detector.Request{BaseURL: in.BaseURL, APIKey: in.APIKey, Model: in.Model, Protocol: in.Protocol, Mode: in.Mode, StrictNative: in.StrictNative, DeepChecks: in.DeepChecks, UsageAudit: in.UsageAudit}
	if r.URL.Path == "/api/v1/models" {
		models, err := h.checker.Models(ctx, req)
		if err != nil {
			fail(w, 502, err.Error())
			return
		}
		respond(w, 200, map[string]any{"models": models})
		return
	}
	result, err := h.checker.Check(ctx, req)
	if err != nil && result.Version == "" {
		fail(w, 400, err.Error())
		return
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	// A completed diagnostic can report status=error or unknown. HTTP 200 means
	// the report was produced, not that the upstream passed its probes.
	respond(w, 200, result)
}
