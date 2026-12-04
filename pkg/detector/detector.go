package detector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/apibang/apibang-llm-check/internal/engine"
	"github.com/apibang/apibang-llm-check/internal/transport"
)

const Version = "0.8.0"

var ErrRequestBudget = errors.New("upstream request budget exhausted")

// Detector is safe for concurrent use. Each run has an independent budget.
type Detector struct {
	config Config
	client *http.Client
}

func New(c Config) *Detector {
	if c.Timeout <= 0 {
		c.Timeout = 9 * time.Minute
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 60 * time.Second
	}
	if c.FingerprintTimeout <= 0 {
		c.FingerprintTimeout = 3 * time.Minute
	}
	if c.MaxUsageDeduction == 0 {
		c.MaxUsageDeduction = 20
	}
	c.MaxUsageDeduction = max(0, min(100, c.MaxUsageDeduction))
	if c.MaxRequests <= 0 {
		c.MaxRequests = 80
	}
	return &Detector{config: c, client: transport.New(transport.Policy{AllowPrivate: c.AllowPrivate, AllowFakeIP: c.AllowFakeIP}, c.RequestTimeout)}
}
func (d *Detector) Close() { d.client.CloseIdleConnections() }

func normalize(r Request) Request {
	r.BaseURL = strings.TrimRight(strings.TrimSpace(r.BaseURL), "/")
	r.APIKey = strings.TrimSpace(r.APIKey)
	r.Model = strings.TrimSpace(r.Model)
	if r.Protocol == "" {
		r.Protocol = Auto
	}
	switch r.Mode {
	case "", Adaptive, ProtocolOnly, Fingerprint:
		r.Mode = Authenticity
	}
	if r.StrictNative && r.Mode == Authenticity {
		if native := modelNativeProtocol(r.Model); native != "" {
			r.Protocol = native
		}
	}
	if r.Protocol == Auto && modelNativeProtocol(r.Model) != "" {
		r.Protocol = modelNativeProtocol(r.Model)
	}
	if r.Protocol == Auto {
		m := strings.ToLower(r.Model)
		for _, p := range []string{"anthropic/", "openai/", "google/", "models/"} {
			m = strings.TrimPrefix(m, p)
		}
		switch {
		case strings.HasPrefix(m, "gemini-"):
			r.Protocol = Gemini
		case strings.HasPrefix(m, "claude-"):
			r.Protocol = AnthropicMessages
		case strings.HasPrefix(m, "gpt-"), strings.HasPrefix(m, "o1"), strings.HasPrefix(m, "o3"), strings.HasPrefix(m, "o4"):
			r.Protocol = OpenAIResponses
		default:
			r.Protocol = OpenAIChat
		}
	}
	return r
}
func (d *Detector) validate(r Request, models bool) error {
	if err := transport.ValidateURL(r.BaseURL, d.config.AllowPrivate); err != nil {
		return err
	}
	if len(r.APIKey) == 0 || len(r.APIKey) > 4096 || strings.IndexFunc(r.APIKey, unicode.IsControl) >= 0 {
		return errors.New("invalid API key")
	}
	if !models && (len(r.Model) == 0 || len(r.Model) > 240 || strings.IndexFunc(r.Model, unicode.IsControl) >= 0) {
		return errors.New("invalid model ID")
	}
	switch r.Protocol {
	case OpenAIChat, OpenAIResponses, AnthropicMessages, Gemini:
	default:
		return errors.New("invalid protocol")
	}
	if r.Protocol == Gemini && !models {
		if _, err := engine.GeminiEndpoint(r.BaseURL, r.Model, false); err != nil {
			return err
		}
	}
	switch r.Mode {
	case Authenticity, Connectivity, Pelican:
	default:
		return errors.New("invalid detection mode")
	}
	return nil
}

func (d *Detector) Check(ctx context.Context, request Request) (Result, error) {
	r := normalize(request)
	if err := d.validate(r, false); err != nil {
		return Result{}, err
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, d.config.Timeout)
	defer cancel()
	httpClient := d.client
	if r.Mode == Pelican {
		// Non-streamed drawings can take longer before sending response headers.
		// Keep the guarded dialer and extend both transport and client deadlines.
		httpClient = transport.New(transport.Policy{AllowPrivate: d.config.AllowPrivate, AllowFakeIP: d.config.AllowFakeIP}, max(d.config.RequestTimeout, 180*time.Second))
		defer httpClient.CloseIdleConnections()
	}
	budget := &budgetTransport{base: httpClient.Transport, limit: int64(d.config.MaxRequests)}
	client := *httpClient
	client.Transport = budget
	checker := engine.NativeModelAuthenticityChecker{Client: &client, Timeout: d.config.Timeout, RequestTimeout: d.config.RequestTimeout, GeneralFingerprintTimeout: d.config.FingerprintTimeout}
	in := engine.ModelAuthenticityRequest{Endpoint: r.BaseURL, APIKey: r.APIKey, Model: r.Model, Protocol: string(r.Protocol), DeepChecks: r.DeepChecks}
	result := Result{Version: Version, Model: r.Model, Protocol: r.Protocol, Mode: r.Mode, StrictNative: r.StrictNative, DeepChecks: r.DeepChecks, StartedAt: start.UTC(), Status: "unknown", IdentityStatus: "unverified", Checks: []Check{}}
	if r.Mode == Authenticity {
		coverage, err := ModelSupport(r.Model, r.Protocol)
		if err != nil {
			return Result{}, err
		}
		result.Support = &coverage
		if coverage.Level == "unsupported" || !coverage.ProtocolSupported {
			unsupportedResult(&result, coverage)
			result.DurationMS = time.Since(start).Milliseconds()
			return result, nil
		}
	}
	var runErr error
	switch r.Mode {
	case Connectivity:
		result.Scope = "connectivity"
		result.TestVersion = "connectivity-v2"
		runErr = checker.CheckConnectivity(ctx, in)
		result.Status = "passed"
		status := "pass"
		if runErr != nil {
			result.Status = "error"
			status = "error"
		}
		result.Checks = append(result.Checks, Check{Category: "connectivity", Name: "connectivity", Status: status, DurationMS: time.Since(start).Milliseconds(), Description: describe(status)})
	case Pelican:
		result.Scope, result.TestVersion = "visual", "pelican-v1"
		var output string
		output, runErr = checker.Pelican(ctx, in)
		if runErr == nil {
			result.Output, runErr = sanitizePelican(output, r)
		}
		result.Status = "passed"
		status, description := "pass", "已生成鹈鹕骑自行车图片，请查看绘图效果；本项不参与真实性评分。"
		if runErr != nil {
			result.Status, status, description = "error", "error", "绘图请求失败或没有返回可安全预览的图片。"
		}
		result.Checks = append(result.Checks, Check{Category: "visual", Name: "pelican", Status: status, DurationMS: time.Since(start).Milliseconds(), Description: description})
	default:
		runErr = combinedCheck(ctx, &checker, in, budget, &result)
	}
	if result.Score != nil {
		base := *result.Score
		result.BaseScore = &base
	}
	if r.UsageAudit && r.Mode == Authenticity {
		d.runUsageAudit(ctx, &checker, in, budget, &result, runErr)
	}
	result.DurationMS = time.Since(start).Milliseconds()
	result.Requests = budget.count.Load()
	if runErr != nil {
		result.Status = "error"
		result.Score = nil
		result.BaseScore = nil
		result.Error = safeError(runErr)
		if errors.Is(runErr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			result.Status = "cancelled"
		}
	}
	// Do not return arbitrary upstream error text through either public surface.
	if result.Error != "" {
		return result, errors.New(result.Error)
	}
	return result, nil
}

func safeError(err error) string {
	var upstream *engine.NativeHTTPError
	if errors.As(err, &upstream) {
		return nativeReasonDescription(upstream.Kind)
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "request cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "detection timed out"
	case errors.Is(err, errPelicanImage):
		return errPelicanImage.Error()
	case errors.Is(err, ErrRequestBudget):
		return ErrRequestBudget.Error()
	case errors.Is(err, transport.ErrFakeIP):
		return transport.ErrFakeIP.Error()
	case errors.Is(err, transport.ErrBlocked):
		return transport.ErrBlocked.Error()
	default:
		return "upstream request or response validation failed"
	}
}

func describe(status string) string {
	switch status {
	case "pass":
		return "检查通过；此项仅提供协议或行为证据。"
	case "fail":
		return "检查未通过，建议复测并检查协议和渠道路由。"
	case "skipped":
		return "前序请求失败或任务已停止，本项未执行。"
	case "unavailable":
		return "当前接口不支持该能力，或缺少可比较的参考样本。"
	default:
		return "请求失败或响应无法验证。"
	}
}

func summarize(out *Result, raw engine.ModelAuthenticityResult) {
	out.Status = raw.Status
	if s, ok := raw.Checks["version_status"].(string); ok {
		out.VersionStatus = s
	}
	out.TestVersion = raw.TestVersion
	out.Scope = "capability_and_protocol"
	if raw.Checks["strategy"] == "numeric_fingerprint" {
		out.Scope = "behavioral_reference"
	}
	if s, ok := raw.Checks["identity_status"].(string); ok {
		out.IdentityStatus = s
	}
	if s, ok := raw.Checks["reference_model"].(string); ok {
		out.ReferenceModel = s
	}
	// Serialize only internally generated names/states and an explicit evidence
	// allowlist. Upstream text, response bodies, IDs and signatures stay private.
	var probes []struct {
		Name, Status string
		DurationMS   int64 `json:"duration_ms"`
		Details      map[string]any
	}
	data, _ := json.Marshal(raw.Checks["results"])
	_ = json.Unmarshal(data, &probes)
	missingReference := false
	for _, p := range probes {
		if p.Details["fingerprint_status"] == "inconclusive" {
			missingReference = true
		}
		details := map[string]any{}
		for _, key := range []string{"status_code", "earned_points", "max_points", "agreement_samples", "used_samples", "probability", "scored", "auxiliary", "model_match", "model_matches", "conclusive", "cache_rounds", "first_cached_tokens", "second_cached_tokens", "cache_hit", "cached_usage_exposed", "candidate_valid", "usage_positive", "marker_found", "valid_json", "nonce_match", "tool_call_valid", "tool_roundtrip_valid", "signature_present", "reasoning_present", "reasoning_preserved", "envelope_valid", "stream_complete"} {
			switch v := p.Details[key].(type) {
			case bool:
				details[key] = v
			case float64:
				details[key] = v
			}
		}
		for _, key := range []string{"prediction", "requested_reference"} {
			// These fields are supplied by the embedded reference scorer, never upstream.
			if out.Scope == "behavioral_reference" {
				if s, ok := p.Details[key].(string); ok {
					details[key] = s
				}
			}
		}
		status, description := p.Status, describe(p.Status)
		if p.Name == "text_reasoning" {
			description = textReasoningDescription(p.Status, p.Details)
			appendVersionDetails(details, p.Details)
			if value, ok := p.Details["thinking_disabled_control"].(string); ok && (value == "accepted" || value == "rejected" || value == "inconclusive") {
				details["thinking_disabled_control"] = value
			}
		}
		if isVersionCheck(p.Name) {
			description = versionDescription(p.Name, p.Status, p.Details)
			appendVersionDetails(details, p.Details)
		}
		if p.Name == "gemini_cache_semantics" || p.Name == "text_cache_semantics" {
			description = geminiCacheDescription(p.Status, p.Details)
		}
		if out.Scope == "behavioral_reference" {
			var reason string
			status, description, reason = fingerprintPresentation(p.Name, p.Status, raw.Status, p.Details)
			if reason != "" {
				details["reason"] = reason
			}
		}
		out.Checks = append(out.Checks, Check{Name: p.Name, Status: status, DurationMS: p.DurationMS, Description: description, Details: details})
	}
	if missingReference {
		out.Status = "unknown"
		out.IdentityStatus = "inconclusive"
	}
	if (out.Status == "passed" || out.Status == "failed") && raw.Checks["score_available"] != false {
		score := raw.Score
		out.Score = &score
	}
}

// Models performs one bounded /v1/models or Gemini /v1beta/models request.
func (d *Detector) Models(ctx context.Context, request Request) ([]string, error) {
	r := normalize(request)
	if err := d.validate(r, true); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, d.config.RequestTimeout)
	defer cancel()
	u, _ := url.Parse(r.BaseURL)
	for _, suffix := range []string{"/chat/completions", "/responses", "/messages", "/models"} {
		u.Path = strings.TrimSuffix(u.Path, suffix)
	}
	if !strings.HasSuffix(u.Path, "/v1") {
		u.Path += "/v1"
	}
	u.Path += "/models"
	if r.Protocol == Gemini {
		target, err := engine.GeminiModelsEndpoint(r.BaseURL)
		if err != nil {
			return nil, err
		}
		u, _ = url.Parse(target)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid request")
	}
	if r.Protocol == Gemini {
		req.Header.Set("x-goog-api-key", r.APIKey)
	} else if r.Protocol == AnthropicMessages {
		req.Header.Set("x-api-key", r.APIKey)
		req.Header.Set("anthropic-version", "2023-06-01")
	} else {
		req.Header.Set("Authorization", "Bearer "+r.APIKey)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, errors.New(safeError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("model list returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil || len(body) > 2<<20 {
		return nil, errors.New("invalid or oversized model list")
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		Models []struct {
			Name    string   `json:"name"`
			Methods []string `json:"supportedGenerationMethods"`
		} `json:"models"`
	}
	if json.Unmarshal(body, &list) != nil || (r.Protocol != Gemini && list.Data == nil) || (r.Protocol == Gemini && list.Models == nil) {
		return nil, errors.New("invalid model list format")
	}
	if r.Protocol == Gemini {
		for _, m := range list.Models {
			for _, method := range m.Methods {
				if method == "generateContent" {
					list.Data = append(list.Data, struct {
						ID string `json:"id"`
					}{ID: engine.GeminiModelID(m.Name)})
					break
				}
			}
		}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, m := range list.Data {
		if m.ID == "" || len(m.ID) > 240 || strings.IndexFunc(m.ID, unicode.IsControl) >= 0 {
			continue
		}
		if !seen[m.ID] {
			out = append(out, m.ID)
			seen[m.ID] = true
		}
		if len(out) >= 2000 {
			break
		}
	}
	sort.Strings(out)
	return out, nil
}
