package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var geminiCacheName = regexp.MustCompile(`^cachedContents/[A-Za-z0-9_-]{1,200}$`)

const geminiCacheTTL = "60s"

func (c *NativeModelAuthenticityChecker) probeGeminiExplicitCache(ctx context.Context, in ModelAuthenticityRequest, nonce string) (ok bool, details map[string]any, runErr error) {
	profile, _ := geminiVersion(in.Model)
	details = map[string]any{"version_assessment": "inconclusive", "scored": false, "cache_ttl_seconds": 60}
	cleanupClient := c.Client
	if cleanupClient == nil {
		cleanupClient = &http.Client{Timeout: 5 * time.Second}
	}
	if reserving, yes := cleanupClient.Transport.(interface {
		ReserveCleanup() (http.RoundTripper, func(), error)
	}); yes {
		transport, release, err := reserving.ReserveCleanup()
		if err != nil {
			return false, details, err
		}
		defer release()
		clone := *cleanupClient
		clone.Transport = transport
		clone.Timeout = 5 * time.Second
		cleanupClient = &clone
	}
	payload := map[string]any{
		"model": "models/" + GeminiModelID(in.Model), "ttl": geminiCacheTTL,
		"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": strings.Repeat("Reference apple pear stone river meadow. ", 800) + "\nVerification code: " + nonce}}}},
	}
	body, err := c.geminiCacheRequest(ctx, in, http.MethodPost, "", payload, c.Client)
	if err != nil {
		observed, operational := geminiObservation(err, "explicit_cache_unsupported", false)
		details["cache_create_control"] = observed
		if operational != nil {
			return false, details, operational
		}
		want := "accepted"
		if !profile.ExplicitCache {
			want = "rejected"
		}
		return geminiAssessment(details, geminiAggregate("matched", observed, want))
	}
	var resource struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(body, &resource) != nil || !geminiCacheName.MatchString(resource.Name) {
		details["cache_create_control"] = "inconclusive"
		details["cache_resource_valid"] = false
		return geminiAssessment(details, "inconclusive")
	}
	details["cache_create_control"] = "accepted"
	details["cache_resource_valid"] = true
	// Delete only the exact resource returned by this create request. Cancellation
	// stops generation but not cleanup. TTL limits lifetime if deletion fails.
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, cleanupErr := c.geminiCacheRequest(cleanupCtx, in, http.MethodDelete, resource.Name, nil, cleanupClient)
		removed := cleanupErr == nil
		details["cleanup_succeeded"] = removed
		if !removed {
			ok = false
			details["version_assessment"] = "inconclusive"
			runErr = errors.Join(runErr, errors.New("temporary Gemini cache cleanup failed"))
		}
	}()
	if !profile.ExplicitCache {
		return geminiAssessment(details, "conflict")
	}
	use := geminiPayload("Read the reference and return only its verification code.", 2048)
	use["cachedContent"] = resource.Name
	response, err := c.geminiGenerate(ctx, in, use, false, 0)
	envelope, _ := geminiEnvelope(in, response)
	valid := envelope && strings.TrimSpace(geminiText(response)) == nonce
	details["cache_read_valid"] = valid
	if err != nil {
		_, operational := geminiObservation(err, "", false)
		if operational != nil {
			return false, details, operational
		}
		return geminiAssessment(details, "inconclusive")
	}
	if !valid {
		return geminiAssessment(details, "inconclusive")
	}
	if response.Usage.Cached == nil {
		details["cached_usage_exposed"] = false
		return geminiAssessment(details, "inconclusive")
	}
	details["cached_usage_exposed"] = true
	details["cache_hit"] = *response.Usage.Cached > 0
	if *response.Usage.Cached <= 0 || *response.Usage.Cached > response.Usage.Prompt {
		return geminiAssessment(details, "inconclusive")
	}
	return geminiAssessment(details, "matched")
}

func (c *NativeModelAuthenticityChecker) geminiCacheRequest(ctx context.Context, in ModelAuthenticityRequest, method, name string, payload any, client *http.Client) ([]byte, error) {
	u, err := geminiBase(in.Endpoint)
	if err != nil {
		return nil, err
	}
	if name != "" && !geminiCacheName.MatchString(name) {
		return nil, errors.New("invalid temporary cache name")
	}
	if name == "" {
		u.Path += "/cachedContents"
	} else {
		u.Path += "/" + name
	}
	var raw []byte
	if payload != nil {
		raw, err = json.Marshal(payload)
		if err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, nativeRequestTimeout(c.RequestTimeout, 0))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-goog-api-key", in.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if client == nil {
		client = &http.Client{Timeout: nativeRequestTimeout(c.RequestTimeout, 0)}
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 1<<20 {
		return nil, errors.New("cache response exceeds size limit")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, geminiClassifiedHTTP(response.StatusCode, body)
	}
	return body, nil
}
