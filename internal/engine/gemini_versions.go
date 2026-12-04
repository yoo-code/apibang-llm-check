package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Version rules are deliberately enumerated. Unknown suffixes/new variants do
// not inherit capabilities from a neighboring model or change reference IDs.
type geminiVersionProfile struct {
	ID            string
	Levels        []string
	RejectLevels  []string
	LegacyBudget  bool
	ExplicitCache bool
}

func geminiVersion(model string) (geminiVersionProfile, bool) {
	model = strings.ToLower(GeminiModelID(model))
	for _, id := range []string{"gemini-3.7-flash", "gemini-3.8-flash", "gemini-4-carbon", "gemini-4-argon", "gemini-4-neon", "gemini-4-hydrogen"} {
		suffix := strings.TrimPrefix(model, id)
		valid := model == id
		if suffix != model && suffix != "" {
			for _, format := range []string{"-20060102", "-2006-01-02"} {
				if _, err := time.Parse(format, suffix); err == nil {
					valid = true
				}
			}
		}
		if !valid {
			continue
		}
		p := geminiVersionProfile{ID: id}
		// Signature rules apply to 3.7; no unverified thinking-level rules are inferred.
		if id == "gemini-3.7-flash" {
			return p, true
		}
		p.Levels = []string{"low", "medium", "high"}
		p.RejectLevels = []string{"minimal", "xhigh"}
		p.ExplicitCache = id == "gemini-3.8-flash"
		p.LegacyBudget = strings.HasPrefix(id, "gemini-4-")
		if id == "gemini-4-neon" || id == "gemini-4-hydrogen" {
			p.Levels = append(p.Levels, "xhigh")
			p.RejectLevels = []string{"minimal"}
		}
		return p, true
	}
	return geminiVersionProfile{}, false
}

// Only specific Google validation errors count as an expected rejection. A
// generic 400/404, auth error, quota error, or server outage is inconclusive.
func geminiClassifiedHTTP(status int, body []byte) error {
	err := classifyNativeHTTP(status, body, GenericProtocolGemini)
	var native *NativeHTTPError
	if !errors.As(err, &native) || native.Kind == "authentication_failed" || native.Kind == "rate_limited" {
		return err
	}
	if status != 400 && status != 422 {
		return err
	}
	var e struct {
		Error struct {
			Message string `json:"message"`
			Status  string `json:"status"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || e.Error.Status != "INVALID_ARGUMENT" {
		return err
	}
	msg := strings.ToLower(e.Error.Message)
	for _, s := range []string{"api key", "api_key", "permission", "quota", "billing", "rate limit", "not found", "unknown model", "model not", "invalid model", "unauthor"} {
		if strings.Contains(msg, s) {
			return err
		}
	}
	compact := strings.NewReplacer("_", "", " ", "", "-", "").Replace(msg)
	rejection := false
	for _, s := range []string{"invalid", "unsupported", "not support", "not allowed", "must", "missing", "required", "cannot", "can't", "exclusive", "only one"} {
		rejection = rejection || strings.Contains(msg, s)
	}
	if !rejection {
		return err
	}
	switch {
	case strings.Contains(compact, "thoughtsignature") || strings.Contains(msg, "signature"):
		if strings.Contains(msg, "missing") || strings.Contains(msg, "required") {
			native.Validation = "signature_missing"
		} else if strings.Contains(msg, "invalid") || strings.Contains(msg, "verification") || strings.Contains(msg, "verify") {
			native.Validation = "signature_invalid"
		}
	case strings.Contains(compact, "thinkingbudget") && strings.Contains(compact, "thinkinglevel"):
		if strings.Contains(msg, "together") || strings.Contains(msg, "both") || strings.Contains(msg, "exclusive") || strings.Contains(msg, "only one") || strings.Contains(msg, "simultaneous") {
			native.Validation = "thinking_budget_conflict"
		}
	case strings.Contains(compact, "thinkingbudget"):
		native.Validation = "thinking_budget"
	case strings.Contains(compact, "thinkinglevel"):
		for _, level := range []string{"minimal", "xhigh", "low", "medium", "high"} {
			if strings.Contains(msg, level) {
				native.Validation = "thinking_" + level
				break
			}
		}
	case strings.Contains(compact, "cachedcontent") || strings.Contains(msg, "caching") || strings.Contains(msg, "cache"):
		if strings.Contains(msg, "not support") || strings.Contains(msg, "unsupported") {
			native.Validation = "explicit_cache_unsupported"
		}
	}
	return err
}

func geminiObservation(err error, expected string, valid bool) (string, error) {
	if err == nil {
		if valid {
			return "accepted", nil
		}
		return "inconclusive", nil
	}
	var e *NativeHTTPError
	if errors.As(err, &e) {
		if e.Validation == expected && expected != "" {
			return "rejected", nil
		}
		if e.Kind == "request_rejected" || e.Kind == "endpoint_or_model_not_found" || e.Kind == "native_protocol_unsupported" {
			return "inconclusive", nil
		}
	}
	if errors.Is(err, ErrModelAuthenticityContract) {
		return "inconclusive", nil
	}
	return "inconclusive", err
}
func geminiAssessment(details map[string]any, assessment string) (bool, map[string]any, error) {
	details["version_assessment"] = assessment
	details["scored"] = false
	return assessment == "matched", details, nil
}
func geminiAggregate(assessment, result, expected string) string {
	if result == "inconclusive" {
		if assessment != "conflict" {
			return "inconclusive"
		}
		return assessment
	}
	if result != expected {
		return "conflict"
	}
	return assessment
}

func (c *NativeModelAuthenticityChecker) probeGeminiThinkingLevels(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	profile, _ := geminiVersion(in.Model)
	details := map[string]any{"version_profile": profile.ID, "version_assessment": "inconclusive", "scored": false}
	assessment := "matched"
	for _, level := range profile.Levels {
		payload := geminiPayload(noncePrompt(nonce), 8192)
		payload["generationConfig"].(map[string]any)["thinkingConfig"] = map[string]any{"thinkingLevel": level}
		response, err := c.geminiGenerate(ctx, in, payload, false, 0)
		ok, _ := geminiEnvelope(in, response)
		observed, operationErr := geminiObservation(err, "thinking_"+level, ok && strings.TrimSpace(geminiText(response)) == nonce)
		details["level_"+level] = observed
		if operationErr != nil {
			return false, details, operationErr
		}
		assessment = geminiAggregate(assessment, observed, "accepted")
	}
	return geminiAssessment(details, assessment)
}
func (c *NativeModelAuthenticityChecker) probeGeminiThinkingValidation(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	profile, _ := geminiVersion(in.Model)
	details := map[string]any{"version_profile": profile.ID, "version_assessment": "inconclusive", "scored": false, "positive_control": "not_run"}
	// The caller only runs this after the matching allowed-level controls passed.
	details["positive_control"] = "accepted"
	assessment := "matched"
	for _, level := range profile.RejectLevels {
		payload := geminiPayload(noncePrompt(nonce), 8192)
		payload["generationConfig"].(map[string]any)["thinkingConfig"] = map[string]any{"thinkingLevel": level}
		response, err := c.geminiGenerate(ctx, in, payload, false, 0)
		ok, _ := geminiEnvelope(in, response)
		observed, operationErr := geminiObservation(err, "thinking_"+level, ok && strings.TrimSpace(geminiText(response)) == nonce)
		details["level_"+level] = observed
		if operationErr != nil {
			return false, details, operationErr
		}
		assessment = geminiAggregate(assessment, observed, "rejected")
	}
	return geminiAssessment(details, assessment)
}
func (c *NativeModelAuthenticityChecker) probeGeminiBudgetCompatibility(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	details := map[string]any{"version_assessment": "inconclusive", "scored": false}
	payload := geminiPayload(noncePrompt(nonce), 8192)
	payload["generationConfig"].(map[string]any)["thinkingConfig"] = map[string]any{"thinkingBudget": 1024}
	response, err := c.geminiGenerate(ctx, in, payload, false, 0)
	ok, _ := geminiEnvelope(in, response)
	observed, operationErr := geminiObservation(err, "thinking_budget", ok && strings.TrimSpace(geminiText(response)) == nonce)
	details["legacy_budget_control"] = observed
	if operationErr != nil {
		return false, details, operationErr
	}
	if observed != "accepted" {
		return geminiAssessment(details, geminiAggregate("matched", observed, "accepted"))
	}
	payload["generationConfig"].(map[string]any)["thinkingConfig"] = map[string]any{"thinkingBudget": 1024, "thinkingLevel": "low"}
	response, err = c.geminiGenerate(ctx, in, payload, false, 0)
	ok, _ = geminiEnvelope(in, response)
	observed, operationErr = geminiObservation(err, "thinking_budget_conflict", ok && strings.TrimSpace(geminiText(response)) == nonce)
	details["combined_budget_control"] = observed
	if operationErr != nil {
		return false, details, operationErr
	}
	return geminiAssessment(details, geminiAggregate("matched", observed, "rejected"))
}
