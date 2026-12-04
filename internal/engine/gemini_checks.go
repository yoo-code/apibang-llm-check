package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type geminiProbeSpec struct {
	name        string
	run         nativeProbeFunc
	observation bool
	version     bool
}

func (c *NativeModelAuthenticityChecker) checkGemini(ctx context.Context, in ModelAuthenticityRequest) (ModelAuthenticityResult, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 9 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	profile, versionKnown := geminiVersion(in.Model)
	var replay *geminiReplayFixture
	levelsPassed := false
	probes := []geminiProbeSpec{
		{name: "gemini_basic", run: c.probeGeminiBasic},
		{name: "gemini_function_calling", run: func(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
			ok, details, err, fixture := c.geminiToolWithReplay(ctx, in, nonce)
			replay = fixture
			return ok, details, err
		}},
	}
	if versionKnown {
		probes = append(probes, geminiProbeSpec{name: "gemini_signature_validation", version: true, run: func(ctx context.Context, in ModelAuthenticityRequest, _ string) (bool, map[string]any, error) {
			return c.probeGeminiSignatureValidation(ctx, in, replay)
		}})
	}
	probes = append(probes, geminiProbeSpec{name: "gemini_structured_output", run: c.probeGeminiStructured}, geminiProbeSpec{name: "gemini_stream_protocol", run: c.probeGeminiStream})
	if len(profile.Levels) > 0 {
		probes = append(probes, geminiProbeSpec{name: "gemini_thinking_levels", version: true, run: func(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
			ok, d, e := c.probeGeminiThinkingLevels(ctx, in, nonce)
			levelsPassed = ok && e == nil
			return ok, d, e
		}},
			geminiProbeSpec{name: "gemini_thinking_validation", version: true, run: func(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
				if !levelsPassed {
					return geminiAssessment(map[string]any{"positive_control": "not_confirmed"}, "inconclusive")
				}
				return c.probeGeminiThinkingValidation(ctx, in, nonce)
			}})
	}
	if profile.LegacyBudget {
		probes = append(probes, geminiProbeSpec{name: "gemini_budget_compatibility", run: c.probeGeminiBudgetCompatibility, version: true})
	}
	probes = append(probes, geminiProbeSpec{name: "gemini_cache_semantics", run: c.probeGeminiCache, observation: true})
	if in.DeepChecks && len(profile.Levels) > 0 {
		probes = append(probes, geminiProbeSpec{name: "gemini_explicit_cache", run: c.probeGeminiExplicitCache, version: true})
	}
	result := ModelAuthenticityResult{Status: "passed", TestVersion: "gemini-native-v2", Checks: map[string]any{"identity_verified": false, "version_status": "not_applicable"}}
	results := []nativeAuthenticityProbe{}
	var runErr error
	stop := false
	versionStatus := "passed"
	if !versionKnown {
		versionStatus = "not_applicable"
	}
	for _, probe := range probes {
		item := nativeAuthenticityProbe{Name: probe.name, Status: "skipped", Critical: !probe.observation && !probe.version, Weight: 25}
		if probe.observation || probe.version {
			item.Weight = 0
			item.Details = map[string]any{"scored": false}
		}
		if !stop && ctx.Err() == nil {
			started := time.Now()
			ok, details, err := probe.run(ctx, in, nativeProbeNonce())
			item.DurationMS = time.Since(started).Milliseconds()
			if details == nil {
				details = map[string]any{}
			}
			item.Details = details
			item.Status = "fail"
			if ok {
				item.Status = "pass"
				item.Score = 100
				if !probe.observation && !probe.version {
					result.Score += 25
				}
			}
			if probe.observation || probe.version {
				details["scored"] = false
			}
			if probe.observation && !ok && err == nil && details["unavailable"] == true {
				item.Status = "unavailable"
			}
			if probe.version {
				switch details["version_assessment"] {
				case "matched":
				case "conflict":
					versionStatus = "failed"
					item.Status = "fail"
				default:
					if versionStatus != "failed" {
						versionStatus = "unknown"
					}
					item.Status = "unknown"
				}
			}
			if err != nil {
				item.Status = "error"
				runErr = err
				result.Status = "error"
				stop = true
				if probe.version {
					versionStatus = "error"
				}
			} else if !ok && !probe.observation && !probe.version {
				result.Status = "failed"
			}
		} else {
			if probe.version && versionStatus == "passed" {
				versionStatus = "unknown"
			}
			if runErr == nil && ctx.Err() != nil {
				runErr = ctx.Err()
				result.Status = "error"
			}
		}
		results = append(results, item)
	}
	if result.Status != "error" {
		if versionStatus == "failed" {
			result.Status = "failed"
		} else if versionStatus == "unknown" && result.Status == "passed" {
			result.Status = "unknown"
		}
	}
	// Version observations veto a pass, but have no calibrated numeric weight.
	// Hide the total for unresolved/conflicting version evidence instead of
	// presenting a misleading 100 or inventing a deduction.
	if versionStatus == "unknown" || versionStatus == "failed" || versionStatus == "error" {
		result.Checks["score_available"] = false
	}
	result.Checks["version_status"] = versionStatus
	result.Checks["results"] = results
	return result, runErr
}
func (c *NativeModelAuthenticityChecker) probeGeminiBasic(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	r, err := c.geminiGenerate(ctx, in, geminiPayload(noncePrompt(nonce), 2048), false, 0)
	ok, details := geminiEnvelope(in, r)
	details["marker_found"] = strings.TrimSpace(geminiText(r)) == nonce
	return ok && details["marker_found"] == true, details, err
}
func (c *NativeModelAuthenticityChecker) probeGeminiStream(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	r, err := c.geminiGenerate(ctx, in, geminiPayload(noncePrompt(nonce), 2048), true, 0)
	ok, details := geminiEnvelope(in, r)
	details["marker_found"] = strings.TrimSpace(geminiText(r)) == nonce
	return ok && details["marker_found"] == true, details, err
}
func (c *NativeModelAuthenticityChecker) probeGeminiStructured(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	payload := geminiPayload("Return a JSON object with nonce equal to "+nonce+".", 2048)
	config := payload["generationConfig"].(map[string]any)
	config["responseMimeType"] = "application/json"
	config["responseJsonSchema"] = map[string]any{"type": "object", "properties": map[string]any{"nonce": map[string]any{"type": "string", "enum": []string{nonce}}}, "required": []string{"nonce"}, "additionalProperties": false}
	r, err := c.geminiGenerate(ctx, in, payload, false, 0)
	ok, details := geminiEnvelope(in, r)
	var value map[string]any
	parseErr := json.Unmarshal([]byte(geminiText(r)), &value)
	details["valid_json"] = parseErr == nil
	details["nonce_match"] = value["nonce"] == nonce && len(value) == 1
	return ok && parseErr == nil && details["nonce_match"] == true, details, err
}
func (c *NativeModelAuthenticityChecker) geminiToolWithReplay(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error, *geminiReplayFixture) {
	name := "verify_" + strings.ToLower(nonce[:8])
	payload := geminiPayload("Call "+name+" with nonce "+nonce+". Then return the receipt from its result, with no extra text.", 2048)
	payload["tools"] = []any{map[string]any{"functionDeclarations": []any{map[string]any{"name": name, "description": "Returns a verification receipt.", "parameters": map[string]any{"type": "OBJECT", "properties": map[string]any{"nonce": map[string]any{"type": "STRING"}}, "required": []string{"nonce"}}}}}}
	payload["toolConfig"] = map[string]any{"functionCallingConfig": map[string]any{"mode": "ANY", "allowedFunctionNames": []string{name}}}
	r, err := c.geminiGenerate(ctx, in, payload, false, 0)
	ok, details := geminiEnvelope(in, r)
	if err != nil || !ok {
		return false, details, err, nil
	}
	var call *geminiPart
	callIndex := -1
	for i := range r.Candidates[0].Content.Parts {
		part := &r.Candidates[0].Content.Parts[i]
		if part.FunctionCall != nil {
			if call != nil {
				return false, details, nil, nil
			}
			call = part
			callIndex = i
		}
	}
	if call == nil || call.FunctionCall.Name != name || call.FunctionCall.Args["nonce"] != nonce || len(call.FunctionCall.Args) != 1 {
		return false, details, nil, nil
	}
	receipt := "RECEIPT-" + nativeProbeNonce()
	functionResponse := map[string]any{"name": name, "response": map[string]any{"receipt": receipt}}
	if call.FunctionCall.ID != "" {
		functionResponse["id"] = call.FunctionCall.ID
	}
	// Replay the model content including opaque thought signatures unchanged.
	// They are never parsed, logged or included in reports.
	contents := payload["contents"].([]any)
	payload["contents"] = append(contents, r.Candidates[0].Content, map[string]any{"role": "user", "parts": []any{map[string]any{"functionResponse": functionResponse}}})
	payload["toolConfig"] = map[string]any{"functionCallingConfig": map[string]any{"mode": "NONE"}}
	next, err := c.geminiGenerate(ctx, in, payload, false, 0)
	roundtripOK, _ := geminiEnvelope(in, next)
	details["tool_call_valid"] = true
	details["signature_present"] = call.ThoughtSignature != ""
	details["tool_roundtrip_valid"] = roundtripOK && strings.TrimSpace(geminiText(next)) == receipt
	if err != nil || details["tool_roundtrip_valid"] != true {
		return false, details, err, nil
	}
	return true, details, nil, &geminiReplayFixture{Payload: payload, PartIndex: callIndex, Receipt: receipt}
}
func (c *NativeModelAuthenticityChecker) probeGeminiCache(ctx context.Context, in ModelAuthenticityRequest, nonce string) (bool, map[string]any, error) {
	// Native implicit cache is not guaranteed. Two identical long-prefix calls
	// observe semantics without creating persistent paid cache resources.
	prefix := strings.Repeat("Stable cache reference apple pear stone river meadow. ", 600)
	prompt := noncePrompt(nonce) + "\nReference ID: " + nonce + "\n" + prefix + "\n" + noncePrompt(nonce)
	details := map[string]any{"scored": false, "cache_rounds": 2}
	hit := false
	reported := false
	for i := 0; i < 2; i++ {
		r, err := c.geminiGenerate(ctx, in, geminiPayload(prompt, 2048), false, 0)
		ok, _ := geminiEnvelope(in, r)
		if err != nil {
			return false, details, err
		}
		if !ok || strings.TrimSpace(geminiText(r)) != nonce {
			details["observation_reason"] = "cache_response_invalid"
			return false, details, nil
		}
		if r.Usage.Cached != nil {
			reported = true
			count := *r.Usage.Cached
			if count < 0 || count > r.Usage.Prompt {
				details["observation_reason"] = "cache_usage_invalid"
				return false, details, nil
			}
			if i == 0 {
				details["first_cached_tokens"] = count
			} else {
				details["second_cached_tokens"] = count
			}
			hit = hit || count > 0
		}
	}
	details["cached_usage_exposed"], details["cache_hit"] = reported, hit
	if !hit {
		details["unavailable"] = true
		details["observation_reason"] = "cache_not_observed"
		if !reported {
			details["observation_reason"] = "cache_usage_not_exposed"
		}
	}
	return hit, details, nil
}
func (c *NativeModelAuthenticityChecker) geminiConnectivity(ctx context.Context, in ModelAuthenticityRequest) error {
	marker := "ACK-" + nativeProbeNonce()[1:9]
	r, err := c.geminiGenerate(ctx, in, geminiPayload(noncePrompt(marker), 2048), true, 0)
	if err != nil {
		return err
	}
	if strings.TrimSpace(geminiText(r)) != marker {
		return ErrModelAuthenticityContract
	}
	return nil
}
func (c *NativeModelAuthenticityChecker) geminiPelican(ctx context.Context, in ModelAuthenticityRequest) (string, error) {
	clone := *c
	if c.Client != nil {
		client := *c.Client
		client.Timeout = max(client.Timeout, 180*time.Second)
		clone.Client = &client
	}
	r, err := clone.geminiGenerate(ctx, in, geminiPayload(PelicanPrompt, 16384), false, 180*time.Second)
	if err != nil {
		return "", err
	}
	if len(r.Candidates) == 0 || r.Candidates[0].FinishReason != "STOP" {
		return "", ErrModelAuthenticityContract
	}
	text := geminiText(r)
	if strings.TrimSpace(text) == "" {
		return "", errors.New("Gemini returned no drawing")
	}
	return text, nil
}
