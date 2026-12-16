package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	lmfpd "github.com/Ikaleio/lm-detector/sdk/go"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed fingerprintdata/unified_bank.json
var generalBankBytes []byte

//go:embed fingerprintdata/shared_detector.bin
var generalDetectorBytes []byte

//go:embed fingerprintdata/bundle.json
var generalBundleBytes []byte

var generalReference struct {
	sync.Once
	detector *lmfpd.Detector
	models   map[string]string
	err      error
}

func referenceModelKey(model string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(model)), ".", "-")
}

// Both GPT-6.2 collections include the base ID and the November 17 snapshot.
func gpt62ReferenceID(model string) string {
	name := strings.ToLower(strings.TrimSpace(model))
	for _, prefix := range []string{"openai/", "models/", "openai.responses/"} {
		if strings.HasPrefix(name, prefix) {
			name = strings.TrimPrefix(name, prefix)
			break
		}
	}
	name = strings.TrimSuffix(name, "-20261117")
	switch referenceModelKey(name) {
	case "gpt-6-2-astra":
		return "gpt-6.2-astra"
	case "gpt-6-2-sol":
		return "gpt-6.2-sol"
	default:
		return ""
	}
}

// Explicit comparison references do not change the model sent to the upstream.
// Prefer a native reference if a future bank adds the exact requested model.
func resolveGeneralReference(model string, models map[string]string) (string, bool) {
	key := referenceModelKey(canonicalTextModel(model))
	if strings.HasPrefix(strings.ToLower(GeminiModelID(model)), "gemini-") {
		key = referenceModelKey(GeminiModelID(model))
	}
	if reference, ok := models[key]; ok {
		return reference, true
	}
	if id := gpt63ReferenceID(model); id != "" {
		reference, ok := models[referenceModelKey(id)]
		return reference, ok
	}
	if id := gpt62ReferenceID(model); id != "" {
		reference, ok := models[referenceModelKey(id)]
		return reference, ok
	}
	if nativeFable52Model(model) {
		reference, ok := models[referenceModelKey("claude-fable-5-2")]
		return reference, ok
	}
	if key == referenceModelKey("qwen3.8-max") {
		reference, ok := models[referenceModelKey("qwen3.8-max-0902")]
		return reference, ok
	}
	return "", false
}

func loadGeneralReference() (*lmfpd.Detector, map[string]string, error) {
	generalReference.Do(func() {
		var manifest struct {
			Files map[string]struct {
				SHA string `json:"sha256"`
			} `json:"files"`
		}
		if err := json.Unmarshal(generalBundleBytes, &manifest); err != nil {
			generalReference.err = err
			return
		}
		sum := sha256.Sum256(generalDetectorBytes)
		if hex.EncodeToString(sum[:]) != manifest.Files["shared_detector.bin"].SHA {
			generalReference.err = errors.New("fingerprint reference checksum mismatch")
			return
		}
		bankSum := sha256.Sum256(generalBankBytes)
		if hex.EncodeToString(bankSum[:]) != "2622cef66b899c3a4aa1712043915be52b69fb9949ffcc86b88437c76c0da3c4" {
			generalReference.err = errors.New("fingerprint model catalog checksum mismatch")
			return
		}
		var bank struct {
			Models []struct {
				ID string `json:"id"`
			} `json:"models"`
		}
		if err := json.Unmarshal(generalBankBytes, &bank); err != nil {
			generalReference.err = err
			return
		}
		generalReference.models = map[string]string{}
		for _, m := range bank.Models {
			generalReference.models[referenceModelKey(m.ID)] = m.ID
		}
		// The SDK's directory loader is offline. Stage embedded verified bytes once,
		// then retain only its immutable in-memory scorer for all future requests.
		dir, err := os.MkdirTemp("", "apibang-fingerprint-")
		if err != nil {
			generalReference.err = err
			return
		}
		defer os.RemoveAll(dir)
		for name, data := range map[string][]byte{"unified_bank.json": generalBankBytes, "shared_detector.bin": generalDetectorBytes} {
			if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
				generalReference.err = err
				return
			}
		}
		generalReference.detector, generalReference.err = lmfpd.Load(context.Background(), lmfpd.LoadOptions{Sources: []string{dir}})
	})
	return generalReference.detector, generalReference.models, generalReference.err
}

// CheckAdaptive keeps calibrated/model-specific suites where implemented and
// uses the same bounded numeric fingerprint pipeline for other text models.
// It never sends secrets to the reference-bank service or SDK transport.
func UsesSpecializedAuthenticity(model string) bool {
	// Fable 5.2 has an enrolled numeric baseline; use it rather than treating
	// shared Claude protocol capabilities as evidence distinguishing 5.1/5.2.
	if nativeFable52Model(model) || nativeGPT6AstraModel(model) {
		return false
	}
	return nativeClaude5EnhancementsSupported(model) || nativeGPT61SolModel(model) || nativeGPT6AstraModel(model) || nativeGPT6SolModel(model) || nativeGrokModel(model) || nativeJuiceProbeSupported(model)
}

func (c *NativeModelAuthenticityChecker) CheckAdaptive(ctx context.Context, input ModelAuthenticityRequest) (ModelAuthenticityResult, error) {
	if UsesSpecializedAuthenticity(input.Model) {
		result, err := c.Check(ctx, input)
		if result.Checks != nil {
			result.Checks["strategy"] = "specialized"
			result.Checks["identity_verified"] = false
		}
		return result, err
	}
	return c.checkGeneralFingerprint(ctx, input)
}

type fingerprintHTTPError struct {
	Status     int
	RetryAfter time.Duration
}

func (e *fingerprintHTTPError) Error() string {
	return fmt.Sprintf("fingerprint request HTTP %d", e.Status)
}
func fingerprintRetryDelay(err error) (time.Duration, bool) {
	var e *fingerprintHTTPError
	if !errors.As(err, &e) {
		return 0, false
	}
	switch e.Status {
	case 429, 502, 503, 504:
	default:
		return 0, false
	}
	delay := time.Second
	if e.RetryAfter > delay {
		delay = e.RetryAfter
	}
	return delay, true
}
func parseFingerprintRetryAfter(raw string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 32); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(raw); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return 0
}
func waitFingerprint(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// At most one extra HTTP request in a full three-sample round. Only explicit
// retryable status codes qualify; partial streams and uncertain network errors
// are not replayed. Successful prior samples are retained.
func (c *NativeModelAuthenticityChecker) fingerprintSampleWithRetry(ctx context.Context, input ModelAuthenticityRequest, prompt string, maxTokens, expected int, retryUsed *bool) (string, []map[string]any, error) {
	attempts := []map[string]any{}
	for {
		start := time.Now()
		text, err := c.fingerprintSample(ctx, input, prompt, maxTokens, expected)
		attempt := map[string]any{"duration_ms": time.Since(start).Milliseconds(), "status": "success"}
		if err != nil {
			attempt["status"] = "error"
			var httpErr *fingerprintHTTPError
			if errors.As(err, &httpErr) {
				attempt["http_status"] = httpErr.Status
			}
		}
		attempts = append(attempts, attempt)
		if err == nil {
			return text, attempts, nil
		}
		delay, eligible := fingerprintRetryDelay(err)
		deadline, hasDeadline := ctx.Deadline()
		if !eligible || *retryUsed || ctx.Err() != nil || delay > 10*time.Second || hasDeadline && time.Until(deadline) < delay+5*time.Second {
			return "", attempts, err
		}
		*retryUsed = true
		attempt["retry_after_ms"] = delay.Milliseconds()
		if e := waitFingerprint(ctx, delay); e != nil {
			return "", attempts, e
		}
	}
}

func (c *NativeModelAuthenticityChecker) checkGeneralFingerprint(ctx context.Context, input ModelAuthenticityRequest) (ModelAuthenticityResult, error) {
	return c.fingerprintEvidence(ctx, input, true)
}

func (c *NativeModelAuthenticityChecker) fingerprintEvidence(ctx context.Context, input ModelAuthenticityRequest, connectivityFallback bool) (ModelAuthenticityResult, error) {
	result := ModelAuthenticityResult{Status: "unknown", TestVersion: "general-fingerprint-v2", ExternalID: input.RequestID, Checks: map[string]any{"strategy": "numeric_fingerprint", "identity_verified": false, "assessment_scope": "behavioral_reference", "results": []nativeAuthenticityProbe{}}}
	if strings.TrimSpace(input.Endpoint) == "" || strings.TrimSpace(input.APIKey) == "" || strings.TrimSpace(input.Model) == "" {
		result.Status = "error"
		return result, errors.New("endpoint, API key and model are required")
	}
	detector, models, err := loadGeneralReference()
	if err != nil {
		result.Status = "error"
		return result, err
	}
	reference, known := resolveGeneralReference(input.Model, models)
	result.Checks["reference_build"] = detector.BuiltAt()
	result.Checks["reference_models"] = len(models)
	result.Checks["reference_model"] = reference
	result.Checks["requested_model"] = input.Model
	if gpt62ReferenceID(input.Model) != "" && nativeAuthenticityRequestProtocol(input) != "anthropic" {
		result.Checks["sampling_profile"] = "gpt-6.2-low-numeric-v1"
		result.Checks["reasoning_effort"] = "low"
	}
	if gpt63ReferenceID(input.Model) != "" && nativeAuthenticityRequestProtocol(input) != "anthropic" {
		result.Checks["sampling_profile"] = "gpt-6.3-low-numeric-v1"
		result.Checks["reasoning_effort"] = "low"
	}
	if nativeFable52Model(input.Model) {
		result.Checks["sampling_profile"] = "fable-5.2-low-numeric-v1"
		result.Checks["reasoning_effort"] = "low"
	}

	result.Checks["reference_alias"] = known && referenceModelKey(input.Model) != referenceModelKey(reference)
	if referenceModelKey(input.Model) == "kimi-k3" && nativeAuthenticityRequestProtocol(input) == "openai" {
		result.Checks["sampling_profile"] = "kimi-low-numeric-v2"
		result.Checks["thinking_mode"] = "enabled"
	}
	timeout := c.GeneralFingerprintTimeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	if c.Timeout > 0 && c.Timeout < timeout {
		timeout = c.Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if !known && !connectivityFallback {
		result.Checks["identity_status"] = "unsupported"
		result.Checks["results"] = []nativeAuthenticityProbe{{Name: "numeric_fingerprint", Status: "unavailable", Details: map[string]any{"reason": "reference_missing"}}}
		return result, nil
	}
	if !known {
		start := time.Now()
		err = c.CheckConnectivity(ctx, input)
		state, description := "pass", "接口可用；参考库未收录该模型，无法判断模型身份。"
		if err != nil {
			state = "error"
			description = "连通请求失败，无法判断模型身份。"
			result.Status = "error"
		}
		result.Checks["identity_status"] = "unsupported"
		result.Checks["results"] = []nativeAuthenticityProbe{{Name: "general_connectivity", Status: state, DurationMS: time.Since(start).Milliseconds(), Details: map[string]any{"description": description}}, {Name: "numeric_fingerprint", Status: "unavailable", Details: map[string]any{"description": "缺少该模型的参考样本，未产生身份检测评分。", "reason": "reference_missing"}}}
		return result, err
	}
	// Connectivity keeps its short timeout. Fingerprint generation can take
	// longer than that; the outer context bounds all samples together while
	// the original guarded transport retains its response-header/dial timeout.
	sampler := *c
	sampler.RequestTimeout = timeout
	if c.Client != nil {
		client := *c.Client
		client.Timeout = timeout
		sampler.Client = &client
	}
	challenges, err := lmfpd.GenerateChallenges(3)
	if err != nil {
		return result, err
	}
	outputs := []lmfpd.Output{}
	probes := []nativeAuthenticityProbe{}
	maxTokens := c.GeneralFingerprintMaxTokens
	if maxTokens <= 0 {
		maxTokens = 4096
	}
	maxTokens = max(1024, min(maxTokens, 8192))
	retryUsed := false
	var firstErr error
	stop := false
	consecutiveErrors := 0
	for index, challenge := range challenges {
		probe := nativeAuthenticityProbe{Name: fmt.Sprintf("fingerprint_sample_%d", index+1), Status: "skipped", Weight: 20, Details: map[string]any{"earned_points": 0, "max_points": 20, "description": "检测已停止，本组未执行；已完成项目的得分保留。"}}
		if !stop && index > 0 {
			if err := waitFingerprint(ctx, 500*time.Millisecond); err != nil {
				firstErr = err
				stop = true
			}
		}
		if stop || ctx.Err() != nil {
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			probes = append(probes, probe)
			continue
		}
		started := time.Now()
		text, attempts, sampleErr := sampler.fingerprintSampleWithRetry(ctx, input, challenge.Prompt, maxTokens, challenge.ExpectedCount, &retryUsed)
		probe.DurationMS = time.Since(started).Milliseconds()
		probe.Details["attempts"] = attempts
		probe.Details["attempt_count"] = len(attempts)
		probe.Details["expected_numbers"] = challenge.ExpectedCount
		if sampleErr != nil {
			if firstErr == nil {
				firstErr = sampleErr
			}
			consecutiveErrors++
			probe.Status = "error"
			probe.Details["description"] = "本组采样请求失败，计 0 分；其他已完成项目的得分保留。"
			var httpErr *fingerprintHTTPError
			// Do not bypass rate limits or repeat permanent/authentication failures.
			stop = ctx.Err() != nil || consecutiveErrors >= 2 || (errors.As(sampleErr, &httpErr) && httpErr.Status >= 400 && httpErr.Status < 500)
			probes = append(probes, probe)
			continue
		}
		consecutiveErrors = 0
		output := lmfpd.Output{Text: text, ExpectedCount: challenge.ExpectedCount}
		one, analyzeErr := detector.Analyze([]lmfpd.Output{output}, false)
		probe.Details["parsed_numbers"] = len(lmfpd.ParseNumbers(text))
		probe.Status = "fail"
		probe.Details["description"] = "本组样本数量不足或数字序列过于规则，无法用于指纹比较，计 0 分。"
		if len(attempts) > 1 {
			probe.Details["description"] = "本组请求经重试恢复，但样本数量不足或数字序列过于规则，计 0 分。"
		}
		if analyzeErr != nil {
			probe.Status = "error"
			probe.Details["description"] = "本组样本分析失败，计 0 分；其他已完成项目的得分保留。"
			if firstErr == nil {
				firstErr = analyzeErr
			}
		} else if validFingerprintSample(one) {
			probe.Status, probe.Score = "pass", 100
			probe.Details["earned_points"] = 20
			probe.Details["description"] = fmt.Sprintf("第 %d 组样本有效，可用于指纹比较。", index+1)
			if len(attempts) > 1 {
				probe.Details["description"] = fmt.Sprintf("第 %d 组首次请求发生临时错误，重试后取得有效样本。", index+1)
			}
			outputs = append(outputs, output)
		}
		probes = append(probes, probe)
	}
	var analysis *lmfpd.Analysis
	if len(outputs) > 0 {
		analysis, err = detector.Analyze(outputs, false)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	agreements := 0
	if analysis != nil {
		for _, output := range outputs {
			one, e := detector.Analyze([]lmfpd.Output{output}, false)
			if e == nil && referenceModelKey(one.Prediction) == referenceModelKey(analysis.Prediction) {
				agreements++
			}
		}
	}
	finishGeneralFingerprint(&result, reference, analysis, agreements, probes, firstErr)
	return result, firstErr
}

func validFingerprintSample(a *lmfpd.Analysis) bool {
	return a != nil && a.UsedOutputs == 1 && a.Decision == "partial" && a.Sequence != nil && a.Sequence.ModelLike && len(a.Diagnostics) == 1 && a.Diagnostics[0].Accepted && a.Diagnostics[0].RawOutOfRangeCount == 0
}

// Sampling quality and model agreement are separate: at most 60 points without
// a conclusive three-sample identity comparison. Missing work never renormalizes
// the remaining weights and transport errors never erase completed work.
func finishGeneralFingerprint(result *ModelAuthenticityResult, reference string, analysis *lmfpd.Analysis, agreements int, probes []nativeAuthenticityProbe, runErr error) {
	assessment, matchScore := classifyGeneralFingerprint(reference, analysis, agreements)
	result.Score = 0
	for _, probe := range probes {
		result.Score += probe.Score * probe.Weight / 100
	}
	result.Score += matchScore * 40 / 100
	result.Status = "unknown"
	probeStatus := "unavailable"
	description := "样本不足或候选区分不明确，模型匹配计 0 分；保留有效采样得分。"
	if assessment == "matched" {
		result.Status, probeStatus = "passed", "pass"
		description = "三组样本支持与声明模型一致。"
	} else if assessment == "mismatched" {
		result.Status, probeStatus = "failed", "fail"
		description = "三组样本更接近另一模型，模型匹配计 0 分；建议复测并核查渠道路由。"
	}
	if runErr != nil {
		result.Status = "error"
	}
	if result.Checks["reference_alias"] == true {
		description += " 本次参照 " + reference + " 检测。"
	}
	details := map[string]any{"description": description, "identity_status": assessment, "requested_reference": reference, "agreement_samples": agreements, "earned_points": matchScore * 40 / 100, "max_points": 40}
	if analysis != nil {
		candidates := analysis.Results
		if len(candidates) > 3 {
			candidates = candidates[:3]
		}
		details["prediction"], details["probability"] = analysis.Prediction, analysis.Probability
		details["probability_scope"], details["used_samples"] = "reference_bank_only", analysis.UsedOutputs
		details["candidates"], details["reference_sha256"] = candidates, analysis.ModelVersion.BaseSHA256
	}
	probes = append(probes, nativeAuthenticityProbe{Name: "numeric_fingerprint", Status: probeStatus, Score: matchScore, Weight: 40, Details: details})
	result.Checks["identity_status"] = assessment
	result.Checks["results"] = probes
	result.Checks["score_available"] = true
	result.Checks["scoring_version"] = "sample20x3-match40-v2"
	result.Checks["identity_limitation"] = "Closed-set reference similarity is not proof of identity; novel models and relay transformations can be inconclusive."
}

func classifyGeneralFingerprint(reference string, a *lmfpd.Analysis, agreements int) (string, int) {
	if a == nil || a.Decision != "scored" || a.UsedOutputs != 3 || a.Probability == nil || *a.Probability < .90 || agreements < 2 || len(a.Results) < 2 {
		return "inconclusive", 0
	}
	if a.Results[0].Probability == nil || a.Results[1].Probability == nil || *a.Results[0].Probability-*a.Results[1].Probability < .20 {
		return "inconclusive", 0
	}
	if referenceModelKey(a.Prediction) == referenceModelKey(reference) {
		return "matched", 100
	}
	return "mismatched", 0
}

func (c *NativeModelAuthenticityChecker) fingerprintSample(ctx context.Context, input ModelAuthenticityRequest, prompt string, maxTokens, expected int) (string, error) {
	if input.Protocol == GenericProtocolGemini {
		r, err := c.geminiGenerate(ctx, input, geminiPayload(prompt, maxTokens), true, 0)
		if err != nil {
			var upstream *NativeHTTPError
			if errors.As(err, &upstream) {
				return "", &fingerprintHTTPError{Status: upstream.StatusCode}
			}
			return "", err
		}
		return geminiText(r), nil
	}

	protocol := nativeAuthenticityRequestProtocol(input)
	payload := map[string]any{"model": input.Model, "messages": []any{map[string]any{"role": "user", "content": prompt}}, "stream": true}
	if protocol == GenericProtocolOpenAIResponses {
		payload["input"] = payload["messages"]
		delete(payload, "messages")
		payload["store"] = false
		payload["max_output_tokens"] = maxTokens
	} else {
		payload["max_tokens"] = maxTokens
		if protocol == "openai" {
			payload["stream_options"] = map[string]any{"include_usage": true}
		}
	}
	// Preserve provider-specific controls and token budgets for numeric sampling.
	// Always-thinking models must not receive a disabled-thinking request.
	if p, ok := textProfileFor(input.Model); ok && protocol == "openai" {
		textControls(p, payload)
		payload["max_tokens"] = maxTokens
		if p.Family == "minimax" {
			payload["max_completion_tokens"] = maxTokens
			delete(payload, "max_tokens")
		}
	}
	// Match the enrolled low-effort reference configuration without disabling
	// Fable 5.2's mandatory adaptive thinking. Never change the routed model ID.
	if nativeFable52Model(input.Model) || ((gpt62ReferenceID(input.Model) != "" || gpt63ReferenceID(input.Model) != "") && protocol != "anthropic") {
		switch protocol {
		case "anthropic":
			payload["thinking"] = map[string]any{"type": "adaptive"}
			payload["output_config"] = map[string]any{"effort": "low"}
		case GenericProtocolOpenAIResponses:
			payload["reasoning"] = map[string]any{"effort": "low"}
		default:
			payload["reasoning_effort"] = "low"
		}
	}
	target, err := nativeAuthenticityEndpoint(input.Endpoint, protocol)
	if err != nil {
		return "", err
	}
	payload = nativeSanitizeOpenAIPayload(input, protocol, nativeSanitizeClaudePayload(input, payload)).(map[string]any)
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(encoded))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	if input.AuthScheme == GenericAuthSchemeXAPIKey || input.AuthScheme == "" && protocol == "anthropic" {
		req.Header.Set("x-api-key", strings.TrimSpace(input.APIKey))
	} else {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(input.APIKey))
	}
	if protocol == "anthropic" {
		req.Header.Set("anthropic-version", "2023-06-01")
	}
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: c.RequestTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Consume a small error response to permit connection reuse. Do not store
		// provider payloads, which may contain credentials or internal URLs.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", &fingerprintHTTPError{Status: resp.StatusCode, RetryAfter: parseFingerprintRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
	}
	reader := bufio.NewReader(io.LimitReader(resp.Body, 4<<20))
	// JSON gateways are accepted once, but never trigger a second paid request.
	if strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		body, err := io.ReadAll(reader)
		if err != nil {
			return "", err
		}
		return fingerprintResponseText(body, protocol)
	}
	return readFingerprintStream(reader, protocol, expected)
}

// Read only answer text, never reasoning deltas (which can contain unrelated
// numbers). Accept JSON from relays that ignore stream=true without retrying.
func fingerprintResponseText(body []byte, protocol string) (string, error) {
	if strings.HasPrefix(strings.TrimSpace(string(body)), "{") {
		var envelope struct {
			Error json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			return "", err
		}
		if len(envelope.Error) > 0 && string(envelope.Error) != "null" {
			return "", errors.New("fingerprint upstream returned an error payload")
		}
		switch protocol {
		case "anthropic":
			var r nativeAnthropicResponse
			if err := json.Unmarshal(body, &r); err != nil {
				return "", err
			}
			return nativeAnthropicText(r), nil
		case GenericProtocolOpenAIResponses:
			var r nativeOpenAIResponsesResponse
			if err := json.Unmarshal(body, &r); err != nil {
				return "", err
			}
			return nativeOpenAIResponsesText(r), nil
		default:
			var r nativeOpenAIResponse
			if err := json.Unmarshal(body, &r); err != nil {
				return "", err
			}
			if len(r.Choices) == 0 {
				return "", errors.New("fingerprint response has no choices")
			}
			return nativeOpenAIContent(r.Choices[0].Message.Content), nil
		}
	}
	return readFingerprintStream(bytes.NewReader(body), protocol, 0)
}
func readFingerprintStream(reader io.Reader, protocol string, expected int) (string, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	var text strings.Builder
	reasoningChars := 0
	finished := false
	dataLines := []string{}
	consume := func() error {
		if len(dataLines) == 0 {
			return nil
		}
		data := strings.Join(dataLines, "\n")
		dataLines = nil
		if strings.TrimSpace(data) == "[DONE]" {
			finished = true
			return nil
		}
		var item struct {
			Type     string                         `json:"type"`
			Error    json.RawMessage                `json:"error"`
			Delta    json.RawMessage                `json:"delta"`
			Block    struct{ Type, Text string }    `json:"content_block"`
			Response *nativeOpenAIResponsesResponse `json:"response"`
			Choices  []struct {
				Index int `json:"index"`
				Delta struct {
					Content   string `json:"content"`
					Reasoning string `json:"reasoning_content"`
				} `json:"delta"`
				FinishReason *string `json:"finish_reason"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(data), &item); err != nil {
			return errors.New("invalid fingerprint stream event")
		}
		if item.Type == "error" || item.Type == "response.failed" || len(item.Error) > 0 && string(item.Error) != "null" {
			return errors.New("upstream reported a fingerprint stream error")
		}
		switch protocol {
		case "anthropic":
			if item.Type == "content_block_start" && item.Block.Type == "text" {
				text.WriteString(item.Block.Text)
			}
			if item.Type == "content_block_delta" {
				var delta struct{ Type, Text string }
				if json.Unmarshal(item.Delta, &delta) == nil && delta.Type == "text_delta" {
					text.WriteString(delta.Text)
				}
			}
			if item.Type == "message_stop" {
				finished = true
			}
		case GenericProtocolOpenAIResponses:
			if item.Type == "response.output_text.delta" {
				var delta string
				if json.Unmarshal(item.Delta, &delta) == nil {
					text.WriteString(delta)
				}
			}
			if item.Type == "response.completed" || item.Type == "response.incomplete" {
				finished = true
				if text.Len() == 0 && item.Response != nil {
					text.WriteString(nativeOpenAIResponsesText(*item.Response))
				}
			}
		default:
			for _, choice := range item.Choices {
				if choice.Index == 0 {
					text.WriteString(choice.Delta.Content)
					reasoningChars += len(choice.Delta.Reasoning)
					if choice.FinishReason != nil {
						finished = true
					}
				}
			}
		}
		return nil
	}
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			continue
		}
		if line != "" {
			continue
		}
		if err := consume(); err != nil {
			return "", err
		}
		value := text.String()
		complete := value
		if !finished {
			complete = strings.TrimRight(complete, "0123456789")
		}
		if expected > 0 && len(lmfpd.ParseNumbers(complete)) >= expected {
			return complete, nil
		}
		if finished {
			return value, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("fingerprint stream interrupted (answer chars=%d, reasoning chars=%d, complete numbers=%d): %w", text.Len(), reasoningChars, len(lmfpd.ParseNumbers(strings.TrimRight(text.String(), "0123456789"))), err)
	}
	if err := consume(); err != nil {
		return "", err
	}
	if !finished {
		return "", errors.New("fingerprint stream ended before completion")
	}
	return text.String(), nil
}
