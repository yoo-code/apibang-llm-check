package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/apibang/apibang-llm-check/pkg/usageaudit"
)

type usageChallenge struct {
	Name, System, User string
	Pair               int
}

func usageChallenges() ([]usageChallenge, error) {
	random := make([]byte, 6144+32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	words := strings.Fields(usageaudit.ProbeWords)
	text := func(start, end int) string {
		var b strings.Builder
		for _, v := range random[start:end] {
			b.WriteString(words[int(v)%len(words)])
			b.WriteByte(' ')
		}
		return b.String()
	}
	prefixA, prefixB := hex.EncodeToString(random[6144:6160]), hex.EncodeToString(random[6160:6176])
	systemA := prefixA + usageaudit.ReferenceHeader + text(0, 1024)
	systemB := prefixB + usageaudit.ReferenceHeader + text(0, 3072)
	extended := systemB + usageaudit.ExtensionHeader + text(3072, 6144)
	user := noncePrompt("ACK-" + strings.ToUpper(prefixA[:12]))
	return []usageChallenge{{"cold_a", systemA, user, 0}, {"warm_a", systemA, user, 0}, {"cold_b", systemB, user, 1}, {"warm_b", systemB, user, 1}, {"extended", extended, user, 2}, {"extended_repeat", extended, user, 2}}, nil
}

// AuditUsage sends six sequential, fully controlled requests. It intentionally
// does not trust count_tokens served by the same upstream as a token baseline.
func (c *NativeModelAuthenticityChecker) AuditUsage(ctx context.Context, in ModelAuthenticityRequest, counter usageaudit.TokenCounter, maxDeduction int) usageaudit.Report {
	started := time.Now()
	challenges, err := usageChallenges()
	if err != nil {
		return usageaudit.Report{Version: usageaudit.Version, Status: "inconclusive", Source: "upstream_reported_unverified", MaxDeduction: maxDeduction, Findings: []usageaudit.Finding{{Code: "challenge_generation_failed", Status: "observation", Description: "无法生成随机用量对照，本次未执行。"}}}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	samples := make([]usageaudit.Sample, 0, len(challenges))
	stop := false
	failures := 0
	ranges := map[int]*usageaudit.TokenRange{}
	for _, challenge := range challenges {
		sample := usageaudit.Sample{Name: challenge.Name, Pair: challenge.Pair, InputBytes: len(challenge.System) + len(challenge.User), Status: "skipped"}
		sample.Estimate = usageaudit.EstimateControlledInput(usageaudit.CountInput{Model: in.Model, Protocol: in.Protocol, System: challenge.System, User: challenge.User})
		if stop || ctx.Err() != nil {
			samples = append(samples, sample)
			continue
		}
		if counter != nil {
			if value, exists := ranges[challenge.Pair]; exists {
				sample.Expected = value
			} else {
				rangeCtx, done := context.WithTimeout(ctx, 5*time.Second)
				estimate, e := counter(rangeCtx, usageaudit.CountInput{Model: in.Model, Protocol: in.Protocol, System: challenge.System, User: challenge.User})
				done()
				if e == nil && usageaudit.ValidRange(estimate) {
					sample.Expected = &estimate
				}
				ranges[challenge.Pair] = sample.Expected
			}
		}
		if sample.Expected != nil {
			lo, hi := sample.Expected.Lower, sample.Expected.Upper
			sample.BaselineLower = &lo
			sample.BaselineUpper = &hi
		}
		start := time.Now()
		usage, model, e := c.usageSample(ctx, in, challenge)
		sample.DurationMS = time.Since(start).Milliseconds()
		if e != nil {
			sample.Status = "error"
			sample.Error = "request_or_response_failed"
			failures++
			var upstream *NativeHTTPError
			if errors.As(e, &upstream) {
				switch upstream.StatusCode {
				case 401, 403:
					sample.Error = "access_denied"
					stop = true
				case 429:
					sample.Error = "rate_limited"
					stop = true
				}
			}
			if errors.Is(e, context.Canceled) {
				sample.Error = "cancelled"
			}
			if errors.Is(e, context.DeadlineExceeded) {
				sample.Error = "timeout"
			}
			stop = stop || failures >= 2 || ctx.Err() != nil
		} else {
			sample.Status = "success"
			sample.Usage = usage
			sample.ResponseModel = model
			failures = 0
		}
		samples = append(samples, sample)
	}
	report := usageaudit.Evaluate(samples, maxDeduction)
	report.DurationMS = time.Since(started).Milliseconds()
	if ctx.Err() != nil {
		report.Findings = append(report.Findings, usageaudit.Finding{Code: "audit_interrupted", Status: "observation", Description: "用量检测因取消或超时停止；未完成项目不计为通过。"})
	}
	return report
}
func (c *NativeModelAuthenticityChecker) usageSample(ctx context.Context, in ModelAuthenticityRequest, ch usageChallenge) (usageaudit.Usage, string, error) {
	protocol := nativeAuthenticityRequestProtocol(in)
	payload := map[string]any{"model": in.Model, "max_tokens": 2048, "stream": true, "messages": []any{map[string]any{"role": "system", "content": ch.System}, map[string]any{"role": "user", "content": ch.User}}, "stream_options": map[string]any{"include_usage": true}}
	var target string
	var err error
	switch protocol {
	case "anthropic":
		payload = map[string]any{"model": in.Model, "max_tokens": 2048, "stream": true, "system": []any{map[string]any{"type": "text", "text": ch.System, "cache_control": map[string]any{"type": "ephemeral"}}}, "messages": []any{map[string]any{"role": "user", "content": ch.User}}}
	case GenericProtocolOpenAIResponses:
		payload = map[string]any{"model": in.Model, "stream": true, "store": false, "max_output_tokens": 4096, "instructions": ch.System, "input": ch.User}
		if nativeOpenAIResponsesReasoningModel(in.Model) {
			payload["reasoning"] = map[string]any{"effort": nativeOpenAIResponsesCapabilityEffort(in.Model)}
		}
	case GenericProtocolGemini:
		payload = geminiPayload(ch.User, 4096)
		payload["systemInstruction"] = map[string]any{"parts": []any{map[string]any{"text": ch.System}}}
		target, err = GeminiEndpoint(in.Endpoint, in.Model, true)
	default:
		if p, ok := textProfileFor(in.Model); ok {
			textControls(p, payload)
		} else {
			nativeApplyAstraChatCapabilityControls(in.Model, payload)
		}
	}
	if target == "" && err == nil {
		target, err = nativeAuthenticityEndpoint(in.Endpoint, protocol)
	}
	if err != nil {
		return usageaudit.Usage{}, "", err
	}
	payload = nativeSanitizeOpenAIPayload(in, protocol, nativeSanitizeClaudePayload(in, payload)).(map[string]any)
	raw, err := json.Marshal(payload)
	if err != nil {
		return usageaudit.Usage{}, "", err
	}
	timeout := c.RequestTimeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(raw))
	if err != nil {
		return usageaudit.Usage{}, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	switch protocol {
	case "anthropic":
		req.Header.Set("x-api-key", in.APIKey)
		req.Header.Set("anthropic-version", "2023-06-01")
	case GenericProtocolGemini:
		req.Header.Set("x-goog-api-key", in.APIKey)
	default:
		req.Header.Set("Authorization", "Bearer "+in.APIKey)
	}
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return usageaudit.Usage{}, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil {
		return usageaudit.Usage{}, "", err
	}
	if len(body) > 4<<20 {
		return usageaudit.Usage{}, "", ErrModelAuthenticityContract
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return usageaudit.Usage{}, "", classifyNativeHTTP(resp.StatusCode, body, protocol)
	}
	marker := strings.Fields(ch.User)[3]
	return parseUsageResponse(protocol, resp.Header.Get("Content-Type"), body, marker)
}

func parseUsageResponse(protocol, contentType string, body []byte, marker string) (usageaudit.Usage, string, error) {
	combined := map[string]json.RawMessage{}
	model := ""
	merge := func(raw json.RawMessage) error {
		if len(raw) == 0 || string(raw) == "null" {
			return nil
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return ErrModelAuthenticityContract
		}
		for k, v := range fields {
			combined[k] = v
		}
		return nil
	}
	extract := func(raw []byte) error {
		var envelope struct {
			Model        string          `json:"model"`
			ModelVersion string          `json:"modelVersion"`
			Usage        json.RawMessage `json:"usage"`
			Metadata     json.RawMessage `json:"usageMetadata"`
			Message      *struct {
				Model string          `json:"model"`
				Usage json.RawMessage `json:"usage"`
			} `json:"message"`
			Response *struct {
				Model string          `json:"model"`
				Usage json.RawMessage `json:"usage"`
			} `json:"response"`
		}
		if json.Unmarshal(raw, &envelope) != nil {
			return ErrModelAuthenticityContract
		}
		updateModel := func(value string) error {
			if value != "" {
				if model != "" && model != value {
					return ErrModelAuthenticityContract
				}
				model = value
			}
			return nil
		}
		if err := updateModel(envelope.Model); err != nil {
			return err
		}
		if err := updateModel(envelope.ModelVersion); err != nil {
			return err
		}
		if err := merge(envelope.Usage); err != nil {
			return err
		}
		if err := merge(envelope.Metadata); err != nil {
			return err
		}
		if envelope.Message != nil {
			if err := updateModel(envelope.Message.Model); err != nil {
				return err
			}
			if err := merge(envelope.Message.Usage); err != nil {
				return err
			}
		}
		if envelope.Response != nil {
			if err := updateModel(envelope.Response.Model); err != nil {
				return err
			}
			if err := merge(envelope.Response.Usage); err != nil {
				return err
			}
		}
		return nil
	}
	if strings.Contains(contentType, "text/event-stream") {
		events, err := parseNativeSSE(body)
		if err != nil {
			return usageaudit.Usage{}, "", err
		}
		var validation bytes.Buffer
		for _, e := range events {
			if e.Event != "" {
				validation.WriteString("event: " + e.Event + "\n")
			}
			if string(e.Data) == "[DONE]" {
				validation.WriteString("data: [DONE]\n\n")
				continue
			}
			if err := extract(e.Data); err != nil {
				return usageaudit.Usage{}, "", err
			}
			clean, err := usageValidationPayload(e.Data)
			if err != nil {
				return usageaudit.Usage{}, "", err
			}
			validation.WriteString("data: ")
			validation.Write(clean)
			validation.WriteString("\n\n")
		}
		if protocol == GenericProtocolGemini {
			r, err := parseGeminiStream(validation.Bytes())
			if err != nil || strings.TrimSpace(geminiText(r)) != marker {
				return usageaudit.Usage{}, "", ErrModelAuthenticityContract
			}
		} else if err := validateConnectivityStream(protocol, validation.Bytes(), marker); err != nil {
			return usageaudit.Usage{}, "", err
		}

	} else {
		// Some relays ignore stream=true. Accept one complete JSON response, without
		// a second billable request; reject truncation, error envelopes and extras.
		var envelope map[string]json.RawMessage
		if json.Unmarshal(body, &envelope) != nil {
			return usageaudit.Usage{}, "", ErrModelAuthenticityContract
		}
		if e := envelope["error"]; len(e) > 0 && string(e) != "null" {
			return usageaudit.Usage{}, "", ErrModelAuthenticityContract
		}
		clean, cleanErr := usageValidationPayload(body)
		if cleanErr != nil {
			return usageaudit.Usage{}, "", cleanErr
		}
		valid := false
		switch protocol {
		case "anthropic":
			var r nativeAnthropicResponse
			if json.Unmarshal(clean, &r) == nil {
				var stop struct {
					Reason string `json:"stop_reason"`
				}
				_ = json.Unmarshal(body, &stop)
				valid = r.Type == "message" && r.Role == "assistant" && strings.TrimSpace(nativeAnthropicText(r)) == marker && (stop.Reason == "end_turn" || stop.Reason == "stop_sequence")
			}
		case GenericProtocolOpenAIResponses:
			var r nativeOpenAIResponsesResponse
			if json.Unmarshal(clean, &r) == nil {
				valid = r.Status == "completed" && r.IncompleteDetails == nil && strings.TrimSpace(nativeOpenAIResponsesText(r)) == marker
			}
		case GenericProtocolGemini:
			var r geminiResponse
			if json.Unmarshal(clean, &r) == nil {
				valid = !hasGeminiError(r) && len(r.Candidates) == 1 && r.Candidates[0].FinishReason == "STOP" && strings.TrimSpace(geminiText(r)) == marker
			}
		default:
			var r textResponse
			if json.Unmarshal(clean, &r) == nil {
				valid = len(r.Choices) == 1 && r.Choices[0].Finish == "stop" && strings.TrimSpace(nativeOpenAIContent(r.Choices[0].Message.Content)) == marker
			}
		}
		if !valid {
			return usageaudit.Usage{}, "", ErrModelAuthenticityContract
		}
		if err := extract(body); err != nil {
			return usageaudit.Usage{}, "", err
		}
	}
	raw, _ := json.Marshal(combined)
	return usageaudit.Decode(protocol, raw), model, nil
}

// Invalid usage counters must remain auditable, not make otherwise complete
// content fail typed JSON decoding before the accounting checks can see them.
func usageValidationPayload(raw []byte) ([]byte, error) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, ErrModelAuthenticityContract
	}
	delete(m, "usage")
	delete(m, "usageMetadata")
	for _, key := range []string{"message", "response"} {
		if value, ok := m[key]; ok && string(value) != "null" {
			clean, err := usageValidationPayload(value)
			if err != nil {
				return nil, err
			}
			m[key] = clean
		}
	}
	return json.Marshal(m)
}
