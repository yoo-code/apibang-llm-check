package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// NativeHTTPError carries only classified, non-sensitive metadata.
type NativeHTTPError struct {
	StatusCode int
	Kind       string
	// Validation is a fixed, locally classified enum, never provider text.
	Validation string
}

func (e *NativeHTTPError) Error() string {
	return fmt.Sprintf("native upstream HTTP %d (%s)", e.StatusCode, e.Kind)
}
func classifyNativeHTTP(status int, body []byte, protocol string) error {
	kind := "request_rejected"
	switch status {
	case 401:
		kind = "authentication_failed"
	case 403:
		kind = "access_denied"
	case 408, 504:
		kind = "upstream_timeout"
	case 429:
		kind = "rate_limited"
	case 404, 405:
		kind = "endpoint_or_model_not_found"
	default:
		if status >= 500 {
			kind = "upstream_error"
		}
	}
	// API-only reverse proxies can reject an unconfigured path before the key
	// reaches the application. Their flat error bodies are not auth failures.
	if status == 403 {
		var flat struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &flat) == nil && strings.EqualFold(flat.Error, "Forbidden") {
			switch strings.ToLower(strings.TrimSpace(flat.Message)) {
			case "api access only", "invalid endpoint":
				return &NativeHTTPError{StatusCode: status, Kind: "gateway_endpoint_blocked"}
			}
		}
	}
	var envelope struct {
		Error struct {
			Message string `json:"message"`
			Code    any    `json:"code"`
			Type    string `json:"type"`
			Status  string `json:"status"`
			Details []struct {
				Reason string `json:"reason"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &envelope) == nil {
		if status == 403 {
			message := strings.ToLower(strings.TrimSpace(envelope.Error.Message))
			switch message {
			case "invalid api key", "api key is required", "api key is disabled", "api key has expired":
				kind = "authentication_failed"
			case "insufficient account balance", "token quota exhausted", "credit quota exhausted":
				kind = "billing_restricted"
			default:
				if envelope.Error.Status == "UNAUTHENTICATED" {
					kind = "authentication_failed"
				}
			}
		}
		// Google's invalid API keys can use HTTP 400 with ErrorInfo metadata.
		if status == 400 {
			for _, detail := range envelope.Error.Details {
				switch detail.Reason {
				case "API_KEY_INVALID", "API_KEY_EXPIRED", "API_KEY_SERVICE_BLOCKED":
					kind = "authentication_failed"
				}
			}
			switch envelope.Error.Status {
			case "UNAUTHENTICATED", "PERMISSION_DENIED":
				kind = "authentication_failed"
			case "RESOURCE_EXHAUSTED":
				kind = "rate_limited"
			}
		}
		if status != 400 && status != 404 && status != 405 && status != 422 && status != 501 {
			return &NativeHTTPError{StatusCode: status, Kind: kind}
		}
		msg := strings.ToLower(envelope.Error.Message)
		code := strings.ToLower(fmt.Sprint(envelope.Error.Code))
		typ := strings.ToLower(envelope.Error.Type)
		// Generic 404s, model errors and parameter errors are not proof of a missing
		// protocol. Only explicit endpoint/protocol-level refusals qualify.
		conflict := false
		for _, word := range []string{"api key", "api_key", "unauthor", "authentication", "forbidden", "permission", "quota", "billing", "credit", "balance", "rate limit", "parameter", "model", "模型", "参数", "权限", "密钥"} {
			if strings.Contains(msg, word) {
				conflict = true
			}
		}
		explicit := code == "unsupported_protocol" || typ == "unsupported_protocol" || code == "endpoint_not_implemented" || typ == "endpoint_not_implemented"
		refusal := strings.Contains(msg, "not support") || strings.Contains(msg, "unsupported") || strings.Contains(msg, "not implemented") || strings.Contains(msg, "不支持") || strings.Contains(msg, "未实现")
		named := strings.Contains(msg, "protocol") || strings.Contains(msg, "endpoint") || strings.Contains(msg, "协议") || strings.Contains(msg, "接口")
		if protocol == GenericProtocolGemini {
			named = named || strings.Contains(msg, "generatecontent")
		} else {
			named = named || strings.Contains(msg, "/v1/messages") || strings.Contains(msg, "messages api")
		}
		if kind != "authentication_failed" && kind != "rate_limited" && !conflict && (explicit || refusal && named) {
			kind = "native_protocol_unsupported"
		}
	}
	return &NativeHTTPError{StatusCode: status, Kind: kind}
}

type NativeSupport struct {
	Status     string
	Reason     string
	HTTPStatus int
	DurationMS int64
}

// CheckNativeSupport establishes native route availability independently of
// optional capabilities. No raw response text is exposed in its result/error.
func (c *NativeModelAuthenticityChecker) CheckNativeSupport(ctx context.Context, in ModelAuthenticityRequest) (observation NativeSupport, err error) {
	started := time.Now()
	defer func() { observation.DurationMS = time.Since(started).Milliseconds() }()
	marker := "ACK-" + nativeProbeNonce()[1:9]
	if in.Protocol == GenericProtocolGemini {
		var response geminiResponse
		response, err = c.geminiGenerate(ctx, in, geminiPayload(noncePrompt(marker), 2048), true, 0)
		if err == nil && strings.TrimSpace(geminiText(response)) != marker {
			err = ErrModelAuthenticityContract
		}
	} else {
		payload := map[string]any{"model": in.Model, "max_tokens": 128, "stream": true, "messages": []any{map[string]any{"role": "user", "content": noncePrompt(marker)}}}
		var status int
		var body []byte
		status, body, err = c.postStream(ctx, in, "anthropic", payload)
		if status < 200 || status >= 300 {
			if status != 0 {
				err = classifyNativeHTTP(status, body, "anthropic")
			}
		}
		if err == nil {
			err = validateConnectivityStream("anthropic", body, marker)
		}
	}
	observation.Status = "supported"
	if err == nil {
		return observation, nil
	}
	observation.Status, observation.Reason = "error", "request_failed"
	var httpErr *NativeHTTPError
	if errors.As(err, &httpErr) {
		observation.HTTPStatus, observation.Reason = httpErr.StatusCode, httpErr.Kind
		switch httpErr.Kind {
		case "native_protocol_unsupported":
			observation.Status = "unsupported"
			return observation, nil
		case "endpoint_or_model_not_found", "request_rejected":
			observation.Status = "unknown"
			return observation, nil
		}
	}
	if errors.Is(err, ErrModelAuthenticityContract) {
		observation.Status, observation.Reason = "unknown", "native_response_unverifiable"
		return observation, nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		observation.Reason = "timeout"
	}
	if errors.Is(err, context.Canceled) {
		observation.Reason = "cancelled"
	}
	return observation, err
}
