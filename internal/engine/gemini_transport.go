package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const GenericProtocolGemini = "gemini"

var geminiIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,239}$`)
var geminiDateSuffix = regexp.MustCompile(`^-(?:[0-9]{8}|[0-9]{4}-[0-9]{2}-[0-9]{2})$`)

func GeminiModelID(model string) string {
	model = strings.TrimSpace(model)
	for range 2 {
		for _, prefix := range []string{"google/", "models/"} {
			model = strings.TrimPrefix(model, prefix)
		}
	}
	return model
}

// GeminiEndpoint preserves an optional gateway prefix and accepts root, /v1,
// /v1beta, /v1alpha, or a native operation URL. Credentials never enter the URL.
func GeminiEndpoint(base, model string, stream bool) (string, error) {
	u, err := geminiBase(base)
	if err != nil {
		return "", err
	}
	model = GeminiModelID(model)
	if !geminiIDPattern.MatchString(model) || model == "." || model == ".." {
		return "", errors.New("invalid Gemini model ID")
	}
	operation := ":generateContent"
	if stream {
		operation = ":streamGenerateContent"
		u.RawQuery = "alt=sse"
	}
	u.Path += "/models/" + model + operation
	return u.String(), nil
}
func GeminiModelsEndpoint(base string) (string, error) {
	u, err := geminiBase(base)
	if err != nil {
		return "", err
	}
	u.Path += "/models"
	return u.String(), nil
}
func geminiBase(base string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("invalid Gemini base URL")
	}
	path := strings.TrimRight(u.Path, "/")
	if i := strings.LastIndex(path, "/models/"); i >= 0 {
		path = path[:i]
	}
	path = strings.TrimSuffix(path, "/models")
	for _, suffix := range []string{"/chat/completions", "/responses", "/messages"} {
		path = strings.TrimSuffix(path, suffix)
	}
	switch {
	case strings.HasSuffix(path, "/v1beta"), strings.HasSuffix(path, "/v1alpha"):
	case strings.HasSuffix(path, "/v1"):
		path = strings.TrimSuffix(path, "/v1") + "/v1beta"
	default:
		path += "/v1beta"
	}
	u.Path = path
	return u, nil
}

type geminiPart struct {
	Text             string `json:"text,omitempty"`
	Thought          bool   `json:"thought,omitempty"`
	ThoughtSignature string `json:"thoughtSignature,omitempty"`
	FunctionCall     *struct {
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
		ID   string         `json:"id,omitempty"`
	} `json:"functionCall,omitempty"`
}
type geminiContent struct {
	Role  string       `json:"role"`
	Parts []geminiPart `json:"parts"`
}
type geminiCandidate struct {
	Content      geminiContent `json:"content"`
	FinishReason string        `json:"finishReason"`
	Index        int           `json:"index"`
}
type geminiUsage struct {
	Prompt     int  `json:"promptTokenCount"`
	Candidates int  `json:"candidatesTokenCount"`
	Total      int  `json:"totalTokenCount"`
	Thoughts   int  `json:"thoughtsTokenCount"`
	Cached     *int `json:"cachedContentTokenCount,omitempty"`
}
type geminiResponse struct {
	Candidates     []geminiCandidate `json:"candidates"`
	ModelVersion   string            `json:"modelVersion"`
	Usage          geminiUsage       `json:"usageMetadata"`
	Error          json.RawMessage   `json:"error"`
	PromptFeedback struct {
		BlockReason string `json:"blockReason"`
	} `json:"promptFeedback"`
}

func geminiText(r geminiResponse) string {
	var text strings.Builder
	for _, c := range r.Candidates {
		if c.Index == 0 {
			for _, p := range c.Content.Parts {
				if !p.Thought {
					text.WriteString(p.Text)
				}
			}
		}
	}
	return text.String()
}
func geminiModelMatches(requested, actual string) bool {
	requested = strings.ToLower(GeminiModelID(requested))
	actual = strings.ToLower(GeminiModelID(actual))
	return requested == actual || strings.HasPrefix(actual, requested) && geminiDateSuffix.MatchString(strings.TrimPrefix(actual, requested))
}
func geminiEnvelope(in ModelAuthenticityRequest, r geminiResponse) (bool, map[string]any) {
	modelOK := geminiModelMatches(in.Model, r.ModelVersion)
	usageOK := r.Usage.Prompt > 0 && r.Usage.Candidates > 0 && r.Usage.Total >= r.Usage.Prompt+r.Usage.Candidates && r.Usage.Thoughts >= 0
	candidateOK := len(r.Candidates) == 1 && r.Candidates[0].Index == 0 && r.Candidates[0].Content.Role == "model" && r.Candidates[0].FinishReason == "STOP" && len(r.Candidates[0].Content.Parts) > 0
	details := map[string]any{"model_match": modelOK, "usage_positive": usageOK, "candidate_valid": candidateOK, "input_tokens": r.Usage.Prompt, "output_tokens": r.Usage.Candidates, "reasoning_tokens": r.Usage.Thoughts}
	return modelOK && usageOK && candidateOK, details
}
func geminiPayload(prompt string, maxTokens int) map[string]any {
	return map[string]any{"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": prompt}}}}, "generationConfig": map[string]any{"maxOutputTokens": maxTokens}}
}

func (c *NativeModelAuthenticityChecker) geminiGenerate(ctx context.Context, in ModelAuthenticityRequest, payload map[string]any, stream bool, minimum time.Duration) (geminiResponse, error) {
	var result geminiResponse
	target, err := GeminiEndpoint(in.Endpoint, in.Model, stream)
	if err != nil {
		return result, err
	}
	timeout := nativeRequestTimeout(c.RequestTimeout, minimum)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := json.Marshal(payload)
	if err != nil {
		return result, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(raw))
	if err != nil {
		return result, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", in.APIKey)
	if stream {
		req.Header.Set("Accept", "text/event-stream")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil {
		return result, err
	}
	if len(body) > 4<<20 {
		return result, errors.New("Gemini response exceeds size limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return result, geminiClassifiedHTTP(resp.StatusCode, body)
	}
	if stream {
		if !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
			return result, ErrModelAuthenticityContract
		}
		return parseGeminiStream(body)
	}
	if json.Unmarshal(body, &result) != nil {
		return result, ErrModelAuthenticityContract
	}
	if hasGeminiError(result) {
		return result, ErrModelAuthenticityContract
	}
	return result, nil
}
func hasGeminiError(r geminiResponse) bool {
	return len(r.Error) > 0 && string(r.Error) != "null" || r.PromptFeedback.BlockReason != ""
}
func parseGeminiStream(body []byte) (geminiResponse, error) {
	var out geminiResponse
	events, err := parseNativeSSE(body)
	if err != nil {
		return out, err
	}
	ended, seen := false, false
	var candidate geminiCandidate
	for _, event := range events {
		var chunk geminiResponse
		if json.Unmarshal(event.Data, &chunk) != nil || event.Event == "error" || hasGeminiError(chunk) {
			return out, ErrModelAuthenticityContract
		}
		if chunk.ModelVersion != "" {
			if out.ModelVersion != "" && out.ModelVersion != chunk.ModelVersion {
				return out, ErrModelAuthenticityContract
			}
			out.ModelVersion = chunk.ModelVersion
		}
		if chunk.Usage.Total != 0 || chunk.Usage.Prompt != 0 {
			out.Usage = chunk.Usage
		}
		for _, item := range chunk.Candidates {
			if item.Index != 0 || ended {
				return out, ErrModelAuthenticityContract
			}
			seen = true
			if item.Content.Role != "" {
				candidate.Content.Role = item.Content.Role
			}
			candidate.Content.Parts = append(candidate.Content.Parts, item.Content.Parts...)
			if item.FinishReason != "" {
				if item.FinishReason != "STOP" {
					return out, fmt.Errorf("%w: Gemini generation did not finish normally", ErrModelAuthenticityContract)
				}
				candidate.FinishReason = item.FinishReason
				ended = true
			}
		}
	}
	if !seen || !ended || candidate.Content.Role != "model" {
		return out, ErrModelAuthenticityContract
	}
	out.Candidates = []geminiCandidate{candidate}
	return out, nil
}
