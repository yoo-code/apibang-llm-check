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
	"unicode"

	"github.com/apibang/apibang-llm-check/internal/engine"
)

// Models returns a complete, validated list or an error. Partial lists must
// never cause a caller to delete models missing from an incomplete response.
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
	seen, cursors := map[string]bool{}, map[string]bool{}
	out := []string{}
	totalBytes := 0
	for page := 0; page < 20; page++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, errors.New("invalid model list request")
		}
		switch r.Protocol {
		case Gemini:
			req.Header.Set("x-goog-api-key", r.APIKey)
		case AnthropicMessages:
			req.Header.Set("x-api-key", r.APIKey)
			req.Header.Set("anthropic-version", "2023-06-01")
		default:
			req.Header.Set("Authorization", "Bearer "+r.APIKey)
		}
		resp, err := d.client.Do(req)
		if err != nil {
			return nil, errors.New(safeError(err))
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("model list returned HTTP %d", resp.StatusCode)
		}
		totalBytes += len(body)
		if readErr != nil || len(body) > 2<<20 || totalBytes > 8<<20 {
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
			NextPageToken string `json:"nextPageToken"`
			HasMore       bool   `json:"has_more"`
			LastID        string `json:"last_id"`
		}
		if json.Unmarshal(body, &list) != nil || r.Protocol != Gemini && list.Data == nil || r.Protocol == Gemini && list.Models == nil {
			return nil, errors.New("invalid model list format")
		}
		validID := func(id string) bool {
			return strings.TrimSpace(id) == id && id != "" && len(id) <= 240 && strings.IndexFunc(id, unicode.IsControl) < 0
		}
		ids := []string{}
		if r.Protocol == Gemini {
			for _, m := range list.Models {
				id := engine.GeminiModelID(m.Name)
				if !validID(id) {
					return nil, errors.New("model list contains an invalid model ID")
				}
				for _, method := range m.Methods {
					if method == "generateContent" {
						ids = append(ids, id)
						break
					}
				}
			}
		} else {
			for _, m := range list.Data {
				if !validID(m.ID) {
					return nil, errors.New("model list contains an invalid model ID")
				}
				ids = append(ids, m.ID)
			}
		}
		for _, id := range ids {
			if !seen[id] {
				out = append(out, id)
				seen[id] = true
			}
		}
		if len(out) > 2000 {
			return nil, errors.New("model list exceeds 2000 models; no partial result returned")
		}
		cursor, param := list.NextPageToken, "pageToken"
		if r.Protocol != Gemini {
			cursor, param = "", "after_id"
			if r.Protocol != AnthropicMessages {
				param = "after"
			}
			if list.HasMore {
				cursor = list.LastID
				if cursor == "" {
					return nil, errors.New("model list pagination cursor missing")
				}
			}
		}
		if cursor == "" {
			sort.Strings(out)
			return out, nil
		}
		if len(cursor) > 4096 || cursors[cursor] {
			return nil, errors.New("invalid model list pagination")
		}
		cursors[cursor] = true
		query := u.Query()
		query.Set(param, cursor)
		u.RawQuery = query.Encode()
	}
	return nil, errors.New("model list pagination limit exceeded; no partial result returned")
}
