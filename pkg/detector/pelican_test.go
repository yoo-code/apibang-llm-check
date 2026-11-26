package detector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPelicanAcrossProtocols(t *testing.T) {
	for _, protocol := range []Protocol{OpenAIChat, OpenAIResponses, AnthropicMessages} {
		t.Run(string(protocol), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload map[string]any
				_ = json.NewDecoder(r.Body).Decode(&payload)
				data, _ := json.Marshal(payload)
				if !strings.Contains(string(data), "pelican riding a bicycle") {
					t.Error("original prompt missing")
				}
				svg := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 100" onload="alert(1)"><script>alert(1)</script><circle cx="40" cy="40" r="30"/><text>fixture-secret</text></svg>`
				switch protocol {
				case AnthropicMessages:
					_ = json.NewEncoder(w).Encode(map[string]any{"content": []any{map[string]any{"type": "text", "text": svg}}})
				case OpenAIResponses:
					_ = json.NewEncoder(w).Encode(map[string]any{"output": []any{map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": svg}}}}})
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": svg}}}})
				}
			}))
			defer server.Close()
			d := New(Config{AllowPrivate: true})
			defer d.Close()
			result, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "fixture-secret", Model: "test-model", Protocol: protocol, Mode: Pelican})
			if err != nil || result.Status != "passed" || result.Scope != "visual" || result.Score != nil || result.Requests != 1 || !strings.Contains(result.Output, "circle") {
				t.Fatalf("pelican failed: %+v %v", result, err)
			}
			for _, unsafe := range []string{"script", "onload", "fixture-secret", server.URL} {
				if strings.Contains(result.Output, unsafe) {
					t.Errorf("unsafe output contains %s", unsafe)
				}
			}
		})
	}
}

func TestPelicanRejectsInvalidAndSanitizesSVG(t *testing.T) {
	request := Request{APIKey: "fixture-secret", BaseURL: "https://upstream.example.test/v1"}
	for _, input := range []string{"", "I cannot draw", `<svg/>`, `<svg><path d="M0 0"/>`, `<svg><script>alert(1)</script></svg>`, `<svg><!ENTITY x "x"><text>&x;</text></svg>`, strings.Repeat("x", maxPelicanBytes+1), "data:image/png;base64,SGVsbG8="} {
		if output, err := sanitizePelican(input, request); err == nil || output != "" {
			t.Fatalf("invalid image accepted")
		}
	}
	raw := "```svg\n" + `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><style>@import 'https://evil.invalid/a'</style><foreignObject><iframe src="https://evil.invalid"/></foreignObject><image href="https://evil.invalid/x"/><rect width="10" height="10" fill="url(https://evil.invalid/x)" onload="alert(1)"/><use xlink:href="#safe"/><text>fixture&#45;secret https://upstream.example.test/v1</text></svg>` + "\n```"
	output, err := sanitizePelican(raw, request)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"evil.invalid", "script", "style", "foreignObject", "iframe", "image", "onload", "fixture-secret", "upstream.example.test"} {
		if strings.Contains(output, bad) {
			t.Fatalf("unsafe SVG: %s", bad)
		}
	}
	if !strings.Contains(output, `href="#safe"`) || !strings.Contains(output, "[redacted]") {
		t.Fatal("local SVG features or redaction lost")
	}
}

func TestPelicanGenerationOutlivesShortRequestTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(60 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": `<svg><circle r="10"/></svg>`}}}})
	}))
	defer server.Close()
	d := New(Config{AllowPrivate: true, RequestTimeout: 10 * time.Millisecond, Timeout: time.Second})
	defer d.Close()
	result, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "fixture-key", Model: "test-model", Mode: Pelican, Protocol: OpenAIChat})
	if err != nil || result.Status != "passed" {
		t.Fatalf("drawing used connectivity timeout: %+v %v", result, err)
	}
}
