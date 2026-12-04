package detector

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/apibang/apibang-llm-check/internal/engine"
)

func TestGeminiVersionConflictVetoesPassingCapabilities(t *testing.T) {
	for _, outcome := range []string{"accepted", "generic_error"} {
		t.Run(outcome, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(strings.NewReader(string(body)))
				if strings.Contains(string(body), `"thinkingLevel":"minimal"`) {
					if outcome == "generic_error" {
						w.WriteHeader(400)
						_, _ = w.Write([]byte(`{"error":{"status":"INVALID_ARGUMENT","message":"bad request"}}`))
						return
					}
					nonce := regexp.MustCompile(`P[A-Z0-9]{15}`).FindString(string(body))
					_, _ = io.WriteString(w, `{"modelVersion":"gemini-3.8-flash","usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":5,"totalTokenCount":15},"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"`+nonce+`"}]},"finishReason":"STOP"}]}`)
					return
				}
				nativeGeminiFixture(w, r)
			}))
			defer server.Close()
			d := New(Config{AllowPrivate: true})
			defer d.Close()
			result, err := d.Check(t.Context(), Request{BaseURL: server.URL, APIKey: "test", Model: "gemini-3.8-flash"})
			want := "failed"
			if outcome == "generic_error" {
				want = "unknown"
			}
			if err != nil || result.Status != want || result.VersionStatus != want || result.Score != nil {
				t.Fatalf("conflict masked: %+v %v", result, err)
			}
		})
	}
}
func TestVersionEvidenceIsSanitizedAndNeverGetsInventedPoints(t *testing.T) {
	raw := engine.ModelAuthenticityResult{Status: "failed", Score: 100, Checks: map[string]any{"version_status": "failed", "score_available": false, "results": []any{map[string]any{"name": "gemini_signature_validation", "status": "fail", "details": map[string]any{"version_assessment": "conflict", "positive_control": "accepted", "signature_removed": "accepted", "signature_tampered": "private secret", "signature": "private secret", "response": "private secret", "cleanup_succeeded": true, "scored": false}}}}}
	var report Result
	summarize(&report, raw)
	data, _ := json.Marshal(report)
	if report.Score != nil || report.VersionStatus != "failed" || strings.Contains(string(data), "private secret") {
		t.Fatal("unsafe or misleading report")
	}
	if report.Checks[0].Details["signature_removed"] != "accepted" {
		t.Fatal("safe control result missing")
	}
	fingerprint := engine.ModelAuthenticityResult{Status: "passed", Score: 100, Checks: map[string]any{}}
	var combined Result
	mergeEvidence(&combined, raw, fingerprint)
	if combined.Status != "failed" || combined.Score != nil {
		t.Fatal("fingerprint match masked version conflict")
	}
}
func TestDeepCacheReservesCleanupInsidePublicRequestLimit(t *testing.T) {
	for _, limit := range []int{17, 18, 21} {
		t.Run(string(rune('a'+limit)), func(t *testing.T) {
			creates, deletes := 0, 0
			nonce := ""
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(strings.NewReader(string(body)))
				if r.URL.Path == "/v1beta/cachedContents" && r.Method == "POST" {
					creates++
					nonce = regexp.MustCompile(`P[A-Z0-9]{15}`).FindString(string(body))
					_, _ = io.WriteString(w, `{"name":"cachedContents/test-temporary"}`)
					return
				}
				if r.Method == "DELETE" {
					deletes++
					if r.URL.Path != "/v1beta/cachedContents/test-temporary" {
						t.Error("wrong cache deleted")
					}
					w.WriteHeader(204)
					return
				}
				if strings.Contains(string(body), `"cachedContent"`) {
					_, _ = io.WriteString(w, `{"modelVersion":"gemini-3.8-flash","usageMetadata":{"promptTokenCount":7000,"candidatesTokenCount":5,"totalTokenCount":7005,"cachedContentTokenCount":6000},"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"`+nonce+`"}]},"finishReason":"STOP"}]}`)
					return
				}
				nativeGeminiFixture(w, r)
			}))
			defer server.Close()
			d := New(Config{AllowPrivate: true, MaxRequests: limit})
			defer d.Close()
			report, err := d.Check(t.Context(), Request{BaseURL: server.URL, Model: "gemini-3.8-flash", APIKey: "test", DeepChecks: true})
			if report.Requests > int64(limit) {
				t.Fatal("exceeded request budget")
			}
			if limit == 17 {
				if creates != 0 || deletes != 0 || err == nil {
					t.Fatal("cache created without deletion budget")
				}
			} else {
				if creates != 1 || deletes != 1 {
					t.Fatal("cache not cleaned up", creates, deletes)
				}
				if limit == 21 && err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
