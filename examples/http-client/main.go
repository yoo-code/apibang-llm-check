// Sidecar integration. Credentials come only from environment variables.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/apibang/apibang-llm-check/pkg/detector"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	base := os.Getenv("LLM_CHECK_URL")
	if base == "" {
		base = "http://127.0.0.1:8080"
	}
	payload := map[string]string{"base_url": os.Getenv("LLM_BASE_URL"), "api_key": os.Getenv("LLM_API_KEY"), "model": os.Getenv("LLM_MODEL"), "protocol": "auto", "mode": "authenticity"}
	data, _ := json.Marshal(payload)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(base, "/")+"/api/v1/check", bytes.NewReader(data))
	if err != nil {
		log.Fatal("invalid detector URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+os.Getenv("LLM_CHECK_TOKEN"))
	client := &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		log.Fatal("detector request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		log.Fatalf("detector returned HTTP %d", response.StatusCode)
	}
	var result detector.Result
	if json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&result) != nil {
		log.Fatal("invalid detector result")
	}
	_ = json.NewEncoder(os.Stdout).Encode(result)
}
