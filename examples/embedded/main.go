// Run with LLM_BASE_URL, LLM_API_KEY and LLM_MODEL in the environment.
package main

import (
	"context"
	"encoding/json"
	"github.com/apibang/apibang-llm-check/pkg/detector"
	"log"
	"os"
	"time"
)

func main() {
	d := detector.New(detector.Config{})
	defer d.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()
	result, err := d.Check(ctx, detector.Request{BaseURL: os.Getenv("LLM_BASE_URL"), APIKey: os.Getenv("LLM_API_KEY"), Model: os.Getenv("LLM_MODEL"), Protocol: detector.Auto, Mode: detector.Authenticity})
	if err != nil && result.Version == "" {
		log.Fatal(err)
	}
	// A partial/error report still contains useful checks and safe diagnostics.
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		log.Fatal("could not encode result")
	}
	if result.Status == "error" {
		os.Exit(1)
	}
}
