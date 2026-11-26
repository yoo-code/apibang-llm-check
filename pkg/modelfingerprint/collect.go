package modelfingerprint

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"time"
)

// SampleRunner executes one isolated request. Adapters must not silently
// retry, continue a conversation, or repair the model's answer.
type SampleRunner func(context.Context, ProbeDefinition) (Sample, error)

type Sample struct {
	Text  string
	Usage Usage
}

type Progress struct {
	Completed int
	Total     int
	ProbeID   string
	Status    string
	Duration  time.Duration
}

type CollectOptions struct {
	SamplesPerProbe int
	MaxConcurrency  int
	RequestTimeout  time.Duration
	// ExpectedPlan prevents appending a changed model/profile to an archive.
	ExpectedPlan *Plan
	// OnSample is serialized and never receives raw model text or errors.
	OnSample func(Progress)
}

func (o CollectOptions) Validate() error {
	if o.SamplesPerProbe < 1 || o.SamplesPerProbe > 1000 {
		return errors.New("samples per probe must be between 1 and 1000")
	}
	if o.MaxConcurrency < 0 || o.MaxConcurrency > 3 {
		return errors.New("maximum fingerprint collection concurrency is 3")
	}
	if o.RequestTimeout < 0 || o.RequestTimeout > 5*time.Minute {
		return errors.New("request timeout must be at most 5 minutes")
	}
	return nil
}

type collectionJob struct{ probeIndex, sampleIndex int }
type collectionSample struct {
	category string
	status   string
	duration time.Duration
	usage    Usage
}

// Collect interleaves probes within each repetition to reduce time/routing
// confounding. Canceled runs return partial counts with explicit skipped slots.
func Collect(ctx context.Context, plan Plan, options CollectOptions, runner SampleRunner) (Collection, error) {
	if err := plan.Validate(); err != nil {
		return Collection{}, err
	}
	if err := options.Validate(); err != nil {
		return Collection{}, err
	}
	if options.ExpectedPlan != nil && !reflect.DeepEqual(plan, *options.ExpectedPlan) {
		return Collection{}, errors.New("collection contract changed; start a separate archive")
	}
	if runner == nil {
		return Collection{}, errors.New("fingerprint sample runner is required")
	}
	concurrency := max(1, options.MaxConcurrency)
	timeout := options.RequestTimeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	collection := Collection{
		Plan: plan, StartedAt: time.Now().UTC(),
		SamplesPerProbe: options.SamplesPerProbe, Concurrency: concurrency,
	}
	samples := make([][]collectionSample, len(plan.Probes))
	for index := range samples {
		samples[index] = make([]collectionSample, options.SamplesPerProbe)
	}
	jobs := make(chan collectionJob)
	var workers sync.WaitGroup
	var progressMu sync.Mutex
	completed := 0
	for worker := 0; worker < concurrency; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for job := range jobs {
				if ctx.Err() != nil {
					continue
				}
				started := time.Now()
				sampleCtx, cancel := context.WithTimeout(ctx, timeout)
				response, err := runner(sampleCtx, plan.Probes[job.probeIndex])
				if err == nil {
					err = sampleCtx.Err()
				}
				cancel()
				category, valid := Normalize(plan.Probes[job.probeIndex], response.Text)
				result := collectionSample{category: category, status: "valid", usage: response.Usage, duration: time.Since(started)}
				if err != nil {
					result.status = "error"
				} else if !valid {
					result.status = "invalid"
				}
				samples[job.probeIndex][job.sampleIndex] = result
				progressMu.Lock()
				completed++
				if options.OnSample != nil {
					options.OnSample(Progress{Completed: completed, Total: len(plan.Probes) * options.SamplesPerProbe,
						ProbeID: plan.Probes[job.probeIndex].ID, Status: result.status, Duration: result.duration})
				}
				progressMu.Unlock()
			}
		}()
	}
dispatch:
	for sampleIndex := 0; sampleIndex < options.SamplesPerProbe; sampleIndex++ {
		for probeIndex := range plan.Probes {
			select {
			case <-ctx.Done():
				break dispatch
			case jobs <- collectionJob{probeIndex: probeIndex, sampleIndex: sampleIndex}:
			}
		}
	}
	close(jobs)
	workers.Wait()
	collection.FinishedAt = time.Now().UTC()
	for index, definition := range plan.Probes {
		result := CollectedProbe{ID: definition.ID, Counts: make(map[string]int, len(definition.Categories))}
		for _, category := range definition.Categories {
			result.Counts[category] = 0
		}
		for _, sample := range samples[index] {
			result.Usage.Add(sample.usage)
			result.DurationMS += sample.duration.Milliseconds()
			switch sample.status {
			case "error":
				result.ErrorSamples++
			case "invalid":
				result.InvalidSamples++
			case "valid":
				result.ValidSamples++
				result.Counts[sample.category]++
			default:
				result.SkippedSamples++
			}
		}
		collection.Probes = append(collection.Probes, result)
	}
	return collection, ctx.Err()
}

func Normalize(probe ProbeDefinition, text string) (string, bool) {
	if probe.Normalizer != NormalizerExactChoiceV1 {
		return "", false
	}
	value := strings.TrimSpace(text)
	for _, category := range probe.Categories {
		if value == category {
			return category, true
		}
	}
	return "", false
}
