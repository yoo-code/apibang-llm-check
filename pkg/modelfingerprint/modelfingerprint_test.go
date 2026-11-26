package modelfingerprint

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPackageRoundTripAndChecksum(t *testing.T) {
	pkg := testPackage(t)
	path := filepath.Join(t.TempDir(), "gpt-6-astra.json")
	if err := SaveFile(path, pkg); err != nil {
		t.Fatalf("SaveFile() error = %v", err)
	}
	loaded, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile() error = %v", err)
	}
	if loaded.SHA256 != pkg.SHA256 || loaded.Probes[0].ReferenceCounts["A"] != 80 {
		t.Fatalf("loaded package = %#v", loaded)
	}
	loaded.Probes[0].ReferenceCounts["A"]++
	loaded.Probes[0].ReferenceCounts["B"]--
	if err := loaded.Validate(); err == nil {
		t.Fatal("Validate() accepted a checksum-tampered package")
	}
}

func TestCollectStrictlyNormalizesAndDoesNotRetainText(t *testing.T) {
	plan := Plan{
		ID:             "choice-test-v1",
		Model:          Model{PublicID: "test-model"},
		RequestProfile: RequestProfile{Transport: "test"},
		Probes: []ProbeDefinition{{
			ID: "choice", Prompt: "choose", Normalizer: NormalizerExactChoiceV1, Categories: []string{"A", "B"},
		}},
	}
	responses := []string{"A", " B ", "A.", "ignored"}
	index := 0
	collection, err := Collect(context.Background(), plan, CollectOptions{SamplesPerProbe: len(responses), MaxConcurrency: 1}, func(context.Context, ProbeDefinition) (Sample, error) {
		response := responses[index]
		index++
		return Sample{Text: response}, nil
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	got := collection.Probes[0]
	if got.ValidSamples != 2 || got.InvalidSamples != 2 || got.ErrorSamples != 0 || got.Counts["A"] != 1 || got.Counts["B"] != 1 {
		t.Fatalf("collection = %#v", got)
	}
}

func TestCollectCountsRunnerErrors(t *testing.T) {
	plan := singleProbePlan()
	calls := 0
	collection, err := Collect(context.Background(), plan, CollectOptions{SamplesPerProbe: 3}, func(context.Context, ProbeDefinition) (Sample, error) {
		calls++
		if calls == 2 {
			return Sample{}, errors.New("upstream unavailable")
		}
		return Sample{Text: "A"}, nil
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	got := collection.Probes[0]
	if got.ValidSamples != 2 || got.ErrorSamples != 1 || got.InvalidSamples != 0 {
		t.Fatalf("collection = %#v", got)
	}
}

func TestAssessMatchesMismatchesAndRejectsDifferentProfile(t *testing.T) {
	pkg := testPackage(t)
	plan := Plan{
		ID:    pkg.ID,
		Model: pkg.Model,
		RequestProfile: RequestProfile{Transport: pkg.RequestProfile.Transport, Parameters: map[string]string{
			"reasoning.effort": "low",
		}},
		Probes: referenceProbeDefinitions(pkg.Probes),
	}
	matched, err := Assess(pkg, testCollection(plan, 8, 2))
	if err != nil {
		t.Fatalf("Assess(match) error = %v", err)
	}
	if matched.Status != AssessmentMatched || matched.Similarity < 95 || matched.ProbeResults[0].Status != AssessmentMatched {
		t.Fatalf("matched assessment = %#v", matched)
	}
	mismatch, err := Assess(pkg, testCollection(plan, 0, 10))
	if err != nil {
		t.Fatalf("Assess(mismatch) error = %v", err)
	}
	if mismatch.Status != AssessmentMismatch || mismatch.ProbeResults[0].Status != AssessmentMismatch || mismatch.Similarity >= matched.Similarity {
		t.Fatalf("mismatch assessment = %#v", mismatch)
	}
	plan.RequestProfile.Parameters["reasoning.effort"] = "medium"
	inconclusive, err := Assess(pkg, testCollection(plan, 8, 2))
	if err != nil {
		t.Fatalf("Assess(inconclusive) error = %v", err)
	}
	if inconclusive.Status != AssessmentInconclusive {
		t.Fatalf("inconclusive assessment = %#v", inconclusive)
	}
}

func TestBuildPackageRequiresCalibratedThresholdsAndSamples(t *testing.T) {
	plan := singleProbePlan()
	collection := testCollection(plan, 80, 20)
	_, err := BuildPackage(collection, Source{Provider: "notion", Kind: "product_wrapper", Provenance: "experimental"}, BuildOptions{
		MinimumCandidateSamples: 5,
	})
	if err == nil {
		t.Fatal("BuildPackage() accepted missing calibration")
	}
	pkg, err := BuildPackage(collection, Source{Provider: "notion", Kind: "product_wrapper", Provenance: "experimental"}, BuildOptions{
		CreatedAt:               time.Date(2026, 9, 6, 0, 0, 0, 0, time.UTC),
		MinimumCandidateSamples: 5,
		MaximumJSDByProbe:       map[string]float64{"choice": 0.2},
	})
	if err != nil || pkg.SHA256 == "" {
		t.Fatalf("BuildPackage() = %#v, %v", pkg, err)
	}
}

func TestCalibrateArchiveRequiresCleanWindowsAndProducesPackage(t *testing.T) {
	first := testCollection(singleProbePlan(), 8, 2)
	second := testCollection(singleProbePlan(), 7, 3)
	second.StartedAt = first.StartedAt.Add(24 * time.Hour)
	second.FinishedAt = first.FinishedAt.Add(24 * time.Hour)
	third := testCollection(singleProbePlan(), 8, 2)
	third.StartedAt = first.StartedAt.Add(48 * time.Hour)
	third.FinishedAt = first.FinishedAt.Add(48 * time.Hour)
	fourth := testCollection(singleProbePlan(), 7, 3)
	fourth.StartedAt = first.StartedAt.Add(72 * time.Hour)
	fourth.FinishedAt = first.FinishedAt.Add(72 * time.Hour)
	archive := Archive{SchemaVersion: SchemaVersion, Kind: "experimental_collection", Source: Source{Provider: "test", Kind: "direct", Provenance: "fixture"}, Windows: []Collection{first, second, third, fourth}}
	if err := archive.Finalize(); err != nil {
		t.Fatal(err)
	}
	pkg, err := CalibrateArchive(archive, CalibrateOptions{MinimumSamplesPerProbe: 10, MinimumCandidateSamples: 5})
	if err != nil {
		t.Fatalf("CalibrateArchive() error = %v", err)
	}
	if err := pkg.Validate(); err != nil {
		t.Fatalf("calibrated package invalid: %v", err)
	}
	if pkg.Probes[0].ReferenceSamples != 40 || pkg.Probes[0].MaximumJSD <= 0 || pkg.ReferenceConcurrency != 1 {
		t.Fatalf("package = %#v", pkg.Probes[0])
	}
	if _, err := CalibrateArchive(Archive{SchemaVersion: SchemaVersion, Kind: "experimental_collection", Source: archive.Source, Windows: []Collection{first}}, CalibrateOptions{MinimumWindows: 2, MinimumSamplesPerProbe: 10}); err == nil {
		t.Fatal("calibrated archive below the requested window minimum")
	}
}

func TestGPT6AstraChoicePlanIsValid(t *testing.T) {
	plan := GPT6AstraChoicePlan(RequestProfile{Transport: "openai-responses", Parameters: map[string]string{
		"max_output_tokens": "64", "reasoning.effort": "low", "stream": "false",
	}})
	if err := plan.Validate(); err != nil {
		t.Fatalf("GPT6AstraChoicePlan() invalid: %v", err)
	}
	if len(plan.Probes) != 8 {
		t.Fatalf("probe count = %d, want 8", len(plan.Probes))
	}
}

func singleProbePlan() Plan {
	return Plan{
		ID:             "choice-test-v1",
		Model:          Model{PublicID: "test-model"},
		RequestProfile: RequestProfile{Transport: "test", Parameters: map[string]string{"reasoning.effort": "low"}},
		Probes: []ProbeDefinition{{
			ID: "choice", Prompt: "choose", Normalizer: NormalizerExactChoiceV1, Categories: []string{"A", "B"},
		}},
	}
}

func testCollection(plan Plan, a, b int) Collection {
	return Collection{Plan: plan, StartedAt: time.Date(2026, 9, 6, 0, 0, 0, 0, time.UTC), FinishedAt: time.Date(2026, 9, 6, 0, 1, 0, 0, time.UTC),
		SamplesPerProbe: a + b, Concurrency: 1, Probes: []CollectedProbe{{ID: "choice", Counts: map[string]int{"A": a, "B": b}, ValidSamples: a + b}}}
}

func testPackage(t *testing.T) Package {
	t.Helper()
	pkg := Package{
		SchemaVersion:        SchemaVersion,
		ID:                   "choice-test-v1",
		CreatedAt:            time.Date(2026, 9, 6, 0, 0, 0, 0, time.UTC),
		ReferenceConcurrency: 1,
		Source:               Source{Provider: "notion", Kind: "product_wrapper", Provenance: "experimental"},
		Model:                Model{PublicID: "test-model"},
		RequestProfile: RequestProfile{Transport: "test", Parameters: map[string]string{
			"reasoning.effort": "low",
		}},
		Probes: []ReferenceProbe{{
			ProbeDefinition:         ProbeDefinition{ID: "choice", Prompt: "choose", Normalizer: NormalizerExactChoiceV1, Categories: []string{"A", "B"}},
			ReferenceCounts:         map[string]int{"A": 80, "B": 20},
			ReferenceSamples:        100,
			MinimumCandidateSamples: 5,
			MaximumJSD:              0.2,
			Weight:                  1,
		}},
	}
	if err := pkg.Finalize(); err != nil {
		t.Fatalf("Finalize() error = %v", err)
	}
	return pkg
}

func TestCollectCancellationKeepsPartialAccounting(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	collection, err := Collect(ctx, singleProbePlan(), CollectOptions{SamplesPerProbe: 10, OnSample: func(Progress) { cancel() }}, func(context.Context, ProbeDefinition) (Sample, error) {
		return Sample{Text: "A", Usage: Usage{ReportedInputTokens: 8}}, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation = %v", err)
	}
	if err := collection.Validate(); err != nil {
		t.Fatal(err)
	}
	probe := collection.Probes[0]
	if probe.ValidSamples != 1 || probe.SkippedSamples != 9 || probe.Usage.ReportedInputTokens != 8 {
		t.Fatalf("partial result: %+v", probe)
	}
}

func TestCollectInterleavesProbesAndBoundsConcurrency(t *testing.T) {
	plan := GPT6AstraChoicePlan(RequestProfile{Transport: "test"})
	plan.Probes = plan.Probes[:2]
	var order []string
	_, err := Collect(t.Context(), plan, CollectOptions{SamplesPerProbe: 2}, func(_ context.Context, probe ProbeDefinition) (Sample, error) {
		order = append(order, probe.ID)
		return Sample{Text: probe.Categories[0]}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "choice-alpha,choice-letters,choice-alpha,choice-letters" {
		t.Fatal(order)
	}
	var active, peak atomic.Int32
	collection, err := Collect(t.Context(), plan, CollectOptions{SamplesPerProbe: 8, MaxConcurrency: 2}, func(_ context.Context, probe ProbeDefinition) (Sample, error) {
		current := active.Add(1)
		for old := peak.Load(); current > old && !peak.CompareAndSwap(old, current); old = peak.Load() {
		}
		time.Sleep(time.Millisecond)
		active.Add(-1)
		return Sample{Text: probe.Categories[0]}, nil
	})
	if err != nil || peak.Load() > 2 || active.Load() != 0 {
		t.Fatalf("peak=%d err=%v", peak.Load(), err)
	}
	if err := collection.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAssessmentDoesNotHideUnsuccessfulSamples(t *testing.T) {
	for _, field := range []string{"invalid", "error", "skipped"} {
		t.Run(field, func(t *testing.T) {
			collection := testCollection(singleProbePlan(), 8, 2)
			collection.SamplesPerProbe++
			switch field {
			case "invalid":
				collection.Probes[0].InvalidSamples++
			case "error":
				collection.Probes[0].ErrorSamples++
			case "skipped":
				collection.Probes[0].SkippedSamples++
			}
			assessment, err := Assess(testPackage(t), collection)
			if err != nil || assessment.Status != AssessmentInconclusive || assessment.Similarity != 0 {
				t.Fatalf("assessment=%+v err=%v", assessment, err)
			}
		})
	}
}

func TestRejectMalformedCountsAndPlan(t *testing.T) {
	for _, mutate := range []func(*Collection){
		func(c *Collection) { c.Probes[0].Counts["unknown"] = 1 },
		func(c *Collection) { c.Probes[0].Counts["A"] = -1 },
		func(c *Collection) { c.Probes[0].ValidSamples++ },
		func(c *Collection) { c.Probes = append(c.Probes, c.Probes[0]) },
		func(c *Collection) { c.Plan.Probes[0].Categories = []string{" A", "B"} },
		func(c *Collection) { c.Plan.Probes[0].Categories = []string{"A", "A"} },
	} {
		collection := testCollection(singleProbePlan(), 8, 2)
		mutate(&collection)
		if _, err := Assess(testPackage(t), collection); err == nil {
			t.Fatalf("accepted %+v", collection)
		}
	}
}

func TestArchiveRoundTripRetainsWindowsAndRejectsReuse(t *testing.T) {
	first := testCollection(singleProbePlan(), 8, 2)
	second := testCollection(singleProbePlan(), 7, 3)
	second.StartedAt = first.StartedAt.Add(24 * time.Hour)
	second.FinishedAt = first.FinishedAt.Add(24 * time.Hour)
	archive := Archive{SchemaVersion: SchemaVersion, Kind: "experimental_collection", Source: Source{Provider: "notion", Kind: "product_wrapper", Provenance: "experimental"}, Windows: []Collection{first, second}}
	if err := archive.Finalize(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "archive.json")
	if err := SaveArchive(path, archive); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadArchive(path)
	if err != nil || len(loaded.Windows) != 2 {
		t.Fatalf("archive=%+v err=%v", loaded, err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("experimental archive accepted as a scoring package")
	}
	encoded, _ := json.Marshal(loaded)
	if strings.Contains(string(encoded), "raw_output") {
		t.Fatal("archive retained raw output")
	}
	loaded.Windows[1] = loaded.Windows[0]
	if err := loaded.Finalize(); err == nil {
		t.Fatal("duplicate window accepted")
	}
	expected := first.Plan
	expected.RequestProfile.Parameters = map[string]string{"reasoning.effort": "changed"}
	called := false
	_, err = Collect(t.Context(), first.Plan, CollectOptions{SamplesPerProbe: 1, ExpectedPlan: &expected}, func(context.Context, ProbeDefinition) (Sample, error) { called = true; return Sample{}, nil })
	if err == nil || called {
		t.Fatal("changed profile made requests")
	}
}
