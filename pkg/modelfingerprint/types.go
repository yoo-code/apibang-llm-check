// Package modelfingerprint provides a transport-independent framework for
// collecting and comparing constrained-output model behavior benchmarks.
//
// The package deliberately has no dependency on Sub2API services, accounts,
// or HTTP clients so it can be extracted into a standalone module later.
package modelfingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// SchemaVersion identifies the on-disk benchmark package format.
	SchemaVersion = 1

	// NormalizerExactChoiceV1 accepts only one configured category after
	// trimming surrounding whitespace. It intentionally rejects prose,
	// punctuation, and markdown wrappers.
	NormalizerExactChoiceV1 = "exact_choice_v1"
)

var packageIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,127}$`)

// Source describes how a reference was collected. It must make the provider
// context explicit; a product-wrapper reference must never be treated as a
// direct-provider reference by accident.
type Source struct {
	Provider   string `json:"provider"`
	Kind       string `json:"kind"`
	Provenance string `json:"provenance"`
}

// Model identifies the model represented by a benchmark package.
type Model struct {
	PublicID    string `json:"public_id"`
	ProviderID  string `json:"provider_id,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
}

// RequestProfile is part of the statistical contract. Distributions gathered
// through a product wrapper, or with different reasoning settings, cannot be
// silently used to assess a Responses API candidate.
type RequestProfile struct {
	Transport  string            `json:"transport"`
	Parameters map[string]string `json:"parameters,omitempty"`
}

// ProbeDefinition specifies a short, constrained-output request.
type ProbeDefinition struct {
	ID         string   `json:"id"`
	Prompt     string   `json:"prompt"`
	Normalizer string   `json:"normalizer"`
	Categories []string `json:"categories"`
}

// ReferenceProbe adds an observed categorical distribution and a calibrated
// comparison envelope to a probe definition.
type ReferenceProbe struct {
	ProbeDefinition
	ReferenceCounts         map[string]int `json:"reference_counts"`
	ReferenceSamples        int            `json:"reference_samples"`
	MinimumCandidateSamples int            `json:"minimum_candidate_samples"`
	MaximumJSD              float64        `json:"maximum_jsd"`
	Weight                  int            `json:"weight"`
}

// Package is a portable, versioned model-behavior benchmark. SHA256 is a
// checksum of the package with this field removed.
type Package struct {
	SchemaVersion        int              `json:"schema_version"`
	ID                   string           `json:"id"`
	CreatedAt            time.Time        `json:"created_at"`
	Source               Source           `json:"source"`
	Model                Model            `json:"model"`
	RequestProfile       RequestProfile   `json:"request_profile"`
	ReferenceConcurrency int              `json:"reference_concurrency"`
	Probes               []ReferenceProbe `json:"probes"`
	SHA256               string           `json:"sha256"`
}

// Plan is a benchmark before a reference distribution has been collected.
type Plan struct {
	ID             string            `json:"id"`
	Model          Model             `json:"model"`
	RequestProfile RequestProfile    `json:"request_profile"`
	Probes         []ProbeDefinition `json:"probes"`
}

// Collection records normalized sample counts. Raw model output is excluded
// by design because it can contain user or provider data that is not needed
// for categorical scoring.
type Collection struct {
	Plan            Plan              `json:"plan"`
	StartedAt       time.Time         `json:"started_at"`
	FinishedAt      time.Time         `json:"finished_at"`
	Probes          []CollectedProbe  `json:"probes"`
	SamplesPerProbe int               `json:"samples_per_probe"`
	Concurrency     int               `json:"concurrency"`
	Metadata        map[string]string `json:"metadata,omitempty"`
}

// CollectedProbe is one probe's normalized sampling result.
type CollectedProbe struct {
	ID             string         `json:"id"`
	Counts         map[string]int `json:"counts"`
	ValidSamples   int            `json:"valid_samples"`
	InvalidSamples int            `json:"invalid_samples"`
	ErrorSamples   int            `json:"error_samples"`
	SkippedSamples int            `json:"skipped_samples"`
	DurationMS     int64          `json:"duration_ms"`
	Usage          Usage          `json:"usage"`
}

// Usage separates upstream-reported usage from estimates; neither establishes
// model identity. Notion does not expose billable token totals.
type Usage struct {
	ReportedInputTokens   int64 `json:"reported_input_tokens"`
	ReportedOutputTokens  int64 `json:"reported_output_tokens"`
	EstimatedInputTokens  int64 `json:"estimated_input_tokens"`
	EstimatedOutputTokens int64 `json:"estimated_output_tokens"`
}

func (u *Usage) Add(v Usage) {
	u.ReportedInputTokens += v.ReportedInputTokens
	u.ReportedOutputTokens += v.ReportedOutputTokens
	u.EstimatedInputTokens += v.EstimatedInputTokens
	u.EstimatedOutputTokens += v.EstimatedOutputTokens
}

func (c Collection) TotalUsage() Usage {
	var total Usage
	for _, probe := range c.Probes {
		total.Add(probe.Usage)
	}
	return total
}

// BuildOptions supplies intentionally explicit calibration choices when a
// collected reference is promoted to a persistent package.
type BuildOptions struct {
	CreatedAt               time.Time
	MinimumReferenceSamples int
	MinimumCandidateSamples int
	MaximumJSDByProbe       map[string]float64
	WeightByProbe           map[string]int
}

func (p Plan) Validate() error {
	if !packageIDPattern.MatchString(p.ID) {
		return fmt.Errorf("invalid plan id %q", p.ID)
	}
	if strings.TrimSpace(p.Model.PublicID) == "" {
		return errors.New("plan model public_id is required")
	}
	if strings.TrimSpace(p.RequestProfile.Transport) == "" {
		return errors.New("plan request_profile transport is required")
	}
	if len(p.Probes) == 0 || len(p.Probes) > 20 {
		return errors.New("plan must contain 1 to 20 probes")
	}
	seen := make(map[string]struct{}, len(p.Probes))
	for _, probe := range p.Probes {
		if err := validateProbeDefinition(probe); err != nil {
			return err
		}
		if _, ok := seen[probe.ID]; ok {
			return fmt.Errorf("duplicate probe id %q", probe.ID)
		}
		seen[probe.ID] = struct{}{}
	}
	return nil
}

func validateProbeDefinition(probe ProbeDefinition) error {
	if !packageIDPattern.MatchString(probe.ID) {
		return fmt.Errorf("invalid probe id %q", probe.ID)
	}
	if strings.TrimSpace(probe.Prompt) == "" || len(probe.Prompt) > 4096 {
		return fmt.Errorf("probe %q prompt is required", probe.ID)
	}
	if probe.Normalizer != NormalizerExactChoiceV1 {
		return fmt.Errorf("probe %q has unsupported normalizer %q", probe.ID, probe.Normalizer)
	}
	if len(probe.Categories) < 2 || len(probe.Categories) > 512 {
		return fmt.Errorf("probe %q needs 2 to 512 categories", probe.ID)
	}
	seen := make(map[string]struct{}, len(probe.Categories))
	for _, category := range probe.Categories {
		if category == "" || category != strings.TrimSpace(category) || len(category) > 128 {
			return fmt.Errorf("probe %q has an empty category", probe.ID)
		}
		if _, ok := seen[category]; ok {
			return fmt.Errorf("probe %q has duplicate category %q", probe.ID, category)
		}
		seen[category] = struct{}{}
	}
	return nil
}

// Validate verifies both the package structure and its checksum.
func (p Package) Validate() error {
	if err := p.validateContent(); err != nil {
		return err
	}
	if strings.TrimSpace(p.SHA256) == "" {
		return errors.New("package sha256 is required")
	}
	checksum, err := p.Checksum()
	if err != nil {
		return err
	}
	if !strings.EqualFold(p.SHA256, checksum) {
		return errors.New("fingerprint package sha256 does not match content")
	}
	return nil
}

func referenceProbeDefinitions(probes []ReferenceProbe) []ProbeDefinition {
	definitions := make([]ProbeDefinition, 0, len(probes))
	for _, probe := range probes {
		definitions = append(definitions, probe.ProbeDefinition)
	}
	return definitions
}

// Checksum calculates the checksum used in Package.SHA256.
func (p Package) Checksum() (string, error) {
	copy := p
	copy.SHA256 = ""
	encoded, err := json.Marshal(copy)
	if err != nil {
		return "", fmt.Errorf("marshal fingerprint package: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// Finalize validates structural fields and fills the checksum.
func (p *Package) Finalize() error {
	if p == nil {
		return errors.New("fingerprint package is nil")
	}
	if err := p.validateContent(); err != nil {
		return err
	}
	checksum, err := p.Checksum()
	if err != nil {
		return err
	}
	p.SHA256 = checksum
	return nil
}

func (p Package) validateContent() error {
	if p.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported fingerprint package schema_version %d", p.SchemaVersion)
	}
	if !packageIDPattern.MatchString(strings.TrimSpace(p.ID)) {
		return fmt.Errorf("invalid package id %q", p.ID)
	}
	if p.CreatedAt.IsZero() {
		return errors.New("package created_at is required")
	}
	if p.ReferenceConcurrency < 1 || p.ReferenceConcurrency > 3 {
		return errors.New("invalid reference concurrency")
	}
	if strings.TrimSpace(p.Source.Provider) == "" || strings.TrimSpace(p.Source.Kind) == "" || strings.TrimSpace(p.Source.Provenance) == "" {
		return errors.New("package source provider, kind, and provenance are required")
	}
	if err := (Plan{ID: p.ID, Model: p.Model, RequestProfile: p.RequestProfile, Probes: referenceProbeDefinitions(p.Probes)}).Validate(); err != nil {
		return err
	}
	for _, probe := range p.Probes {
		if probe.ReferenceSamples <= 0 || probe.ReferenceSamples > 1_000_000 || probe.MinimumCandidateSamples <= 0 || probe.MinimumCandidateSamples > 1000 || probe.Weight <= 0 || probe.Weight > 1000 {
			return fmt.Errorf("probe %q has non-positive reference, candidate, or weight value", probe.ID)
		}
		if math.IsNaN(probe.MaximumJSD) || math.IsInf(probe.MaximumJSD, 0) || probe.MaximumJSD <= 0 || probe.MaximumJSD > 1 {
			return fmt.Errorf("probe %q maximum_jsd must be in (0, 1]", probe.ID)
		}
		if err := validateCounts(probe.ReferenceCounts, probe.Categories, probe.ReferenceSamples); err != nil {
			return fmt.Errorf("probe %q: %w", probe.ID, err)
		}
	}
	return nil
}

// BuildPackage promotes one sufficiently large collection to a checksumed
// package. Thresholds are required from the caller because they must be
// calibrated from reference windows, not invented by this function.
func BuildPackage(collection Collection, source Source, options BuildOptions) (*Package, error) {
	if err := collection.Validate(); err != nil {
		return nil, err
	}
	minimumReference := options.MinimumReferenceSamples
	if minimumReference <= 0 {
		minimumReference = 100
	}
	if options.MinimumCandidateSamples <= 0 {
		return nil, errors.New("minimum candidate samples must be positive")
	}
	if len(options.MaximumJSDByProbe) == 0 {
		return nil, errors.New("maximum JSD must be calibrated for every probe")
	}
	byID := make(map[string]CollectedProbe, len(collection.Probes))
	for _, probe := range collection.Probes {
		byID[probe.ID] = probe
	}
	createdAt := options.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	pkg := &Package{
		SchemaVersion:        SchemaVersion,
		ID:                   collection.Plan.ID,
		CreatedAt:            createdAt,
		Source:               source,
		Model:                collection.Plan.Model,
		RequestProfile:       collection.Plan.RequestProfile,
		ReferenceConcurrency: collection.Concurrency,
		Probes:               make([]ReferenceProbe, 0, len(collection.Plan.Probes)),
	}
	for _, definition := range collection.Plan.Probes {
		collected, ok := byID[definition.ID]
		if !ok {
			return nil, fmt.Errorf("missing collection for probe %q", definition.ID)
		}
		if collected.ValidSamples < minimumReference {
			return nil, fmt.Errorf("probe %q has %d valid samples; need %d", definition.ID, collected.ValidSamples, minimumReference)
		}
		if collected.InvalidSamples != 0 || collected.ErrorSamples != 0 || collected.SkippedSamples != 0 {
			return nil, fmt.Errorf("probe %q contains unsuccessful reference samples", definition.ID)
		}
		maxJSD, ok := options.MaximumJSDByProbe[definition.ID]
		if !ok {
			return nil, fmt.Errorf("probe %q is missing a calibrated maximum JSD", definition.ID)
		}
		weight := 1
		if configured, ok := options.WeightByProbe[definition.ID]; ok {
			weight = configured
		}
		counts := make(map[string]int, len(definition.Categories))
		for _, category := range definition.Categories {
			counts[category] = collected.Counts[category]
		}
		pkg.Probes = append(pkg.Probes, ReferenceProbe{
			ProbeDefinition:         definition,
			ReferenceCounts:         counts,
			ReferenceSamples:        collected.ValidSamples,
			MinimumCandidateSamples: options.MinimumCandidateSamples,
			MaximumJSD:              maxJSD,
			Weight:                  weight,
		})
	}
	if err := pkg.Finalize(); err != nil {
		return nil, err
	}
	return pkg, nil
}

// LoadFile reads and checksum-validates a benchmark package.
func LoadFile(path string) (*Package, error) {
	var pkg Package
	if err := readJSONFile(path, &pkg); err != nil {
		return nil, err
	}
	if err := pkg.Validate(); err != nil {
		return nil, err
	}
	return &pkg, nil
}

// SaveFile atomically persists a finalized package. Benchmark data contains
// only prompts and counts, but the file is still written with restrictive
// owner permissions to avoid accidental broad disclosure of local probes.
func SaveFile(path string, pkg Package) error {
	if err := pkg.Validate(); err != nil {
		return err
	}
	return saveJSONFile(path, pkg)
}

func readJSONFile(path string, out any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	contents, err := io.ReadAll(io.LimitReader(file, (8<<20)+1))
	if err != nil {
		return err
	}
	if len(contents) > 8<<20 {
		return errors.New("fingerprint file exceeds 8 MiB")
	}
	return json.Unmarshal(contents, out)
}

func saveJSONFile(path string, value any) error {
	contents, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode fingerprint package: %w", err)
	}
	contents = append(contents, '\n')
	if len(contents) > 8<<20 {
		return errors.New("fingerprint file exceeds 8 MiB")
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return fmt.Errorf("create fingerprint package directory: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".fingerprint-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary fingerprint package: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return fmt.Errorf("set temporary fingerprint package permissions: %w", err)
	}
	if _, err := temporary.Write(contents); err != nil {
		temporary.Close()
		return fmt.Errorf("write fingerprint package: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close fingerprint package: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace fingerprint package: %w", err)
	}
	return nil
}
