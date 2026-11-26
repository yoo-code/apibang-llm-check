package modelfingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
)

// Archive preserves collection windows before calibration. It is always
// experimental and cannot be loaded as a scoring Package.
type Archive struct {
	SchemaVersion int          `json:"schema_version"`
	Kind          string       `json:"kind"`
	Source        Source       `json:"source"`
	Windows       []Collection `json:"windows"`
	SHA256        string       `json:"sha256"`
}

func (c Collection) Validate() error {
	if err := c.Plan.Validate(); err != nil {
		return err
	}
	if c.StartedAt.IsZero() || c.FinishedAt.Before(c.StartedAt) {
		return errors.New("invalid collection time window")
	}
	if c.SamplesPerProbe < 1 || c.SamplesPerProbe > 1000 || c.Concurrency < 1 || c.Concurrency > 3 {
		return errors.New("invalid collection sample count or concurrency")
	}
	if len(c.Probes) != len(c.Plan.Probes) {
		return errors.New("collection probe count differs from plan")
	}
	for index, result := range c.Probes {
		definition := c.Plan.Probes[index]
		if result.ID != definition.ID {
			return errors.New("collection probe order differs from plan")
		}
		if result.InvalidSamples < 0 || result.ErrorSamples < 0 || result.SkippedSamples < 0 || result.ValidSamples < 0 ||
			result.InvalidSamples > c.SamplesPerProbe || result.ErrorSamples > c.SamplesPerProbe || result.SkippedSamples > c.SamplesPerProbe || result.ValidSamples > c.SamplesPerProbe ||
			result.ValidSamples+result.InvalidSamples+result.ErrorSamples+result.SkippedSamples != c.SamplesPerProbe {
			return fmt.Errorf("probe %q has inconsistent sample accounting", result.ID)
		}
		if err := validateCounts(result.Counts, definition.Categories, result.ValidSamples); err != nil {
			return fmt.Errorf("probe %q: %w", result.ID, err)
		}
		if result.DurationMS < 0 || result.Usage.ReportedInputTokens < 0 || result.Usage.ReportedOutputTokens < 0 || result.Usage.EstimatedInputTokens < 0 || result.Usage.EstimatedOutputTokens < 0 {
			return errors.New("collection duration and usage must not be negative")
		}
	}
	return nil
}

func validateCounts(counts map[string]int, categories []string, expected int) error {
	if len(counts) != len(categories) {
		return errors.New("counts must cover exactly the declared categories")
	}
	total := 0
	for _, category := range categories {
		count, ok := counts[category]
		if !ok || count < 0 || count > expected {
			return errors.New("invalid category count")
		}
		total += count
	}
	if total != expected {
		return errors.New("category count total differs from sample count")
	}
	return nil
}

func (a Archive) validateContent() error {
	if a.SchemaVersion != SchemaVersion || a.Kind != "experimental_collection" {
		return errors.New("unsupported collection archive format")
	}
	if a.Source.Provider == "" || a.Source.Kind == "" || a.Source.Provenance == "" {
		return errors.New("archive requires explicit source provenance")
	}
	if len(a.Windows) < 1 || len(a.Windows) > 100 {
		return errors.New("archive must contain 1 to 100 windows")
	}
	for i, window := range a.Windows {
		if err := window.Validate(); err != nil {
			return err
		}
		if !reflect.DeepEqual(a.Windows[0].Plan, window.Plan) {
			return errors.New("archive windows have different model or request contracts")
		}
		if window.Concurrency != a.Windows[0].Concurrency {
			return errors.New("archive windows have different collection concurrency")
		}
		if i > 0 && !window.StartedAt.After(a.Windows[i-1].FinishedAt) {
			return errors.New("archive windows must be ordered, distinct and non-overlapping")
		}
	}
	return nil
}

func (a Archive) checksum() (string, error) {
	a.SHA256 = ""
	encoded, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func (a *Archive) Finalize() error {
	if a == nil {
		return errors.New("nil collection archive")
	}
	if err := a.validateContent(); err != nil {
		return err
	}
	var err error
	a.SHA256, err = a.checksum()
	return err
}

func (a Archive) Validate() error {
	if err := a.validateContent(); err != nil {
		return err
	}
	checksum, err := a.checksum()
	if err != nil {
		return err
	}
	if a.SHA256 != checksum {
		return errors.New("collection archive sha256 does not match content")
	}
	return nil
}

func LoadArchive(path string) (*Archive, error) {
	var archive Archive
	if err := readJSONFile(path, &archive); err != nil {
		return nil, err
	}
	if err := archive.Validate(); err != nil {
		return nil, err
	}
	return &archive, nil
}

func SaveArchive(path string, archive Archive) error {
	if err := archive.Validate(); err != nil {
		return err
	}
	return saveJSONFile(path, archive)
}
