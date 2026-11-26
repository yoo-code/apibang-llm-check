package modelfingerprint

import (
	"errors"
	"fmt"
	"math"
)

// CalibrateOptions controls conservative threshold calibration. A minimum of
// four independent windows is required so one transient routing pattern does
// not become the reference by itself.
type CalibrateOptions struct {
	MinimumWindows          int
	MinimumSamplesPerProbe  int
	MinimumCandidateSamples int
	WeightByProbe           map[string]int
}

func CalibrateArchive(archive Archive, options CalibrateOptions) (*Package, error) {
	if err := archive.Validate(); err != nil {
		return nil, err
	}
	minimumWindows := options.MinimumWindows
	if minimumWindows <= 0 {
		minimumWindows = 4
	}
	minimumSamples := options.MinimumSamplesPerProbe
	if minimumSamples <= 0 {
		minimumSamples = 25
	}
	minimumCandidate := options.MinimumCandidateSamples
	if minimumCandidate <= 0 {
		minimumCandidate = 5
	}
	if len(archive.Windows) < minimumWindows {
		return nil, fmt.Errorf("need at least %d clean windows; have %d", minimumWindows, len(archive.Windows))
	}
	base := archive.Windows[0]
	for _, window := range archive.Windows {
		if window.SamplesPerProbe < minimumSamples {
			return nil, fmt.Errorf("window has %d samples per probe; need %d", window.SamplesPerProbe, minimumSamples)
		}
		for _, result := range window.Probes {
			if result.InvalidSamples > 0 || result.ErrorSamples > 0 || result.SkippedSamples > 0 {
				return nil, fmt.Errorf("window probe %s is incomplete", result.ID)
			}
		}
	}
	probes := make([]ReferenceProbe, 0, len(base.Probes))
	for probeIndex, definition := range base.Plan.Probes {
		aggregate := make(map[string]int, len(definition.Categories))
		for _, category := range definition.Categories {
			aggregate[category] = 0
		}
		for _, window := range archive.Windows {
			for _, category := range definition.Categories {
				aggregate[category] += window.Probes[probeIndex].Counts[category]
			}
		}
		total := 0
		for _, count := range aggregate {
			total += count
		}
		if total == 0 {
			return nil, errors.New("reference has no valid samples")
		}
		maxJSD := 0.0
		for _, window := range archive.Windows {
			jsd, err := JensenShannon(aggregate, window.Probes[probeIndex].Counts, definition.Categories)
			if err != nil {
				return nil, err
			}
			if jsd > maxJSD {
				maxJSD = jsd
			}
		}
		// Add a fixed floor for finite candidate samples and a margin over
		// observed between-window drift. This is a screening threshold, not a
		// statistical proof of identity.
		threshold := math.Max(0.12, maxJSD*1.5+0.02)
		if threshold > 0.5 {
			threshold = 0.5
		}
		weight := 1
		if options.WeightByProbe != nil && options.WeightByProbe[definition.ID] > 0 {
			weight = options.WeightByProbe[definition.ID]
		}
		probes = append(probes, ReferenceProbe{ProbeDefinition: definition, ReferenceCounts: aggregate, ReferenceSamples: total, MinimumCandidateSamples: minimumCandidate, MaximumJSD: threshold, Weight: weight})
	}
	pkg := &Package{SchemaVersion: SchemaVersion, ID: base.Plan.ID, CreatedAt: base.FinishedAt.UTC(), Source: archive.Source, Model: base.Plan.Model, RequestProfile: base.Plan.RequestProfile, ReferenceConcurrency: base.Concurrency, Probes: probes}
	if err := pkg.Finalize(); err != nil {
		return nil, err
	}
	return pkg, nil
}
