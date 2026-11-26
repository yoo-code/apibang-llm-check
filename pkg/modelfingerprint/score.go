package modelfingerprint

import (
	"errors"
	"math"
	"reflect"
)

const (
	AssessmentMatched      = "matched"
	AssessmentMismatch     = "mismatch"
	AssessmentInconclusive = "inconclusive"
)

// Assessment is the statistical result for a benchmark collection. It is not
// a statement of cryptographic model provenance; callers must combine it with
// their protocol/capability checks in their single aggregate score.
type Assessment struct {
	Status       string            `json:"status"`
	Reason       string            `json:"reason,omitempty"`
	Similarity   int               `json:"similarity"`
	ProbeResults []ProbeAssessment `json:"probe_results"`
}

type ProbeAssessment struct {
	ID                        string  `json:"id"`
	Status                    string  `json:"status"`
	Similarity                int     `json:"similarity"`
	JSD                       float64 `json:"jsd,omitempty"`
	MaximumJSD                float64 `json:"maximum_jsd"`
	ValidSamples              int     `json:"valid_samples"`
	InvalidSamples            int     `json:"invalid_samples"`
	ErrorSamples              int     `json:"error_samples"`
	SkippedSamples            int     `json:"skipped_samples"`
	Reason                    string  `json:"reason,omitempty"`
	MeanNegativeLogLikelihood float64 `json:"mean_negative_log_likelihood,omitempty"`
}

// Assess compares a collection to its exact plan and request profile. A
// different wrapper or request setting is inconclusive instead of a match.
func Assess(pkg Package, collection Collection) (Assessment, error) {
	if err := pkg.Validate(); err != nil {
		return Assessment{}, err
	}
	if err := collection.Validate(); err != nil {
		return Assessment{}, err
	}
	if !samePlanContract(pkg, collection.Plan) {
		return Assessment{Status: AssessmentInconclusive, Reason: "request_contract_mismatch"}, nil
	}
	byID := make(map[string]CollectedProbe, len(collection.Probes))
	for _, probe := range collection.Probes {
		byID[probe.ID] = probe
	}
	assessment := Assessment{Status: AssessmentMatched, ProbeResults: make([]ProbeAssessment, 0, len(pkg.Probes))}
	weightedSimilarity := 0.0
	weightTotal := 0
	for _, reference := range pkg.Probes {
		candidate, ok := byID[reference.ID]
		result := ProbeAssessment{ID: reference.ID, MaximumJSD: reference.MaximumJSD}
		weightTotal += reference.Weight
		result.ValidSamples, result.InvalidSamples, result.ErrorSamples, result.SkippedSamples = candidate.ValidSamples, candidate.InvalidSamples, candidate.ErrorSamples, candidate.SkippedSamples
		if !ok || candidate.ValidSamples < reference.MinimumCandidateSamples || candidate.InvalidSamples > 0 || candidate.ErrorSamples > 0 || candidate.SkippedSamples > 0 {
			result.Status = AssessmentInconclusive
			result.Reason = "insufficient_or_unsuccessful_samples"
			if assessment.Status != AssessmentMismatch {
				assessment.Status = AssessmentInconclusive
			}
			assessment.ProbeResults = append(assessment.ProbeResults, result)
			continue
		}
		jsd, err := JensenShannon(reference.ReferenceCounts, candidate.Counts, reference.Categories)
		if err != nil {
			return Assessment{}, err
		}
		result.JSD = jsd
		result.Similarity = int(math.Floor(100 * (1 - jsd)))
		for _, category := range reference.Categories {
			p := (float64(reference.ReferenceCounts[category]) + 0.5) / (float64(reference.ReferenceSamples) + 0.5*float64(len(reference.Categories)))
			result.MeanNegativeLogLikelihood -= float64(candidate.Counts[category]) * math.Log2(p) / float64(candidate.ValidSamples)
		}
		if jsd <= reference.MaximumJSD {
			result.Status = AssessmentMatched
		} else {
			result.Status = AssessmentMismatch
			result.Reason = "distribution_outside_calibrated_limit"
			assessment.Status = AssessmentMismatch
		}
		weightedSimilarity += float64(result.Similarity * reference.Weight)
		assessment.ProbeResults = append(assessment.ProbeResults, result)
	}
	if weightTotal > 0 {
		assessment.Similarity = int(math.Floor(weightedSimilarity / float64(weightTotal)))
	}
	return assessment, nil
}

func samePlanContract(pkg Package, plan Plan) bool {
	if pkg.ID != plan.ID || pkg.Model.PublicID != plan.Model.PublicID || pkg.Model.ProviderID != plan.Model.ProviderID || pkg.RequestProfile.Transport != plan.RequestProfile.Transport {
		return false
	}
	if !reflect.DeepEqual(pkg.RequestProfile.Parameters, plan.RequestProfile.Parameters) || len(pkg.Probes) != len(plan.Probes) {
		return false
	}
	for index, reference := range pkg.Probes {
		candidate := plan.Probes[index]
		if reference.ID != candidate.ID || reference.Prompt != candidate.Prompt || reference.Normalizer != candidate.Normalizer || len(reference.Categories) != len(candidate.Categories) {
			return false
		}
		for categoryIndex, category := range reference.Categories {
			if category != candidate.Categories[categoryIndex] {
				return false
			}
		}
	}
	return true
}

// JensenShannon returns a base-2 normalized Jensen-Shannon divergence in
// [0, 1]. Jeffreys smoothing (0.5 per category) makes small, but valid,
// candidate collections comparable without an infinite likelihood penalty.
func JensenShannon(reference, candidate map[string]int, categories []string) (float64, error) {
	if len(categories) < 2 {
		return 0, errors.New("JSD requires at least two categories")
	}
	const smoothing = 0.5
	seen := make(map[string]bool)
	if len(reference) != len(categories) || len(candidate) != len(categories) {
		return 0, errors.New("JSD category count mismatch")
	}
	referenceTotal := 0.0
	candidateTotal := 0.0
	for _, category := range categories {
		_, hasReference := reference[category]
		_, hasCandidate := candidate[category]
		if !hasReference || !hasCandidate || seen[category] || reference[category] < 0 || candidate[category] < 0 {
			return 0, errors.New("JSD counts cannot be negative")
		}
		seen[category] = true
		referenceTotal += float64(reference[category])
		candidateTotal += float64(candidate[category])
	}
	if referenceTotal <= 0 || candidateTotal <= 0 {
		return 0, errors.New("JSD requires positive counts")
	}
	denominatorReference := referenceTotal + smoothing*float64(len(categories))
	denominatorCandidate := candidateTotal + smoothing*float64(len(categories))
	divergence := 0.0
	for _, category := range categories {
		p := (float64(reference[category]) + smoothing) / denominatorReference
		q := (float64(candidate[category]) + smoothing) / denominatorCandidate
		m := (p + q) / 2
		divergence += 0.5*p*math.Log2(p/m) + 0.5*q*math.Log2(q/m)
	}
	if divergence < 0 && divergence > -1e-12 {
		return 0, nil
	}
	if divergence > 1 && divergence < 1+1e-12 {
		return 1, nil
	}
	return divergence, nil
}
