package engine

import (
	"context"
	"strings"
)

type geminiReplayFixture struct {
	Payload   map[string]any
	PartIndex int
	Receipt   string
}

func (c *NativeModelAuthenticityChecker) probeGeminiSignatureValidation(ctx context.Context, in ModelAuthenticityRequest, fixture *geminiReplayFixture) (bool, map[string]any, error) {
	details := map[string]any{"version_assessment": "inconclusive", "scored": false, "positive_control": "not_confirmed"}
	if fixture == nil {
		return geminiAssessment(details, "inconclusive")
	}
	details["positive_control"] = "accepted"
	contents := fixture.Payload["contents"].([]any)
	content := contents[1].(geminiContent)
	signature := content.Parts[fixture.PartIndex].ThoughtSignature
	if signature == "" {
		details["signature_present"] = false
		return geminiAssessment(details, "conflict")
	}
	details["signature_present"] = true
	if signature == "skip_thought_signature_validator" || signature == "context_engineering_is_the_way_to_go" {
		details["signature_bypass_value"] = true
		return geminiAssessment(details, "conflict")
	}
	assessment := "matched"
	for _, control := range []string{"removed", "tampered"} {
		// Copy every modified container. The positive replay and second control
		// must always start from the exact original model content.
		payload := make(map[string]any, len(fixture.Payload))
		for k, v := range fixture.Payload {
			payload[k] = v
		}
		history := append([]any(nil), contents...)
		altered := content
		altered.Parts = append([]geminiPart(nil), content.Parts...)
		expected := "signature_missing"
		if control == "removed" {
			altered.Parts[fixture.PartIndex].ThoughtSignature = ""
		} else {
			changed := []byte(signature)
			at := len(changed) / 2
			if changed[at] == 'A' {
				changed[at] = 'B'
			} else {
				changed[at] = 'A'
			}
			altered.Parts[fixture.PartIndex].ThoughtSignature = string(changed)
			expected = "signature_invalid"
		}
		history[1] = altered
		payload["contents"] = history
		r, err := c.geminiGenerate(ctx, in, payload, false, 0)
		valid, _ := geminiEnvelope(in, r)
		observed, operationErr := geminiObservation(err, expected, valid && strings.TrimSpace(geminiText(r)) == fixture.Receipt)
		details["signature_"+control] = observed
		if operationErr != nil {
			return false, details, operationErr
		}
		assessment = geminiAggregate(assessment, observed, "rejected")
	}
	return geminiAssessment(details, assessment)
}
