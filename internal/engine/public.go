package engine

import "context"

// CheckFingerprint collects public numeric evidence for a combined check.
// Unknown models report a missing reference without repeating connectivity.
func (c *NativeModelAuthenticityChecker) CheckFingerprint(ctx context.Context, in ModelAuthenticityRequest) (ModelAuthenticityResult, error) {
	return c.fingerprintEvidence(ctx, in, false)
}
