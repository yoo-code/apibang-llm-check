# Experimental fingerprint tools

This standard-library-only package was developed by this project's author in
their customized sub2api fork and extracted here. It is not part of upstream
sub2api. It provides
constrained-answer probe plans, bounded collection, normalized counts, versioned
archives, package validation, Jensen–Shannon divergence and mean negative log
likelihood. Transport is supplied by the caller; there is no account, database,
HTTP endpoint or UI dependency.

`Collect` gathers a candidate window. `Archive` preserves windows and request
profiles; an archive is not automatically a trustworthy reference. `BuildPackage`
accepts explicit thresholds. `CalibrateArchive` derives heuristic screening
thresholds from multiple clean windows (four by default), but still requires
independent validation with held-out windows and plausible substitute models.
Neither function proves identity or automatically validates discriminative power.

Do not compare samples from different request profiles, routing policies or
product wrappers. Keep failures and invalid answers in collection accounting.
SHA-256 protects file integrity; it is not an authenticated provenance signature.

No private reference package is bundled here. The main detector's public numeric
reference pipeline is separate, in `internal/engine`. See the root methodology
and third-party notice documents before adding new calibration assets.
