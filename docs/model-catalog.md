# Model ID autocomplete catalog

`web/model-catalog.json` is a static list of public model IDs and provider names
extracted from APIBang's bundled `backend/data/model_pricing.json`. Only entries
marked `source_kind=official` and mode `chat`, `completion` or `responses` are
included. The initial extraction contains 176 models. No prices, account data,
private URLs, credentials or database records are copied.

Rebuild with a local public pricing catalog file:

```sh
python3 scripts/extract-model-catalog.py /path/to/model_pricing.json
python3 scripts/check-privacy.py
```

The JSON records the SHA-256 of the source snapshot for provenance. Model names
are input suggestions, not a guarantee of availability, current pricing or
fingerprint-reference coverage. The UI serves this list from the same origin and
does not contact APIBang or external catalog services. It combines suggestions
with models explicitly fetched from the user's API, prioritizes those upstream
IDs, and allows arbitrary manual IDs. Synchronizing models never rewrites the
current selection or sends a model detection request automatically.

The API key uses a text input with CSS visual masking on supported browsers to
avoid a password field's login-autofill behavior. If CSS masking is unavailable,
the UI falls back to a password input so the key remains hidden. `autocomplete`
and password-manager ignore attributes request that browsers/extensions leave
these fields alone; a webpage cannot control all browser/extension heuristics.
