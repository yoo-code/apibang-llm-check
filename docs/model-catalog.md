# Model ID autocomplete catalog

`web/model-catalog.json` combines public text model IDs from APIBang and the
author's customized sub2api pricing catalogs, plus IDs in this project's bundled
fingerprint reference. Only pricing entries marked `source_kind=official` and
mode `chat`, `completion` or `responses` are included. No prices, account data,
private URLs, credentials or database records are copied. Claude reference IDs
with dots are normalized to their canonical dash spelling.

This is a build-time snapshot, not an online price synchronization service.
APIBang's embedded pricing file was older than sub2api's updated pricing file;
extracting only the former omitted newer model IDs even when the detector
already had their reference samples. Merging sources and checking reference
coverage prevents that mismatch.

Rebuild with local public pricing catalog files (later sources take precedence):

```sh
python3 scripts/extract-model-catalog.py /path/to/apibang/model_pricing.json /path/to/sub2api/model_pricing.json
python3 scripts/extract-model-catalog.py --check
python3 scripts/check-privacy.py
```

The JSON records source SHA-256 hashes and public entry counts without local
paths. `--check` runs in CI and requires every bundled reference ID to appear in
the autocomplete catalog. When pricing or reference data changes, regenerate
the catalog and rebuild/restart the server to update the embedded assets.

The UI serves this list from the same origin and does not contact APIBang or
external catalog services. It combines suggestions with models explicitly
fetched from the user's API, prioritizes those upstream IDs, and orders newer
versions first within each family. Model names are input suggestions, not a
guarantee of provider availability, current prices or reference coverage. Manual
IDs remain accepted. Synchronizing upstream models never rewrites the current
selection or starts a detection request automatically.

The API key uses a text input with CSS visual masking on supported browsers to
avoid a password field's login-autofill behavior. If CSS masking is unavailable,
the UI falls back to a password input so the key remains hidden. `autocomplete`
and password-manager ignore attributes request that browsers/extensions leave
these fields alone; a webpage cannot control all browser/extension heuristics.
