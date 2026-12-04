# Third-party notices

The model authenticity implementation was developed by this project's author
for APIBang and their customized sub2api fork. The native protocol probes and
`pkg/modelfingerprint` were added in that fork; they are not part of the original
upstream sub2api project. The root LICENSE covers this project's own code.
This extraction combines native-go-v33 with general-fingerprint-v2.

The numeric detector SDK is github.com/Ikaleio/lm-detector/sdk/go v0.2.0 (MIT).
Public reference data and its original license/provenance are retained in
`internal/engine/fingerprintdata/`. These are pinned offline assets; the runtime
never downloads a reference or sends keys to the reference publisher.

Privately collected product-wrapper baselines, database records, accounts,
credentials, deployment configuration and private integration code are excluded.
Community heuristic source links in probe code are attribution, not endorsements
or provider guarantees. See docs/methodology.md for the evidence boundary.

`web/model-catalog.json` contains only public model IDs and provider labels
merged from APIBang's and the author's customized sub2api's public pricing
catalogs and the bundled fingerprint reference. It excludes pricing,
account data and deployment settings. See `docs/model-catalog.md` for provenance
and the reproducible extraction command.
