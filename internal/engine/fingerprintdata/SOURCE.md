# Embedded lm-detector reference

MIT project: https://github.com/Ikaleio/lm-detector (license retained in LICENSE).
Updated published bundle on 2026-12-16: https://lm.ikale.io/data/bundle.json
Build: 2026-12-14T11:57:33.071Z; 83 models.
Detector SHA256: 37c2117e6c96658a23affeb43fffe65504aef3ee50e29fc33c998e99c2e1fda7
Decoded detector bytes: 6880204. Loaded offline with SDK v0.2.0.
The manifest's `bytes` field is the combined compressed size (5452455);
its SHA256 is for the decoded detector. Concatenate the published chunks before
Zstandard decoding. The model catalog is the manifest metadata without `files`.

The previous 2026-11-29 bundle contained 78 models. The new published release
adds GPT-6.3 Astra and six other references and removes openPangu 2.0 Pro/Flash.
Those removed models no longer have reference coverage; autocomplete entries
remain suggestions and never imply detection support. MiniMax-M3 still has no
independent reference.

GPT-6.3 Astra enrollment was inspected in the public reference JSONL at commit
`720dadf3589b2db2ca4f3646f688915349631bfb`. Its 36 samples were collected on
2026-12-11 through OpenRouter's OpenAI route, using streaming Responses with
`reasoning_effort=low`. Recorded model IDs are `openai/gpt-6.3-astra` and
`openai/gpt-6.3-astra-20261211`. Only this snapshot (also with ISO date separators)
and the base model are reference aliases. Healthcare, effort-suffix routes and
unlisted snapshots do not inherit the reference.

`../testdata/gpt63_reference_samples.json` retains only answer text and expected
count from queries 01–03, attempt 1. Response IDs, prompts, endpoints and usage
records are excluded. Replay verifies scorer compatibility and separation from
GPT-6.2; it is not a held-out accuracy evaluation. Chat sampling uses the same
low effort, but the enrollment transport was Responses.

- [GPT-6.3 enrollment data](https://github.com/Ikaleio/lm-detector/blob/720dadf3589b2db2ca4f3646f688915349631bfb/data/unified_reference.jsonl)
- [Public collection archive](https://github.com/Ikaleio/lm-detector-collections)

The previous bundle was downloaded on 2026-11-20 (75 models). Its enrollment
provenance for the existing Fable 5.2 / GPT-6.2 collections was inspected at
repository commit 70159b7536a2ceb55c478c8c9472da81d3627e59. That commit does not
identify the current website bundle.

The published bundle is pinned by its hash; the inspected repository commit is
provenance for the enrollment, not an assertion that the entire mutable website
release is byte-identical to all files in that commit. Runtime loads only these
embedded bytes; it never downloads a reference package or uploads credentials.

The replay fixture in `../testdata/gpt62_reference_samples.json` retains the answer text and expected count from attempt 0001 of Astra queries 01–03 and Sol queries 01–04. One Sol sample contains an out-of-range integer and is discarded by the application quality check. The remaining three samples of each model exercise the offline scorer.

- [Astra collection](https://github.com/Ikaleio/lm-detector/tree/70159b7536a2ceb55c478c8c9472da81d3627e59/data/collections/gpt-6.2-astra-openrouter-openai-low-20261118)
- [Sol collection](https://github.com/Ikaleio/lm-detector/tree/70159b7536a2ceb55c478c8c9472da81d3627e59/data/collections/gpt-6.2-sol-openrouter-openai-low-20261118)
