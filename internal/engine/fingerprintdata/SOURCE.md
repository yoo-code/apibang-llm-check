# Embedded lm-detector reference

MIT project: https://github.com/Ikaleio/lm-detector (license retained in LICENSE).
Updated published bundle on 2026-11-29: https://lm.ikale.io/data/bundle.json
Build: 2026-11-29T06:23:30.572768+00:00; 78 models.
Detector SHA256: 56186cb57b994d1a7d3a5f6413c8934498b5c98fe701d9f46a4ff4e92668f16c
Decoded detector bytes: 5655280. Loaded offline with SDK v0.2.0.
New enrolled entries include GLM-5.4, Qwen4-Max and SWE-2.1. Existing entries
include the requested DeepSeek, GLM, Kimi, Qwen, MiniMax-M3.1 and Muse variants.
MiniMax-M3 itself has no independent reference in this bundle.

The previous bundle was downloaded on 2026-11-20 (75 models). Its enrollment
provenance for the existing Fable 5.2 / GPT-6.2 collections was inspected at
repository commit 70159b7536a2ceb55c478c8c9472da81d3627e59. That commit does not
identify the newer 78-model website bundle.

The published bundle is pinned by its hash; the inspected repository commit is
provenance for the enrollment, not an assertion that the entire mutable website
release is byte-identical to all files in that commit. Runtime loads only these
embedded bytes; it never downloads a reference package or uploads credentials.

The replay fixture in `../testdata/gpt62_reference_samples.json` retains the answer text and expected count from attempt 0001 of Astra queries 01–03 and Sol queries 01–04. One Sol sample contains an out-of-range integer and is discarded by the application quality check. The remaining three samples of each model exercise the offline scorer.

- [Astra collection](https://github.com/Ikaleio/lm-detector/tree/70159b7536a2ceb55c478c8c9472da81d3627e59/data/collections/gpt-6.2-astra-openrouter-openai-low-20261118)
- [Sol collection](https://github.com/Ikaleio/lm-detector/tree/70159b7536a2ceb55c478c8c9472da81d3627e59/data/collections/gpt-6.2-sol-openrouter-openai-low-20261118)
