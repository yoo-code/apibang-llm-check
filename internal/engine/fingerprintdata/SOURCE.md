# Embedded lm-detector reference

MIT project: https://github.com/Ikaleio/lm-detector (license retained in LICENSE).
Downloaded published bundle on 2026-11-20: https://lm.ikale.io/data/bundle.json
Build: 2026-11-19T05:26:09.347356+00:00; 75 models.
Detector SHA256: a55d4bb275b09b630d9deeeac5a119077869a40dc65132ffff0ab87e58b7c9e9
Decoded detector bytes: 5443668. Verified with cmd/fingerprint-reference and SDK v0.2.0.
Fable 5.2 enrollment: 36 samples, OpenRouter/Anthropic, low effort.
GPT-6.2 Astra and Sol each have 36 samples from OpenRouter/OpenAI Responses with low reasoning effort in the respective 20261118 collections.
Inspected repository commit: 70159b7536a2ceb55c478c8c9472da81d3627e59.

The published bundle is pinned by its hash; the inspected repository commit is
provenance for the enrollment, not an assertion that the entire mutable website
release is byte-identical to all files in that commit. Runtime loads only these
embedded bytes; it never downloads a reference package or uploads credentials.

The replay fixture in `../testdata/gpt62_reference_samples.json` retains the answer text and expected count from attempt 0001 of Astra queries 01–03 and Sol queries 01–04. One Sol sample contains an out-of-range integer and is discarded by the application quality check. The remaining three samples of each model exercise the offline scorer.

- [Astra collection](https://github.com/Ikaleio/lm-detector/tree/70159b7536a2ceb55c478c8c9472da81d3627e59/data/collections/gpt-6.2-astra-openrouter-openai-low-20261118)
- [Sol collection](https://github.com/Ikaleio/lm-detector/tree/70159b7536a2ceb55c478c8c9472da81d3627e59/data/collections/gpt-6.2-sol-openrouter-openai-low-20261118)
