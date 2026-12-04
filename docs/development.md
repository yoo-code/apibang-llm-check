# Development checks

`go test -race ./...` covers the extracted probes, public offline reference replay, guarded network transport, credential redaction, cancellation, request budgets, HTTP authentication and concurrency. Tests use local listeners; the test environment must permit loopback sockets. They do not call paid model services.

Native Gemini and strict-admission tests additionally cover function-call signature replay, schema and SSE validation, implicit cache observations, aliases, key redaction, explicit protocol refusal versus generic 404/auth/rate/timeout failures, native model listing, allowed/forbidden thinking controls, signature deletion/tampering, strict version matching, cache create/use/delete, cleanup after cancellation, and a reserved cleanup budget. These use mock providers only.

Optional browser smoke test:

```sh
# Terminal 1: mock upstreams require the explicit private-network option.
go run ./cmd/llm-check -listen 127.0.0.1:8098 -allow-private

# Terminal 2: install a browser test tool in a temporary directory.
npm install --prefix /tmp/llm-check-ui playwright-core
PLAYWRIGHT_MODULE=/tmp/llm-check-ui/node_modules/playwright-core \
CHROME_PATH=/path/to/chrome node scripts/check-ui.mjs
```

Use an installed Chromium/Chrome executable. If Playwright's browser is already installed, omit `CHROME_PATH`. `LLM_CHECK_URL` overrides the local service address. The test creates an in-memory mock provider, uses dummy credentials, verifies desktop/mobile layout and custom dropdown keyboard behavior, catalog completion, local form persistence/clearing, the unified protocol/fingerprint check, safe Pelican preview/export, and cancel flow, then saves screenshots under ignored `artifacts/`. It uses no real upstream keys.

Release checks:

```sh
go vet ./...
go test -race ./...
go build -trimpath -o bin/llm-check ./cmd/llm-check
node --check web/app.js
python3 scripts/check-privacy.py
```

Run the same browser command with `scripts/check-native-ui.mjs` to verify
native Gemini requests and strict-admission UI states against a local mock:
strict 0 for explicit refusal, null for generic 404/auth errors, full protocol
and fingerprint execution, version conflict vetoes, explicit cache cleanup, and saved native/deep settings.

Review new fixture provenance and license notices when updating the engine or reference assets. Do not copy whole source projects or deployment directories into this repository.

`scripts/check-support-ui.mjs` verifies supported/partial/unsupported hints,
unknown-model zero-request reports and the optional connectivity fallback.
The Go suite also exercises every registered text-model profile using mock
providers, including interleaved reasoning replay, JSON mode, arbitrary native
response IDs and precise missing-baseline handling.

`scripts/check-usage-ui.mjs` covers the default and saved usage-audit toggle, six
additional mock upstream requests, masked secrets in exports, unknown base score,
and the 100 - 10 = 90 result breakdown. The Go suite verifies protocol-specific
accounting, streaming snapshots, repeated arithmetic errors, independent-counter
bounds, no penalties for first-round reads/cache misses, cancellation and budgets.

The v2 usage audit also tests local controlled-corpus estimation across four
protocols without a counter service: stable 2x inflation, tokenizer tolerances,
normal framing tolerance, fixed hidden-prefix 2-point deductions, incomplete/mixed-model evidence, deduplication and
optional independent-counter precedence. The browser test verifies local ranges,
suspected-inflation findings, fixed-context deductions and no configuration prompt.
