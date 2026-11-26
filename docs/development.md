# Development checks

`go test -race ./...` covers the extracted probes, public offline reference replay, guarded network transport, credential redaction, cancellation, request budgets, HTTP authentication and concurrency. Tests use local listeners; the test environment must permit loopback sockets. They do not call paid model services.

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

Review new fixture provenance and license notices when updating the engine or reference assets. Do not copy whole source projects or deployment directories into this repository.
