# Contributing

Keep detection logic independent of account storage, databases and gateway frameworks. Changes to probe classification must preserve unsupported/inconclusive/error states. Add local mock-upstream or public offline-reference tests for protocol and security behavior; never use live credentials in tests.

Run `go test -race ./...`, `go vet ./...`, `python3 scripts/check-privacy.py`, and `node --check web/app.js`. For UI changes, run the optional browser check described in docs/development.md. Do not add raw production responses, private baselines or personal deployment files. Preserve third-party licenses and record the provenance of added reference data.

The front end uses standard browser APIs and is embedded by Go. Keep it usable on mobile and with keyboard navigation. Report scores together with their scope and uncertainty; do not label passing checks as certified identity.
