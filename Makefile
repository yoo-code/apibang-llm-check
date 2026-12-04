.PHONY: run build test check
run:
	go run ./cmd/llm-check
build:
	go build -trimpath -o bin/llm-check ./cmd/llm-check
test:
	go test -race ./...
check:
	go vet ./...
	go test -race ./...
	python3 scripts/check-privacy.py
	python3 scripts/extract-model-catalog.py --check
	node --check web/app.js
