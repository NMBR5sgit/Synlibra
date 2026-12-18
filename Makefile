VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)

.PHONY: build test test-short race lint regression

build:
	go build -trimpath -ldflags "-X main.Version=$(VERSION)" -o bin/ ./cmd/...

test:
	go test -count=1 ./...

test-short:
	go test -count=1 -short ./...

race:
	CGO_ENABLED=1 go test -race -count=1 ./...

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l .; exit 1)
	go vet ./...

regression: lint
	go test -count=1 -v ./...
