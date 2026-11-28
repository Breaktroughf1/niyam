VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/Breaktroughf1/niyam/internal/cli.Version=$(VERSION)

.PHONY: build test race lint sample cover clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o niyam ./cmd/niyam

test:
	go test ./...

race:
	go test -race ./...

lint:
	golangci-lint run ./...



cover:
	go test -coverpkg=./internal/... -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

clean:
	rm -rf niyam dist coverage.out

sample:
	SOURCE_DATE_EPOCH=1795737600 go run ./cmd/niyam scan testdata/sample --profile testdata/sample/niyam.json --format markdown --fail-on none --output docs/sample-evidence-pack.md
