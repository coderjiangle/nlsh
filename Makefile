GO ?= go
GOLANGCI_LINT ?= golangci-lint

.PHONY: build fmt test vet lint check

# Make targets use a POSIX shell; PowerShell equivalents are in README.md.
build:
	CGO_ENABLED=0 $(GO) build -ldflags="-s -w" -o bin/nlsh ./cmd/nlsh

fmt:
	gofmt -s -w .

# Race detection needs CGO and a supported C compiler, unlike release builds.
test:
	CGO_ENABLED=1 $(GO) test -race -v ./...

vet:
	$(GO) vet ./...

lint:
	$(GOLANGCI_LINT) run ./...

check:
	$(MAKE) fmt
	$(MAKE) build
	$(MAKE) test
	$(MAKE) vet
	$(MAKE) lint
