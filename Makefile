# Build image matching the glibc of the official CLIProxyAPI image (Debian bookworm).
GO_IMAGE ?= golang:1.26-bookworm
PLUGIN_REPO ?= local
LDFLAGS := -s -w -X cpa-plugin-request-guard/internal/guard.PluginRepo=$(PLUGIN_REPO)
GOMODCACHE ?= $(shell go env GOMODCACHE 2>/dev/null || echo $(HOME)/go/pkg/mod)
GOCACHE ?= $(shell go env GOCACHE 2>/dev/null || echo $(HOME)/.cache/go-build)

.PHONY: test test-race build build-linux e2e bench clean

# Pure-Go policy engine tests (no C compiler needed).
test:
	CGO_ENABLED=0 go test ./internal/... ./cmd/...

bench:
	CGO_ENABLED=0 go test -run XXX -bench . -benchmem ./internal/guard

# Native build on a host with a C toolchain (output name = plugin ID).
build:
	mkdir -p dist/$$(go env GOOS)/$$(go env GOARCH)
	CGO_ENABLED=1 go build -trimpath -buildmode=c-shared -ldflags "$(LDFLAGS)" \
		-o dist/$$(go env GOOS)/$$(go env GOARCH)/request-guard.so .
	rm -f dist/*/*/request-guard.h

# Linux/amd64 build + race tests inside Docker (no local C compiler needed).
build-linux:
	mkdir -p $(GOCACHE) dist/linux/amd64
	docker run --rm -u $$(id -u):$$(id -g) -e HOME=/tmp -e CGO_ENABLED=1 \
		-e GOMODCACHE=/gomod -e GOCACHE=/gocache \
		-v $(GOMODCACHE):/gomod -v $(GOCACHE):/gocache -v $(CURDIR):/src -w /src $(GO_IMAGE) \
		sh -c 'go vet ./... && go test -race -count=1 ./... && \
		go build -trimpath -buildmode=c-shared -ldflags "$(LDFLAGS)" -o dist/linux/amd64/request-guard.so . && \
		rm -f dist/linux/amd64/request-guard.h'

# End-to-end test against a real CLIProxyAPI container (CPA_IMAGE=... to override).
e2e: build-linux
	test/e2e/run.sh

clean:
	rm -rf dist test/e2e/.work
