GO ?= go
GOFLAGS ?=
BUILD_DIR ?= ../build
BIN_DIR ?= $(BUILD_DIR)/bin
BINARY_NAME := ebpf-network-daemon

.PHONY: all build clean generate

all: build

generate:
	$(GO) generate ./internal/collector/...

build: generate
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build $(GOFLAGS) -ldflags="-s -w" -o $(BIN_DIR)/$(BINARY_NAME) ./cmd/daemon

clean:
	rm -rf $(BIN_DIR)/$(BINARY_NAME)
