PROJECT_NAME := ebpf-network-monitor
BUILD_DIR := build

.PHONY: all build clean ebpf daemon frontend run-daemon run-frontend help

all: build

help:
	@echo "eBPF Network Monitor Dashboard"
	@echo ""
	@echo "Available targets:"
	@echo "  all        - Build all components"
	@echo "  build      - Build all components (alias for all)"
	@echo "  ebpf       - Build eBPF kernel module"
	@echo "  daemon     - Build Go user-space daemon"
	@echo "  frontend   - Build React frontend"
	@echo "  run-daemon - Run the Go daemon (requires root)"
	@echo "  run-frontend - Run the frontend development server"
	@echo "  clean      - Clean all build artifacts"
	@echo ""
	@echo "Environment variables:"
	@echo "  INTERFACE  - Network interface to monitor (default: eth0)"
	@echo "  METRICS_ADDR - Metrics server address (default: :9090)"

build: ebpf daemon frontend

ebpf:
	@echo "Building eBPF kernel module..."
	@$(MAKE) -C ebpf-kernel

daemon:
	@echo "Building Go user-space daemon..."
	@$(MAKE) -C user-daemon

frontend:
	@echo "Building React frontend..."
	@$(MAKE) -C frontend

run-daemon:
	@echo "Running eBPF network daemon (requires root)..."
	@sudo $(BUILD_DIR)/bin/ebpf-network-daemon \
		-i $(INTERFACE) \
		-b $(BUILD_DIR)/ebpf/xdp_probe.o \
		-m $(METRICS_ADDR)

run-frontend:
	@echo "Starting frontend development server..."
	@$(MAKE) -C frontend dev

clean:
	@echo "Cleaning build artifacts..."
	@$(MAKE) -C ebpf-kernel clean
	@$(MAKE) -C user-daemon clean
	@$(MAKE) -C frontend clean
	@rm -rf $(BUILD_DIR)
