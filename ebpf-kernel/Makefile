CC := clang
CFLAGS := -O2 -g -Wall -Werror
TARGET_ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

BPF_CFLAGS := $(CFLAGS) -target bpf -D__TARGET_ARCH_$(TARGET_ARCH)
BPF_HEADERS := -I/usr/include/$(shell uname -m)-linux-gnu -Iheaders

SRC_DIR := src
HEADERS_DIR := headers
OUT_DIR := ../build/ebpf

SRC := $(wildcard $(SRC_DIR)/*.c)
OBJ := $(patsubst $(SRC_DIR)/%.c, $(OUT_DIR)/%.o, $(SRC))

.PHONY: all clean dirs

all: dirs $(OBJ)

dirs:
	@mkdir -p $(OUT_DIR)

$(OUT_DIR)/%.o: $(SRC_DIR)/%.c $(HEADERS_DIR)/common.h
	$(CC) $(BPF_CFLAGS) $(BPF_HEADERS) -c $< -o $@

clean:
	rm -rf $(OUT_DIR)
