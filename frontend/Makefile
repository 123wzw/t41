NPM ?= npm
BUILD_DIR ?= ../build/web

.PHONY: all install build dev clean

all: install build

install:
	$(NPM) install

build:
	$(NPM) run build

dev:
	$(NPM) run dev

clean:
	rm -rf node_modules $(BUILD_DIR)
