BINARY := rail
CMD := ./cmd/rail
BIN_DIR := bin
PREFIX ?= $(HOME)/.local
INSTALL_DIR ?= $(PREFIX)/bin
SCHEMA_DOC := .agents/skills/local-rail-planner/references/plan-schema.md

.PHONY: build install test test-race vet lint schema-check check clean

build:
	CGO_ENABLED=1 go build -o $(BIN_DIR)/$(BINARY) $(CMD)

install: build
	install -d $(INSTALL_DIR)
	install -m 0755 $(BIN_DIR)/$(BINARY) $(INSTALL_DIR)/$(BINARY)

test:
	CGO_ENABLED=1 go test ./...

test-race:
	CGO_ENABLED=1 go test -race ./...

vet:
	CGO_ENABLED=1 go vet ./...

lint:
	golangci-lint run

schema-check: build
	@tmp=$$(mktemp); trap 'rm -f "$$tmp"' EXIT; \
	awk '/^## Canonical JSON Schema$$/{s=1;next} s&&/^```json$$/{c=1;next} c&&/^```$$/{exit} c{print}' $(SCHEMA_DOC) > "$$tmp"; \
	$(BIN_DIR)/$(BINARY) schema | diff -u "$$tmp" -

check: vet test schema-check

clean:
	rm -rf $(BIN_DIR) dist coverage.out
