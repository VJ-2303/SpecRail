BINARY := rail
CMD := ./cmd/rail
BIN_DIR := bin

.PHONY: build test test-race vet lint clean

build:
	CGO_ENABLED=1 go build -o $(BIN_DIR)/$(BINARY) $(CMD)

test:
	CGO_ENABLED=1 go test ./...

test-race:
	CGO_ENABLED=1 go test -race ./...

vet:
	CGO_ENABLED=1 go vet ./...

lint:
	golangci-lint run

clean:
	rm -rf $(BIN_DIR) dist coverage.out
