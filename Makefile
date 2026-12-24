GO      ?= go
BIN     ?= bin
VERSION ?= $(shell sed -n 's/^const Version = "\(.*\)"/\1/p' internal/checker/checker.go)

.PHONY: all build test vet fmt check demo mock run clean

all: build

build:
	@mkdir -p $(BIN)
	$(GO) build -trimpath -ldflags "-s -w" -o $(BIN)/dnscompliance ./cmd/dnscompliance
	$(GO) build -trimpath -ldflags "-s -w" -o $(BIN)/dnsmock ./cmd/dnsmock
	@echo "built $(BIN)/dnscompliance $(VERSION) and $(BIN)/dnsmock"

test:
	$(GO) test -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

check: fmt vet test

mock: build
	./$(BIN)/dnsmock -port 5533 -tls-port 8853 -doh-port 8443

demo: build
	bash scripts/demo.sh

run: build
	./$(BIN)/dnscompliance $(ARGS)

clean:
	rm -rf $(BIN) coverage.out
