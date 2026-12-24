GO      ?= go
BIN     ?= bin
VERSION ?= $(shell sed -n 's/^const Version = "\(.*\)"/\1/p' internal/version/version.go)

.PHONY: all build test vet fmt check demo mock run clean

all: build

build:
	@mkdir -p $(BIN)
	$(GO) build -trimpath -ldflags "-s -w" -o $(BIN)/dns-toolkit ./cmd/dns-toolkit
	$(GO) build -trimpath -ldflags "-s -w" -o $(BIN)/dnscompliance ./cmd/dnscompliance
	$(GO) build -trimpath -ldflags "-s -w" -o $(BIN)/dnsmock ./cmd/dnsmock
	@echo "built $(BIN)/dns-toolkit $(VERSION) (aliases: dnscompliance, dnsmock)"

test:
	$(GO) test -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

check: fmt vet test

mock: build
	./$(BIN)/dns-toolkit mock -port 5533 -tls-port 8853 -doh-port 8443

demo: build
	bash scripts/demo.sh

run: build
	./$(BIN)/dns-toolkit $(ARGS)

clean:
	rm -rf $(BIN) coverage.out
