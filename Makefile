GO           ?= go
BIN          ?= bin
DOCKER       ?= docker
IMAGE_PREFIX ?= tmsoftbrasil
VERSION      ?= $(shell sed -n 's/^const Version = "\(.*\)"/\1/p' internal/version/version.go)

# Every directory in cmd/ is one independent program.
PROGRAMS := $(notdir $(wildcard cmd/*))
IMAGES   := $(PROGRAMS) bundle

.PHONY: all build $(PROGRAMS) test vet fmt check fuzz homologation demo mock run clean release docker $(IMAGES:%=docker-%)

all: build

build: $(PROGRAMS)

# "make dns-compliance" builds only that program.
$(filter-out dns-mcp,$(PROGRAMS)):
	@mkdir -p $(BIN)
	$(GO) build -trimpath -ldflags "-s -w" -o $(BIN)/$@ ./cmd/$@
	@echo "built $(BIN)/$@ $(VERSION)"

# dns-mcp is a module of its own, because of SQLite: the others need no library. It
# asks for a newer Go, which the go command downloads if it has to; auto lets it, also
# where the system says otherwise, as Debian does.
MCPGO = GOTOOLCHAIN=auto $(GO)
dns-mcp:
	@mkdir -p $(BIN)
	$(MCPGO) -C cmd/dns-mcp build -trimpath -ldflags "-s -w" -o $(abspath $(BIN))/$@ .
	@echo "built $(BIN)/$@ $(VERSION)"

# One image per program plus the bundle; "make docker-dns-mock" builds just one.
docker: $(IMAGES:%=docker-%)

# The bundle image is called dns-toolkit.
image = $(IMAGE_PREFIX)/$(if $(filter bundle,$1),dns-toolkit,$1)

$(IMAGES:%=docker-%): docker-%:
	$(DOCKER) build --target $* -t $(call image,$*):$(VERSION) -t $(call image,$*):latest .

# Publishes the current commit; see scripts/release.sh.
# NOTES goes through the environment, so that it may have any text.
release: export NOTES := $(value NOTES)
release:
	@bash scripts/release.sh

test:
	$(GO) test -count=1 ./...
	$(MCPGO) -C cmd/dns-mcp test -count=1 ./...

vet:
	$(GO) vet ./...
	$(MCPGO) -C cmd/dns-mcp vet ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

check: fmt vet test

# Random input for the parsers of what others send; see docs/FUZZING.md.
FUZZTIME ?= 1m
fuzz:
	$(GO) test -run '^$$' -fuzz '^FuzzUnpack$$' -fuzztime $(FUZZTIME) ./internal/dnsmsg
	$(GO) test -run '^$$' -fuzz '^FuzzRead$$' -fuzztime $(FUZZTIME) ./internal/capture
	$(GO) test -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME) ./internal/zonefile
	$(GO) test -run '^$$' -fuzz '^FuzzUnpunycode$$' -fuzztime $(FUZZTIME) ./internal/diagnose
	$(GO) test -run '^$$' -fuzz '^FuzzSet$$' -fuzztime $(FUZZTIME) ./internal/rrcheck

# Runs the programs and the images against BIND, dig and the Internet.
homologation: build docker
	$(GO) run ./scripts/homologation

mock: dns-mock
	./$(BIN)/dns-mock -port 5533 -tls-port 8853 -doh-port 8443

demo: dns-compliance dns-mock
	bash scripts/demo.sh

run: dns-compliance
	./$(BIN)/dns-compliance $(ARGS)

clean:
	rm -rf $(BIN) coverage.out
