GO           ?= go
BIN          ?= bin
DOCKER       ?= docker
IMAGE_PREFIX ?= dns-toolkit
VERSION      ?= $(shell sed -n 's/^const Version = "\(.*\)"/\1/p' internal/version/version.go)

# Every directory in cmd/ is one independent program.
PROGRAMS := $(notdir $(wildcard cmd/*))
IMAGES   := $(PROGRAMS) bundle

.PHONY: all build $(PROGRAMS) test vet fmt check homologation demo mock run clean docker $(IMAGES:%=docker-%)

all: build

build: $(PROGRAMS)

# "make dnscompliance" builds only that program.
$(PROGRAMS):
	@mkdir -p $(BIN)
	$(GO) build -trimpath -ldflags "-s -w" -o $(BIN)/$@ ./cmd/$@
	@echo "built $(BIN)/$@ $(VERSION)"

# One image per program plus the bundle; "make docker-dnsmock" builds just one.
docker: $(IMAGES:%=docker-%)

$(IMAGES:%=docker-%): docker-%:
	$(DOCKER) build --target $* -t $(IMAGE_PREFIX)/$*:$(VERSION) -t $(IMAGE_PREFIX)/$*:latest .

test:
	$(GO) test -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

check: fmt vet test

# Runs the programs and the images against BIND, dig and the Internet.
homologation: build docker
	$(GO) run ./scripts/homologation

mock: dnsmock
	./$(BIN)/dnsmock -port 5533 -tls-port 8853 -doh-port 8443

demo: dnscompliance dnsmock
	bash scripts/demo.sh

run: dnscompliance
	./$(BIN)/dnscompliance $(ARGS)

clean:
	rm -rf $(BIN) coverage.out
