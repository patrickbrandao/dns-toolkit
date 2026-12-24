GO           ?= go
BIN          ?= bin
DOCKER       ?= docker
IMAGE_PREFIX ?= dns-toolkit
FYNE         ?= $(GO) run fyne.io/tools/cmd/fyne@v1.7.5
VERSION      ?= $(shell sed -n 's/^const Version = "\(.*\)"/\1/p' internal/version/version.go)

# Every directory in cmd/ is one independent program.
PROGRAMS := $(notdir $(wildcard cmd/*))
IMAGES   := $(PROGRAMS) bundle

.PHONY: all build $(PROGRAMS) test vet fmt check demo mock run clean docker $(IMAGES:%=docker-%) \
        desktop desktop-check desktop-package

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

# The desktop app is a separate module: it needs CGO and the Fyne library.
desktop:
	@mkdir -p $(BIN)
	cd apps/dnsmonitor-desktop && $(GO) build -trimpath -ldflags "-s -w" -o $(abspath $(BIN))/ .
	@echo "built $(BIN)/dnsmonitor-desktop $(VERSION)"

desktop-check:
	cd apps/dnsmonitor-desktop && $(GO) vet ./... && $(GO) test -count=1 ./...

# Creates the installable package of the current system in dist/.
desktop-package:
	@mkdir -p dist
	cd dist && $(FYNE) package --source-dir ../apps/dnsmonitor-desktop --app-version $(VERSION)

test:
	$(GO) test -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

check: fmt vet test

mock: dnsmock
	./$(BIN)/dnsmock -port 5533 -tls-port 8853 -doh-port 8443

demo: dnscompliance dnsmock
	bash scripts/demo.sh

run: dnscompliance
	./$(BIN)/dnscompliance $(ARGS)

clean:
	rm -rf $(BIN) coverage.out
