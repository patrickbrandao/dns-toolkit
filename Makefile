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
        desktop desktop-package mobile-android mobile-ios mobile-iossimulator apps-check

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

# The graphical apps are a separate module: they need CGO and the Fyne library.
desktop:
	@mkdir -p $(BIN)
	cd apps/dnsmonitor-desktop && $(GO) build -trimpath -ldflags "-s -w" -o $(abspath $(BIN))/ .
	@echo "built $(BIN)/dnsmonitor-desktop $(VERSION)"

apps-check:
	cd apps && $(GO) vet ./... && $(GO) test -count=1 ./...

# Creates the installable package of the current system in dist/.
desktop-package:
	@mkdir -p dist
	cd dist && $(FYNE) package --source-dir ../apps/dnsmonitor-desktop --app-version $(VERSION)

# android needs the NDK in ANDROID_NDK_HOME; ios and iossimulator need Xcode,
# and ios also a signing certificate and profile.
mobile-android mobile-ios mobile-iossimulator: mobile-%:
	@mkdir -p dist/mobile
	cd dist/mobile && $(FYNE) package --target $* --source-dir ../../apps/dnsmonitor-mobile --app-version $(VERSION)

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
