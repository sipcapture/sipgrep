# sipgrep build targets
#
#   make                  build for this system with cgo and libpcap (default)
#   make nolibpcap        this system without libpcap and cgo: Linux captures
#                         with AF_PACKET, macOS and the BSDs with /dev/bpf
#   make afpacket         same as nolibpcap (Linux name)
#   make static           Linux: static binary with libpcap built from source
#   make cross            every platform below that builds without cgo, in dist/
#   make linux | darwin | windows | freebsd | openbsd | netbsd | solaris | illumos
#   make platforms        list the cross build platforms and what they capture
#   make test             tests of the default build and of the build without libpcap
#
# Cross builds don't use cgo, so libpcap isn't linked: Linux captures with
# AF_PACKET, macOS, FreeBSD, OpenBSD, NetBSD and DragonFly with /dev/bpf.
# Solaris, illumos and Windows builds read capture files (-I) and HEP (-L)
# but can't open devices: for live capture there run "make" on that system
# with libpcap installed (Npcap SDK and a C compiler on Windows).

GO      ?= go
BIN     ?= sipgrep
DIST    ?= dist
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X github.com/sipcapture/sipgrep/internal/version.Commit=$(COMMIT)
GOBUILD  = $(GO) build -trimpath -ldflags "$(LDFLAGS)"

LINUX_PLATFORMS   := linux/amd64 linux/arm64 linux/386 linux/arm linux/ppc64le linux/s390x linux/riscv64 linux/mips64le
DARWIN_PLATFORMS  := darwin/amd64 darwin/arm64
WINDOWS_PLATFORMS := windows/amd64 windows/arm64
FREEBSD_PLATFORMS := freebsd/amd64 freebsd/arm64 dragonfly/amd64
OPENBSD_PLATFORMS := openbsd/amd64 openbsd/arm64
NETBSD_PLATFORMS  := netbsd/amd64
SOLARIS_PLATFORMS := solaris/amd64
ILLUMOS_PLATFORMS := illumos/amd64
PLATFORMS := $(LINUX_PLATFORMS) $(DARWIN_PLATFORMS) $(WINDOWS_PLATFORMS) $(FREEBSD_PLATFORMS) \
	$(OPENBSD_PLATFORMS) $(NETBSD_PLATFORMS) $(SOLARIS_PLATFORMS) $(ILLUMOS_PLATFORMS)

# dist/sipgrep-<os>-<arch>[.exe]
out = $(DIST)/sipgrep-$(subst /,-,$(1))$(if $(filter windows/%,$(1)),.exe)

.PHONY: all build nolibpcap afpacket static cross platforms test test-pcapcompare vet clean FORCE \
	linux darwin windows freebsd openbsd netbsd solaris illumos

all: build

build:
	$(GOBUILD) -o $(BIN) ./cmd/sipgrep

nolibpcap afpacket:
	CGO_ENABLED=0 $(GOBUILD) -tags netgo,osusergo -o $(BIN) ./cmd/sipgrep

static:
	scripts/build-static.sh $(BIN)

define cross_rule
$(call out,$(1)): FORCE
	@mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=$(word 1,$(subst /, ,$(1))) GOARCH=$(word 2,$(subst /, ,$(1))) \
		$$(GOBUILD) -tags netgo,osusergo -o $$@ ./cmd/sipgrep
endef
$(foreach p,$(PLATFORMS),$(eval $(call cross_rule,$(p))))

cross:   $(foreach p,$(PLATFORMS),$(call out,$(p)))
linux:   $(foreach p,$(LINUX_PLATFORMS),$(call out,$(p)))
darwin:  $(foreach p,$(DARWIN_PLATFORMS),$(call out,$(p)))
windows: $(foreach p,$(WINDOWS_PLATFORMS),$(call out,$(p)))
freebsd: $(foreach p,$(FREEBSD_PLATFORMS),$(call out,$(p)))
openbsd: $(foreach p,$(OPENBSD_PLATFORMS),$(call out,$(p)))
netbsd:  $(foreach p,$(NETBSD_PLATFORMS),$(call out,$(p)))
solaris: $(foreach p,$(SOLARIS_PLATFORMS),$(call out,$(p)))
illumos: $(foreach p,$(ILLUMOS_PLATFORMS),$(call out,$(p)))

platforms:
	@for p in $(LINUX_PLATFORMS); do echo "$$p	live capture with AF_PACKET (no libpcap)"; done
	@for p in $(DARWIN_PLATFORMS) $(FREEBSD_PLATFORMS) $(OPENBSD_PLATFORMS) $(NETBSD_PLATFORMS); do echo "$$p	live capture with /dev/bpf (no libpcap)"; done
	@for p in $(SOLARIS_PLATFORMS) $(ILLUMOS_PLATFORMS) $(WINDOWS_PLATFORMS); do echo "$$p	files and HEP only; build natively with 'make' for live capture"; done

test:
	$(GO) test ./...
	CGO_ENABLED=0 $(GO) test ./...
	$(GO) test -tags nolibpcap ./internal/capture/ ./internal/pcapfilter/

# compares the pure Go filter compiler with libpcap (needs libpcap-dev)
test-pcapcompare:
	$(GO) test -tags pcapcompare ./internal/pcapfilter/

vet:
	$(GO) vet -composites=false ./...
	CGO_ENABLED=0 $(GO) vet -composites=false ./...

clean:
	rm -rf $(BIN) $(DIST)

FORCE:
