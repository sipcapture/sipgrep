# sipgrep build targets
#
#   make                  build for this system without cgo: a static binary
#                         that captures with AF_PACKET on Linux, /dev/bpf
#                         on macOS and the BSDs and Npcap on Windows (libpcap
#                         only on Solaris/illumos, where there is no capture
#                         of our own)
#   make libpcap          build with cgo and the system libpcap, for its full
#                         filter syntax (gateway, broadcast, mpls, vxlan...)
#   make static-libpcap   Linux: static binary with libpcap built from source
#   make cross            every platform below, without cgo, in dist/
#   make linux | darwin | windows | freebsd | openbsd | netbsd | solaris | illumos
#   make platforms        list the cross build platforms and what they capture
#   make test             tests of the default and of the libpcap build
#
# Builds without cgo are static on Linux, FreeBSD, NetBSD and DragonFly;
# on macOS and OpenBSD the system requires linking its libc. Windows
# amd64 and 386 builds need no cgo nor the Npcap SDK: they load Npcap's
# wpcap.dll at run time, so they capture live where Npcap is installed
# (https://npcap.com) and read files and HEP without it. Windows arm64,
# Solaris and illumos builds without cgo read capture files (-I) and HEP
# (-L) only: for live capture on Solaris and illumos run "make libpcap"
# there.

GO      ?= go
BIN     ?= sipgrep
DIST    ?= dist
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X github.com/sipcapture/sipgrep/internal/version.Commit=$(COMMIT)
GOBUILD  = $(GO) build -trimpath -ldflags "$(LDFLAGS)"

LINUX_PLATFORMS   := linux/amd64 linux/arm64 linux/386 linux/arm linux/ppc64le linux/s390x linux/riscv64 linux/mips64le
DARWIN_PLATFORMS  := darwin/amd64 darwin/arm64
WINDOWS_PLATFORMS := windows/amd64 windows/386 windows/arm64
FREEBSD_PLATFORMS := freebsd/amd64 freebsd/arm64 dragonfly/amd64
OPENBSD_PLATFORMS := openbsd/amd64 openbsd/arm64
NETBSD_PLATFORMS  := netbsd/amd64
SOLARIS_PLATFORMS := solaris/amd64
ILLUMOS_PLATFORMS := illumos/amd64
PLATFORMS := $(LINUX_PLATFORMS) $(DARWIN_PLATFORMS) $(WINDOWS_PLATFORMS) $(FREEBSD_PLATFORMS) \
	$(OPENBSD_PLATFORMS) $(NETBSD_PLATFORMS) $(SOLARIS_PLATFORMS) $(ILLUMOS_PLATFORMS)

# dist/sipgrep-<os>-<arch>[.exe]
out = $(DIST)/sipgrep-$(subst /,-,$(1))$(if $(filter windows/%,$(1)),.exe)

.PHONY: all build nolibpcap afpacket libpcap static static-libpcap cross platforms test test-pcapcompare vet clean FORCE \
	linux darwin windows freebsd openbsd netbsd solaris illumos

all: build

# systems with no capture of our own default to libpcap
ifeq ($(OS),Windows_NT)
UNAME := Windows_NT
else
UNAME := $(shell uname -s 2>/dev/null)
endif
ifneq ($(filter SunOS,$(UNAME)),)
DEFAULT := libpcap
else
DEFAULT := nolibpcap
endif

build: $(DEFAULT)

nolibpcap afpacket:
	CGO_ENABLED=0 $(GOBUILD) -tags netgo,osusergo -o $(BIN) ./cmd/sipgrep

libpcap:
	CGO_ENABLED=1 $(GOBUILD) -tags libpcap -o $(BIN) ./cmd/sipgrep

static static-libpcap:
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
	@for p in windows/amd64 windows/386; do echo "$$p	live capture with Npcap, loaded at run time (no cgo, no SDK)"; done
	@echo "windows/arm64	files and HEP only"
	@for p in $(SOLARIS_PLATFORMS) $(ILLUMOS_PLATFORMS); do echo "$$p	files and HEP only; build natively with 'make libpcap' for live capture"; done

test:
	$(GO) test ./...
	CGO_ENABLED=0 $(GO) test ./...
	$(GO) test -tags libpcap ./...

# compares the pure Go filter compiler with libpcap (needs libpcap-dev)
test-pcapcompare:
	$(GO) test -tags pcapcompare ./internal/pcapfilter/

vet:
	$(GO) vet -composites=false ./...
	$(GO) vet -composites=false -tags libpcap ./...

clean:
	rm -rf $(BIN) $(DIST)

FORCE:
