#!/bin/sh
# Build a fully static sipgrep with live capture through libpcap. The
# default build ("make") is static too and captures without libpcap; this
# one is for libpcap's full filter syntax.
#
# libpcap is built from source without dbus, rdma, libnl, bluetooth, usb and
# remote capture, so the only dependency left is libc, linked statically.
# Needs: git, gcc, make, autoconf, flex, bison, go.
#
#   scripts/build-static.sh [output]        (default: ./sipgrep)
#
# LIBPCAP_VERSION and BUILD_DIR can be set in the environment.
set -eu

LIBPCAP_VERSION=${LIBPCAP_VERSION:-1.10.5}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD_DIR=${BUILD_DIR:-$ROOT/build}
OUT=${1:-$ROOT/sipgrep}
SRC=$BUILD_DIR/libpcap-$LIBPCAP_VERSION
PREFIX=$BUILD_DIR/libpcap

if [ ! -f "$PREFIX/lib/libpcap.a" ] || [ "$(cat "$PREFIX/.version" 2>/dev/null)" != "$LIBPCAP_VERSION" ]; then
	rm -rf "$SRC" "$PREFIX"
	mkdir -p "$BUILD_DIR"
	git -c advice.detachedHead=false clone -q --depth 1 -b "libpcap-$LIBPCAP_VERSION" \
		https://github.com/the-tcpdump-group/libpcap.git "$SRC"
	(
		cd "$SRC"
		./autogen.sh >/dev/null 2>&1
		./configure --prefix="$PREFIX" --disable-shared --enable-ipv6 --without-dpdk --disable-dbus --disable-rdma --without-libnl \
			--disable-bluetooth --disable-usb --disable-netmap --disable-remote \
			--without-dag --without-septel --without-snf --without-turbocap \
			>/dev/null 2>&1
		make -j"$(nproc 2>/dev/null || echo 2)" >/dev/null
		make install >/dev/null
	)
	echo "$LIBPCAP_VERSION" > "$PREFIX/.version"
fi

VERSION=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)
cd "$ROOT"
rm -f "$OUT"
CGO_ENABLED=1 \
CGO_CFLAGS="-I$PREFIX/include" \
CGO_LDFLAGS="-L$PREFIX/lib" \
go build -trimpath -tags libpcap,netgo,osusergo \
	-ldflags "-s -w -linkmode external -extldflags -static -X github.com/sipcapture/sipgrep/internal/version.Commit=$VERSION" \
	-o "$OUT" ./cmd/sipgrep 2>&1 | grep -v -e 'statically linked applications requires at runtime' -e '^# github.com/sipcapture' -e ': in function ' || true
test -x "$OUT"
file "$OUT" 2>/dev/null || true
