#!/bin/sh
# Build .deb and .rpm packages from a sipgrep binary (normally the static one
# from scripts/build-static.sh, so the packages have no runtime dependencies).
# Needs: dpkg-deb, rpmbuild.
#
#   scripts/build-packages.sh <binary> <amd64|arm64> [outdir]   (default: ./dist)
#
# The package version is taken from the environment:
#   VERSION  upstream version, e.g. 3.0.1 (default: Version in internal/version)
#   RELEASE  package release, e.g. 1 or 0.git20261202.9b6eeac (default: 1)
set -eu

BIN=${1:?usage: build-packages.sh <binary> <amd64|arm64> [outdir]}
ARCH=${2:?usage: build-packages.sh <binary> <amd64|arm64> [outdir]}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUTDIR=${3:-$ROOT/dist}
VERSION=${VERSION:-$(sed -n 's/^[[:space:]]*Version[[:space:]]*=[[:space:]]*"\(.*\)"/\1/p' "$ROOT/internal/version/version.go")}
RELEASE=${RELEASE:-1}

NAME=sipgrep
MAINTAINER="sipcapture <support@sipcapture.org>"
HOMEPAGE=https://github.com/sipcapture/sipgrep
SUMMARY="Terminal tool to capture, display and troubleshoot SIP signaling"
DESCRIPTION="sipgrep displays SIP calls message flows from the terminal. It
captures live traffic or reads pcap files, draws call flow diagrams, shows
raw messages, RTP stream statistics and decrypts SIP over TLS. Version 3 is a
Go port of sngrep, built as a single static binary."

case $ARCH in
amd64) RPMARCH=x86_64 ;;
arm64) RPMARCH=aarch64 ;;
*) echo "unknown arch $ARCH" >&2; exit 1 ;;
esac

case $BIN in /*) ;; *) BIN=$(pwd)/$BIN ;; esac
mkdir -p "$OUTDIR"
OUTDIR=$(cd "$OUTDIR" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# Common file tree
STAGE=$WORK/root
install -D -m 0755 "$BIN" "$STAGE/usr/bin/sipgrep"
install -D -m 0644 "$ROOT/config/sipgreprc" "$STAGE/etc/sipgreprc"
install -D -m 0644 "$ROOT/README.md" "$STAGE/usr/share/doc/$NAME/README.md"
install -D -m 0644 "$ROOT/NOTICE" "$STAGE/usr/share/doc/$NAME/NOTICE"
install -D -m 0644 "$ROOT/COPYING" "$STAGE/usr/share/doc/$NAME/copyright"
install -D -m 0644 "$ROOT/MIGRATING.md" "$STAGE/usr/share/doc/$NAME/MIGRATING.md"
mkdir -p "$STAGE/usr/share/man/man1"
gzip -9n < "$ROOT/docs/sipgrep.1" > "$STAGE/usr/share/man/man1/sipgrep.1.gz"
chmod 0644 "$STAGE/usr/share/man/man1/sipgrep.1.gz"
install -D -m 0644 "$ROOT/completions/sipgrep.bash" "$STAGE/usr/share/bash-completion/completions/sipgrep"
install -D -m 0644 "$ROOT/completions/sipgrep.fish" "$STAGE/usr/share/fish/vendor_completions.d/sipgrep.fish"

# --- deb ---
DEB=$WORK/deb
cp -a "$STAGE" "$DEB"
install -D -m 0644 "$ROOT/completions/_sipgrep" "$DEB/usr/share/zsh/vendor-completions/_sipgrep"
mkdir -p "$DEB/DEBIAN"
echo /etc/sipgreprc > "$DEB/DEBIAN/conffiles"
{
	echo "Package: $NAME"
	echo "Version: $VERSION-$RELEASE"
	echo "Architecture: $ARCH"
	echo "Maintainer: $MAINTAINER"
	echo "Installed-Size: $(du -sk "$STAGE" | cut -f1)"
	echo "Section: net"
	echo "Priority: optional"
	echo "Homepage: $HOMEPAGE"
	echo "Description: $SUMMARY"
	echo "$DESCRIPTION" | sed 's/^/ /'
} > "$DEB/DEBIAN/control"
DEBFILE=$OUTDIR/${NAME}_${VERSION}-${RELEASE}_${ARCH}.deb
dpkg-deb --root-owner-group -Zxz --build "$DEB" "$DEBFILE" >/dev/null
echo "$DEBFILE"

# --- rpm ---
TOP=$WORK/rpmbuild
install -D -m 0644 "$ROOT/completions/_sipgrep" "$STAGE/usr/share/zsh/site-functions/_sipgrep"
mkdir -p "$TOP/SPECS"
cat > "$TOP/SPECS/$NAME.spec" <<EOF
Name:      $NAME
Version:   $VERSION
Release:   $RELEASE
Summary:   $SUMMARY
License:   GPL-3.0-or-later
URL:       $HOMEPAGE
Packager:  $MAINTAINER
Group:     Applications/Internet
AutoReqProv: no

%description
$DESCRIPTION

%install
cp -a $STAGE/. %{buildroot}/

%files
%attr(0755,root,root) /usr/bin/sipgrep
%config(noreplace) %attr(0644,root,root) /etc/sipgreprc
%doc /usr/share/doc/$NAME/README.md
%doc /usr/share/doc/$NAME/NOTICE
%doc /usr/share/doc/$NAME/MIGRATING.md
%attr(0644,root,root) /usr/share/man/man1/sipgrep.1.gz
%attr(0644,root,root) /usr/share/bash-completion/completions/sipgrep
%attr(0644,root,root) /usr/share/fish/vendor_completions.d/sipgrep.fish
%attr(0644,root,root) /usr/share/zsh/site-functions/_sipgrep
%license /usr/share/doc/$NAME/copyright
EOF
rpmbuild -bb --quiet \
	--define "_topdir $TOP" \
	--define "_rpmdir $OUTDIR" \
	--define "_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm" \
	--define "debug_package %{nil}" \
	--define "__strip /bin/true" \
	--define "_build_id_links none" \
	--target "$RPMARCH" \
	"$TOP/SPECS/$NAME.spec"
echo "$OUTDIR/$NAME-$VERSION-$RELEASE.$RPMARCH.rpm"
