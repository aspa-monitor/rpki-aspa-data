#!/usr/bin/env bash
# Build a pinned rpki-client-portable, linked against a pinned LibreSSL, from OpenBSD release tarballs.
#
#   scripts/build-rpki-client.sh <install-prefix>
#
# rpki-client needs libtls (LibreSSL or libretls). Ubuntu 24.04 and 26.04 package neither, and their own
# rpki-client packages are older, so the workflow builds both from source (a few minutes) and caches the result.
# LibreSSL is installed under <install-prefix>/libressl (found at run time through an rpath), so nothing on the
# system changes.
# To upgrade: change the VERSION / SHA256 pairs (from https://ftp.openbsd.org/pub/OpenBSD/rpki-client/SHA256 and
# https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/SHA256), and copy the new release's *.tal and *.constraints into
# config/tals/ if they changed.
set -euo pipefail

RPKI_CLIENT_VERSION=9.9
RPKI_CLIENT_SHA256=24985845b7283b071942c9fa44598517461211ee32a690a219ba81a14835e8c8
LIBRESSL_VERSION=4.4.1
LIBRESSL_SHA256=290cdf1b53c086255dc302f118b98602a444e9ae6d11e9bfdd8c9b1b60aa3a22
PREFIX=${1:?usage: build-rpki-client.sh <install-prefix>}
MIRROR=https://ftp.openbsd.org/pub/OpenBSD
JOBS=$(nproc 2>/dev/null || sysctl -n hw.ncpu)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

fetch() {  # fetch <url> <sha256> <file>
  curl -sSfL --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c -
}

fetch "$MIRROR/LibreSSL/libressl-${LIBRESSL_VERSION}.tar.gz" "$LIBRESSL_SHA256" libressl.tar.gz
tar xzf libressl.tar.gz
(
  cd "libressl-${LIBRESSL_VERSION}"
  ./configure --prefix="$PREFIX/libressl" >/dev/null
  make -j"$JOBS" >/dev/null
  make install >/dev/null
)

fetch "$MIRROR/rpki-client/rpki-client-${RPKI_CLIENT_VERSION}.tar.gz" "$RPKI_CLIENT_SHA256" rpki-client.tar.gz
tar xzf rpki-client.tar.gz
cd "rpki-client-${RPKI_CLIENT_VERSION}"
L="$PREFIX/libressl"
./configure --prefix="$PREFIX" --with-rsync=rsync --with-user="$(id -un)" \
  --with-openssl-cflags="-I$L/include" --with-openssl-ldflags="-L$L/lib -Wl,-rpath,$L/lib -lcrypto" \
  --with-libtls-cflags="-I$L/include" --with-libtls-ldflags="-L$L/lib -Wl,-rpath,$L/lib -ltls -lssl -lcrypto" \
  >/dev/null || { tail -n 40 config.log; exit 1; }
make -j"$JOBS" >/dev/null
make install >/dev/null
"$PREFIX/sbin/rpki-client" -V
ldd "$PREFIX/sbin/rpki-client" | grep -E 'ssl|crypto|tls' 
