#!/usr/bin/env bash
# Build a pinned rpki-client-portable from the OpenBSD release tarball.
#
#   scripts/build-rpki-client.sh <install-prefix>
#
# Ubuntu 24.04 (the runner image, pinned for libretls-dev) ships rpki-client 9.0, which is too old, so the
# workflow builds the version below from source (about a minute) and caches the result.
# To upgrade: change VERSION and SHA256 (from https://ftp.openbsd.org/pub/OpenBSD/rpki-client/SHA256),
# and copy the new release's *.tal and *.constraints into config/tals/ if they changed.
set -euo pipefail

VERSION=9.9
SHA256=24985845b7283b071942c9fa44598517461211ee32a690a219ba81a14835e8c8
PREFIX=${1:?usage: build-rpki-client.sh <install-prefix>}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
curl -sSfL --retry 3 -o rpki-client.tar.gz "https://ftp.openbsd.org/pub/OpenBSD/rpki-client/rpki-client-${VERSION}.tar.gz"
echo "${SHA256}  rpki-client.tar.gz" | sha256sum -c -
tar xzf rpki-client.tar.gz
cd "rpki-client-${VERSION}"
./configure --prefix="$PREFIX" --with-rsync=rsync --with-user="$(id -un)" >/dev/null
make -j"$(nproc)" >/dev/null
make install >/dev/null
"$PREFIX/sbin/rpki-client" -V
