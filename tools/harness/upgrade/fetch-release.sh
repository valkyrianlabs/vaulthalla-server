#!/usr/bin/env bash
# fetch-release.sh VERSION DIR: the packages the upgrade rehearsal starts from, from the public GitHub releases.
#   DIR/VERSION/  vaulthalla and its preview packages, checked against the release's SHA256SUMS
#   DIR/common/   what they depend on outside Ubuntu: the price bot, the pdfium library and the archive keyring
# Needs gh (signed in) and dpkg-deb. Nothing is installed.
set -euo pipefail
version="${1:?usage: fetch-release.sh VERSION DIR}" dir="${2:?usage: fetch-release.sh VERSION DIR}"
org=valkyrianlabs
mkdir -p "$dir/$version" "$dir/common"

release="$(mktemp -d)"
trap 'rm -rf "$release"' EXIT
gh release download "v$version" -R "$org/vaulthalla-server" -D "$release" -p '*_amd64.deb' -p 'SHA256SUMS*'
(cd "$release" && sha256sum --ignore-missing -c SHA256SUMS)
find "$release" -name '*_amd64.deb' ! -name '*dbgsym*' -exec mv {} "$dir/$version/" \;

have() { compgen -G "$dir/common/$1_*.deb" >/dev/null; }
have vaulthalla-price-bot || gh release download -R "$org/vaulthalla-price-bot" -D "$dir/common" -p '*_amd64.deb'
have libpdfium8059 || gh release download -R "$org/pdfium" -D "$dir/common" -p 'libpdfium8059_*_amd64.deb'
if ! have vaulthalla-archive-keyring; then
    echo "The archive keyring comes from the APT repository only. On a host that has it installed:" >&2
    echo "    dpkg-repack vaulthalla-archive-keyring   # then move the .deb to $dir/common" >&2
    exit 1
fi
ls -l "$dir/$version" "$dir/common"
