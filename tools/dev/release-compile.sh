#!/usr/bin/env bash
# Compile the tree as the release package does (debian/rules: -O3, hardening, -Werror), without packaging it. PR CI and
# the test builds compile at -O0, where GCC doesn't look for some warnings, so a release could fail on one that nothing
# had shown. Run it on Linux before `vlr cut`. It goes on after an error, to show them all.
#
# Usage: tools/dev/release-compile.sh [build dir, default build-o3]      VH_BUILD_JOBS=<n> sets the compile jobs.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
build=${1:-build-o3}

# As in debian/rules.
export DEB_BUILD_MAINT_OPTIONS="hardening=+all optimize=-lto" DEB_CXXFLAGS_MAINT_STRIP=-O2
eval "$(dpkg-buildflags --export=sh)"

if [[ ! -f $build/build.ninja ]]; then
  meson setup "$build" --wrap-mode=nodownload --buildtype=plain --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
    -Doptimization=3 -Dwerror=true -Dpreview_cad=enabled -Dpreview_media=enabled -Dpreview_raw=enabled
fi
exec ninja -C "$build" -k 0 ${VH_BUILD_JOBS:+-j "$VH_BUILD_JOBS"}
