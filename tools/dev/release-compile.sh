#!/usr/bin/env bash
# Compile the tree as the release package does (debian/rules: -O3, hardening, -Werror), without packaging it. The test
# builds compile at -O0, where GCC doesn't look for some warnings, so a release could fail on one that nothing had shown.
# Run it on Linux before `vlr cut`. It goes on after an error, to show them all.
#
# Usage: tools/dev/release-compile.sh [--changed BASE] [build dir, default build-o3]
#   --changed BASE   only the units that hold a source file changed since the commit BASE, or the source file of a changed
#                    header (PR CI, a minute or two); everything when debian/rules or this script changed. What a header
#                    does to other units only the full compile shows.
#   VH_BUILD_JOBS=<n> sets the compile jobs.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
base=""
if [[ ${1:-} == --changed ]]; then
  base=${2:?--changed needs a commit}
  shift 2
fi
build=${1:-build-o3}
jobs=(${VH_BUILD_JOBS:+-j "$VH_BUILD_JOBS"})

changed=""
if [[ -n $base ]]; then
  changed="$(git diff --name-only "$base" HEAD --)"
  if grep -qxE 'debian/rules|tools/dev/release-compile\.sh' <<<"$changed"; then
    base=""
  elif ! grep -qE '\.(cpp|hpp|h)$' <<<"$changed"; then
    echo "release-compile: no C++ changed since $base"
    exit 0
  fi
fi

# As in debian/rules.
export DEB_BUILD_MAINT_OPTIONS="hardening=+all optimize=-lto" DEB_CXXFLAGS_MAINT_STRIP=-O2
eval "$(dpkg-buildflags --export=sh)"

if [[ ! -f $build/build.ninja ]]; then
  meson setup "$build" --wrap-mode=nodownload --buildtype=plain --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
    -Doptimization=3 -Dwerror=true -Dpreview_cad=enabled -Dpreview_media=enabled -Dpreview_raw=enabled
fi
[[ -n $base ]] || exec ninja -C "$build" -k 0 "${jobs[@]}"

# The objects that hold a changed file: compiled from it, or from a unity file that includes it.
objects="$(CHANGED="$changed" python3 - "$build" <<'PY'
import json
import os
import re
import sys
from pathlib import Path

build, root = Path(sys.argv[1]).resolve(), Path.cwd().resolve()
wanted = set()
for name in os.environ["CHANGED"].splitlines():
    wanted.add(root / name)
    if name.endswith((".hpp", ".h")):
        wanted.add(root / re.sub(r"\.h(?:pp)?$", ".cpp", name.replace("/include/", "/src/")))
for entry in json.loads((build / "compile_commands.json").read_text(encoding="utf-8")):
    source = Path(entry["directory"], entry["file"]).resolve()
    held = {source}
    if "-unity" in source.name:
        held |= {Path(p).resolve() for p in re.findall(r'#include\s*[<"]([^>"]+)[>"]', source.read_text(encoding="utf-8"))}
    if held & wanted:
        print(entry["output"])
PY
)"
if [[ -z $objects ]]; then
  echo "release-compile: the package compiles none of the changed files"
  exit 0
fi
mapfile -t objects <<<"$objects"
echo "release-compile: ${#objects[@]} unit(s) hold what changed since $base"
exec ninja -C "$build" -k 0 "${jobs[@]}" "${objects[@]}"
