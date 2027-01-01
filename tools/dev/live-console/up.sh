#!/usr/bin/env bash
# up.sh <tree> <scratch>: starts the private daemon. BUILD: the build directory (default <tree>/build).
set -euo pipefail
# shellcheck source=tools/dev/live-console/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

sudo VHI_RUN="$VHI_RUN" VHI_ORIGIN="$VHI_ORIGIN" bash "$HERE/inst.sh" up "${BUILD:-$TREE/build}" "${DEVICE_PORT:-36982}"
