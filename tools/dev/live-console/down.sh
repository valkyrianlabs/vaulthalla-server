#!/usr/bin/env bash
# down.sh <tree> <scratch>: stops what web.sh started, then the daemon, with its database and run directory. The scratch
# directory stays: remove it yourself, it holds the session of a signed-in admin.
set -euo pipefail
# shellcheck source=tools/dev/live-console/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if [[ -s $SCRATCH/pids ]]; then
    while read -r name pid; do
        # Only the process that was started: a number can be somebody else's by now.
        [[ -r /proc/$pid/cmdline ]] || continue
        cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline")
        if [[ $cmdline == *"$name"* ]]; then kill "$pid"; fi
    done < "$SCRATCH/pids"
    rm -f "$SCRATCH/pids"
fi
sudo VHI_RUN="$VHI_RUN" bash "$HERE/inst.sh" down
