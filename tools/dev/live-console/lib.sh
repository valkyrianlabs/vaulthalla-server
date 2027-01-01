#!/usr/bin/env bash
# What the scripts of this directory share; each sources it with its own arguments: <tree> <scratch>.
#   tree      the server checkout that was built (the daemon and web/)
#   scratch   a private directory for logs, pictures, the signed-in session and the fault modes of the fake S3
# shellcheck disable=SC2034  # used by the scripts that source this
set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: ${0##*/} <tree> <scratch>" >&2
    exit 64
fi
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TREE=$(cd "$1" && pwd)
mkdir -p "$2"
SCRATCH=$(cd "$2" && pwd)

# The daemon's test mode wants its run directory directly under /tmp/.
export VHI_RUN=${VHI_RUN:-/tmp/vhi_console}
WEB_PORT=${WEB_PORT:-3390}
PROXY_PORT=${PROXY_PORT:-3391}
S3_PORT=${S3_PORT:-3392}
export VHI_ORIGIN=http://localhost:$PROXY_PORT
MNT=$VHI_RUN/mnt
# One line per bucket, read on every request: "<bucket> <mode>" (fakes3.py).
MODE=$SCRATCH/mode

vh() { "$VHI_RUN/vh-admin" "$@"; }

# Shows the first lines of an answer and reads the rest, so that a closed pipe isn't taken for a failure.
top() { sed -n "1,$1p"; }

# For what is meant to fail: its last line, and on.
refused() { { "$@" 2>&1 || true; } | tail -n 1; }

vault_id() {
    vh vault list --json | python3 -c '
import json, sys
data = json.load(sys.stdin)
rows = data if isinstance(data, list) else data.get("vaults", data.get("data", []))
print(next(v["id"] for v in rows if v.get("name") == sys.argv[1]))' "$1"
}

# mk <folder in the mount> <how many> <name>: files of 20 to 920 KiB.
mk() {
    local n
    mkdir -p "$MNT/$1"
    for ((n = 1; n <= $2; n++)); do
        head -c $(((RANDOM % 900 + 20) * 1024)) /dev/urandom > "$MNT/$1/$3 $n.bin" || echo "not written: $1/$3 $n.bin" >&2
    done
}
