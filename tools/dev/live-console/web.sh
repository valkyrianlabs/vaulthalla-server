#!/usr/bin/env bash
# web.sh <tree> <scratch>: starts the built console, a proxy before it and the daemon, and the fake S3. Their process ids go
# to <scratch>/pids, for down.sh.
set -euo pipefail
# shellcheck source=tools/dev/live-console/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

port_of() { sed -n "s/^$1:.*[ ,]port: \([0-9]*\).*/\1/p" "$VHI_RUN/config.yaml"; }
WS=$(port_of websocket_server)
HTTP=$(port_of http_preview_server)
[[ -n $WS && -n $HTTP ]] || { echo "web.sh: no ports in $VHI_RUN/config.yaml: run up.sh first" >&2; exit 1; }
[[ -d $TREE/web/.next ]] || { echo "web.sh: $TREE/web is not built: pnpm --dir web build" >&2; exit 1; }
[[ ! -s $SCRATCH/pids ]] || { echo "web.sh: $SCRATCH/pids exists: run down.sh first" >&2; exit 1; }

# No job control here, so setsid doesn't fork and $! is the program itself.
start() {
    local name=$1
    shift
    setsid "$@" > "$SCRATCH/$name.log" 2>&1 < /dev/null &
    echo "$name $!" >> "$SCRATCH/pids"
}

touch "$MODE"
start next node "$TREE/web/node_modules/next/dist/bin/next" start "$TREE/web" -H 127.0.0.1 -p "$WEB_PORT"
start caddy env STORE="$SCRATCH/caddy" PROXY="$PROXY_PORT" WS="$WS" HTTP="$HTTP" WEB="$WEB_PORT" \
    caddy run --config "$HERE/Caddyfile" --adapter caddyfile
start fakes3 python3 "$HERE/fakes3.py" "$TREE" "$S3_PORT" "$MODE"
echo "the console: $VHI_ORIGIN"
