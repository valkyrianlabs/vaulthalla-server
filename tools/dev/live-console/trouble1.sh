#!/usr/bin/env bash
# trouble1.sh <tree> <scratch>: a bucket that refuses (403), one that is overloaded (503), a vault that reaches its limit of
# requests, and file operations that fail because the name is taken.
set -euo pipefail
# shellcheck source=tools/dev/live-console/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

archive=$(vault_id Archive)
broken=$(vault_id Broken)
budgeted=$(vault_id Budgeted)
photos=$(vault_id Photos)

printf 'archive deny\nbroken e500\n' > "$MODE"
mk archive/Old 4 new
mk broken/In 3 memo
vh vault sync set "$budgeted" --s3-budget-put 2 | top 1
mk budgeted/Big 9 more
for _ in 1 2 3 4; do
    for id in "$archive" "$broken" "$budgeted"; do vh vault sync "$id" > /dev/null || true; done
    sleep 4
done

for i in 1 2 3; do refused vh fs mv "$photos" "/2026/IMG $i.bin" "/2026/IMG $((i + 10)).bin"; done
refused vh fs cp "$photos" "/2026/IMG 5.bin" "/2026/IMG 6.bin"
refused vh fs rename "$photos" "/2026/IMG 7.bin" "IMG 8.bin"

for id in "$archive" "$broken" "$budgeted"; do vh vault sync runs "$id"; done
# These exit with the state of the server, which is the point here.
vh health || true
vh health events
