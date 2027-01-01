#!/usr/bin/env bash
# trouble2.sh <tree> <scratch>: the daemon is killed in the middle of a slow upload, and closes that run as cancelled when it
# starts again; then a bucket that refuses, one that doesn't answer for 40 seconds, and more operations that fail.
set -euo pipefail
# shellcheck source=tools/dev/live-console/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

reels=$(vault_id Reels)
broken=$(vault_id Broken)
budgeted=$(vault_id Budgeted)
photos=$(vault_id Photos)

printf 'reels slow:100000\n' > "$MODE"
head -c 20000000 /dev/urandom > "$MNT/reels/Small/film.mov"
vh vault sync "$reels" | top 1
sleep 4
vh vault sync runs "$reels" | top 3
sudo VHI_RUN="$VHI_RUN" bash "$HERE/inst.sh" restart --kill | cut -c1-80

printf 'broken deny\nbudgeted hang:40\n' > "$MODE"
sleep 2
for _ in 1 2 3; do
    vh vault sync "$broken" > /dev/null || true
    sleep 4
done
mkdir -p "$MNT/budgeted/X"
echo hi > "$MNT/budgeted/X/a.txt"
vh vault sync "$budgeted" > /dev/null || true
for i in 15 16 17 18 19 20 21; do refused vh fs mv "$photos" "/2026/IMG $i.bin" "/2026/IMG $((i + 10)).bin"; done
vh vault sync runs "$reels" | top 8
{ vh health || true; } | cut -c1-200
