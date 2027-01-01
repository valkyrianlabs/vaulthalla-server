#!/usr/bin/env bash
# act1.sh <tree> <scratch>: an ordinary day. Files in every vault, a sync of each minute, nothing wrong.
set -euo pipefail
# shellcheck source=tools/dev/live-console/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

buckets=()
for name in Reels Archive Broken Budgeted; do buckets+=("$(vault_id "$name")"); done
for id in "${buckets[@]}"; do
    vh vault sync set "$id" --sync-strategy mirror --s3-budget-preset unlimited --interval 60 2>&1 | top 1
done
mk reels/Small 25 clip
mk photos/2026 40 IMG
mk archive/Old 15 tape
mk broken/In 6 doc
mk budgeted/Big 12 part
vh vault sync "${buckets[0]}" | top 3
vh vault sync "${buckets[1]}" | top 3
sleep 6
for id in "${buckets[@]}"; do vh vault sync runs "$id"; done
