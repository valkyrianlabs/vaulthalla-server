#!/usr/bin/env bash
# seed.sh <tree> <scratch>: a provider (the fake S3), four vaults with a bucket there and one without. Their keys are exported into
# the run directory, as a server with a key nobody saved has something to say about it.
set -euo pipefail
# shellcheck source=tools/dev/live-console/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The fake S3 checks no signature: the two words only have to be there.
printf 'not-a-secret\n' | vh api-key create fake --provider other --endpoint "http://127.0.0.1:$S3_PORT" --region us-east-1 \
    --access not-a-key 2>&1 | top 5
for name in Reels Archive Broken Budgeted; do
    vh vault create "$name" --s3 --api-key fake --bucket "${name,,}" --desc "$name of the studio" 2>&1 | top 12
    # Written by the daemon, for root only; down.sh removes it with the rest.
    vh vault keys export "$(vault_id "$name")" --output "$VHI_RUN/run/key-${name,,}.json" > /dev/null 2>&1
done
vh vault create Photos --local --desc "Family photos" | top 3
vh vault list
