## Releases

Each release now carries `SHA256SUMS.minisig`, a minisign signature of `SHA256SUMS` made with a dedicated
release-signing key (key id `8AFA8F425EA5D71E`). The key and the two commands that check a download are in the README under
"Verify a release"; the key is also published at <https://keys.valkyrianlabs.com/minisign/8AFA8F425EA5D71E.pub>. A release is not
published unless its signature verifies.
