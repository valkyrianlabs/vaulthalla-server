- Propagate failed version requests from the manifest reader's fallbacks (vl-vaultfmt): a transport or HTTP failure
  while listing the root's versions (current root missing or not authentic) or a pinned segment's versions now fails
  the read instead of reporting nothing retained, so vault recovery refuses (writes nothing) instead of a blind
  rebuild.
- Report a ListObjectVersions that the provider does not implement (HTTP 501 or NotImplemented, as Cloudflare R2
  answers) as storage::s3::VersionListingUnsupported; ManifestStore maps it to an empty listing (no version history),
  every other failure throws, as the ObjectStore contract now states.
- Bump vl-vaultfmt to 4b35b29 (0.4.1, untagged), which also brings 0.4.1's typed PutOutcomeUnknown for a
  version_log root PUT of unknown outcome and the refusal to seal with an all-zero salt.
