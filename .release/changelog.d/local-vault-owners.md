- User JSON (`User`, `SessionUser`, `UserSummary`) gains `remote`, `home_node`, `home_id` and `home_node_name`.
- Refuse a remote account as the owner of a new, recovered or transferred vault (`ops::vaults::requireLocalOwner`).
- Add migration 176: trigger `vh_identity_track_peer` reloads remote accounts when their linked server is linked,
  renamed or unlinked.
