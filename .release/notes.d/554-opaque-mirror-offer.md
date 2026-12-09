## Mirroring

- **Offering a vault to a linked server as an opaque copy (the handshake only).** The server that owns a vault's keys
  can offer it to a linked server with `vh mirror opaque offer <vault> --to <server>`. The other server would hold
  only its ciphertext, sizes, hashes, display name and the owner's node id and key fingerprint: never its keys, file
  names or paths. A super admin there sees the offer (`vh mirror opaque pending`, or the **Opaque copies** section of
  **Linked servers > Mirrors** in the web console) and accepts or declines it; nothing accepts an opaque copy on its
  own, whatever the keyed mirror's "accept every vault" setting says. The receiving server takes the owner's identity
  from the link the offer arrived on and checks the key fingerprint against the key it pinned when the servers were
  linked. An offer not answered within 7 days expires; the owner can cancel one before it is accepted.
- **No data flows to an opaque copy yet.** Accepting creates an empty opaque vault on the other server and records the
  link on both; sending the vault's objects and manifests, recovering from an opaque copy and removing an accepted
  copy come in later releases. While a vault has an open opaque copy offer or link, a planned switch of its core role
  and a take over are refused (`opaque_link_exists`), and a server that holds or is offered an opaque copy of a vault
  is not offered a keyed mirror of it too (`opaque_already_held`).
- Who may offer: the vault's owner, a super admin, or an admin whose role holds the new permission **Offer vaults as
  opaque copies** (`admin.mirror.offer_opaque`, held by super admins) together with the right to edit the vault and
  assign its vault roles to that server. Never an agent. Through the web console's API, offering asks for the same
  confirmation as attaching a bucket to a vault. The owner states how many manifest generations a copy keeps:
  `vaults.opaque.retained_generations` in `config.yaml` (default 5), or `--retention` per offer; the other server keeps
  that many, or fewer if its own `vaults.opaque.max_retained_generations` is lower.
- Both servers must run this release: a linked server now says in its hello which of these capabilities it has, and
  an offer to an older one is refused (`opaque_not_supported`).
