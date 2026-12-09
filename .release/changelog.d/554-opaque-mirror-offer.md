- Add the opaque copy offer handshake: `vh mirror opaque offer | cancel | info | list | pending | accept | decline`,
  ws `mirror.opaque.*` (contract models OpaqueMirrorLink, OpaqueCopyBoundary) and the peer wire commands
  `peer.opaque.offer | answer | cancel`, every message built and parsed against one member allowlist
  (mirror/opaque/Wire.hpp). Accepting creates an empty opaque vault on the host; no objects or manifests are sent yet
  (#554).
- Ask the keys step-up for mirror.opaque.offer in the web console, bound to the vault (mirror.opaque.offer:<vault>),
  as vault.remote.attach does; pass the offer's retention to the host's opaque store on accept (#554).
- Take the opaque copy's key owner from the link's authenticated peer row and check its key fingerprint (SHA-256 of the
  core's attestation public key) against the keys pinned at pairing; never accept an opaque copy automatically (#554).
- Add migration 186: table opaque_link (both sides of each offer and link) and the admin permission
  admin.mirror.offer_opaque (bit 2 of admin_role.mirror_permissions, granted to super_admin) (#554).
- Add config key vaults.opaque.retained_generations (default 5): the manifest generations an owner asks each opaque
  copy to keep, overridden per offer with --retention (#554).
- Say what a server can do in peer.hello (`features`, now opaque_copy) and show it in peer health; refuse an opaque
  copy offer to a server whose hello does not name it (#554).
- Refuse a planned switch or a take over while the vault has an open opaque copy offer or link (opaque_link_exists),
  and a keyed mirror start to a server that holds or is offered an opaque copy of the vault (opaque_already_held)
  (#554).
- Show open opaque copy offers and links on the console's Mirrors page, with accept and decline for the host's super
  admins and cancel for an offer not accepted yet; list the mirror permissions in the role editor (#554).
