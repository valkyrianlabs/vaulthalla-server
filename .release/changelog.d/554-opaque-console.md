- Console: offer a vault as an opaque copy from the Mirrored vaults page (OfferOpaqueDialog, next/dynamic; ws
  mirror.opaque.offer with the keys step-up); linked servers are offered only while connected and naming the
  opaque_copy feature in their hello (peer.list health.features), with the reason shown for the others.
- Console: end an accepted opaque copy (EndOpaqueCopyDialog, ws mirror.opaque.end {link, remove_copy}): two explicit
  choices with no default; remove takes the data-destroy step-up.
- Console: typed mirror.opaque.* refusals are shown with the console's own sentences (opaque copy.ts), the code kept.
- Docs: new page docs/mirroring/opaque-copies.md; opaque copies added to docs/vaults/encryption.md "Who Can Read What"
  and to the claims spec (design/encryption/05-claims-and-custody.md).
