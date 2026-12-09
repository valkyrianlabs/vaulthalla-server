- Replace the sealed-vault spec with the opaque vault design as built (design/encryption/04-opaque-vaults.md; #555,
  epic #552) and settle the terms: opaque vault, opaque copy, key owner, host, Desktop-held vault, light node.
- Say "no usable keys" for a host of an opaque vault in the CLI help and output (vh vault opaque, vh mirror opaque),
  the opaque_vault refusal, the console's opaque vault and opaque copy text and the CLI reference.
- Drop "(Desktop-only)" from the reason given when Vaulthalla Cloud refuses a join because a Mac holds the vault.
- Encryption-claims lint: retire the sealed-vault qualifier (no vault may claim end-to-end encryption, zero knowledge
  or that nobody else can read it), flag the retired term and "no keys" without "usable".
