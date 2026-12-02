## Paired devices

- A paired Mac with full access, connected directly, registers its first approval key itself: no trip to the web
  console. Approving a key backup is then one Touch ID, Apple Watch or Mac password prompt on the Mac, and one approval
  adds every vault it names to the Mac's key-backup grant. A scoped Mac or one connected through Vaulthalla Cloud
  can't register a key, a second key is still a replacement signed by the current one, and registration waits for the
  end of a recovery cooldown. Migration 177 lets the record say the device registered its key (additive).
