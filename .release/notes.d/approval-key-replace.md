## Paired devices

- A paired Mac can replace its approval key: `device.approval.key.replace` installs a new key when the current one
  signs a payload naming exactly that replacement. The old key is retired for good: it never approves anything again
  and can't be registered again. Vaulthalla Desktop uses it to move a Mac to a key that also allows the Apple Watch.
  Only a full-access device connected directly can do it, never a scoped device or one connected through the relay.
  Migration 174 adds the record of retired keys (additive).
