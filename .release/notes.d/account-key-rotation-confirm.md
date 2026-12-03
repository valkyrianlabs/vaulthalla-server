### Account recovery key rotations wait for a confirmation

- A new generation of the linked account's recovery key is no longer pinned automatically when the previous key signed it. Like a replacement, it waits for a super admin to compare its fingerprint and run `vh cloud key confirm <fingerprint>` (or confirm it in Vaulthalla Desktop with the keys step-up). Until then the server keeps wrapping to the pinned key and health reports `cloud_account_key_change_pending`.
- The chain signature is still verified. `vh cloud key status` and the waiting generation's `link` show whether it is a rotation signed by the previous key or a replacement.
- Confirming a rotation does what an automatic rotation did before: every covered vault gets a grant for the new key, every retained key version is wrapped to it, and the old grant is revoked once the new one covers them.
- There is no setting to follow rotations automatically. Nothing changes for keys already pinned.
