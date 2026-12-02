-- A paired device registering its own first approval key (device.approval.key.register; docs/reference/
-- device-approvals.md; Cooper, 2026-12-02).
--
-- A full-access device connected directly (Vaulthalla Desktop on its pinned mTLS key) registers the first approval key
-- for itself, with no console approval; the row says so with registered_via 'device_self'. Every other way stays as it
-- was: 'pairing', 'console_approval', 'replacement'.
--
-- Additive and idempotent: registered_via's CHECK widened by one value (dropped and added again by name, so a second
-- run leaves exactly one). No existing row changes.

ALTER TABLE device_approval_keys DROP CONSTRAINT IF EXISTS device_approval_keys_registered_via_check;
ALTER TABLE device_approval_keys
    ADD CONSTRAINT device_approval_keys_registered_via_check
        CHECK (registered_via IN ('pairing', 'console_approval', 'replacement', 'device_self'));
