-- Replacing a device's approval key (device.approval.key.replace; docs/reference/device-approvals.md).
--
-- A paired device may move to a new approval key (Vaulthalla Desktop creating one that also allows the Apple Watch)
-- with a signature from its current one. The new key takes the device's row in device_approval_keys, registered_via
-- 'replacement'; the old key's hash moves here and stays forever, so it never approves anything again and can never be
-- registered again, on this device or another (ApprovalKeys::known reads both tables).
--
--   device_approval_keys_retired  one row per replaced key: its SPKI hash (the public key itself is not kept), the
--                                 device, how and when it had been registered, when it was retired and the hash of the
--                                 key that replaced it.
--
-- Additive and idempotent: one new table, and registered_via's CHECK widened by one value (dropped and added again by
-- name, so a second run leaves exactly one). No existing row changes.

CREATE TABLE IF NOT EXISTS device_approval_keys_retired
(
    spki_sha256    TEXT PRIMARY KEY CHECK (spki_sha256 ~ '^[0-9a-f]{64}$'),
    device_id      INTEGER     NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    registered_via TEXT        NOT NULL,
    registered_at  TIMESTAMPTZ NOT NULL,
    retired_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    replaced_by    TEXT        NOT NULL CHECK (replaced_by ~ '^[0-9a-f]{64}$')
);

CREATE INDEX IF NOT EXISTS device_approval_keys_retired_device_idx ON device_approval_keys_retired (device_id);

ALTER TABLE device_approval_keys DROP CONSTRAINT IF EXISTS device_approval_keys_registered_via_check;
ALTER TABLE device_approval_keys
    ADD CONSTRAINT device_approval_keys_registered_via_check
        CHECK (registered_via IN ('pairing', 'console_approval', 'replacement'));
