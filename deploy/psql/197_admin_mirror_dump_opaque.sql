-- Who may dump an opaque vault's ciphertext (#554, part of #552; ops/OpaqueVaults.hpp). Product owner, 2026-12-09: "Only
-- way to dump the ciphertext of an orphaned opaque vault should be the superadmin or privileged admin on that physical
-- node that holds the orphan." Until now only super admins could list and dump the opaque vaults a server holds.
--
--   admin.mirror.dump_opaque   bit 3 of admin_role.mirror_permissions (167's column): "Dump opaque vaults", listing
--                              the opaque vaults this server holds and dumping their ciphertext through the CLI on this
--                              server (never over a link). super_admin holds every mirror bit; no other built-in role
--                              holds it.
--
-- Idempotent and safe on upgraded installs: one permission row, one bit set on super_admin when it is not set yet;
-- nothing else changes.

INSERT INTO permission (name, description, category, bit_position)
VALUES ('admin.mirror.dump_opaque', 'Allows listing the opaque vaults this server holds for key owners elsewhere and '
                                    'dumping their ciphertext to a file through the CLI on this server.', 'admin', 3)
ON CONFLICT DO NOTHING;

UPDATE admin_role SET mirror_permissions = mirror_permissions | B'00001000'
WHERE name = 'super_admin' AND (mirror_permissions & B'00001000') = B'00000000';
