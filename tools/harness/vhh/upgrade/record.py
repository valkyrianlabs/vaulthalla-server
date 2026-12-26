"""What a server and its buckets hold, written down without asking the server: files through the mount and the gateway,
bytes on the disk, objects at the provider, rows in the database, and what each account can really do."""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

from vhh.upgrade.machines import OWNER
from vhh.upgrade.world import GATEWAY_PORT, MOUNT, STATE, World

# Rows the running server writes by itself (samples, sessions, its own logs, sync history). Their numbers say nothing
# about anyone's data, so they are recorded but not compared.
RESTLESS = {
    "stats_cache_sample", "stats_fuse_op_sample", "stats_metric_rollup", "stats_metric_sample", "stats_snapshot",
    "stats_threadpool_sample", "sync_throughput", "sync_event", "usage_log", "vault_usage", "vault_upstream_usage_daily",
    "refresh_tokens", "file_activity", "file_local_use", "cache_index", "audit_event", "audit_head", "audit_checkpoint",
    "operations", "health_finding_state", "share_access_event", "share_session", "fs_change_log", "fs_change_revision",
    "identity_change_log", "identity_revision", "mirror_entry_hash", "mirror_dirty", "remote_manifest_gc",
    "s3_price_budget_ledger", "s3_price_budget_alert_state", "upstream_audit", "operator_notification",
    "operator_notification_delivery", "vault_replication_log", "schema_migrations", "remote_manifest_root",
    "remote_manifest_state", "thumbnails", "recovery_plan",
}


def files(w: World, server: str, *, hashes: bool = True, skip: dict[str, list[str]] | None = None,
          keys: list[str] | None = None) -> dict:
    """vault key → path → what a program sees through the mount, as the owner."""
    s = w.servers[server]
    mine = [k for k, i in w.ids.items() if i["server"] == server and (keys is None or k in keys)]
    fuse = {w.ids[k]["fuse"]: k for k in mine}
    got = s.agent("scan_all", user=OWNER, mount=MOUNT, hashes=hashes, threads=8,
                  vaults={f: {"skip": (skip or {}).get(k, [])} for f, k in fuse.items()})
    return {fuse[f]: rows for f, rows in got.items()}


def database(w: World, server: str) -> dict[str, int]:
    """Every table's row count."""
    out = w.servers[server].sql(
        "SELECT json_object_agg(relname, (xpath('/row/n/text()', query_to_xml(format('SELECT count(*) AS n FROM %I', "
        "relname), false, true, '')))[1]::text::bigint) FROM pg_class WHERE relkind = 'r' AND relnamespace = "
        "'public'::regnamespace")
    return json.loads(out)


def settings(w: World, server: str) -> dict:
    """What people chose, in words that mean the same to both releases: vaults, sync settings, limits, roles, grants."""
    look = {
        "vaults": "SELECT v.name, v.type, v.quota, v.uid, v.is_active, v.require_identity_check, u.name AS owner FROM vault v "
                  "JOIN users u ON u.id = v.owner_id WHERE v.deleted_at IS NULL",
        "layouts": "SELECT v.name, s.encrypt_upstream, s.storage_layout, s.local_limit_bytes FROM s3 s JOIN vault v ON "
                   "v.id = s.vault_id",
        "schedules": "SELECT v.name, s.interval, s.enabled FROM sync s JOIN vault v ON v.id = s.vault_id",
        "policies": "SELECT v.name, COALESCE(f.conflict_policy, r.conflict_policy) AS policy FROM sync s JOIN vault v ON "
                    "v.id = s.vault_id LEFT JOIN fsync f ON f.sync_id = s.id LEFT JOIN rsync r ON r.sync_id = s.id",
        "strategies": "SELECT v.name, r.strategy, r.max_remote_index_age_seconds FROM rsync r JOIN sync s ON s.id = "
                      "r.sync_id JOIN vault v ON v.id = s.vault_id",
        "accounts": "SELECT name, email, linux_uid, is_active FROM users WHERE NOT remote",
        "roles": "SELECT v.name, vr.name AS role, a.subject_type, a.subject_id FROM vault_role_assignments a JOIN vault v "
                 "ON v.id = a.vault_id JOIN vault_role vr ON vr.id = a.role_id",
        "admins": "SELECT u.name, r.name AS role FROM admin_role_assignments a JOIN users u ON u.id = a.user_id JOIN admin_role r "
                  "ON r.id = a.role_id",
        # one row for each set of rights, so a set that a release adds shows as its own
        "role_rights": " UNION ALL ".join(
            f"SELECT '{table}' AS kind, {name} AS name, p.key AS rights, p.value AS bits FROM {table} r, "
            "jsonb_each_text(to_jsonb(r)) p WHERE p.key LIKE '%_permissions'" for table, name in (
                ("vault_role", "r.name"), ("admin_role", "r.name"),
                ("user_global_vault_policy", "(SELECT u.name FROM users u WHERE u.id = r.user_id) || ' ' || r.scope"))),
        "path_rules": "SELECT v.name, a.subject_type, a.subject_id, p.name AS permission, o.glob_path, o.enabled, o.effect "
                      "FROM vault_permission_overrides o JOIN vault_role_assignments a ON a.id = o.assignment_id JOIN vault v "
                      "ON v.id = a.vault_id JOIN permission p ON p.id = o.permission_id",
        "remotes": "SELECT v.name, r.name AS remote, r.bucket, r.state FROM vault_remote r JOIN vault v ON v.id = r.vault_id",
        "tiers": "SELECT e.path, t.tier_id FROM directory_storage_tier t JOIN fs_entry e ON e.id = t.directory_id",
        "kept_here": "SELECT e.path, p.keep FROM local_pin p JOIN fs_entry e ON e.id = p.entry_id",
        "devices": "SELECT name, platform, revoked_at IS NULL AS paired FROM devices",
        "peers": "SELECT node_id, revoked_at IS NULL AS linked FROM peer",
    }
    s = w.servers[server]
    out = {}
    for name, query in look.items():
        try:
            out[name] = json.loads(s.sql(f"SELECT COALESCE(json_agg(t ORDER BY t::text), '[]') FROM ({query}) t"))
        except Exception as e:  # noqa: BLE001 - a release without that table or column says so, the rest is still compared
            out[name] = f"not readable: {str(e).splitlines()[-1][-160:]}"
    return out


def disk(w: World, server: str) -> dict:
    """The state directory's files, as root on the disk (ciphertext, sealed keys, snapshots)."""
    return w.servers[server].agent("disk", root=STATE)


def gateway(w: World, server: str) -> dict:
    """bucket → key → size, ETag and digest, for every bucket the server's own S3 gateway serves with the drill's key."""
    creds = w.secrets.get("gateway", {}).get(server)
    if not creds:
        return {}
    return w.servers[server].agent("gateway", user=OWNER, port=GATEWAY_PORT, access=creds["access"], secret=creds["secret"],
                                   buckets=creds["buckets"])


def rights(w: World, server: str) -> dict:
    """account → probe → what happened when that account tried it."""
    probes = w.things.get("probes", {}).get(server)
    if not probes:
        return {}
    s, out = w.servers[server], {}
    for who in (OWNER, "reader", "editor", "stranger"):
        out[who] = s.agent("rights", user=who, mount=MOUNT, probes=probes, who=who)
        for p in probes.values():
            if p["do"] == "mkdir":
                s.run("rmdir", f"{MOUNT}/{p['path']}/probe-{who}", user=OWNER, check=False)
    return out


def take(w: World, server: str, *, hashes: bool = True, skip: dict[str, list[str]] | None = None,
         with_disk: bool = True) -> dict:
    """Everything about one server. The buckets are recorded separately (Provider.inventory)."""
    served = gateway(w, server)   # first: releases before 1.43.0 write rows when they list a bucket
    with ThreadPoolExecutor(3) as pool:
        jobs = {"files": pool.submit(files, w, server, hashes=hashes, skip=skip), "database": pool.submit(database, w, server),
                "settings": pool.submit(settings, w, server)}
        if with_disk:
            jobs["disk"] = pool.submit(disk, w, server)
        got = {k: j.result() for k, j in jobs.items()}
    return {**got, "gateway": served, "rights": rights(w, server)}   # last: a scan would see the folders it makes
