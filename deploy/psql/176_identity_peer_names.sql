-- A remote account's home server name stays fresh in the daemon's identities (design/peers/identity.md, "Remote
-- accounts").
--
-- The identity loader reads each remote account with its home server's display name from `peer` (the live row, else
-- the latest), and user JSON carries it as `home_node_name`. The daemon reloads an identity only when
-- identity_change_log names it (migration 108), so a linked server that is linked, renamed, unlinked or removed logs
-- every remote account whose home it is. Writes that change none of node_id, name or revoked_at (last_seen_at,
-- endpoints, hello) log nothing.
--
-- Additive and idempotent: one trigger function and one trigger. No row changes.

CREATE OR REPLACE FUNCTION vh_identity_track_peer() RETURNS TRIGGER AS $$
DECLARE
    rec RECORD;
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.node_id = NEW.node_id AND OLD.name = NEW.name
       AND OLD.revoked_at IS NOT DISTINCT FROM NEW.revoked_at THEN
        RETURN NULL;
    END IF;
    FOR rec IN
        SELECT u.id
        FROM users u
        WHERE u.remote
          AND u.home_node IN (CASE WHEN TG_OP <> 'INSERT' THEN OLD.node_id END,
                              CASE WHEN TG_OP <> 'DELETE' THEN NEW.node_id END)
    LOOP
        PERFORM vh_identity_log('user', rec.id);
    END LOOP;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS vh_identity_track_peer ON peer;
CREATE TRIGGER vh_identity_track_peer AFTER INSERT OR UPDATE OR DELETE ON peer
    FOR EACH ROW EXECUTE FUNCTION vh_identity_track_peer();
