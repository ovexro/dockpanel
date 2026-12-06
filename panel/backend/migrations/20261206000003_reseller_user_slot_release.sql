-- A reseller's `used_users` quota counter was decremented only by the reseller's own
-- DELETE /api/reseller/users/{id}. An administrator deleting that sub-user (users::remove,
-- or the admin arm of the same route) or promoting it to reseller/admin (which clears
-- reseller_id) left the slot taken for good, so a reseller drifted to "quota exceeded"
-- with free capacity. The release now lives in the database, on every path that stops a
-- user belonging to a reseller; creation keeps its atomic reserve in the handler.
CREATE OR REPLACE FUNCTION release_reseller_user_slot() RETURNS trigger AS $$
BEGIN
    UPDATE reseller_profiles
       SET used_users = GREATEST(used_users - 1, 0), updated_at = NOW()
     WHERE user_id = OLD.reseller_id;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS users_release_reseller_slot_del ON users;
CREATE TRIGGER users_release_reseller_slot_del
    AFTER DELETE ON users
    FOR EACH ROW WHEN (OLD.reseller_id IS NOT NULL)
    EXECUTE FUNCTION release_reseller_user_slot();

DROP TRIGGER IF EXISTS users_release_reseller_slot_upd ON users;
CREATE TRIGGER users_release_reseller_slot_upd
    AFTER UPDATE OF reseller_id ON users
    FOR EACH ROW WHEN (OLD.reseller_id IS NOT NULL AND NEW.reseller_id IS DISTINCT FROM OLD.reseller_id)
    EXECUTE FUNCTION release_reseller_user_slot();

-- Repair the drift already accumulated: the counter is, by definition, the number of
-- users that carry the reseller's id.
UPDATE reseller_profiles rp
   SET used_users = (SELECT COUNT(*) FROM users u WHERE u.reseller_id = rp.user_id)
 WHERE used_users <> (SELECT COUNT(*) FROM users u WHERE u.reseller_id = rp.user_id);
