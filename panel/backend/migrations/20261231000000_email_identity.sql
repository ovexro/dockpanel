-- One address is one account, whatever its capitals (GH #263). A trigger, so
-- that every door that writes an account is covered, today's and later ones.
CREATE OR REPLACE FUNCTION users_normalize_email() RETURNS trigger AS $$
BEGIN
    NEW.email := lower(btrim(NEW.email));
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS users_email_normalize ON users;
CREATE TRIGGER users_email_normalize
    BEFORE INSERT OR UPDATE OF email ON users
    FOR EACH ROW EXECUTE FUNCTION users_normalize_email();

-- Existing accounts, except where two differ only by capitals: those keep their
-- spelling and each still signs in with its own.
UPDATE users u SET email = lower(btrim(u.email))
 WHERE u.email <> lower(btrim(u.email))
   AND NOT EXISTS (SELECT 1 FROM users o
                    WHERE o.id <> u.id AND lower(btrim(o.email)) = lower(btrim(u.email)));
