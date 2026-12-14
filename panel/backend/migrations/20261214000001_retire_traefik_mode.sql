-- Traefik mode was retired: it never routed a domain end to end. Drop the stored choice.
DELETE FROM settings WHERE key = 'reverse_proxy';
