-- RFC 6238 section 5.2: a verifier must not accept a second use of the same
-- one-time password. `totp_last_step` is the 30 s time step of the last code
-- the account redeemed; a code is accepted only for a strictly later step.
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step BIGINT;
