-- GH #246: sftp_uid / sftp_gid now mean "this site has its own OS account"; SFTP is
-- only the optional login on top (sftp_enabled). Until now disabling SFTP removed
-- the account but left the ids behind, so a site that has SFTP switched off carries
-- ids of an account that does not exist. Clear them: a stale id would make the
-- panel tell PHP-FPM to run the pool as a user that is gone.
UPDATE sites SET sftp_uid = NULL, sftp_gid = NULL
WHERE sftp_enabled = false AND (sftp_uid IS NOT NULL OR sftp_gid IS NOT NULL);
