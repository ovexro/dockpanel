#!/usr/bin/env bash
# Regression pin for PER-SITE SFTP ACCOUNTS (GH #108).
#
# Real Linux system accounts, a real chroot jail, and a real sshd config
# change — the highest-blast-radius thing this codebase has ever generated on
# its own. The invariants this suite exists to protect:
#
#   - uid/gid allocation goes through a real Postgres SEQUENCE (nextval()),
#     never a MAX(sftp_uid)+1 read — the latter races under two concurrent
#     enables (both can read the same MAX before either commits)
#   - the sshd drop-in is written, validated (`sshd -t`), and RELOADED —
#     never the existing SSH-hardening code's bare `restart_sshd` with no
#     validation, which would risk locking out SSH on a bad Match block
#   - the SFTP password is never piped through stdin or handled by extending
#     the shared `UnsandboxedCommand` primitive — it's hashed in-process
#     (`sha-crypt`) and set via `usermod -p <hash>`, so the plaintext never
#     needs infrastructure this codebase doesn't already have
#   - teardown never deletes a Linux account without first proving (via the
#     owner marker) that the uid actually belongs to the domain being torn
#     down — the same fail-closed shape as every other `owned_*` check
#   - the real site directory is never moved — only bind-mounted into the
#     jail and chowned in place — so no nginx/PHP-FPM/WP-CLI/CMS-installer
#     path anywhere else in the codebase had to change
#   - the backend's `pool_user`/`pool_group` naming convention and the
#     agent's `sftp_username`/`sftp_groupname` functions that actually create
#     the accounts must produce byte-identical names — they are two separate
#     binaries, so nothing but this pin catches a drift between them
#   - no password is ever persisted anywhere in the schema
#
# Pure source analysis: no box, no network, no DB, no real Linux accounts.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

MIGRATION=panel/backend/migrations/20260908110000_sftp_accounts.sql
AGENT_SVC=panel/agent/src/services/sftp_accounts.rs
AGENT_ROUTE=panel/agent/src/routes/sftp.rs
AGENT_OWNERSHIP=panel/agent/src/services/ownership.rs
BACKEND=panel/backend/src/routes/sites.rs
MODELS=panel/backend/src/models.rs
FRONTEND=panel/frontend/src/pages/SiteDetail.tsx
AGENT_UNIT=panel/agent/dockpanel-agent.service
SAFE_CMD=panel/agent/src/safe_cmd.rs

for f in "$MIGRATION" "$AGENT_SVC" "$AGENT_ROUTE" "$AGENT_OWNERSHIP" "$BACKEND" "$MODELS" "$FRONTEND" "$AGENT_UNIT" "$SAFE_CMD"; do
  [ -f "$f" ] || { echo "missing $f"; exit 1; }
done

# Strip line comments only — a block-comment stripper is what deleted 485
# lines of real code until s294; this deliberately does the narrow, safe thing.
code() { sed 's://.*$::' "$1"; }
flat() { code "$1" | tr -d ' \t\n'; }

MIG_FLAT=$(flat "$MIGRATION")
SVC_FLAT=$(flat "$AGENT_SVC")
ROUTE_FLAT=$(flat "$AGENT_ROUTE")
OWNERSHIP_FLAT=$(flat "$AGENT_OWNERSHIP")
BACKEND_FLAT=$(flat "$BACKEND")
SAFE_CMD_FLAT=$(flat panel/agent/src/safe_cmd.rs)

must_contain() {
  local flat="$1" needle="$2" desc="$3"
  local flat_needle
  flat_needle=$(printf '%s' "$needle" | tr -d ' \t\n')
  case "$flat" in
    *"$flat_needle"*) ok "$desc" ;;
    *) bad "$desc — pattern not found (whitespace-insensitive): $needle" ;;
  esac
}

echo "── A: uid/gid allocation is a real sequence, not MAX()+1 ──"
must_contain "$MIG_FLAT" 'CREATE SEQUENCE IF NOT EXISTS sftp_id_seq' \
  "migration creates a real sequence for uid/gid allocation"
must_contain "$BACKEND_FLAT" "SELECT nextval('sftp_id_seq')" \
  "enable_sftp allocates via nextval(), not a MAX(sftp_uid)+1 read"
case "$BACKEND_FLAT" in
  *'MAX(sftp_uid)'*) bad "a MAX(sftp_uid) read exists somewhere in sites.rs — the race this pin exists to prevent" ;;
  *) ok "no MAX(sftp_uid) read anywhere in sites.rs" ;;
esac

echo
echo "── B: sshd drop-in is validated before reload, never bare-restarted ──"
must_contain "$SVC_FLAT" 'fnreload_sshd_validated' \
  "a dedicated validated-reload function exists"
must_contain "$SVC_FLAT" 'safe_command("sshd").args(["-t"])' \
  "sshd -t runs before any reload this module triggers"
must_contain "$SVC_FLAT" 'safe_command("systemctl").args(["reload","sshd"])' \
  "sshd is reloaded, not restarted (a restart would drop live SSH sessions for an unrelated change)"
case "$SVC_FLAT" in
  *'restart_sshd'*) bad "sftp_accounts.rs calls the existing no-validation restart_sshd path" ;;
  *) ok "sftp_accounts.rs never calls the existing no-validation restart_sshd path" ;;
esac
must_contain "$SVC_FLAT" 'letblock=format!(' \
  "the Match block is written to its own drop-in file"
must_contain "$SVC_FLAT" 'MatchGroup{SFTP_GROUP}' \
  "the sshd block scopes by the shared SFTP_GROUP, not a per-site Match"

echo
echo "── C: password is hashed in-process, never piped as plaintext ──"
must_contain "$SVC_FLAT" 'ShaCrypt::default()' \
  "the password is hashed via sha-crypt before ever reaching a command"
must_contain "$SVC_FLAT" '"usermod",&[]).args(["-p",hash.as_str()' \
  "usermod -p receives the HASH, never the plaintext password"
case "$SVC_FLAT" in
  *'"chpasswd"'*) bad "sftp_accounts.rs shells out to chpasswd — this pin assumes the hash-then-usermod path instead" ;;
  *) ok "no chpasswd call anywhere in sftp_accounts.rs" ;;
esac
case "$MIG_FLAT" in
  *'sftp_password'*) bad "the migration defines a password-shaped column — none should exist, a Linux account needs no stored password to reset" ;;
  *) ok "no password column anywhere in the migration" ;;
esac

echo
echo "── C2: the salt is sized for SHA-crypt's own 16-character cap, not the generic default ──"
# Live-verified bug (fresh-VPS drive, this session): ShaCrypt::default().hash_
# password() auto-generates a salt via `password_hash`'s generic
# RECOMMENDED_SALT_LEN — 16 RAW BYTES, which base64-encodes to 22 characters.
# SHA-crypt's own spec caps the salt at 16 CHARACTERS; glibc's crypt() (what
# PAM actually calls to verify a real login) truncates an over-long salt when
# recomputing the hash, so it silently computes a DIFFERENT digest than the
# one stored. Not an error anywhere — a correct password fails to
# authenticate, forever, with nothing pointing at the cause. Confirmed on-box
# via Python's own crypt.crypt(): a hash made with the default 16-byte salt
# round-tripped as WRONG. 12 raw bytes -> exactly 16 base64 characters.
case "$SVC_FLAT" in
  *'.hash_password(plaintext.as_bytes())'*) bad "set_password calls the generic auto-salt hash_password() — this is the exact live-verified authentication-always-fails bug" ;;
  *) ok "set_password does not call the generic auto-salt hash_password()" ;;
esac
must_contain "$SVC_FLAT" 'letsalt:[u8;12]' \
  "the salt is explicitly sized to 12 raw bytes (-> 16 base64 characters, SHA-crypt's own cap)"
must_contain "$SVC_FLAT" '.hash_password_with_salt(plaintext.as_bytes(),&salt)' \
  "set_password uses the explicit-salt API, not the generic auto-salt one"
must_contain "$SVC_FLAT" 'fnthe_generated_salt_is_at_most_sixteen_characters' \
  "a unit test pins the 16-character salt limit directly, not just the byte count that is meant to produce it"

echo
echo "── D: teardown proves ownership before touching a real Linux account ──"
must_contain "$OWNERSHIP_FLAT" 'pubfnsftp_user(uid:i32,domain:&str)->Owner' \
  "a dedicated ownership check exists for the SFTP uid resource type"
must_contain "$SVC_FLAT" 'ifcrate::services::ownership::sftp_user(uid,domain).may_delete(){returnOk(());}' \
  "deprovision refuses to proceed unless the marker proves this uid belongs to this domain"
case "$OWNERSHIP_FLAT" in
  *'crate::services::sftp_accounts::owner_marker_path(uid)'*) ok "the ownership check reads the SAME marker path provision() writes, not a re-derived one" ;;
  *) bad "ownership::sftp_user does not read services::sftp_accounts::owner_marker_path — could check the wrong file" ;;
esac

echo
echo "── E: the real site directory is bind-mounted, never moved ──"
must_contain "$SVC_FLAT" 'What={site_dir}' \
  "the bind mount's What= targets the real, unmoved site directory"
case "$SVC_FLAT" in
  *'rename('*|*'std::fs::rename'*) bad "sftp_accounts.rs renames/moves a path — the design deliberately avoids restructuring the docroot" ;;
  *) ok "sftp_accounts.rs never renames/moves the site directory" ;;
esac
must_contain "$SVC_FLAT" 'systemd-escape' \
  "the mount unit name is computed via systemd-escape, not hand-rolled path escaping"

echo
echo "── E2: SFTP follows a rename, and crons follow the site's owner ──"
NGINX_RS=$(< panel/agent/src/routes/nginx.rs)
SITES_RS=$(< "$BACKEND")
case "$NGINX_RS" in
  *'sftp_accounts::move_account(&old_domain, new_domain, uid)'*) ok "a domain rename moves the SFTP account with the site" ;;
  *) bad "a domain rename leaves the SFTP jail, mount unit and owner marker on the old name" ;;
esac
for fn in enable_sftp disable_sftp rename_domain; do
  body=$(awk -v f="pub async fn $fn[(]" '$0 ~ f{g=1} g{print} g&&/^}/{exit}' <<<"$SITES_RS")
  case "$body" in
    *'resync_site_crons('*) ok "$fn rewrites the site's cron lines" ;;
    *) bad "$fn leaves cron lines running as the previous owner or on the previous path" ;;
  esac
done

echo
echo "── E2: /var/dockpanel-sftp creation/removal goes through the unsandboxed escape ──"
# Live-verified bug (fresh-VPS drive, this session): the agent's own systemd
# unit runs under ProtectSystem=strict, namespacing its writable set at unit
# START — /var/dockpanel-sftp is a brand-new top-level directory this feature
# creates on first use, so a plain std::fs::create_dir_all/remove_dir_all on
# it fails with a real "Read-only file system (os error 30)" the exact same
# way routes/mail.rs's VMAIL_DIR creation already documents and works around.
# ReadWritePaths listing the directory (added to dockpanel-agent.service)
# only helps on a LATER restart after it already exists once — creation and
# teardown must go through safe_command_unsandboxed regardless.
case "$SVC_FLAT" in
  *'std::fs::create_dir_all(&content_dir)'*) bad "provision() creates the jail content dir via plain std::fs — hits the live-verified EROFS bug" ;;
  *) ok "provision() does not create the jail content dir via plain std::fs" ;;
esac
must_contain "$SVC_FLAT" 'safe_command_unsandboxed("mkdir",&[]).args(["-p",&content_dir])' \
  "provision() creates the jail content dir via the unsandboxed escape"
case "$SVC_FLAT" in
  *'std::fs::remove_dir_all(&jail)'*) bad "deprovision() removes the jail tree via plain std::fs — hits the same live-verified EROFS bug on teardown" ;;
  *) ok "deprovision() does not remove the jail tree via plain std::fs" ;;
esac
must_contain "$SVC_FLAT" 'safe_command_unsandboxed("rm",&[]).args(["-rf",&jail])' \
  "deprovision() removes the jail tree via the unsandboxed escape"
must_contain "$(flat panel/agent/dockpanel-agent.service)" '-/var/dockpanel-sftp' \
  "the agent's systemd unit lists /var/dockpanel-sftp in ReadWritePaths (defense-in-depth for restarts after first use)"

echo
echo "── F: PHP-FPM pool ownership — the actual isolation, both directions ──"
must_contain "$SVC_FLAT" 'hand_site(site_dir, username, groupname).await?' \
  "provision() re-owns the real site directory to the new per-site identity"
must_contain "$SVC_FLAT" 'hand_site(&site_dir,u,g).await' \
  "deprovision() reverts the site directory back to the distro's web owner"
must_contain "$BACKEND_FLAT" 'iflet(Some(uid),Some(gid))=(site.sftp_uid,site.sftp_gid){' \
  "build_nginx_body sends pool_user/pool_group for every site that has its own account (GH #246), not only SFTP-enabled ones"

echo
echo "── G: the naming convention is duplicated correctly, not merely once ──"
must_contain "$BACKEND_FLAT" 'format!("sftp{uid}")' \
  "backend's pool_user naming matches sftp{uid}"
must_contain "$SVC_FLAT" 'format!("sftp{uid}")' \
  "agent's sftp_username naming matches sftp{uid}"
must_contain "$BACKEND_FLAT" 'format!("sftpg{gid}")' \
  "backend's pool_group naming matches sftpg{gid}"
must_contain "$SVC_FLAT" 'format!("sftpg{gid}")' \
  "agent's sftp_groupname naming matches sftpg{gid}"

echo
echo "── H: PHP-FPM pool template actually takes the owner as a parameter ──"
NGINX_SVC_FLAT=$(flat panel/agent/src/services/nginx.rs)
must_contain "$NGINX_SVC_FLAT" 'pool_owner:Option<(&str,&str)>' \
  "write_php_pool_config takes an optional pool owner"
must_contain "$NGINX_SVC_FLAT" 'unwrap_or(("www-data","www-data"))' \
  "the default pool owner (no SFTP) is still the shared www-data identity"
must_contain "$NGINX_SVC_FLAT" 'let(listen_owner,listen_group)=crate::services::host_env::nginx_owner();' \
  "a pool's socket belongs to nginx, not to the shared PHP user (RHEL: apache could run code as the site)"
SWITCH_FN_FLAT=$(awk '/^pub async fn switch_runtime\(/{f=1} f&&/^\/\/\/ /{exit} f{print}' "$BACKEND" | tr -d ' \t\n')
case "$SWITCH_FN_FLAT" in
  *'iftarget=="php"{own_account_for_new_site(&state,&agent,updated).await}'*) ok "a site switched to PHP gets its own account, a switch to static isolates nothing by itself" ;;
  *) bad "switch_runtime() does not give a site switched to PHP its own account — it runs as the shared web user" ;;
esac

echo
echo "── I: site deletion tears down SFTP before removing the site directory ──"
DELETE_FLAT=$(flat "$BACKEND")
must_contain "$DELETE_FLAT" 'if let (Some(uid), Some(gid)) = (site.sftp_uid, site.sftp_gid)' \
  "remove() checks for the site's own account, with or without an SFTP login"
must_contain "$DELETE_FLAT" '/sftp/sites/{}/disable' \
  "remove() calls the agent's SFTP disable endpoint"

echo
echo "── I2: disable_sftp keeps the site's account, so there is no pool to revert (GH #246) ──"
# Before #246 a disable removed the account, so the pool had to go back to the web
# user and be reloaded first (userdel refuses a uid that still has workers). Now
# a disable removes only the SFTP login: files and PHP pool stay the account's.
DISABLE_FN=$(awk '/^pub async fn disable_sftp\(/{f=1} f&&/^pub async fn /&&!/^pub async fn disable_sftp\(/{exit} f{print}' "$BACKEND")
if [ -z "$DISABLE_FN" ]; then
  bad "could not extract disable_sftp() from sites.rs — function renamed or moved"
else
  ok "disable_sftp() extracted (bounded on the next pub async fn)"
fi
DISABLE_FN_FLAT=$(printf '%s' "$DISABLE_FN" | tr -d ' \t\n')
must_contain "$DISABLE_FN_FLAT" '"keep_account":true' \
  "disable_sftp asks the agent to keep the account"
case "$DISABLE_FN_FLAT" in
  *'agent.put(&format!("/nginx/sites/{}"'*) bad "disable_sftp rebuilds the vhost/pool again — the pool must keep running as the site's account" ;;
  *) ok "disable_sftp does not touch the PHP-FPM pool" ;;
esac
case "$DISABLE_FN_FLAT" in
  *'sftp_uid=NULL'*) bad "disable_sftp clears the uid/gid — the account is still there" ;;
  *) ok "disable_sftp leaves sftp_uid/sftp_gid set" ;;
esac
must_contain "$SVC_FLAT" 'pubasyncfndeprovision_jail(domain:&str,uid:i32,last_sftp_site:bool)' \
  "the agent has a jail-only teardown that never removes the account"
must_contain "$ROUTE_FLAT" 'sftp_accounts::deprovision_jail(&domain,body.uid,body.last_sftp_site)' \
  "the agent's disable route uses it when keep_account is set"

echo
echo "── I3: a userdel/groupdel failure is an error, so a still-standing account never reads as disabled ──"
case "$SVC_FLAT" in
  *'let_=safe_command_unsandboxed("userdel"'*) bad "deprovision() still discards the userdel result with let _ = ..." ;;
  *) ok "deprovision() does not silently discard the userdel result" ;;
esac
must_contain "$SVC_FLAT" 'account_removal_verdict("userdel",&username,&out)?;' \
  "userdel's verdict is propagated (an error keeps sftp_enabled set, so the disable can be retried)"
must_contain "$SVC_FLAT" 'account_removal_verdict("groupdel",&groupname,&out)?;' \
  "groupdel's verdict is propagated"
must_contain "$SVC_FLAT" 'out.status.code()==Some(6)' \
  "an already-absent account (exit 6) still counts as removed, so a retried teardown succeeds"
case "$SVC_FLAT" in
  *'account_removal_verdict("groupdel"'*'remove_file(owner_marker_path(uid))'*) ok "the owner marker and state dirs go only after both removals succeeded" ;;
  *) bad "the owner marker is removed before the account removal is proven" ;;
esac

echo
echo "── I4: deprovision() stops this domain's PHP-FPM pool itself — never trusts caller ordering ──"
# Live-verified the SAME bug through a SECOND, independent caller after §I2's
# fix: disable_sftp's pool-revert-then-reload unblocked userdel there, but
# site DELETION's teardown (nginx.rs::delete_site) only ever removes the
# PHP-FPM pool CONFIG FILE — it never reloads php-fpm, so an already-running
# worker under the doomed uid is untouched by it, and userdel failed exactly
# the same way through this path with no ordering fix available to share.
#
# The FIRST fix attempt — `pkill -9 -u <uid>` right before userdel — was
# ALSO live-verified insufficient on its own: killing the workers does not
# stop the php-fpm MASTER (root, unaffected by pkill -u) from immediately
# respawning new ones per the pool config still on disk. New PIDs appeared
# between the pkill and the userdel call every time. Only removing the pool
# file and reloading stops the master from wanting workers under this
# identity at all — pkill stays as a second layer, not the fix by itself.
must_contain "$SVC_FLAT" 'forlayoutinfpm_pools::layouts().await{letversion=layout.version.as_str();letpool_path=layout.config_path(domain);' \
  "remove_account() locates and removes this domain's PHP-FPM pool config directly"
must_contain "$SVC_FLAT" 'crate::services::nginx::reload_php_fpm(version).await' \
  "remove_account() reloads php-fpm after removing the pool config, so the master stops respawning workers under this identity"
must_contain "$SVC_FLAT" '"pkill",&[]).args(["-9","-u",&uid.to_string()]' \
  "remove_account() also force-kills any remaining process as a second layer, before userdel"
# Both the pool removal AND the pkill must happen BEFORE userdel — a
# mutation reordering either one reproduces a live-verified bug.
DEPROVISION_FN=$(awk '/^async fn remove_account\(/{f=1} f&&/^(pub )?async fn /&&!/^async fn remove_account\(/{exit} f{print}' "$AGENT_SVC")
DEPROVISION_FN_FLAT=$(printf '%s' "$DEPROVISION_FN" | tr -d ' \t\n')
POOL_REMOVE_POS=$(printf '%s' "$DEPROVISION_FN_FLAT" | grep -bo 'fpm_pools::remove(&pool_path)' | head -1 | cut -d: -f1)
PKILL_POS=$(printf '%s' "$DEPROVISION_FN_FLAT" | grep -bo '"pkill"' | head -1 | cut -d: -f1)
USERDEL_POS=$(printf '%s' "$DEPROVISION_FN_FLAT" | grep -bo '"userdel",&\[\]' | head -1 | cut -d: -f1)
if [ -z "$POOL_REMOVE_POS" ] || [ -z "$PKILL_POS" ] || [ -z "$USERDEL_POS" ]; then
  bad "could not locate the pool removal, pkill, and userdel inside remove_account() to check their order"
elif [ "$POOL_REMOVE_POS" -lt "$USERDEL_POS" ] && [ "$PKILL_POS" -lt "$USERDEL_POS" ]; then
  ok "both the PHP-FPM pool removal and pkill run before userdel inside remove_account()"
else
  bad "userdel does not run strictly after BOTH the pool removal and pkill inside remove_account() — this ordering is what the live-verified fix depends on"
fi

echo
echo "── J: the frontend never lets an operator type their own SFTP password ──"
# Bounded on the card's own comment markers — SiteDetail.tsx is thousands of
# lines with several UNRELATED password inputs elsewhere (database, mail
# accounts), so a whole-file substring check would either miss a real bug or
# false-positive on one of those. A fixed line window would silently stop
# covering the card if a future edit made it longer or shorter.
SFTP_CARD=$(awk '/\{\/\* SFTP Access \*\/\}/{f=1} f{print} f&&/\{\/\* WAF \(ModSecurity\) \*\/\}/{exit}' "$FRONTEND")
if [ -z "$SFTP_CARD" ]; then
  bad "could not extract the SFTP Access card from SiteDetail.tsx — markers moved or were renamed"
else
  ok "SFTP Access card block extracted (bounded on its own comment markers)"
fi
CARD_FLAT=$(printf '%s' "$SFTP_CARD" | tr -d ' \t\n')
case "$CARD_FLAT" in
  *'type="password"'*) bad "the SFTP Access card has a free-text password input — passwords should only ever be server-generated" ;;
  *) ok "no free-text password input inside the SFTP Access card" ;;
esac
must_contain "$CARD_FLAT" 'sftp/reset-password' \
  "the card calls the reset-password endpoint (server-generated, never operator-typed)"
must_contain "$CARD_FLAT" 'willnotbeshownagain' \
  "the reveal-once warning is present on the SFTP password panel"

echo
echo "── K: safe_cmd.rs escapes \$ for every argument through the unsandboxed escape ──"
# Live-verified bug (fresh-VPS drive, this session, first caller to ever pass
# a $-containing argument through this shared primitive): systemd-run turns
# its trailing argv into the transient unit's own ExecStart=, which systemd's
# unit-file grammar subjects to $VAR/${VAR} environment-variable expansion.
# A SHA-crypt hash ($6$salt$hash) silently lost everything from the first
# unset $6 onward — this affects EVERY current and future caller of
# safe_command_unsandboxed, not just SFTP, since bcrypt/Argon2/SHA-crypt all
# use $ as their MCF field separator. Fixed once, at the shared primitive,
# not worked around per call site.
must_contain "$SAFE_CMD_FLAT" 'fnescape_dollar_for_systemd_run' \
  "a dedicated escaping function exists in safe_cmd.rs"
must_contain "$SAFE_CMD_FLAT" $'s.replace(\'$\',"$$")' \
  "the escape doubles a literal \$ (systemd's own escape for it, confirmed on-box to round-trip)"
must_contain "$SAFE_CMD_FLAT" 'argv.push(escape_dollar_for_systemd_run(a.as_ref()))' \
  "the escape is applied automatically inside arg()/args() — no caller has to remember to do it"
case "$SAFE_CMD_FLAT" in
  *'argv.push(a.as_ref().to_os_string())'*)
    bad "safe_cmd.rs still has an arg()/args() implementation that pushes raw, un-escaped arguments" ;;
  *) ok "no arg()/args() implementation in safe_cmd.rs bypasses the \$ escape" ;;
esac
must_contain "$SAFE_CMD_FLAT" 'fna_dollar_sign_in_an_argument_is_escaped_for_systemd_run' \
  "a unit test proves the escape actually applies through the real arg()/args() call path"

echo "── Z: a failed enable undoes the account it just created ──"
# Live-reproduced on a fresh VPS: an enable that failed after useradd left the
# account, group, jail and a re-owned site folder behind (the backend keeps
# sftp_enabled = false and the retry takes a NEW uid, so nothing cleaned up).
# `deprovision` cannot do it: it refuses without the owner marker, written last.
must_contain "$SVC_FLAT" 'provision_files(domain,&username,&groupname,uid,&site_dir,&muthanded).await' \
  "provision_account runs everything after useradd in one helper it can roll back"
must_contain "$SVC_FLAT" 'remove_account(domain,uid,gid,handed).await' \
  "a failure after useradd tears the new account down, handing the folder back only if it was handed over"
must_contain "$SVC_FLAT" 'remove_account(domain,uid,gid,true).await' \
  "deprovision still ends in the same account removal"
# deprovision's marker check must come BEFORE its teardown call: teardown has none
case "$SVC_FLAT" in
  *'may_delete(){'*'teardown_jail(domain,uid,last_sftp_site).await?;remove_account(domain,uid,gid,true).await'*) ok "deprovision checks the owner marker before it tears anything down" ;;
  *) bad "deprovision no longer checks the owner marker before teardown" ;;
esac

echo
echo "── Y: a failed enable on the backend side undoes the agent's account ──"
# The agent had already created the account when a later step failed: a failed
# `UPDATE sites` left an enabled OS account behind sftp_enabled = false; a
# failed pool rebuild left sftp_enabled = true over files its pool cannot write.
must_contain "$BACKEND_FLAT" 'undo_account_step(&state,&agent,&half,false,had_account).await' \
  "a failed UPDATE sites after the agent enabled the account tears the account down"
must_contain "$BACKEND_FLAT" 'undo_account_step(&state,&agent,&half,true,had_account).await' \
  "a failed pool rebuild reverts the pool, the account and the DB row"
must_contain "$BACKEND_FLAT" 'asyncfnundo_account_step' \
  "the shared undo helper exists"

echo
echo "── X: a running node/python app follows its site to the new account and back ──"
# A node/python app is a systemd unit with its own User=. Enable re-owned the
# tree but left the unit on the web user (it could no longer read its files);
# disable deleted the account under a Restart=always unit (crash loop).
must_contain "$SVC_FLAT" 'app_process::set_run_user(domain,username,groupname)' \
  "enable moves the app unit to the new account"
must_contain "$SVC_FLAT" 'app_process::set_run_user(domain,u,g)' \
  "teardown moves the app unit back to the web user"
case "$SVC_FLAT" in
  *'set_run_user(domain,u,g)'*'pkill'*'-9'*'-u'*) ok "the unit is reverted before the account's processes are killed and the account removed" ;;
  *) bad "teardown no longer reverts the app unit before killing the account's processes" ;;
esac

echo
echo "── W: a jail root that cannot be made root-owned 0755 fails the enable ──"
# sshd's ChrootDirectory refuses every login unless the jail root is root-owned
# and not group/world writable. chown/chmod results were discarded, so the enable
# reported success over an account that could never log in.
must_contain "$SVC_FLAT" 'secure_jail_root(&jail_root(domain)).await?' \
  "build_jail stops when the jail root cannot be secured"
must_contain "$SVC_FLAT" 'secure_jail_root(&new_jail).await?' \
  "a domain rename stops when the new jail root cannot be secured"

echo
echo "── V: every new site has its own account; SFTP is only the login on top (GH #246) ──"
must_contain "$SVC_FLAT" 'pubasyncfnprovision_account(domain:&str,uid:i32,gid:i32)' \
  "the agent can make an account with no jail and no SFTP login"
must_contain "$SVC_FLAT" 'pubasyncfnprovision_jail(domain:&str,uid:i32)' \
  "the SFTP login is a separate step on an existing account"
# joining the shared group is what makes sshd chroot a user: it belongs to the jail step only
USERADD_FN=$(awk '/^fn useradd_args\(/{f=1} f{print} f&&/^}/{exit}' "$AGENT_SVC" | tr -d ' \t\n')
case "$USERADD_FN" in
  *'"-G"'*|*'SFTP_GROUP'*) bad "useradd puts every new account in the shared sftp group — each would get a chroot login" ;;
  *) ok "useradd does not add the account to the shared sftp group" ;;
esac
must_contain "$SVC_FLAT" '.args(["-a",username,SFTP_GROUP])' \
  "the jail step adds the account to the shared group (gpasswd: safe while its workers run)"
must_contain "$ROUTE_FLAT" '"/sftp/sites/{domain}/account"' \
  "the agent exposes the account-only endpoint"
must_contain "$BACKEND_FLAT" 'asyncfnisolate_site(' \
  "the backend has one helper that gives a site its account"
must_contain "$BACKEND_FLAT" 'own_account_for_new_site(&state,&agent,updated).await' \
  "a newly created site gets its own account"
must_contain "$BACKEND_FLAT" 'own_account_for_new_site(&state,&agent,new_site).await' \
  "a cloned site gets its own account"
NEW_SITE_FN=$(awk '/^pub\(crate\) async fn own_account_for_new_site\(/{f=1} f{print} f&&/^}/{exit}' "$BACKEND" | tr -d ' \t\n')
case "$NEW_SITE_FN" in
  '') bad "own_account_for_new_site() not found" ;;
  *'.runtime'*) bad "own_account_for_new_site() picks by runtime — a static or app site would share the web user" ;;
  *) ok "a new site gets its account whatever its runtime" ;;
esac
STAGING_FLAT=$(flat panel/backend/src/routes/staging.rs)
IMPORT_FLAT=$(flat panel/backend/src/routes/migration.rs)
must_contain "$STAGING_FLAT" 'own_account_for_new_site(&state,&agent,updated).await' \
  "a staging site gets its own account"
case "$IMPORT_FLAT" in
  *'own_account_for_new_site(&task_state,&agent,site).await'*'"/migration/import-site"'*) ok "an imported site gets its own account before its files are copied" ;;
  *) bad "an imported site does not get its own account before the file copy" ;;
esac
must_contain "$STAGING_FLAT" 'remove_site_account(&state,&agent,&staging).await' \
  "deleting a staging site removes its account"
# rsync of `source/` also copies the folder's own owner and mode onto the target
COPIERS=$(flat panel/agent/src/services/staging.rs; flat panel/agent/src/services/migration.rs)
case "$COPIERS" in
  *'&source,&target]'*|*'format!("{source}/")'*) bad "a site copy names the source folder itself, which rewrites the target folder's owner and mode" ;;
  *) ok "site copies take the folder's contents, never the folder's own owner and mode" ;;
esac
must_contain "$(flat panel/agent/src/services/migration.rs)" 'crate::services::staging::mirror_contents(&source,&dest).await' \
  "a migration import copies contents only"
must_contain "$(flat panel/agent/src/services/backups.rs)" 'crate::services::sftp_accounts::reclose_site_root(domain).await;' \
  "a restore shuts the site folder again, whatever mode the archive carries"
must_contain "$(flat panel/agent/src/routes/nginx.rs)" 'letSome(version)=services::pkg::default_php_version().await' \
  "a PHP site with no stored version still gets a pool, and so its account"
MIG2=panel/backend/migrations/20261221000001_site_account_semantics.sql
if [ -f "$MIG2" ] && grep -q 'sftp_enabled = false' "$MIG2" && grep -q 'sftp_uid = NULL' "$MIG2"; then
  ok "a migration clears the stale uid of sites whose account an older disable removed"
else
  bad "no migration clears stale sftp_uid/sftp_gid of sites with SFTP off — build_nginx_body would run their pool as a deleted user"
fi

echo
echo "── W: isolating a site that already exists (GH #246) ──"
ISOLATE_FN=$(awk '/^pub\(crate\) async fn isolate_site\(/{f=1} f{print} f&&/^}/{exit}' "$BACKEND" | tr -d ' \t\n')
case "$ISOLATE_FN" in
  *'returnOk(site.clone())'*) bad "isolate_site() returns early for a site that has an account — its folder is never closed" ;;
  *'ask_for_account('*'build_nginx_body(&updated)'*'record_isolation('*) ok "the agent is asked, the pool rebuilt, then the result read again and recorded" ;;
  *) bad "isolate_site() does not ask the agent, rebuild the pool and then record what the server says" ;;
esac
must_contain "$BACKEND_FLAT" '.post_long(&format!("/sftp/sites/{domain}/account"),' \
  "handing over a large site is not cut off at the 60s agent timeout"
ISOLATION=panel/backend/src/routes/site_isolation.rs
ISOLATION_FLAT=$(flat "$ISOLATION")
must_contain "$ISOLATION_FLAT" 'crate::helpers::SITE_CALLER_PREDICATE' \
  "one site is isolated by its owner or an administrator only"
must_contain "$ISOLATION_FLAT" 'AdminUser(claims):AdminUser,ServerScope(server_id,agent):ServerScope' \
  "the bulk run is admin only and stays on one server"
must_contain "$ISOLATION_FLAT" "WHEREserver_id=\$1ANDstatus='active'ANDNOTisolated" \
  "the bulk run takes what is left, so it can be started again after a restart"
must_contain "$ROUTE_FLAT" 'letclaim=Provisioning::claim(domain)' \
  "the agent sets up a domain's account one call at a time"
must_contain "$ROUTE_FLAT" 'tokio::spawn(asyncmove{let_claim=claim;work.await})' \
  "a dropped request does not stop an account half way"
must_contain "$SVC_FLAT" 'runs_in_shared_php_pool(domain,&vhost)' \
  "a site whose PHP still uses the shared pool is not reported isolated"
# A hand-over that read the owner before the account existed must not finish
# after it: it gave the whole site back to the web user (measured with a deploy).
DEPLOY_FLAT=$(flat panel/agent/src/services/deploy.rs)
must_contain "$DEPLOY_FLAT" 'asyncfnhand_checkout(domain:&str,site_dir:&str)->Result<(),String>{let_held=crate::services::site_user::hold(domain).await;' \
  "a Git deploy waits for the site's account before handing the checkout over"
must_contain "$DEPLOY_FLAT" 'let_held=crate::services::site_user::hold(domain).await;hand_tree_to_web_user(' \
  "an atomic deploy does the same for its release"
must_contain "$(flat panel/agent/src/services/host_env.rs)" 'asyncfnhand_tree_except_git_async(dir:&str){let_held=crate::services::site_user::hold_path(Path::new(dir)).await;' \
  "restore, staging and import do the same"
must_contain "$(flat panel/agent/src/services/wordpress.rs)" 'asyncfnhand_to_web_user(path:&str){let_held=crate::services::site_user::hold_path(' \
  "so does every WordPress action"
if [ "$(grep -o 'let_held=site_user::hold(&domain).await;' <<<"$ROUTE_FLAT" | wc -l)" -eq 3 ]; then
  ok "making, extending and removing an account hold the site"
else
  bad "an account is made or removed without holding the site, so a deploy can overtake it"
fi

echo
if [ "$FAIL" -eq 0 ]; then
  printf '\033[0;32mPASS %d  FAIL 0\033[0m\n' "$PASS"
else
  printf '\033[0;31mPASS %d  FAIL %d\033[0m\n' "$PASS" "$FAIL"
fi
exit $((FAIL > 0))
