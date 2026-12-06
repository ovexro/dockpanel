#!/usr/bin/env bash
# Regression pins for the s22 SELinux capture finding (AlmaLinux 9.8, enforcing).
#
# The agent captures an unsandboxed command's output into files PID1 opens
# (`StandardOutput=file:`). A binary that changes SELinux domain when exec'd
# (useradd/usermod/userdel -> useradd_t, groupadd/groupdel -> groupadd_t,
# restorecon/setfiles -> setfiles_t) inherits that descriptor and is denied the
# write: two AVCs per call, and the command's stdout/stderr silently never
# arrives ("useradd: user already exists" came back empty; the exit code
# survived, so nothing failed). Moving the capture directory does not help (PID1
# labels what it creates init_var_*_t) and no label exists that PID1 and all of
# those domains may write. The fix routes only those binaries through pipes the
# unit's own shell creates. Measured: 0 AVC, exit code and the stdout/stderr
# split kept.
#
# These arms read the source only; the live proof is on a real enforcing host.
#   run: bash tests/selinux-pipe-capture-pin-e2e.sh
set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SAFE="$REPO/panel/agent/src/safe_cmd.rs"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

# Everything before the test module, comments stripped: the prose in this file
# quotes the very strings these arms look for.
code() { sed -E 's;[[:space:]]*//.*$;;' "${1:-$SAFE}" | awk '/^#\[cfg\(test\)\]/{exit} {print}'; }
CODE="$(code)"
has() { grep -qF -- "$2" <<<"$1"; }

echo "── 1. the domain-transitioning binaries go through pipes ──"
LIST=$(sed -n '/^const DOMAIN_TRANSITIONING/,/^];/p' <<<"$CODE")
for b in useradd usermod userdel groupadd groupdel restorecon setfiles semanage; do
  if has "$LIST" "\"$b\""; then ok "$b is routed through the pipe capture"; else bad "$b left the DOMAIN_TRANSITIONING list: its output is lost again on an enforcing host"; fi
done
# The list must stay narrow: a command that leaves a background process holding
# its stdout would hang the unit while the pipe drains.
for b in apt-get dnf sh bash curl systemctl; do
  if has "$LIST" "\"$b\""; then bad "$b is in DOMAIN_TRANSITIONING: waiting for its pipes can hang on a background child"; else ok "$b keeps the plain file capture"; fi
done

echo "── 2. the wrapper keeps status and streams ──"
if has "$CODE" '{ "$@" 2>&1 1>&3 3>&- | cat >&2; exit ${PIPESTATUS[0]}; } 3>&1 | cat; exit ${PIPESTATUS[0]}'; then
  ok "stdout and stderr go to separate pipelines and the exit status is carried out through PIPESTATUS"
else
  bad "PIPE_CAPTURE_SCRIPT changed: status and the stdout/stderr split must both survive"
fi
if has "$CODE" '>(cat)'; then
  bad "process substitution is back: bash 5.1 does not reliably wait for it, 5 of 30 runs lost the output (measured on EL9)"
else
  ok "no process substitution: every pipeline member is waited for"
fi
if has "$CODE" "PIPE_CAPTURE_SCRIPT.replace('\$', \"\$\$\")"; then
  ok "the script's own \$ are doubled for systemd's command-line expansion"
else
  bad "the script is no longer \$-escaped: systemd would expand \$rc and \$? before bash sees them"
fi

echo "── 3. both runners apply it, and the real command stays recoverable ──"
N=$(grep -c 'pipe_capture(&mut self.argv);' <<<"$CODE")
if [ "$N" -ge 2 ]; then ok "the async and the sync runner both call pipe_capture ($N call sites)"; else bad "only $N runner(s) call pipe_capture: the other one still loses the output"; fi
if has "$CODE" 'let (binary, unit) = insert_unit_arg(&mut self.argv);' \
   && awk '/let \(binary, unit\) = insert_unit_arg/{a=NR} /serialise_package_ops\(&mut self.argv\)/{b=NR} END{exit !(a&&a<b+1)}' <<<"$CODE"; then
  ok "the unit is named from the real binary before the wrapper is added"
else
  bad "insert_unit_arg no longer runs before wrapping: timeout messages would name /bin/bash"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
