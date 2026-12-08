#!/usr/bin/env bash
# backup-encryption-integrity-pin-e2e.sh — s441
#
# ONE PROPERTY: an encrypted database backup that has been corrupted or
# tampered with is REJECTED before it is ever decrypted, instead of
# decrypting silently into wrong bytes.
#
# `panel/agent/src/services/encryption.rs` used plain AES-256-CBC with no
# integrity check (CWE-353). PKCS7 padding bounds only the final ciphertext
# block, so a bit-flip anywhere earlier decrypts without error into
# corrupted plaintext — a database dump that silently fails to import, or
# worse, imports partially. Fix: encrypt-then-MAC. `encrypt_file` appends a
# 32-byte HMAC-SHA256 tag (over the ciphertext, keyed by a passphrase-
# derived subkey independent of the AES key openssl derives internally) plus
# an 8-byte magic marker. `decrypt_file` verifies that tag BEFORE handing
# anything to openssl. A backup encrypted before this fix has no trailer;
# `decrypt_file` detects the absence and falls back to the old,
# unauthenticated path so existing backups keep working.
#
# §A the crypto helpers + format constants exist.
# §B encrypt_file: waits for openssl success, THEN computes+appends the tag
#    (position — tagging a failed/partial encrypt would tag garbage).
# §C decrypt_file: verifies the tag BEFORE the openssl child is spawned
#    (position — the core property; decrypting-then-checking would already
#    have written attacker-controlled plaintext to disk by the time a check
#    ran).
# §D decrypt_file: a backup with no trailer (legacy, pre-fix) still
#    decrypts — the compatibility half of the fix.
# §E docs no longer claim a mode ("GCM") this file has never implemented.
# §F a live round trip against the REAL openssl binary + a Python replica of
#    the exact HMAC construction: encrypt, tag, verify+decrypt recovers the
#    original bytes; a single flipped ciphertext byte is caught by the tag
#    before decryption would even run.
#
# Position arms (B, C), not just presence, for the same reason
# project_dockpanel_tech_debt_p178/p179 drew from their own mutations: a
# check that exists in the function but runs at the wrong point is not the
# same guarantee as the prose describing it claims.

set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

echo
echo "=================================================="
echo "  Backup encryption integrity — pins + live round trip (s441)"
echo "=================================================="
echo

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

# Strip comments before matching, or an arm can be satisfied by the prose
# that NARRATES the check rather than the check itself.
code() {
  [ -f "$1" ] || return 0
  perl -0777 -pe '
    s{^[ \t]*/\*.*?\*/[ \t]*$}{}gms;
    s{^\s*//.*$}{}gm;
    s{^\s*///.*$}{}gm;
  ' "$1"
}

has()  { grep -qE -- "$2" <<< "$1"; }

# A function body, bounded on ITS OWN braces. Anchored on `fn NAME(`, not the
# bare name, so a rename to a prefixed/suffixed sibling cannot satisfy it.
fnbody() {
  awk -v fn="$2" '
    index($0, "fn " fn "(") && !started { started=1 }
    started {
      n=gsub(/\{/,"{"); m=gsub(/\}/,"}"); depth += n - m; print
      if (opened || n>0) opened=1
      if (opened && depth<=0) exit
    }
  ' <<< "$1"
}

offset() {
  local body="$1" needle="$2"
  local head="${body%%"$needle"*}"
  if [ "$head" = "$body" ]; then
    echo -1
  else
    echo "${#head}"
  fi
}

before() {
  local body="$1" first="$2" second="$3"
  local o1 o2
  o1=$(offset "$body" "$first")
  o2=$(offset "$body" "$second")
  [ "$o1" != -1 ] && [ "$o2" != -1 ] && [ "$o1" -lt "$o2" ]
}

ENC=panel/agent/src/services/encryption.rs
ENC_C=$(code "$ENC")

ENCRYPT_BODY=$(fnbody "$ENC_C" "encrypt_file")
APPEND_BODY=$(fnbody "$ENC_C" "append_tag")
DECRYPT_BODY=$(fnbody "$ENC_C" "decrypt_copy")

# ── §A crypto helpers + format constants exist ───────────────────────────
echo "── §A HMAC helpers and format constants exist ──"

if has "$ENC_C" 'fn derive_mac_key'; then
  ok "A1 derive_mac_key exists"
else
  bad "A1 derive_mac_key is missing — nothing below can be measuring the real fix"
fi

if has "$ENC_C" 'fn mac_stream'; then
  ok "A2 mac_stream exists"
else
  bad "A2 mac_stream is missing"
fi

if has "$ENC_C" 'fn append_tag'; then
  ok "A3 append_tag exists"
else
  bad "A3 append_tag is missing"
fi

if has "$ENC_C" 'MAC_MAGIC'; then
  ok "A4 a magic trailer marker distinguishes tagged from legacy files"
else
  bad "A4 no magic marker constant — legacy detection has nothing to key off"
fi

if has "$ENC_C" '"dockpanel-backup-hmac-v1"'; then
  ok "A5 the MAC key is domain-separated from the AES key by a fixed label"
else
  bad "A5 no domain-separation label — the MAC subkey derivation changed shape"
fi

# ── §B encrypt_file: tag AFTER confirmed success, not before ────────────
echo "── §B encrypt_file tags only a confirmed-good ciphertext ──"

if has "$ENCRYPT_BODY" 'append_tag' && has "$APPEND_BODY" 'mac_stream'; then
  ok "B1 encrypt_file tags its output through append_tag"
else
  bad "B1 encrypt_file does not tag its output — no tag is ever written"
fi

if before "$ENCRYPT_BODY" "output.status.success" "append_tag("; then
  ok "B2 the openssl success check precedes append_tag — a failed/partial encrypt is never tagged"
else
  bad "B2 append_tag runs before (or without) confirming openssl succeeded — could tag garbage"
fi

if has "$APPEND_BODY" '\.append\(true\)'; then
  ok "B3 the tag is appended to the ciphertext file, not written to a side channel"
else
  bad "B3 no append-mode write found — where does the tag actually go?"
fi

# ── §C decrypt_file: verify BEFORE decrypting ────────────────────────────
echo "── §C decrypt_copy verifies the tag before openssl ever runs ──"

if has "$DECRYPT_BODY" 'verify_slice'; then
  ok "C1 decrypt_copy verifies the tag"
else
  bad "C1 decrypt_copy does not verify the tag — a tampered backup would decrypt unchecked"
fi

if before "$DECRYPT_BODY" "verify_slice(" "safe_command(\"openssl\")"; then
  ok "C2 the tag check precedes the openssl child spawn — verify-then-decrypt, not the reverse"
else
  bad "C2 the tag check runs at or after the openssl spawn — present-but-too-late is the same as absent"
fi

if has "$DECRYPT_BODY" "integrity check failed"; then
  ok "C3 a failed check returns a specific error, not a generic decrypt failure"
else
  bad "C3 no specific integrity-check error message found"
fi

# ── §D legacy (pre-fix, untagged) backups still decrypt ─────────────────
echo "── §D a backup with no trailer falls back to the old path ──"

if has "$DECRYPT_BODY" 'has_tag'; then
  ok "D1 decrypt_copy branches on whether a trailer is present"
else
  bad "D1 no has_tag-style branch — every old backup would now fail to decrypt"
fi

if has "$DECRYPT_BODY" 'predates the integrity'; then
  ok "D2 the legacy path is deliberate and logged, not an accidental fallthrough"
else
  bad "D2 no warning/log for the legacy (unauthenticated) decrypt path"
fi

# ── §E docs describe the algorithm actually implemented ──────────────────
echo "── §E docs no longer claim a mode this file never implemented ──"

DOC=docs/guides/backup-orchestrator.md
if [ -f "$DOC" ] && ! grep -q "AES-256-GCM" "$DOC"; then
  ok "E1 $DOC no longer claims AES-256-GCM for backup encryption"
else
  bad "E1 $DOC still claims AES-256-GCM — openssl enc on this project's target OpenSSL refuses AEAD ciphers entirely"
fi

if [ -f "$DOC" ] && grep -qi "HMAC-SHA256" "$DOC"; then
  ok "E2 $DOC describes the encrypt-then-MAC scheme actually shipped"
else
  bad "E2 $DOC does not mention the HMAC integrity tag"
fi

# ── §G every reader of an encrypted dump decrypts it first (GH #203) ──────
echo "── §G verify, drill and restore all read an encrypted dump through decryption ──"

A=panel/agent/src
READERS_OK=1
for f in "$A/services/backup_verify.rs" "$A/services/backup_drill.rs" "$A/routes/database_backup.rs"; do
  has "$(code "$f")" 'encryption::plaintext_of\(' || { READERS_OK=0; bad "G1 $f reads a dump without plaintext_of"; }
done
[ "$READERS_OK" = 1 ] && ok "G1 verification, drill and restore all go through plaintext_of"

CALLERS=$(grep -rlE '"/backups/(verify/database|drill/db)"' panel/backend/src || true)
UNKEYED=""
for f in $CALLERS; do
  has "$(code "$f")" 'database_check_body\(' || UNKEYED="$UNKEYED $f"
done
if [ -n "$CALLERS" ] && [ -z "$UNKEYED" ]; then
  ok "G2 every backend caller builds the request with the key (database_check_body)"
else
  bad "G2 callers that send no encryption key:${UNKEYED:- none found at all}"
fi

if before "$(code "$A/routes/database_backup.rs")" "encrypt_file(" "compute_file_sha256(&enc_path)"; then
  ok "G3 the recorded hash is taken from the encrypted file"
else
  bad "G3 the dump route records the hash of a plaintext that no longer exists"
fi

SHIPPED="${ENC_C%%#\[cfg(test)\]*}"
if ! has "$SHIPPED" 'fs::read\(|read_to_end'; then
  ok "G4 no backup is read into memory whole (the agent has MemoryMax)"
else
  bad "G4 encryption.rs reads a whole file into memory again — a large dump OOM-kills the agent"
fi

# ── §F live round trip: real openssl + a faithful HMAC replica ──────────
echo "── §F live round trip (real openssl subprocess + Python HMAC replica) ──"

WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT

PYOUT=$(python3 - "$WORKDIR" <<'PYEOF'
import hashlib
import hmac
import os
import subprocess
import sys

workdir = sys.argv[1]
passphrase = "s441-integrity-test-passphrase"
plain_path = os.path.join(workdir, "plain.bin")
enc_path = os.path.join(workdir, "plain.bin.enc")

with open(plain_path, "wb") as f:
    f.write(os.urandom(4096))

# Same openssl invocation shape as encrypt_file (key via stdin, not argv).
r = subprocess.run(
    ["openssl", "enc", "-aes-256-cbc", "-salt", "-pbkdf2", "-iter", "100000",
     "-in", plain_path, "-out", enc_path, "-pass", "stdin"],
    input=passphrase.encode(), capture_output=True,
)
if r.returncode != 0:
    print(f"FAIL openssl encrypt: {r.stderr.decode()}")
    sys.exit(0)

ciphertext = open(enc_path, "rb").read()

def compute_tag(passphrase: str, ciphertext: bytes) -> bytes:
    mac_key = hmac.new(passphrase.encode(), b"dockpanel-backup-hmac-v1", hashlib.sha256).digest()
    return hmac.new(mac_key, ciphertext, hashlib.sha256).digest()

tag = compute_tag(passphrase, ciphertext)
tagged = ciphertext + tag + b"DPHMAC01"

# ---- happy path: verify then decrypt recovers the original plaintext ----
split = len(tagged) - 40
recovered_ct, recovered_tag = tagged[:split], tagged[split:split + 32]
if compute_tag(passphrase, recovered_ct) != recovered_tag:
    print("FAIL happy-path tag did not verify")
    sys.exit(0)

stripped_path = os.path.join(workdir, "stripped.enc")
open(stripped_path, "wb").write(recovered_ct)
dec_path = os.path.join(workdir, "plain.bin.dec")
r = subprocess.run(
    ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "100000",
     "-in", stripped_path, "-out", dec_path, "-pass", "stdin"],
    input=passphrase.encode(), capture_output=True,
)
if r.returncode != 0:
    print(f"FAIL openssl decrypt: {r.stderr.decode()}")
    sys.exit(0)
if open(dec_path, "rb").read() != open(plain_path, "rb").read():
    print("FAIL decrypted bytes do not match the original plaintext")
    sys.exit(0)
print("OK roundtrip")

# ---- tamper path: a single flipped ciphertext byte must be caught ----
tampered = bytearray(tagged)
tampered[10] ^= 0xFF
t_split = len(tampered) - 40
t_ct, t_tag = bytes(tampered[:t_split]), bytes(tampered[t_split:t_split + 32])
if compute_tag(passphrase, t_ct) == t_tag:
    print("FAIL tamper went undetected")
    sys.exit(0)
print("OK tamper-detected")

# ---- wrong passphrase must not verify ----
if compute_tag("a different passphrase", recovered_ct) == recovered_tag:
    print("FAIL wrong-passphrase tag verified")
    sys.exit(0)
print("OK wrong-passphrase-rejected")
PYEOF
)

grep -q "^OK roundtrip$" <<< "$PYOUT" \
  && ok "F1 encrypt -> tag -> verify -> decrypt recovers the exact original bytes" \
  || bad "F1 live round trip failed: $PYOUT"

grep -q "^OK tamper-detected$" <<< "$PYOUT" \
  && ok "F2 a single flipped ciphertext byte is caught by the tag" \
  || bad "F2 tamper detection failed: $PYOUT"

grep -q "^OK wrong-passphrase-rejected$" <<< "$PYOUT" \
  && ok "F3 a backup encrypted under a different passphrase does not verify" \
  || bad "F3 wrong-passphrase check failed: $PYOUT"

echo
echo "=================================================="
echo "  PASS=$PASS FAIL=$FAIL"
echo "=================================================="

[ "$FAIL" -eq 0 ]
