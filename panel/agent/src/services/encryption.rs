use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use crate::safe_cmd::safe_command;

type HmacSha256 = Hmac<Sha256>;

/// Validate that a filepath is within the allowed backup directory and contains no traversal.
fn validate_backup_path(filepath: &str) -> Result<(), String> {
    if !filepath.starts_with("/var/backups/dockpanel/") {
        return Err("Path must be within /var/backups/dockpanel/".to_string());
    }
    if filepath.contains("..") {
        return Err("Path must not contain '..'".to_string());
    }
    Ok(())
}

/// Appended after the ciphertext of every file this build encrypts: a
/// 32-byte HMAC-SHA256 tag over the ciphertext, followed by this 8-byte
/// marker. AES-256-CBC alone has no integrity check — PKCS7 padding bounds
/// only the final block, so a bit-flip anywhere earlier decrypts silently
/// into corrupted plaintext instead of failing. Encrypt-then-MAC catches
/// that: `decrypt_copy` verifies the tag before it ever hands the
/// ciphertext to openssl.
///
/// A backup made before this fix has no trailer at all — its last 8 bytes
/// are AES output, not this marker, for all practical purposes (odds of a
/// collision are 1 in 2^64). `decrypt_copy` treats that absence as "this
/// predates the integrity tag" and falls back to the old, unauthenticated
/// decrypt path so existing backups keep working.
const MAC_MAGIC: &[u8; 8] = b"DPHMAC01";
const MAC_TAG_LEN: usize = 32;
const MAC_TRAILER_LEN: usize = MAC_TAG_LEN + 8;

/// Derive a MAC key from the backup passphrase, independent of the AES key
/// `openssl -pbkdf2` derives internally from that same passphrase (a value
/// this process never sees). Domain-separated by a fixed label so the tag
/// can't be turned into an oracle against the encryption key.
fn derive_mac_key(passphrase: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(passphrase.as_bytes())
        .expect("HMAC accepts a key of any length");
    mac.update(b"dockpanel-backup-hmac-v1");
    mac.finalize().into_bytes().to_vec()
}

/// MAC everything `from` yields, optionally copying it to `copy_to` on the way.
///
/// In fixed-size pieces on purpose: a database dump can be larger than the
/// agent unit's `MemoryMax`, so no part of this module may hold a whole
/// backup in memory.
async fn mac_stream(
    passphrase: &str,
    from: &mut (impl tokio::io::AsyncRead + Unpin),
    mut copy_to: Option<&mut tokio::fs::File>,
) -> std::io::Result<HmacSha256> {
    let mut mac = HmacSha256::new_from_slice(&derive_mac_key(passphrase))
        .expect("HMAC accepts a key of any length");
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        mac.update(&buf[..n]);
        if let Some(out) = copy_to.as_deref_mut() {
            out.write_all(&buf[..n]).await?;
        }
    }
    if let Some(out) = copy_to {
        out.flush().await?;
    }
    Ok(mac)
}

/// Encrypt a file using AES-256-CBC with PBKDF2 (openssl), then append an
/// HMAC-SHA256 integrity tag over the resulting ciphertext.
/// Returns the path to the encrypted file (original path + ".enc").
pub async fn encrypt_file(filepath: &str, key: &str) -> Result<String, String> {
    validate_backup_path(filepath)?;

    let path = Path::new(filepath);
    if !path.exists() {
        return Err(format!("File not found: {filepath}"));
    }

    let enc_path = format!("{filepath}.enc");

    // Pass the key via stdin instead of command line to avoid exposure in process listing
    let mut child = safe_command("openssl")
        .args([
            "enc",
            "-aes-256-cbc",
            "-salt",
            "-pbkdf2",
            "-iter",
            "100000",
            "-in",
            filepath,
            "-out",
            &enc_path,
            "-pass",
            "stdin",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to run openssl: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(key.as_bytes()).await
            .map_err(|e| format!("Failed to write key to openssl stdin: {e}"))?;
        drop(stdin);
    }

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(600),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| "Encryption timed out (10 minutes)".to_string())?
    .map_err(|e| format!("Failed to run openssl: {e}"))?;

    if !output.status.success() {
        std::fs::remove_file(&enc_path).ok();
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("Encryption failed: {stderr}"));
    }

    // Append the integrity tag. Computed over the ciphertext as written by
    // openssl, so verification on the way back out needs no knowledge of
    // anything openssl did internally — only the shared passphrase.
    let final_len = append_tag(&enc_path, key).await.inspect_err(|_| {
        std::fs::remove_file(&enc_path).ok();
    })?;

    // Remove the unencrypted original
    std::fs::remove_file(filepath).ok();

    tracing::info!("File encrypted: {enc_path} ({final_len} bytes)");
    Ok(enc_path)
}

/// Tag the ciphertext at `enc_path` in place. Returns the final length.
async fn append_tag(enc_path: &str, key: &str) -> Result<u64, String> {
    let mut ciphertext = tokio::fs::File::open(enc_path)
        .await
        .map_err(|e| format!("Failed to read encrypted file: {e}"))?;
    let len = ciphertext
        .metadata()
        .await
        .map_err(|e| format!("Failed to read encrypted file: {e}"))?
        .len();
    if len == 0 {
        return Err("Encryption produced empty output".to_string());
    }

    let tag = mac_stream(key, &mut ciphertext, None)
        .await
        .map_err(|e| format!("Failed to read encrypted file: {e}"))?
        .finalize()
        .into_bytes();
    let mut trailer = Vec::with_capacity(MAC_TRAILER_LEN);
    trailer.extend_from_slice(&tag);
    trailer.extend_from_slice(MAC_MAGIC);

    let mut f = tokio::fs::OpenOptions::new()
        .append(true)
        .open(enc_path)
        .await
        .map_err(|e| format!("Failed to open encrypted file to append integrity tag: {e}"))?;
    f.write_all(&trailer)
        .await
        .map_err(|e| format!("Failed to write integrity tag: {e}"))?;
    f.flush()
        .await
        .map_err(|e| format!("Failed to write integrity tag: {e}"))?;
    Ok(len + trailer.len() as u64)
}

/// Directory, next to the backups, for the short-lived files decryption needs.
/// A subdirectory so that backup listings and retention never see them.
const SCRATCH_DIR: &str = ".scratch";

/// A temporary file that is removed when dropped.
pub struct ScratchFile(PathBuf);

impl ScratchFile {
    pub fn path(&self) -> &str {
        // Built from a UTF-8 backup path and an ASCII name.
        self.0.to_str().unwrap_or_default()
    }

    fn new_beside(backup: &Path, suffix: &str) -> Result<Self, String> {
        let dir = backup
            .parent()
            .ok_or_else(|| "Backup path has no directory".to_string())?
            .join(SCRATCH_DIR);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("Failed to create scratch directory: {e}"))?;
        Ok(Self(dir.join(format!("{:016x}.{suffix}", rand::random::<u64>()))))
    }
}

impl Drop for ScratchFile {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).ok();
    }
}

/// The plaintext of a backup, for whoever is about to read it.
///
/// `None` means the file is not encrypted and is read where it is. Restore,
/// verification and restore drills all come through here, so none of them can
/// feed ciphertext to a decompressor (GH #203).
pub async fn plaintext_of(
    filepath: &str,
    key: Option<&str>,
) -> Result<Option<ScratchFile>, String> {
    if !filepath.ends_with(".enc") {
        return Ok(None);
    }
    validate_backup_path(filepath)?;
    let key = key
        .filter(|k| !k.is_empty())
        .ok_or_else(|| "Encryption key required for encrypted backup".to_string())?;
    decrypt_copy(Path::new(filepath), key).await.map(Some)
}

/// Decrypt `enc_path` into a scratch file of its own.
///
/// Verifies the integrity tag `encrypt_file` appends BEFORE decrypting —
/// verify-then-decrypt, so a tampered or corrupted ciphertext is rejected
/// without ever running it through openssl. A file with no tag (encrypted
/// before the tag existed) is decrypted as before, unauthenticated.
///
/// Every call gets its own output name: a drill and a restore of the same
/// backup can overlap, and neither may delete the other's copy.
async fn decrypt_copy(enc_path: &Path, key: &str) -> Result<ScratchFile, String> {
    let read_err = |e: std::io::Error| format!("Failed to read encrypted file: {e}");

    let mut source = tokio::fs::File::open(enc_path).await.map_err(read_err)?;
    let len = source.metadata().await.map_err(read_err)?.len();

    let mut trailer = [0u8; MAC_TRAILER_LEN];
    let has_tag = len >= MAC_TRAILER_LEN as u64 && {
        source
            .seek(std::io::SeekFrom::Start(len - MAC_TRAILER_LEN as u64))
            .await
            .map_err(read_err)?;
        source.read_exact(&mut trailer).await.map_err(read_err)?;
        trailer[MAC_TAG_LEN..] == MAC_MAGIC[..]
    };

    // When a tag is present, decrypt a scratch copy of just the ciphertext
    // (openssl's CBC framing does not tolerate the 40 extra trailer bytes).
    // Files with no tag are decrypted from their own path.
    let stripped = if has_tag {
        source.rewind().await.map_err(read_err)?;
        let stripped = ScratchFile::new_beside(enc_path, "stripped")?;
        let mut out = tokio::fs::File::create(&stripped.0)
            .await
            .map_err(|e| format!("Failed to stage ciphertext for decryption: {e}"))?;
        let mut ciphertext = source.take(len - MAC_TRAILER_LEN as u64);
        mac_stream(key, &mut ciphertext, Some(&mut out))
            .await
            .map_err(|e| format!("Failed to stage ciphertext for decryption: {e}"))?
            .verify_slice(&trailer[..MAC_TAG_LEN])
            .map_err(|_| {
                "Backup integrity check failed — the file may be corrupted or tampered with"
                    .to_string()
            })?;
        Some(stripped)
    } else {
        tracing::warn!(
            "Decrypting {} without an integrity tag (backup predates the integrity fix) — \
             cannot verify it wasn't tampered with",
            enc_path.display()
        );
        None
    };

    let plain = ScratchFile::new_beside(enc_path, "plain")?;
    let input = stripped.as_ref().map(|s| s.0.as_path()).unwrap_or(enc_path);

    // Pass the key via stdin instead of command line to avoid exposure in process listing
    let mut child = safe_command("openssl")
        .args([
            "enc",
            "-d",
            "-aes-256-cbc",
            "-pbkdf2",
            "-iter",
            "100000",
        ])
        .arg("-in")
        .arg(input)
        .arg("-out")
        .arg(plain.path())
        .args(["-pass", "stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to run openssl: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(key.as_bytes()).await
            .map_err(|e| format!("Failed to write key to openssl stdin: {e}"))?;
        drop(stdin);
    }

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(600),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| "Decryption timed out (10 minutes)".to_string())?
    .map_err(|e| format!("Failed to run openssl: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("Decryption failed: {stderr}"));
    }

    let meta = std::fs::metadata(&plain.0)
        .map_err(|e| format!("Failed to read decrypted file: {e}"))?;
    if meta.len() == 0 {
        return Err("Decryption produced empty output".to_string());
    }

    tracing::info!("Decrypted {} ({} bytes)", enc_path.display(), meta.len());
    Ok(plain)
}

/// Remove scratch files left by an agent that was killed mid-decryption.
/// Called once at startup, when nothing can be using them.
pub fn clear_scratch(databases_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(databases_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(files) = std::fs::read_dir(entry.path().join(SCRATCH_DIR)) else {
            continue;
        };
        for file in files.flatten() {
            std::fs::remove_file(file.path()).ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn tag_of(passphrase: &str, bytes: &[u8]) -> Vec<u8> {
        let mut from = bytes;
        mac_stream(passphrase, &mut from, None)
            .await
            .unwrap()
            .finalize()
            .into_bytes()
            .to_vec()
    }

    /// Reference value computed outside this crate (Python hmac): backups already
    /// on disk carry this tag, so a hash crate change must not move it.
    #[tokio::test]
    async fn tag_matches_reference_value() {
        let tag = tag_of("correct horse battery staple", b"some ciphertext bytes").await;
        assert_eq!(
            hex::encode(tag),
            "8c36f490aea3ff03b226e81d68be1856f46663e3e0ce341e0db9138b7039036e"
        );
    }

    #[test]
    fn mac_key_is_independent_per_passphrase() {
        assert_ne!(derive_mac_key("key-a"), derive_mac_key("key-b"));
    }

    /// Encrypt a file the way `encrypt_file` does, outside the backup root.
    async fn encrypted_fixture(dir: &Path, body: &[u8], key: &str) -> PathBuf {
        let plain = dir.join("db.sql.gz");
        let enc = dir.join("db.sql.gz.enc");
        std::fs::write(&plain, body).unwrap();
        let mut child = safe_command("openssl")
            .args(["enc", "-aes-256-cbc", "-salt", "-pbkdf2", "-iter", "100000"])
            .arg("-in")
            .arg(&plain)
            .arg("-out")
            .arg(&enc)
            .args(["-pass", "stdin"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(key.as_bytes()).await.unwrap();
        assert!(child.wait().await.unwrap().success());
        append_tag(enc.to_str().unwrap(), key).await.unwrap();
        enc
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("dp-enc-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    fn scratch_files(dir: &Path) -> usize {
        std::fs::read_dir(dir.join(SCRATCH_DIR)).map_or(0, |d| d.count())
    }

    #[tokio::test]
    async fn a_copy_is_the_original_and_leaves_nothing_behind() {
        let dir = TestDir::new();
        // Several read buffers long, so the streaming MAC is exercised.
        let body: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let enc = encrypted_fixture(dir.path(), &body, "key").await;
        let before = std::fs::read(&enc).unwrap();

        let first = decrypt_copy(&enc, "key").await.unwrap();
        let second = decrypt_copy(&enc, "key").await.unwrap();
        assert_ne!(first.path(), second.path());
        drop(second);
        assert_eq!(std::fs::read(first.path()).unwrap(), body);
        drop(first);

        assert_eq!(scratch_files(dir.path()), 0);
        assert_eq!(std::fs::read(&enc).unwrap(), before, "the backup itself is untouched");
    }

    #[tokio::test]
    async fn a_wrong_key_or_a_changed_byte_is_refused() {
        let dir = TestDir::new();
        let enc = encrypted_fixture(dir.path(), &[7u8; 4096], "key").await;

        let wrong_key = decrypt_copy(&enc, "other").await.err().unwrap();
        assert!(wrong_key.contains("integrity check failed"), "{wrong_key}");

        let mut bytes = std::fs::read(&enc).unwrap();
        bytes[100] ^= 1;
        std::fs::write(&enc, bytes).unwrap();
        let tampered = decrypt_copy(&enc, "key").await.err().unwrap();
        assert!(tampered.contains("integrity check failed"), "{tampered}");

        assert_eq!(scratch_files(dir.path()), 0);
    }

    #[tokio::test]
    async fn a_plain_backup_needs_no_key_and_an_encrypted_one_does() {
        assert!(plaintext_of("/var/backups/dockpanel/databases/a/b.sql.gz", None)
            .await
            .unwrap()
            .is_none());
        let refused = plaintext_of("/var/backups/dockpanel/databases/a/b.sql.gz.enc", None)
            .await
            .err()
            .unwrap();
        assert!(refused.contains("key required"), "{refused}");
    }
}
