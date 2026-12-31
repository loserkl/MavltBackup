use crate::error::{MavltBackupError, Result};
use crate::platform;
use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// File header magic for MavltBackup chunked authenticated backup encryption (v1).
pub const BACKUP_ENC_MAGIC: &[u8; 8] = b"MVBENC1\0";
const CHUNK_PLAINTEXT_SIZE: usize = 64 * 1024;
const GCM_TAG_LEN: usize = 16;

/// Independent 256-bit backup encryption / recovery key (strictly separate from admin login password!).
/// Resetting the admin login password NEVER affects or invalidates this key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BackupRecoveryKey([u8; 32]);

impl std::fmt::Debug for BackupRecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupRecoveryKey([REDACTED])")
    }
}

impl BackupRecoveryKey {
    pub fn generate() -> Self {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        Self(raw)
    }

    pub fn to_recovery_string(&self) -> String {
        format!("MVB-RK1-{}", B64URL.encode(self.0))
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let body = trimmed.strip_prefix("MVB-RK1-").unwrap_or(trimmed);
        let decoded = B64URL.decode(body).map_err(|_| {
            MavltBackupError::Security(
                "invalid backup recovery key format (expected MVB-RK1-...)".into(),
            )
        })?;
        if decoded.len() != 32 {
            return Err(MavltBackupError::Security(
                "backup recovery key must decode to exactly 32 bytes (256-bit AES key)".into(),
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&decoded);
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Stable non-secret fingerprint for identifying which recovery key version encrypted a backup.
    pub fn key_fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"mavltbackup-rk1-id:");
        h.update(self.0);
        let full = hex::encode(h.finalize());
        format!("rk1:{}", &full[..16])
    }
}

#[derive(Debug, Clone)]
pub struct EncryptedStreamResult {
    pub ciphertext_bytes: u64,
    pub ciphertext_sha256: String,
    pub tmp_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct VerifiedEncryptedInfo {
    pub plaintext_bytes: u64,
    pub plaintext_sha256: String,
    pub ciphertext_bytes: u64,
    pub ciphertext_sha256: String,
}

/// Zero-plaintext streaming AES-256-GCM backup writer (exact `MVBENC1\0` wire format).
/// Plaintext chunks exist ONLY in zeroized RAM buffers and are encrypted BEFORE touching disk;
/// aborting or dropping cleans up the ciphertext temporary file automatically.
pub struct StreamingBackupEncryptor {
    cipher: Aes256Gcm,
    base_nonce: [u8; 12],
    tmp_path: PathBuf,
    writer: Option<BufWriter<File>>,
    ct_hasher: Sha256,
    ct_written: u64,
    chunk_idx: u64,
    pending_plain: Vec<u8>,
    /// Reusable chunk buffer encrypted in place to eliminate per-64KiB heap allocations.
    chunk_buf: Vec<u8>,
    finished: bool,
}

impl StreamingBackupEncryptor {
    pub fn create(tmp_path: PathBuf, key: &BackupRecoveryKey) -> Result<Self> {
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
            .map_err(|e| MavltBackupError::Security(format!("AES-256-GCM init failed: {e}")))?;
        let mut base_nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut base_nonce);

        if let Some(parent) = tmp_path.parent() {
            platform::create_private_dir_all(parent)?;
        }
        let mut writer =
            BufWriter::with_capacity(512 * 1024, platform::create_private_file(&tmp_path)?);

        let mut ct_hasher = Sha256::new();
        writer.write_all(BACKUP_ENC_MAGIC)?;
        ct_hasher.update(BACKUP_ENC_MAGIC);
        writer.write_all(&base_nonce)?;
        ct_hasher.update(base_nonce);

        Ok(Self {
            cipher,
            base_nonce,
            tmp_path,
            writer: Some(writer),
            ct_hasher,
            ct_written: 20,
            chunk_idx: 0,
            pending_plain: Vec::with_capacity(CHUNK_PLAINTEXT_SIZE * 2),
            chunk_buf: Vec::with_capacity(CHUNK_PLAINTEXT_SIZE + GCM_TAG_LEN),
            finished: false,
        })
    }

    pub fn write_plaintext(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.pending_plain.extend_from_slice(data);
        // Only flush a non-final chunk when strictly MORE than CHUNK_PLAINTEXT_SIZE bytes are queued,
        // so we always know whether a chunk is final without needing to seek or rewrite headers.
        let mut offset = 0usize;
        while self.pending_plain.len() - offset > CHUNK_PLAINTEXT_SIZE {
            let end = offset + CHUNK_PLAINTEXT_SIZE;
            self.chunk_buf.clear();
            self.chunk_buf
                .extend_from_slice(&self.pending_plain[offset..end]);
            let res = self.emit_chunk_buf(false);
            self.chunk_buf.zeroize();
            res?;
            offset = end;
        }
        if offset > 0 {
            let remaining = self.pending_plain.len() - offset;
            self.pending_plain.copy_within(offset.., 0);
            self.pending_plain[remaining..].zeroize();
            self.pending_plain.truncate(remaining);
        }
        Ok(())
    }

    fn emit_chunk_buf(&mut self, is_final: bool) -> Result<()> {
        let nonce_bytes = derive_chunk_nonce(&self.base_nonce, self.chunk_idx);
        let aad = chunk_aad(self.chunk_idx, is_final);
        self.cipher
            .encrypt_in_place(Nonce::from_slice(&nonce_bytes), &aad, &mut self.chunk_buf)
            .map_err(|e| {
                MavltBackupError::Security(format!("backup chunk encryption failed: {e}"))
            })?;

        let frame_len = self.chunk_buf.len() as u32;
        let flags: u8 = if is_final { 1 } else { 0 };
        let header = [
            frame_len.to_be_bytes()[0],
            frame_len.to_be_bytes()[1],
            frame_len.to_be_bytes()[2],
            frame_len.to_be_bytes()[3],
            flags,
        ];
        let writer = self.writer.as_mut().ok_or_else(|| {
            MavltBackupError::Io(std::io::Error::other("encryptor writer already closed"))
        })?;
        writer.write_all(&header)?;
        writer.write_all(&self.chunk_buf)?;
        self.ct_hasher.update(header);
        self.ct_hasher.update(&self.chunk_buf);
        self.ct_written += 5 + self.chunk_buf.len() as u64;
        self.chunk_idx = self.chunk_idx.checked_add(1).ok_or_else(|| {
            MavltBackupError::Security("encrypted backup exceeded maximum chunk count".into())
        })?;
        Ok(())
    }

    pub fn finish(mut self) -> Result<EncryptedStreamResult> {
        self.chunk_buf.clear();
        self.chunk_buf.extend_from_slice(&self.pending_plain);
        self.pending_plain.zeroize();
        self.pending_plain.clear();
        let res = self.emit_chunk_buf(true);
        self.chunk_buf.zeroize();
        res?;

        if let Some(mut w) = self.writer.take() {
            w.flush()?;
            w.get_ref().sync_all()?;
        }
        platform::harden_file_permissions(&self.tmp_path)?;
        self.finished = true;

        Ok(EncryptedStreamResult {
            ciphertext_bytes: self.ct_written,
            ciphertext_sha256: hex::encode(self.ct_hasher.clone().finalize()),
            tmp_path: self.tmp_path.clone(),
        })
    }

    pub fn abort(mut self) {
        self.pending_plain.zeroize();
        self.chunk_buf.zeroize();
        self.writer.take();
        let _ = fs::remove_file(&self.tmp_path);
        self.finished = true;
    }
}

impl Drop for StreamingBackupEncryptor {
    fn drop(&mut self) {
        self.pending_plain.zeroize();
        self.chunk_buf.zeroize();
        if !self.finished {
            self.writer.take();
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

/// Streams and cryptographically authenticates EVERY chunk of an encrypted `.mvbenc` backup
/// in memory WITHOUT writing any plaintext to disk. Used by retention integrity guards & drills.
pub fn verify_encrypted_backup_streaming(
    src: &Path,
    key: &BackupRecoveryKey,
) -> Result<VerifiedEncryptedInfo> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|e| MavltBackupError::Security(format!("AES-256-GCM init failed: {e}")))?;

    let mut reader = File::open(src)?;
    let mut ct_hasher = Sha256::new();
    let mut pt_hasher = Sha256::new();
    let mut ct_total: u64 = 0;
    let mut pt_total: u64 = 0;

    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic).map_err(|_| {
        MavltBackupError::Integrity("encrypted backup file is truncated (missing header)".into())
    })?;
    if &magic != BACKUP_ENC_MAGIC {
        return Err(MavltBackupError::Integrity(
            "file is not a MavltBackup MVBENC1 encrypted archive".into(),
        ));
    }
    ct_hasher.update(magic);
    ct_total += 8;

    let mut base_nonce = [0u8; 12];
    reader.read_exact(&mut base_nonce).map_err(|_| {
        MavltBackupError::Integrity("encrypted backup file is truncated (missing nonce)".into())
    })?;
    ct_hasher.update(base_nonce);
    ct_total += 12;

    let mut chunk_idx: u64 = 0;
    let mut saw_final = false;

    loop {
        if saw_final {
            let mut probe = [0u8; 1];
            if reader.read(&mut probe)? > 0 {
                return Err(MavltBackupError::Integrity(
                    "unexpected trailing data after final authenticated chunk".into(),
                ));
            }
            break;
        }
        let mut hdr = [0u8; 5];
        match reader.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(MavltBackupError::Integrity(
                    "encrypted backup is truncated before final authenticated chunk".into(),
                ));
            }
            Err(e) => return Err(e.into()),
        }
        ct_hasher.update(hdr);
        ct_total += 5;

        let frame_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let flags = hdr[4];
        if !(GCM_TAG_LEN..=CHUNK_PLAINTEXT_SIZE + GCM_TAG_LEN).contains(&frame_len) {
            return Err(MavltBackupError::Integrity(format!(
                "invalid encrypted chunk length {frame_len}"
            )));
        }
        if flags > 1 {
            return Err(MavltBackupError::Integrity(format!(
                "invalid encrypted chunk flags {flags}"
            )));
        }
        let is_final = flags == 1;
        let mut ct = vec![0u8; frame_len];
        reader.read_exact(&mut ct).map_err(|_| {
            MavltBackupError::Integrity("encrypted backup chunk is truncated".into())
        })?;
        ct_hasher.update(&ct);
        ct_total += ct.len() as u64;

        let nonce_bytes = derive_chunk_nonce(&base_nonce, chunk_idx);
        let aad = chunk_aad(chunk_idx, is_final);
        let mut plain = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                MavltBackupError::Integrity(
                    "backup decryption authentication failed (wrong recovery key or corrupted file)".into(),
                )
            })?;
        pt_hasher.update(&plain);
        pt_total += plain.len() as u64;
        plain.zeroize();

        if is_final {
            saw_final = true;
        }
        chunk_idx += 1;
    }

    if !saw_final {
        return Err(MavltBackupError::Integrity(
            "encrypted backup contains no final authenticated chunk".into(),
        ));
    }

    Ok(VerifiedEncryptedInfo {
        plaintext_bytes: pt_total,
        plaintext_sha256: hex::encode(pt_hasher.finalize()),
        ciphertext_bytes: ct_total,
        ciphertext_sha256: hex::encode(ct_hasher.finalize()),
    })
}

fn derive_chunk_nonce(base_nonce: &[u8; 12], chunk_index: u64) -> [u8; 12] {
    let mut nonce = *base_nonce;
    let idx_bytes = chunk_index.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= idx_bytes[i];
    }
    nonce
}

fn chunk_aad(chunk_index: u64, is_final: bool) -> [u8; 9] {
    let mut aad = [0u8; 9];
    aad[..8].copy_from_slice(&chunk_index.to_be_bytes());
    aad[8] = if is_final { 1 } else { 0 };
    aad
}

/// Checks whether a file starts with the MavltBackup encrypted backup magic header.
pub fn is_encrypted_backup_file(path: &Path) -> Result<bool> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 8];
    let n = f.read(&mut magic)?;
    Ok(n == 8 && &magic == BACKUP_ENC_MAGIC)
}

/// Encrypts `src` into `dst` using streaming chunked AES-256-GCM with per-chunk nonces and
/// final-chunk AAD authentication (detects bit-flips, chunk reordering, and truncation).
pub fn encrypt_backup_file(src: &Path, dst: &Path, key: &BackupRecoveryKey) -> Result<u64> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|e| MavltBackupError::Security(format!("AES-256-GCM init failed: {e}")))?;

    let mut base_nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut base_nonce);

    let tmp_dst = dst.with_extension(format!("enc.tmp.{}", uuid::Uuid::new_v4().simple()));
    if let Some(parent) = tmp_dst.parent() {
        platform::create_private_dir_all(parent)?;
    }

    let res = (|| -> Result<u64> {
        let mut reader = File::open(src)?;
        let mut writer = platform::create_private_file(&tmp_dst)?;
        writer.write_all(BACKUP_ENC_MAGIC)?;
        writer.write_all(&base_nonce)?;
        let mut written: u64 = 20;

        let mut buf = vec![0u8; CHUNK_PLAINTEXT_SIZE];
        let mut next_buf = vec![0u8; CHUNK_PLAINTEXT_SIZE];
        let mut cur_len = read_full_chunk(&mut reader, &mut buf)?;
        let mut chunk_idx: u64 = 0;

        loop {
            let next_len = if cur_len == 0 {
                0
            } else {
                read_full_chunk(&mut reader, &mut next_buf)?
            };
            let is_final = next_len == 0;
            let nonce_bytes = derive_chunk_nonce(&base_nonce, chunk_idx);
            let aad = chunk_aad(chunk_idx, is_final);
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &buf[..cur_len],
                        aad: &aad,
                    },
                )
                .map_err(|e| {
                    MavltBackupError::Security(format!("backup chunk encryption failed: {e}"))
                })?;

            let frame_len = ct.len() as u32;
            let flags: u8 = if is_final { 1 } else { 0 };
            writer.write_all(&frame_len.to_be_bytes())?;
            writer.write_all(&[flags])?;
            writer.write_all(&ct)?;
            written += 5 + ct.len() as u64;

            if is_final {
                break;
            }
            std::mem::swap(&mut buf, &mut next_buf);
            cur_len = next_len;
            chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| {
                MavltBackupError::Security("encrypted backup exceeded maximum chunk count".into())
            })?;
        }

        writer.sync_all()?;
        drop(writer);
        buf.zeroize();
        next_buf.zeroize();
        platform::harden_file_permissions(&tmp_dst)?;
        fs::rename(&tmp_dst, dst)?;
        Ok(written)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_dst);
    }
    res
}

/// Decrypts an encrypted MavltBackup file into `dst`, refusing to overwrite an existing file,
/// authenticating every chunk, and rejecting wrong keys, modified ciphertext, reordered chunks,
/// trailing garbage, or premature truncation without leaving partial output behind.
pub fn decrypt_backup_file(src: &Path, dst: &Path, key: &BackupRecoveryKey) -> Result<u64> {
    if dst.exists() {
        return Err(MavltBackupError::Validation(format!(
            "refusing to overwrite existing destination file '{}'; choose a new output path",
            dst.display()
        )));
    }
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|e| MavltBackupError::Security(format!("AES-256-GCM init failed: {e}")))?;

    let mut reader = File::open(src)?;
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic).map_err(|_| {
        MavltBackupError::Integrity("encrypted backup file is truncated (missing header)".into())
    })?;
    if &magic != BACKUP_ENC_MAGIC {
        return Err(MavltBackupError::Integrity(
            "file is not a MavltBackup MVBENC1 encrypted archive".into(),
        ));
    }
    let mut base_nonce = [0u8; 12];
    reader.read_exact(&mut base_nonce).map_err(|_| {
        MavltBackupError::Integrity("encrypted backup file is truncated (missing nonce)".into())
    })?;

    let tmp_dst = dst.with_extension(format!("dec.tmp.{}", uuid::Uuid::new_v4().simple()));
    if let Some(parent) = tmp_dst.parent() {
        platform::create_private_dir_all(parent)?;
    }

    let res = (|| -> Result<u64> {
        let mut writer = platform::create_private_file(&tmp_dst)?;
        let mut total_plain: u64 = 0;
        let mut chunk_idx: u64 = 0;
        let mut saw_final = false;

        loop {
            if saw_final {
                let mut probe = [0u8; 1];
                if reader.read(&mut probe)? > 0 {
                    return Err(MavltBackupError::Integrity(
                        "unexpected trailing data after final authenticated chunk".into(),
                    ));
                }
                break;
            }
            let mut hdr = [0u8; 5];
            match reader.read_exact(&mut hdr) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(MavltBackupError::Integrity(
                        "encrypted backup is truncated before final authenticated chunk".into(),
                    ));
                }
                Err(e) => return Err(e.into()),
            }
            let frame_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
            let flags = hdr[4];
            if !(GCM_TAG_LEN..=CHUNK_PLAINTEXT_SIZE + GCM_TAG_LEN).contains(&frame_len) {
                return Err(MavltBackupError::Integrity(format!(
                    "invalid encrypted chunk length {frame_len}"
                )));
            }
            if flags > 1 {
                return Err(MavltBackupError::Integrity(format!(
                    "invalid encrypted chunk flags {flags}"
                )));
            }
            let is_final = flags == 1;
            let mut ct = vec![0u8; frame_len];
            reader.read_exact(&mut ct).map_err(|_| {
                MavltBackupError::Integrity("encrypted backup chunk is truncated".into())
            })?;

            let nonce_bytes = derive_chunk_nonce(&base_nonce, chunk_idx);
            let aad = chunk_aad(chunk_idx, is_final);
            let mut plain = cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    MavltBackupError::Integrity(
                        "backup decryption authentication failed (wrong recovery key or corrupted file)".into(),
                    )
                })?;

            let write_res = writer.write_all(&plain);
            let plain_len = plain.len() as u64;
            plain.zeroize();
            write_res?;
            total_plain += plain_len;
            if is_final {
                saw_final = true;
            }
            chunk_idx += 1;
        }

        if !saw_final {
            return Err(MavltBackupError::Integrity(
                "encrypted backup contains no final authenticated chunk".into(),
            ));
        }
        writer.sync_all()?;
        Ok(total_plain)
    })();

    match res {
        Ok(n) => {
            platform::harden_file_permissions(&tmp_dst)?;
            // Use atomic non-clobbering hard_link + unlink so concurrent creation at `dst`
            // cannot be silently overwritten (eliminates exists() -> rename() TOCTOU).
            match fs::hard_link(&tmp_dst, dst) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp_dst);
                    Ok(n)
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let _ = fs::remove_file(&tmp_dst);
                    Err(MavltBackupError::Validation(format!(
                        "refusing to overwrite existing destination file '{}'; choose a new output path",
                        dst.display()
                    )))
                }
                Err(_) => {
                    // Fallback on filesystems without hard links (e.g. FAT/exFAT): re-check before rename
                    if dst.exists() {
                        let _ = fs::remove_file(&tmp_dst);
                        return Err(MavltBackupError::Validation(format!(
                            "refusing to overwrite existing destination file '{}'; choose a new output path",
                            dst.display()
                        )));
                    }
                    fs::rename(&tmp_dst, dst)?;
                    Ok(n)
                }
            }
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_dst);
            Err(e)
        }
    }
}

fn read_full_chunk(reader: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_backup_encryption_roundtrip_wrong_key_tamper_and_truncation() {
        let dir = TempDir::new().unwrap();
        let plain_path = dir.path().join("db.sql.gz");
        let enc_path = dir.path().join("db.sql.gz.mvbenc");
        let dec_path = dir.path().join("db.restored.sql.gz");

        // Multi-chunk payload (> 2 chunks = 160 KiB)
        let original: Vec<u8> = (0..(160 * 1024 + 37))
            .map(|i| ((i * 31 + 17) % 251) as u8)
            .collect();
        fs::write(&plain_path, &original).unwrap();

        let key = BackupRecoveryKey::generate();
        let key_str = key.to_recovery_string();
        let parsed_key = BackupRecoveryKey::parse(&key_str).unwrap();

        encrypt_backup_file(&plain_path, &enc_path, &parsed_key).unwrap();
        assert!(is_encrypted_backup_file(&enc_path).unwrap());
        assert!(!is_encrypted_backup_file(&plain_path).unwrap());

        // 1. Valid recovery key restores exact bytes
        let restored_len = decrypt_backup_file(&enc_path, &dec_path, &parsed_key).unwrap();
        assert_eq!(restored_len as usize, original.len());
        assert_eq!(fs::read(&dec_path).unwrap(), original);

        // 2. Wrong recovery key fails cleanly without leaving partial output
        let wrong_key = BackupRecoveryKey::generate();
        let wrong_out = dir.path().join("wrong.out");
        assert!(decrypt_backup_file(&enc_path, &wrong_out, &wrong_key).is_err());
        assert!(!wrong_out.exists());

        // 3. Bit-flip corruption detected immediately
        let mut tampered = fs::read(&enc_path).unwrap();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        let tampered_path = dir.path().join("tampered.mvbenc");
        fs::write(&tampered_path, &tampered).unwrap();
        assert!(decrypt_backup_file(&tampered_path, &wrong_out, &parsed_key).is_err());

        // 4. Truncation before final chunk detected immediately
        let truncated_path = dir.path().join("truncated.mvbenc");
        fs::write(&truncated_path, &tampered[..tampered.len() - 40]).unwrap();
        assert!(decrypt_backup_file(&truncated_path, &wrong_out, &parsed_key).is_err());
    }

    #[test]
    fn test_phase2_a2_streaming_encrypt_verify_no_plaintext_and_no_overwrite_decrypt() {
        let dir = TempDir::new().unwrap();
        let enc_tmp = dir.path().join("stream.mvbenc.tmp");
        let enc_final = dir.path().join("stream.sql.gz.mvbenc");
        let key = BackupRecoveryKey::generate();
        let original: Vec<u8> = (0..(150 * 1024 + 19))
            .map(|i| ((i * 19 + 5) % 251) as u8)
            .collect();

        // Stream directly into ciphertext without ever writing a plaintext file to disk
        let mut enc = StreamingBackupEncryptor::create(enc_tmp.clone(), &key).unwrap();
        for chunk in original.chunks(7777) {
            enc.write_plaintext(chunk).unwrap();
        }
        let res = enc.finish().unwrap();
        fs::rename(&res.tmp_path, &enc_final).unwrap();

        // Only the ciphertext file exists in dir
        let files: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(files, vec!["stream.sql.gz.mvbenc"]);
        assert_ne!(fs::read(&enc_final).unwrap(), original);

        // Streaming verify authenticates all chunks in RAM without writing plaintext
        let verified = verify_encrypted_backup_streaming(&enc_final, &key).unwrap();
        assert_eq!(verified.plaintext_bytes as usize, original.len());
        assert_eq!(verified.ciphertext_bytes, res.ciphertext_bytes);
        assert_eq!(verified.ciphertext_sha256, res.ciphertext_sha256);

        // Wrong key fails streaming verify
        let wrong = BackupRecoveryKey::generate();
        assert!(verify_encrypted_backup_streaming(&enc_final, &wrong).is_err());

        // Decryption refuses to overwrite an existing destination file
        let existing = dir.path().join("already_exists.sql.gz");
        fs::write(&existing, b"keep-me-intact").unwrap();
        assert!(decrypt_backup_file(&enc_final, &existing, &key).is_err());
        assert_eq!(fs::read(&existing).unwrap(), b"keep-me-intact");

        // Decryption into a fresh path succeeds bit-for-bit
        let fresh_out = dir.path().join("restored.sql.gz");
        let n = decrypt_backup_file(&enc_final, &fresh_out, &key).unwrap();
        assert_eq!(n as usize, original.len());
        assert_eq!(fs::read(&fresh_out).unwrap(), original);

        // Abort/drop cleans up partial ciphertext tmp automatically
        let abort_tmp = dir.path().join("aborted.mvbenc.tmp");
        {
            let mut enc2 = StreamingBackupEncryptor::create(abort_tmp.clone(), &key).unwrap();
            enc2.write_plaintext(b"partial-secret").unwrap();
            // drop without finish()
        }
        assert!(
            !abort_tmp.exists(),
            "dropping unfinished encryptor must clean up tmp file"
        );
    }
}
