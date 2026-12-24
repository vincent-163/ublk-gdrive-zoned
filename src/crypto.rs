use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use anyhow::{anyhow, bail, Context, Result};
use rand::RngCore;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use zeroize::Zeroize;

/// Plaintext chunk size for random-access authenticated encryption (64 KiB).
pub const CRYPTO_CHUNK_PLAIN: usize = 65_536;
/// AES-256-GCM authentication tag size (16 bytes).
pub const CRYPTO_TAG_LEN: usize = 16;
/// Ciphertext chunk size on Google Drive (65,552 bytes).
pub const CRYPTO_CHUNK_CIPHER: usize = CRYPTO_CHUNK_PLAIN + CRYPTO_TAG_LEN;

const AAD_MAGIC: [u8; 4] = *b"UGZ1";

#[derive(Clone)]
pub struct MasterKey {
    key: [u8; 32],
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl MasterKey {
    /// Load mandatory 32-byte encryption key from file (raw 32 bytes or 64-char hex).
    /// Refuses missing, weak (all-zero), or malformed keys.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read(path)
            .with_context(|| format!("mandatory encryption key missing at {}", path.display()))?;
        let key_bytes: [u8; 32] = if raw.len() == 32 {
            raw.try_into().unwrap()
        } else {
            let trimmed = std::str::from_utf8(&raw)
                .context("key file must be 32 raw bytes or 64 hex characters")?
                .trim();
            let decoded = hex::decode(trimmed)
                .context("failed to decode hex key file")?;
            if decoded.len() != 32 {
                bail!("key file decoded length is {}, expected 32 bytes", decoded.len());
            }
            decoded.try_into().unwrap()
        };

        if key_bytes.iter().all(|&b| b == 0) {
            bail!("refusing all-zero master key at {}", path.display());
        }

        Ok(Self { key: key_bytes })
    }

    /// Generate a fresh 256-bit key using OS CSPRNG and write atomically with mode 0600.
    pub fn create_if_missing(path: &Path) -> Result<bool> {
        if path.exists() {
            let _ = Self::load(path)?;
            return Ok(false);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let hex_key = format!("{}\n", hex::encode(key));
        key.zeroize();

        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to create key file {}", path.display()))?;
        f.write_all(hex_key.as_bytes())?;
        f.sync_all()?;
        Ok(true)
    }

    /// Derive an independent 256-bit AES key per (is_conv, zone_id, generation).
    /// Because `generation` strictly increments on every ZONE_RESET, (zone_key, chunk_idx)
    /// NEVER repeats a nonce for AES-256-GCM.
    pub fn zone_cipher(&self, is_conv: bool, zone_id: u32, generation: u64) -> ZoneCipher {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(b"ublk-gdrive-zoned-zone-key-v1");
        h.update(&[if is_conv { 1u8 } else { 0u8 }]);
        h.update(&zone_id.to_le_bytes());
        h.update(&generation.to_le_bytes());
        let derived = h.finalize();
        let cipher = Aes256Gcm::new_from_slice(derived.as_bytes())
            .expect("32-byte AES-256 key");
        ZoneCipher {
            cipher,
            is_conv,
            zone_id,
            generation,
        }
    }

    /// Encrypt a standalone small blob (e.g., state metadata backup) with random 96-bit nonce.
    pub fn encrypt_blob(&self, purpose: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(b"ublk-gdrive-zoned-blob-key-v1");
        h.update(purpose);
        let derived = h.finalize();
        let cipher = Aes256Gcm::new_from_slice(derived.as_bytes())
            .expect("32-byte AES-256 key");
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let mut buf = plaintext.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), purpose, &mut buf)
            .map_err(|e| anyhow!("AEAD blob encrypt failed: {e}"))?;
        let mut out = Vec::with_capacity(4 + 12 + buf.len() + CRYPTO_TAG_LEN);
        out.extend_from_slice(&AAD_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&buf);
        out.extend_from_slice(tag.as_slice());
        Ok(out)
    }

    #[allow(dead_code)]
    pub fn decrypt_blob(&self, purpose: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < 4 + 12 + CRYPTO_TAG_LEN || ciphertext[..4] != AAD_MAGIC {
            bail!("invalid encrypted blob header");
        }
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(b"ublk-gdrive-zoned-blob-key-v1");
        h.update(purpose);
        let derived = h.finalize();
        let cipher = Aes256Gcm::new_from_slice(derived.as_bytes())
            .expect("32-byte AES-256 key");
        let nonce = Nonce::from_slice(&ciphertext[4..16]);
        let tag_start = ciphertext.len() - CRYPTO_TAG_LEN;
        let tag = Tag::from_slice(&ciphertext[tag_start..]);
        let mut buf = ciphertext[16..tag_start].to_vec();
        cipher
            .decrypt_in_place_detached(nonce, purpose, &mut buf, tag)
            .map_err(|e| anyhow!("AEAD blob decrypt/auth failed: {e}"))?;
        Ok(buf)
    }
}

pub struct ZoneCipher {
    cipher: Aes256Gcm,
    is_conv: bool,
    zone_id: u32,
    generation: u64,
}

impl ZoneCipher {
    #[inline]
    fn make_nonce(&self, chunk_idx: u32) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0] = if self.is_conv { 1 } else { 0 };
        n[4..8].copy_from_slice(&self.zone_id.to_le_bytes());
        n[8..12].copy_from_slice(&chunk_idx.to_le_bytes());
        n
    }

    #[inline]
    fn make_aad(&self, chunk_idx: u32) -> [u8; 21] {
        let mut aad = [0u8; 21];
        aad[0..4].copy_from_slice(&AAD_MAGIC);
        aad[4] = if self.is_conv { 1 } else { 0 };
        aad[5..9].copy_from_slice(&self.zone_id.to_le_bytes());
        aad[9..17].copy_from_slice(&self.generation.to_le_bytes());
        aad[17..21].copy_from_slice(&chunk_idx.to_le_bytes());
        aad
    }

    /// Encrypt one 64 KiB plaintext chunk -> 65,552 bytes (ciphertext || 16-byte GCM tag).
    pub fn encrypt_chunk(&self, chunk_idx: u32, plain: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if plain.len() != CRYPTO_CHUNK_PLAIN {
            bail!(
                "encrypt_chunk expects {} bytes, got {}",
                CRYPTO_CHUNK_PLAIN,
                plain.len()
            );
        }
        let nonce_bytes = self.make_nonce(chunk_idx);
        let aad = self.make_aad(chunk_idx);
        let start = out.len();
        out.extend_from_slice(plain);
        let tag = self
            .cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &aad,
                &mut out[start..start + CRYPTO_CHUNK_PLAIN],
            )
            .map_err(|e| anyhow!("AES-256-GCM encrypt failed: {e}"))?;
        out.extend_from_slice(tag.as_slice());
        Ok(())
    }

    /// Decrypt one 65,552-byte ciphertext chunk -> 64 KiB plaintext, verifying GCM tag & AAD.
    pub fn decrypt_chunk(&self, chunk_idx: u32, cipher_chunk: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if cipher_chunk.len() != CRYPTO_CHUNK_CIPHER {
            bail!(
                "decrypt_chunk expects {} bytes, got {}",
                CRYPTO_CHUNK_CIPHER,
                cipher_chunk.len()
            );
        }
        let nonce_bytes = self.make_nonce(chunk_idx);
        let aad = self.make_aad(chunk_idx);
        let start = out.len();
        out.extend_from_slice(&cipher_chunk[..CRYPTO_CHUNK_PLAIN]);
        let tag = Tag::from_slice(&cipher_chunk[CRYPTO_CHUNK_PLAIN..]);
        self.cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &aad,
                &mut out[start..start + CRYPTO_CHUNK_PLAIN],
                tag,
            )
            .map_err(|_| {
                anyhow!(
                    "AEAD authentication failed for zone {} gen {} chunk {}",
                    self.zone_id,
                    self.generation,
                    chunk_idx
                )
            })?;
        Ok(())
    }
}

/// Convert plaintext byte length (rounded up to 64 KiB chunks) into encrypted file size.
#[inline]
pub fn encrypted_size_for_plain(plain_bytes: u64) -> u64 {
    let chunks = plain_bytes.div_ceil(CRYPTO_CHUNK_PLAIN as u64);
    chunks * (CRYPTO_CHUNK_CIPHER as u64)
}

/// Map a plaintext byte range `[offset, offset + len)` within a zone into:
/// `(start_chunk, num_chunks, cipher_byte_start, cipher_byte_end_inclusive)`.
#[inline]
pub fn plain_range_to_cipher_range(offset: u64, len: usize) -> (u32, u32, u64, u64) {
    let start_chunk = (offset / CRYPTO_CHUNK_PLAIN as u64) as u32;
    let end_chunk = ((offset + len as u64 - 1) / CRYPTO_CHUNK_PLAIN as u64) as u32;
    let num_chunks = end_chunk - start_chunk + 1;
    let cipher_start = (start_chunk as u64) * (CRYPTO_CHUNK_CIPHER as u64);
    let cipher_end_incl = ((end_chunk as u64) + 1) * (CRYPTO_CHUNK_CIPHER as u64) - 1;
    (start_chunk, num_chunks, cipher_start, cipher_end_incl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper_detection() {
        let mk = MasterKey { key: [0x42; 32] };
        let zc = mk.zone_cipher(false, 12, 3);
        let plain = vec![0xABu8; CRYPTO_CHUNK_PLAIN];
        let mut ct = Vec::new();
        zc.encrypt_chunk(5, &plain, &mut ct).unwrap();
        assert_eq!(ct.len(), CRYPTO_CHUNK_CIPHER);

        let mut pt = Vec::new();
        zc.decrypt_chunk(5, &ct, &mut pt).unwrap();
        assert_eq!(pt, plain);

        // Wrong chunk index must fail auth
        let mut pt2 = Vec::new();
        assert!(zc.decrypt_chunk(6, &ct, &mut pt2).is_err());

        // Wrong generation must fail auth
        let zc_other_gen = mk.zone_cipher(false, 12, 4);
        assert!(zc_other_gen.decrypt_chunk(5, &ct, &mut pt2).is_err());

        // Single bit flip must fail auth
        let mut bad = ct.clone();
        bad[100] ^= 0x01;
        assert!(zc.decrypt_chunk(5, &bad, &mut pt2).is_err());
    }
}
