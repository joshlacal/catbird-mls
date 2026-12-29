use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone)]
pub struct EncryptedBlob {
    pub ciphertext: Vec<u8>,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub sha256: String,
}

#[derive(Debug, thiserror::Error)]
pub enum BlobCryptoError {
    #[error("blob integrity check failed")]
    IntegrityCheckFailed,
    #[error("blob decryption failed")]
    DecryptionFailed,
    #[error("blob encryption failed")]
    EncryptionFailed,
}

pub fn encrypt_blob(plaintext: &[u8]) -> Result<EncryptedBlob, BlobCryptoError> {
    let mut raw_key = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(&mut *raw_key).map_err(|_| BlobCryptoError::EncryptionFailed)?;
    let cipher =
        Aes256Gcm::new_from_slice(&*raw_key).map_err(|_| BlobCryptoError::EncryptionFailed)?;
    let mut nonce_arr = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_arr).map_err(|_| BlobCryptoError::EncryptionFailed)?;
    let nonce = Nonce::from(nonce_arr);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| BlobCryptoError::EncryptionFailed)?;

    Ok(EncryptedBlob {
        sha256: sha256_hex(&ciphertext),
        ciphertext,
        key: raw_key.to_vec(),
        iv: nonce.to_vec(),
    })
}

pub fn decrypt_blob(
    ciphertext: &[u8],
    key: &[u8],
    iv: &[u8],
    expected_sha256: &str,
) -> Result<Vec<u8>, BlobCryptoError> {
    if sha256_hex(ciphertext) != expected_sha256 {
        return Err(BlobCryptoError::IntegrityCheckFailed);
    }
    if key.len() != KEY_LEN || iv.len() != NONCE_LEN {
        return Err(BlobCryptoError::DecryptionFailed);
    }

    let mut raw_key = Zeroizing::new([0u8; KEY_LEN]);
    raw_key.copy_from_slice(key);
    let cipher =
        Aes256Gcm::new_from_slice(&*raw_key).map_err(|_| BlobCryptoError::DecryptionFailed)?;
    let nonce_arr: [u8; NONCE_LEN] = iv
        .try_into()
        .map_err(|_| BlobCryptoError::DecryptionFailed)?;

    cipher
        .decrypt(&Nonce::from(nonce_arr), ciphertext)
        .map_err(|_| BlobCryptoError::DecryptionFailed)
}

fn sha256_hex(data: &[u8]) -> String {
    let hash = Sha256::digest(data);
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_blob_crypto() {
        let encrypted = encrypt_blob(b"hello image").unwrap();
        let decrypted = decrypt_blob(
            &encrypted.ciphertext,
            &encrypted.key,
            &encrypted.iv,
            &encrypted.sha256,
        )
        .unwrap();

        assert_eq!(decrypted, b"hello image");
    }

    #[test]
    fn decrypt_blob_rejects_non_12_byte_iv_without_panicking() {
        let encrypted = encrypt_blob(b"hello image").unwrap();
        for bad_len in [0usize, 11, 13, 32] {
            let bad_iv = vec![0x42u8; bad_len];
            let err = decrypt_blob(
                &encrypted.ciphertext,
                &encrypted.key,
                &bad_iv,
                &encrypted.sha256,
            )
            .expect_err("non-12-byte IV must return DecryptionFailed without panicking");
            assert!(
                matches!(err, BlobCryptoError::DecryptionFailed),
                "unexpected error for iv len {bad_len}: {err:?}"
            );
        }
    }
}
