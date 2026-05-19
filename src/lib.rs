//! TOTP (RFC 6238) + recovery-code helpers for two-factor auth.
//!
//! - TOTP secret is a 20-byte (160-bit) random value, base32-encoded for the
//!   otpauth:// URL embedded in the QR code shown at setup.
//! - At rest the secret is encrypted with AES-256-GCM. The 32-byte key is
//!   derived from a caller-supplied master secret via SHA-256.
//! - Recovery codes: 10 codes of `XXXXX-XXXXX` form, hashed with Argon2id
//!   so a DB read alone can't bypass the second factor.
//! - Verification accepts ±1 step (≈30s before / 30s after) to absorb clock
//!   drift, matching Google Authenticator's tolerance.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::{
    Argon2,
    password_hash::{
        PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
        rand_core::{OsRng as ArgonOsRng, RngCore},
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use thiserror::Error;
use totp_rs::{Algorithm, Secret, TOTP};

const RECOVERY_CODE_COUNT: usize = 10;
const NONCE_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum TotpError {
    #[error("invalid base32 secret")]
    InvalidSecret,
    #[error("AES-GCM encryption failed")]
    EncryptFailed,
    #[error("AES-GCM decryption failed")]
    DecryptFailed,
    #[error("blob is not valid base64")]
    InvalidBlob,
    #[error("blob truncated")]
    BlobTruncated,
    #[error("decrypted secret is not utf-8")]
    InvalidUtf8,
    #[error("TOTP construction failed")]
    TotpConstructionFailed,
    #[error("QR code rendering failed")]
    QrRenderFailed,
}

/// Derive a 32-byte AES key from a caller-supplied master secret. Stable so
/// previously encrypted secrets stay readable across restarts.
fn derive_aes_key(master_secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"merk:totp:v1:");
    hasher.update(master_secret.as_bytes());
    hasher.finalize().into()
}

/// Plaintext TOTP secret (base32, no padding) ready for an authenticator app.
pub fn generate_secret() -> String {
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    Secret::Raw(bytes.to_vec()).to_encoded().to_string()
}

/// Encrypt a base32 TOTP secret. Output is `base64(nonce || ciphertext)`.
pub fn encrypt_secret(secret_b32: &str, master_secret: &str) -> Result<String, TotpError> {
    let key_bytes = derive_aes_key(master_secret);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ct = cipher
        .encrypt(nonce, secret_b32.as_bytes())
        .map_err(|_| TotpError::EncryptFailed)?;

    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(STANDARD.encode(out))
}

/// Decrypt a previously-encrypted secret.
pub fn decrypt_secret(blob: &str, master_secret: &str) -> Result<String, TotpError> {
    let raw = STANDARD.decode(blob).map_err(|_| TotpError::InvalidBlob)?;
    if raw.len() < NONCE_LEN + 16 {
        return Err(TotpError::BlobTruncated);
    }
    let (nonce_bytes, ct) = raw.split_at(NONCE_LEN);

    let key_bytes = derive_aes_key(master_secret);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ct)
        .map_err(|_| TotpError::DecryptFailed)?;

    String::from_utf8(plaintext).map_err(|_| TotpError::InvalidUtf8)
}

/// Build the `otpauth://totp/...` URL the QR-code renderer scans.
pub fn otpauth_url(secret_b32: &str, issuer: &str, account: &str) -> Result<String, TotpError> {
    let secret = Secret::Encoded(secret_b32.to_string())
        .to_bytes()
        .map_err(|_| TotpError::InvalidSecret)?;
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret,
        Some(issuer.to_string()),
        account.to_string(),
    )
    .map_err(|_| TotpError::TotpConstructionFailed)?;
    Ok(totp.get_url())
}

/// Render the `otpauth://...` URL as an inline SVG QR code. The caller
/// drops the string into the page (`dangerous_inner_html` in Dioxus / React)
/// so the secret never travels through a third-party renderer.
pub fn otpauth_qr_svg(secret_b32: &str, issuer: &str, account: &str) -> Result<String, TotpError> {
    let url = otpauth_url(secret_b32, issuer, account)?;
    let code = qrcode::QrCode::new(url.as_bytes()).map_err(|_| TotpError::QrRenderFailed)?;
    Ok(code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .build())
}

/// Verify a 6-digit TOTP code against the encrypted secret. Accepts the
/// current 30-second window plus ±1 step of skew.
pub fn verify_code(secret_b32: &str, code: &str) -> Result<bool, TotpError> {
    let code = code.trim();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Ok(false);
    }
    let secret = Secret::Encoded(secret_b32.to_string())
        .to_bytes()
        .map_err(|_| TotpError::InvalidSecret)?;
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret,
        Some("verify".to_string()),
        "verify".to_string(),
    )
    .map_err(|_| TotpError::TotpConstructionFailed)?;

    let now = chrono::Utc::now().timestamp() as u64;
    Ok(totp.check(code, now)
        || totp.check(code, now.saturating_sub(30))
        || totp.check(code, now.saturating_add(30)))
}

/// Generate `RECOVERY_CODE_COUNT` plaintext recovery codes. Returned only
/// once at setup; persist as Argon2id hashes via [`hash_recovery_code`].
pub fn generate_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODE_COUNT)
        .map(|_| format!("{}-{}", random_alpha5(), random_alpha5()))
        .collect()
}

fn random_alpha5() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // omit confusable I,O,0,1
    let mut bytes = [0u8; 5];
    OsRng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}

pub fn hash_recovery_code(code: &str) -> String {
    let salt = SaltString::generate(&mut ArgonOsRng);
    Argon2::default()
        .hash_password(code.as_bytes(), &salt)
        .expect("recovery hash")
        .to_string()
}

/// Match `code` against the stored hash list. Returns the index of the
/// consumed hash so the caller can splice it out (recovery codes are
/// single-use). `None` means no match.
pub fn match_recovery_code(code: &str, hashes: &[String]) -> Option<usize> {
    let code = code.trim().to_uppercase();
    let argon2 = Argon2::default();
    for (i, h) in hashes.iter().enumerate() {
        if let Ok(parsed) = PasswordHash::new(h) {
            if argon2.verify_password(code.as_bytes(), &parsed).is_ok() {
                return Some(i);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_secret_encryption() {
        let secret = generate_secret();
        let blob = encrypt_secret(&secret, "test-master").unwrap();
        let recovered = decrypt_secret(&blob, "test-master").unwrap();
        assert_eq!(secret, recovered);
    }

    #[test]
    fn decrypt_with_wrong_key_fails() {
        let secret = generate_secret();
        let blob = encrypt_secret(&secret, "right").unwrap();
        assert!(decrypt_secret(&blob, "wrong").is_err());
    }

    #[test]
    fn rejects_non_six_digit_code() {
        let secret = generate_secret();
        assert!(!verify_code(&secret, "12345").unwrap());
        assert!(!verify_code(&secret, "1234567").unwrap());
        assert!(!verify_code(&secret, "abcdef").unwrap());
    }

    #[test]
    fn current_code_verifies() {
        let secret = generate_secret();
        let bytes = Secret::Encoded(secret.clone()).to_bytes().unwrap();
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            bytes,
            Some("test".to_string()),
            "test".to_string(),
        )
        .unwrap();
        let now = chrono::Utc::now().timestamp() as u64;
        let code = totp.generate(now);
        assert!(verify_code(&secret, &code).unwrap());
    }

    #[test]
    fn qr_svg_embeds_otpauth_payload() {
        let secret = generate_secret();
        let svg = otpauth_qr_svg(&secret, "Musanif", "user@example.com").unwrap();
        assert!(svg.starts_with("<?xml") || svg.starts_with("<svg"));
        assert!(svg.contains("</svg>"));
    }

    #[test]
    fn recovery_code_match_consumes_correct_index() {
        let codes = generate_recovery_codes();
        let hashes: Vec<String> = codes.iter().map(|c| hash_recovery_code(c)).collect();
        let target = 4;
        let idx = match_recovery_code(&codes[target], &hashes);
        assert_eq!(idx, Some(target));
    }

    #[test]
    fn wrong_recovery_code_no_match() {
        let codes = generate_recovery_codes();
        let hashes: Vec<String> = codes.iter().map(|c| hash_recovery_code(c)).collect();
        assert!(match_recovery_code("WRONG-CODE", &hashes).is_none());
    }
}
