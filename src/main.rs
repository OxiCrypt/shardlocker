#![warn(clippy::pedantic)]
#![allow(clippy::missing_errors_doc)]
#![allow(dead_code)]
mod ecdc;
mod tui;
use argon2::Algorithm::Argon2id;
use rand::random;
use serde::{Deserialize, Serialize};
use shardlib::{Shares, Zeroizing};
use std::num::NonZero;

// FILE FORMAT
// Byte 1-8:  magic bytes, b"shrdlock"
// Byte 9:    spec byte
// Byte 10:   mode byte, if 0x00 then Vault mode, if 0xFF then Normal mode
// Byte 11-34: argon2 salt (24 bytes, plaintext — needed to re-derive key on open)
// Byte 35+:  ciphertext (XChaCha20-Poly1305, nonce appended at end by ecdc)

#[derive(Serialize, Deserialize)]
struct VaultEntry {
    username: String,
    password: String,
    notes: Option<String>,
    url: Vec<String>,
}

#[derive(Deserialize, Serialize)]
pub enum Mode {
    Normal,
    Vault,
}

#[derive(Serialize, Deserialize)]
pub struct Vault {
    entries: Vec<VaultEntry>,
    threshold: NonZero<u8>,
    mode: Mode,
}

pub enum Error {
    Argon2(argon2::Error),
    Shardlib(shardlib::Error),
}

impl From<argon2::Error> for Error {
    fn from(value: argon2::Error) -> Self {
        Self::Argon2(value)
    }
}

impl From<shardlib::Error> for Error {
    fn from(value: shardlib::Error) -> Self {
        Self::Shardlib(value)
    }
}

impl Vault {
    fn new(mode: Mode, threshold: NonZero<u8>) -> Vault {
        Vault {
            entries: Vec::new(),
            threshold,
            mode,
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

pub type Key = Zeroizing<[u8; 32]>;
pub type Salt = Zeroizing<[u8; 24]>;

/// Derive a key from `password` using a freshly generated random salt.
/// Returns both the key and the salt (salt must be stored in the file header).
pub fn hash_str(str: &str) -> Result<(Key, Salt), Error> {
    let salt: Salt = Zeroizing::new(random());
    hash_str_with_salt(str, &salt).map(|key| (key, salt))
}

/// Derive a key from `password` and a known `salt` (used when re-opening a file).
pub fn hash_str_with_salt(str: &str, salt: &Salt) -> Result<Key, Error> {
    let mut outkey = Zeroizing::new([0u8; 32]);
    let hasher = argon2::Argon2::new(
        Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(256 * 1024, 4, 4, None)?,
    );
    hasher.hash_password_into(str.as_bytes(), salt.as_ref(), outkey.as_mut())?;
    Ok(outkey)
}

/// Reconstruct the encryption key from Shamir shares.
pub fn reconstruct_key(shares: &Shares, threshold: NonZero<u8>) -> Result<Key, Error> {
    shardlib::reconstruct_secret_mod(shares, threshold).map_err(Into::into)
}

pub fn creation(
    mode: Mode,
    threshold: NonZero<u8>,
    shares: NonZero<u8>,
    password: &str,
) -> Result<(Vault, Shares, Key, Salt), Error> {
    let (key, salt) = hash_str(password)?;
    Ok((
        Vault::new(mode, threshold),
        Shares::from_key_slice(threshold, shares, &key)?,
        key,
        salt,
    ))
}

fn main() {
    if let Err(e) = tui::run() {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}
