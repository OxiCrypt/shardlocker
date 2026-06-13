#![warn(clippy::pedantic)]
#![allow(dead_code)]
mod ecdc;
use argon2::Algorithm::Argon2id;
use rand::random;
use serde::{Deserialize, Serialize};
use shardlib::{Shares, Zeroizing};
use std::num::NonZero;

#[derive(Serialize, Deserialize)]
struct VaultEntry {
    username: String,
    password: String,
    notes: Option<String>,
    url: Vec<String>,
}
#[derive(Deserialize, Serialize)]
enum Mode {
    Normal,
    Vault,
}
#[derive(Serialize, Deserialize)]
struct Vault {
    entries: Vec<VaultEntry>,
    threshold: NonZero<u8>,
    mode: Mode,
    salt: [u8; 24],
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
    fn new(mode: Mode, threshold: NonZero<u8>, salt: [u8; 24]) -> Vault {
        Vault {
            entries: Vec::new(),
            threshold,
            mode,
            salt,
        }
    }
    fn len(&self) -> usize {
        self.entries.len()
    }
}
type Key = Zeroizing<[u8; 32]>;
type Salt = Zeroizing<[u8; 24]>;
fn hash_str(str: &str) -> Result<(Key, Salt), Error> {
    let mut outkey = Zeroizing::new([0u8; 32]);
    let hasher = argon2::Argon2::new(
        Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(256 * 1024, 4, 4, None)?,
    );
    let salt: Salt = Zeroizing::new(random());
    hasher.hash_password_into(str.as_bytes(), salt.as_ref(), outkey.as_mut())?;
    Ok((outkey, salt))
}
fn creation(
    mode: Mode,
    threshold: NonZero<u8>,
    shares: NonZero<u8>,
) -> Result<(Vault, Shares, Key), Error> {
    let placeholderstring = "TODO: PASSWORD INOUT VIA RATATUI";
    let (key, salt) = hash_str(placeholderstring)?;
    Ok((
        Vault::new(
            mode,
            threshold,
            salt.as_ref()
                .try_into()
                .expect("This error should never ever happen"),
        ),
        Shares::from_key_slice(threshold, shares, &key)?,
        key,
    ))
}
fn main() {}
