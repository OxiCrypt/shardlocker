use crate::{Key, Vault};
use chacha20poly1305::aead::{AeadMut, AeadMutInPlace};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use ciborium::{de, ser};
use ciborium::{from_reader, into_writer};
use rand::random;
use shardlib::Zeroizing;
use std::io;
pub enum EcdcError {
    ChaCha,
    Ser,
    De,
}
impl From<ser::Error<io::Error>> for EcdcError {
    fn from(_: ser::Error<io::Error>) -> Self {
        Self::Ser
    }
}
impl From<de::Error<io::Error>> for EcdcError {
    fn from(_: de::Error<io::Error>) -> Self {
        Self::De
    }
}
impl From<chacha20poly1305::Error> for EcdcError {
    fn from(_: chacha20poly1305::Error) -> Self {
        Self::ChaCha
    }
}
pub fn encrypt_vault(key: &Key, vault: &Vault) -> Result<Zeroizing<Vec<u8>>, EcdcError> {
    let mut outvec: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    into_writer(&vault, &mut *outvec)?;
    let mut encryptor = XChaCha20Poly1305::new(&chacha20poly1305::Key::from(**key));
    let rawnonce = Zeroizing::new(random::<[u8; 24]>());
    let nonce = XNonce::from_slice(&*rawnonce);
    encryptor.encrypt_in_place(nonce, &[], &mut *outvec)?;
    outvec.extend_from_slice(&*rawnonce);
    Ok(outvec)
}
pub fn decrypt_vault(key: &Key, bytes: &[u8]) -> Result<Vault, EcdcError> {
    let rawnonce = &bytes[(bytes.len() - 24)..];
    let data_bytes = &bytes[..(bytes.len() - 24)];
    let mut decryptor = XChaCha20Poly1305::new(&chacha20poly1305::Key::from(**key));
    let serialized_bytes = decryptor.decrypt(XNonce::from_slice(rawnonce), data_bytes)?;
    let vault: Vault = from_reader(serialized_bytes.as_slice())?;
    Ok(vault)
}
