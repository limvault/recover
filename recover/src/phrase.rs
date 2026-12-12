//! The keys of the recovery package, derived from the recovery phrase.
//!
//! The client half comes from the phrase alone. The server half also needs a password, put through Argon2id, so that whoever
//! finds the phrase cannot open the server shares of a package and cannot try passwords against the public half quickly.

use crate::error::RecoverError;
use argon2::{Algorithm, Argon2, Params, Version};
use bip39::Mnemonic;
use hkdf::Hkdf;
use limvault_mpc::recovery::RecoverySecret;
use sha2::Sha256;
use zeroize::Zeroizing;

const CLIENT_HALF: &[u8] = b"limvault/recovery/client-half/v1";
const SERVER_SALT: &[u8] = b"limvault/recovery/server-salt/v1";
const SERVER_HALF: &[u8] = b"limvault/recovery/server-half/v1";

/// Memory, passes and lanes of Argon2id for the server half. `PRODUCTION` is what the app uses; tests use a cheap one.
#[derive(Clone, Copy, Debug)]
pub struct ArgonCost {
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

impl ArgonCost {
    pub const PRODUCTION: ArgonCost = ArgonCost { memory_kib: 256 * 1024, passes: 3, lanes: 1 };
    pub const TEST: ArgonCost = ArgonCost { memory_kib: 64, passes: 1, lanes: 1 };
}

/// The 64-byte seed of a BIP-39 phrase (empty passphrase).
pub fn seed_of(phrase: &str) -> Result<Zeroizing<[u8; 64]>, RecoverError> {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    let m = Mnemonic::parse_normalized(&words.join(" ").to_lowercase()).map_err(|_| RecoverError::BadPhrase)?;
    Ok(Zeroizing::new(m.to_seed("")))
}

fn expand(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::new(salt, ikm).expand(info, out).expect("output length");
}

/// The client half of the recovery key: the recovery phrase alone.
pub fn recovery_client(recovery_phrase: &str) -> Result<RecoverySecret, RecoverError> {
    let seed = seed_of(recovery_phrase)?;
    let mut material = Zeroizing::new([0u8; 48]);
    expand(seed.as_slice(), None, CLIENT_HALF, material.as_mut_slice());
    Ok(RecoverySecret::from_key_material(material.as_slice()))
}

/// The server half: the recovery phrase and the password. The slow derivation stands between the public half and the
/// password; the phrase goes in twice, as the salt of Argon2id and into the final mixing.
pub fn recovery_server(recovery_phrase: &str, password: &str, cost: ArgonCost) -> Result<RecoverySecret, RecoverError> {
    let seed = seed_of(recovery_phrase)?;
    let mut salt = Zeroizing::new([0u8; 32]);
    expand(seed.as_slice(), None, SERVER_SALT, salt.as_mut_slice());
    let params = Params::new(cost.memory_kib, cost.passes, cost.lanes, Some(32)).map_err(|_| RecoverError::BadPhrase)?;
    let mut slow = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt.as_slice(), slow.as_mut_slice())
        .map_err(|_| RecoverError::BadPhrase)?;
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend(seed.as_slice());
    ikm.extend(slow.as_slice());
    let mut material = Zeroizing::new([0u8; 48]);
    expand(&ikm, Some(salt.as_slice()), SERVER_HALF, material.as_mut_slice());
    Ok(RecoverySecret::from_key_material(material.as_slice()))
}
