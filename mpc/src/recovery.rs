//! The keys of the recovery package and the wrapping of server shares for them.
//!
//! A package is kept for years by a person, so what protects it must hold against a computer that does not exist yet:
//! every half of the recovery key is hybrid, X25519 together with ML-KEM-768. A recorded package opens only to someone
//! who breaks both. The secret of a half is `x25519 seed (32) ‖ ML-KEM seed (64)`, made from key material the phone
//! derives from the recovery phrase (and, for the server half, the password). ML-KEM keys are made from the seed with
//! the RustCrypto implementation, because AWS-LC, used on the wrapping side, cannot derive a key from a seed.
//! The wrapping side only encapsulates (AWS-LC, after the FIPS 203 check of the key); the owner's side decapsulates with
//! the other implementation, so the two are also checked against each other.
//!
//! Public half: `x25519_pub (32) ‖ ml_kem_encapsulation_key (1184)`.
//! Wrapped share: `eph_pub (32) ‖ kem_ciphertext (1088) ‖ nonce (12) ‖ ciphertext with tag`.

use crate::kem::kem_ek_valid;
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use ml_kem::{kem::KeyExport, Decapsulate, DecapsulationKey, MlKem768};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

const INFO: &[u8] = b"limvault/v2/recovery-package-share";
const EXPAND: &[u8] = b"limvault/v2/recovery-key";
const X_LEN: usize = 32;
const SEED_LEN: usize = 64;
const EK_LEN: usize = 1184;
const KEM_CT_LEN: usize = 1088;
pub const PUBLIC_LEN: usize = X_LEN + EK_LEN;
const HEAD: usize = X_LEN + KEM_CT_LEN + 12;

/// One half of the recovery key: the secret side, kept only in the owner's hands.
pub struct RecoverySecret {
    x: StaticSecret,
    kem_seed: [u8; SEED_LEN],
}

impl RecoverySecret {
    /// Makes the keys from key material that is secret and uniformly random (the output of the phrase derivation).
    pub fn from_key_material(material: &[u8]) -> RecoverySecret {
        let mut out = [0u8; X_LEN + SEED_LEN];
        Hkdf::<Sha256>::new(None, material).expand(EXPAND, &mut out).expect("key length");
        RecoverySecret {
            x: StaticSecret::from(<[u8; X_LEN]>::try_from(&out[..X_LEN]).expect("length")),
            kem_seed: out[X_LEN..].try_into().expect("length"),
        }
    }

    fn kem(&self) -> DecapsulationKey<MlKem768> {
        DecapsulationKey::<MlKem768>::from_seed(self.kem_seed.into())
    }

    /// The public half that goes into `recovery_keys` and into a package request.
    pub fn public(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_LEN);
        out.extend(PublicKey::from(&self.x).to_bytes());
        out.extend(self.kem().encapsulation_key().to_bytes().as_slice());
        out
    }
}

fn cipher(x_shared: &[u8; 32], kem_shared: &[u8], eph: &[u8], kem_ct: &[u8], to_pub: &[u8]) -> ChaCha20Poly1305 {
    let mut salt = Vec::with_capacity(eph.len() + kem_ct.len() + to_pub.len());
    salt.extend(eph);
    salt.extend(kem_ct);
    salt.extend(to_pub);
    let mut ikm = Vec::with_capacity(32 + kem_shared.len());
    ikm.extend(x_shared);
    ikm.extend(kem_shared);
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), &ikm).expand(INFO, &mut key).expect("key length");
    ChaCha20Poly1305::new((&key).into())
}

/// Wraps a server share for the public half of the creator's recovery key. `context` binds the vault, the server and
/// the participant, so a wrapped share cannot be passed off as another one.
pub fn wrap(to_pub: &[u8], context: &[u8], plain: &[u8]) -> Result<Vec<u8>, String> {
    if to_pub.len() != PUBLIC_LEN || !kem_ek_valid(&to_pub[X_LEN..]) {
        return Err("recovery key is not valid".into());
    }
    let x_pub: [u8; 32] = to_pub[..X_LEN].try_into().expect("length");
    let ek = EncapsulationKey::new(&ML_KEM_768, &to_pub[X_LEN..]).map_err(|_| "recovery key is not valid".to_string())?;
    let mut eph_seed = [0u8; 32];
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut eph_seed).map_err(|e| e.to_string())?;
    getrandom::getrandom(&mut nonce).map_err(|e| e.to_string())?;
    let eph = StaticSecret::from(eph_seed);
    let eph_pub = PublicKey::from(&eph).to_bytes();
    let x_shared = eph.diffie_hellman(&PublicKey::from(x_pub));
    if !x_shared.was_contributory() {
        return Err("recovery key is not valid".into());
    }
    let (kem_ct, kem_shared) = ek.encapsulate().map_err(|_| "recovery key is not valid".to_string())?;
    let ct = cipher(x_shared.as_bytes(), kem_shared.as_ref(), &eph_pub, kem_ct.as_ref(), to_pub)
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: context })
        .map_err(|_| "wrapping failed".to_string())?;
    let mut out = Vec::with_capacity(HEAD + ct.len());
    out.extend(eph_pub);
    out.extend(kem_ct.as_ref());
    out.extend(nonce);
    out.extend(ct);
    Ok(out)
}

/// The owner's side of `wrap`, for the recovery program and for tests.
pub fn unwrap(secret: &RecoverySecret, context: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < HEAD + 16 {
        return None;
    }
    let eph_pub: [u8; 32] = wrapped[..X_LEN].try_into().ok()?;
    let kem_ct = &wrapped[X_LEN..X_LEN + KEM_CT_LEN];
    let nonce = &wrapped[X_LEN + KEM_CT_LEN..HEAD];
    let x_shared = secret.x.diffie_hellman(&PublicKey::from(eph_pub));
    if !x_shared.was_contributory() {
        return None;
    }
    let ct: ml_kem::Ciphertext<MlKem768> = kem_ct.try_into().ok()?;
    let kem_shared = secret.kem().decapsulate(&ct);
    cipher(x_shared.as_bytes(), kem_shared.as_ref(), &eph_pub, kem_ct, &secret.public())
        .decrypt(Nonce::from_slice(nonce), Payload { msg: &wrapped[HEAD..], aad: context })
        .ok()
}

/// What a wrapped server share is bound to, so that it cannot be taken for another vault's or another server's.
pub fn package_context(vault: &[u8; 33], server: &[u8; 32], party: u8) -> Vec<u8> {
    let mut c = b"limvault/package/v1".to_vec();
    c.extend(vault);
    c.extend(server);
    c.push(party);
    c
}

/// The same for a server's symmetric secret over the records, which goes into the package beside its share.
pub fn items_key_context(vault: &[u8; 33], server: &[u8; 32], party: u8) -> Vec<u8> {
    let mut c = package_context(vault, server, party);
    c.extend(b"/items");
    c
}
