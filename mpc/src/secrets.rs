//! Records of a vault (secrets and the seeds of one-time codes): sealing to the secrets key and opening it by three parties.
//!
//! The secrets key is the child of the vault key at a reserved index. It is never put together: to open a record every party
//! sends its part `λ_i·x_i·R` of the shared point, and the one who looks adds the three parts. The sealing is hybrid
//! against a computer that does not exist yet: the record key mixes the shared point on the curve with a symmetric secret
//! `S = k_P ⊕ k_G ⊕ k_A` that no party holds whole, so a recording of the ciphertext opens to someone who breaks the curve
//! only if they also have all three symmetric parts.
//!
//! Each party keeps one secret `s_i` for the vault and never sends it: for a record it gives out `k_i = HKDF(s_i, vault,
//! record)`, so what was opened once opens no other record. The curve part is kept to its record by a proof that the
//! one who made a record knows the secret behind its point `R`: without it somebody could put the `R` of another record
//! into their own and be given the parts for it. A party must verify that proof before it accepts a record, and must
//! never accept the same record id twice.

use crate::dkls::{derive, public_key, DklsError, PHONE, SHARE_A, SHARE_G};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use dkls23::secp256k1::Party;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::elliptic_curve::PrimeField;
use k256::{ProjectivePoint, Scalar};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

/// The index of the child of the vault key that is the secrets key. Wallet addresses are numbered up from zero and never get here.
pub const SECRETS_INDEX: u32 = 0x7FFF_FFFF;
const INFO: &[u8] = b"limvault/v1/record";
const PART_INFO: &[u8] = b"limvault/v1/record-part";
const TITLE_INFO: &[u8] = b"limvault/v1/record-title";
const PROOF_DOMAIN: &[u8] = b"limvault/v1/record-proof";
const RESERVE_DOMAIN: &[u8] = b"limvault/v1/record-part-for-new";
const REVEAL_DOMAIN: &[u8] = b"limvault/v1/record-parts-for-reveal";
const CODE_DOMAIN: &[u8] = b"limvault/v1/record-code-for-page";
const SHARE_DOMAIN: &[u8] = b"limvault/v1/record-code-share";
const HEAD: usize = 33 + 12;
/// A proof of `R`: the challenge and the answer, both scalars.
pub const PROOF_LEN: usize = 64;

#[derive(Debug, PartialEq)]
pub enum SecretsError {
    /// A point that is not on the curve, or the point at infinity.
    BadPoint,
    /// Too short, or the wrong parts.
    BadSealed,
    /// The parts do not open this record: wrong parts, a changed record, or another vault or record id.
    DoesNotOpen,
    /// The proof does not show that whoever sealed this record, for this vault and this id, knows the secret of its `R`.
    BadProof,
    Derive(String),
}

impl From<DklsError> for SecretsError {
    fn from(e: DklsError) -> Self {
        SecretsError::Derive(format!("{e:?}"))
    }
}

fn point(b: &[u8]) -> Result<ProjectivePoint, SecretsError> {
    let key = k256::PublicKey::from_sec1_bytes(b).map_err(|_| SecretsError::BadPoint)?;
    Ok(key.to_projective())
}

fn bytes(p: &ProjectivePoint) -> [u8; 33] {
    p.to_affine().to_sec1_point(true).as_bytes().try_into().expect("a compressed point is 33 bytes")
}

/// The public key of the secrets key, from one party's share of the vault key (all three get the same).
pub fn secrets_public(party: &Party) -> Result<[u8; 33], SecretsError> {
    Ok(public_key(&derive(party, SECRETS_INDEX)?))
}

/// The place of a record: the vault and the number of the record in it. The ciphertext, the symmetric parts and the proof
/// are all bound to it.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    pub vault: &'a [u8],
    pub id: &'a [u8],
}

impl Record<'_> {
    /// Both values with their lengths, so that no other pair gives the same bytes.
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.vault.len() + self.id.len());
        for field in [self.vault, self.id] {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }
}

/// What the part `k_i` a server gives to the maker of a new record is bound to when it is wrapped for the phone's key.
pub fn reserve_context(record: Record, server: &[u8; 32]) -> Vec<u8> {
    [RESERVE_DOMAIN, &record.bytes(), server].concat()
}

/// What the parts one party gives to open a record are bound to when they are wrapped for the one-time key of the viewer:
/// the record, the request and the key of who gives them (a server's, or the phone's). The wrapped bytes are the curve part
/// (33) and the symmetric part (32).
pub fn reveal_context(record: Record, request: &[u8; 16], from: &[u8; 32]) -> Vec<u8> {
    [REVEAL_DOMAIN, &record.bytes(), request, from].concat()
}

/// What a one-time code is bound to when the server that worked it out wraps it for the one-time key of the page.
pub fn code_context(record: Record, request: &[u8; 16], from: &[u8; 32]) -> Vec<u8> {
    [CODE_DOMAIN, &record.bytes(), request, from].concat()
}

/// The 33 bytes that bind one server's part, sealed for the other server, to the record, the request and the phone. It
/// takes the place of a vault key in the channel between them; the first byte is one no key, ceremony or copy starts with.
pub fn share_binding(record: Record, request: &[u8; 16], phone: &[u8; 32]) -> [u8; 33] {
    let mut out = [0xC0; 33];
    let digest = Sha256::new().chain_update(SHARE_DOMAIN).chain_update(record.bytes()).chain_update(request).chain_update(phone).finalize();
    out[1..].copy_from_slice(&digest);
    out
}

// Titles and texts.

/// The longest title, in bytes of UTF-8.
pub const MAX_TITLE: usize = 200;
/// The longest text of a record, in bytes of UTF-8.
pub const MAX_TEXT: usize = 16 * 1024;
/// What the first byte of an opened record says it holds.
const KIND_TEXT: u8 = 1;

fn title_cipher(secret: &[u8; 32], record: Record) -> ChaCha20Poly1305 {
    let mut info = TITLE_INFO.to_vec();
    info.extend_from_slice(&record.bytes());
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, secret).expand(&info, &mut key).expect("32 bytes");
    ChaCha20Poly1305::new((&key).into())
}

/// Encrypts the title of a record with a key that comes from the phone's symmetric secret: every phone of the vault reads
/// titles without asking anybody, and no server does. `nonce ‖ ciphertext with tag`.
pub fn seal_title(phone_secret: &[u8; 32], record: Record, title: &str) -> Result<Vec<u8>, SecretsError> {
    if title.is_empty() || title.len() > MAX_TITLE {
        return Err(SecretsError::BadSealed);
    }
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|e| SecretsError::Derive(e.to_string()))?;
    let ct = title_cipher(phone_secret, record)
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: title.as_bytes(), aad: &record.bytes() })
        .map_err(|_| SecretsError::BadSealed)?;
    Ok([&nonce[..], &ct].concat())
}

pub fn open_title(phone_secret: &[u8; 32], record: Record, sealed: &[u8]) -> Result<String, SecretsError> {
    if sealed.len() < 12 + 16 {
        return Err(SecretsError::BadSealed);
    }
    let plain = title_cipher(phone_secret, record)
        .decrypt(Nonce::from_slice(&sealed[..12]), Payload { msg: &sealed[12..], aad: &record.bytes() })
        .map_err(|_| SecretsError::DoesNotOpen)?;
    String::from_utf8(plain).map_err(|_| SecretsError::BadSealed)
}

/// What is sealed for a record that holds a text.
pub fn text_content(text: &str) -> Result<Vec<u8>, SecretsError> {
    if text.len() > MAX_TEXT {
        return Err(SecretsError::BadSealed);
    }
    Ok([&[KIND_TEXT][..], text.as_bytes()].concat())
}

/// The text of an opened record.
pub fn content_text(content: &[u8]) -> Result<&str, SecretsError> {
    match content.split_first() {
        Some((&KIND_TEXT, text)) => std::str::from_utf8(text).map_err(|_| SecretsError::BadSealed),
        _ => Err(SecretsError::BadSealed),
    }
}

/// A sealed record and the proof of its `R`, which goes with it to the parties that accept the record.
#[derive(Clone, Debug, PartialEq)]
pub struct Sealed {
    pub sealed: Vec<u8>,
    pub proof: [u8; PROOF_LEN],
}

/// The secrets `s_i` of the three parties for a new vault, one for each.
pub fn new_symmetric_parts() -> Result<[[u8; 32]; 3], String> {
    let mut parts = [[0u8; 32]; 3];
    for p in &mut parts {
        getrandom::getrandom(p).map_err(|e| e.to_string())?;
    }
    Ok(parts)
}

fn xor3(parts: &[[u8; 32]; 3]) -> [u8; 32] {
    let mut s = [0u8; 32];
    for p in parts {
        for (a, b) in s.iter_mut().zip(p) {
            *a ^= b;
        }
    }
    s
}

fn cipher(shared: &ProjectivePoint, symmetric: &[u8; 32], r: &[u8; 33], recipient: &[u8; 33], aad: &[u8]) -> ChaCha20Poly1305 {
    let mut ikm = Vec::with_capacity(65);
    ikm.extend_from_slice(&bytes(shared));
    ikm.extend_from_slice(symmetric);
    let mut salt = Vec::with_capacity(66);
    salt.extend_from_slice(r);
    salt.extend_from_slice(recipient);
    let mut key = [0u8; 32];
    let mut info = INFO.to_vec();
    info.extend_from_slice(aad);
    Hkdf::<Sha256>::new(Some(&salt), &ikm).expand(&info, &mut key).expect("32 bytes");
    ChaCha20Poly1305::new((&key).into())
}

/// What one party gives out for one record in place of its secret `s_i`.
pub fn record_part(secret: &[u8; 32], record: Record) -> [u8; 32] {
    let mut info = PART_INFO.to_vec();
    info.extend_from_slice(&record.bytes());
    let mut part = [0u8; 32];
    Hkdf::<Sha256>::new(None, secret).expand(&info, &mut part).expect("32 bytes");
    part
}

fn random_scalar() -> Result<Scalar, SecretsError> {
    let mut raw = [0u8; 32];
    loop {
        getrandom::getrandom(&mut raw).map_err(|e| SecretsError::Derive(e.to_string()))?;
        let k = <Scalar as Reduce<k256::U256>>::reduce(&k256::U256::from_be_slice(&raw));
        if k != Scalar::ZERO {
            break Ok(k);
        }
    }
}

/// The challenge of the Schnorr proof: the vault, the record, the whole ciphertext (`R` is its head) and the commitment.
fn challenge(record: Record, sealed: &[u8], commitment: &ProjectivePoint) -> Scalar {
    let mut h = Sha256::new();
    h.update(PROOF_DOMAIN);
    h.update(record.bytes());
    h.update((sealed.len() as u64).to_be_bytes());
    h.update(sealed);
    h.update(bytes(commitment));
    let digest: [u8; 32] = h.finalize().into();
    <Scalar as Reduce<k256::U256>>::reduce(&k256::U256::from_be_slice(&digest))
}

fn scalar(b: &[u8]) -> Result<Scalar, SecretsError> {
    let raw: [u8; 32] = b.try_into().map_err(|_| SecretsError::BadProof)?;
    Option::from(Scalar::from_repr(raw.into())).ok_or(SecretsError::BadProof)
}

/// Checks the proof that the sealer of this record, at this place, knows `k` of its `R = k·G`.
pub fn verify_proof(sealed: &[u8], proof: &[u8; PROOF_LEN], record: Record) -> Result<(), SecretsError> {
    let r = point(&request_point(sealed)?)?;
    let c = scalar(&proof[..32])?;
    let s = scalar(&proof[32..])?;
    let commitment = ProjectivePoint::GENERATOR * s - r * c;
    if commitment == ProjectivePoint::IDENTITY || challenge(record, sealed, &commitment) != c {
        return Err(SecretsError::BadProof);
    }
    Ok(())
}

/// Seals a record to the secrets key and proves its `R`. The record is bound to its place, so a ciphertext cannot be moved.
/// Needs only public data and the symmetric parts of this record, which the phone that makes it holds at that moment.
pub fn seal(recipient: &[u8; 33], parts: &[[u8; 32]; 3], record: Record, plain: &[u8]) -> Result<Sealed, SecretsError> {
    let public = point(recipient)?;
    let aad = record.bytes();
    let k = random_scalar()?;
    let r = bytes(&(ProjectivePoint::GENERATOR * k));
    let shared = public * k;
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|e| SecretsError::Derive(e.to_string()))?;
    let ct = cipher(&shared, &xor3(parts), &r, recipient, &aad)
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: &aad })
        .map_err(|_| SecretsError::BadSealed)?;
    let mut out = Vec::with_capacity(HEAD + ct.len());
    out.extend_from_slice(&r);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    let t = random_scalar()?;
    let c = challenge(record, &out, &(ProjectivePoint::GENERATOR * t));
    let mut proof = [0u8; PROOF_LEN];
    proof[..32].copy_from_slice(&c.to_bytes());
    proof[32..].copy_from_slice(&(t + c * k).to_bytes());
    Ok(Sealed { sealed: out, proof })
}

/// The point a record asks the parties about: the first 33 bytes of the sealed record.
pub fn request_point(sealed: &[u8]) -> Result<[u8; 33], SecretsError> {
    if sealed.len() < HEAD + 16 {
        return Err(SecretsError::BadSealed);
    }
    let r: [u8; 33] = sealed[..33].try_into().expect("33 bytes");
    point(&r)?;
    Ok(r)
}

/// Lagrange coefficient at zero of party `i` among 1, 2, 3.
fn lambda(i: u8) -> Scalar {
    match i {
        PHONE => Scalar::from(3u64),
        SHARE_G => -Scalar::from(3u64),
        SHARE_A => Scalar::ONE,
        _ => Scalar::ZERO,
    }
}

/// One party's part for the point `r`: `λ·x·R` with its share of the secrets key. The share never leaves; only this point does.
/// What a server checks before it calls this (who asks, rights, limits) is not here.
pub fn partial(party: &Party, r: &[u8; 33]) -> Result<[u8; 33], SecretsError> {
    let child = derive(party, SECRETS_INDEX)?;
    let me = child.party_index.as_u8();
    let l = lambda(me);
    if l == Scalar::ZERO {
        return Err(SecretsError::BadPoint);
    }
    Ok(bytes(&(point(r)? * (l * child.poly_point))))
}

/// Opens a record with the three parts of the curve and the three symmetric parts of this record.
pub fn open(sealed: &[u8], partials: &[[u8; 33]; 3], parts: &[[u8; 32]; 3], recipient: &[u8; 33], record: Record) -> Result<Vec<u8>, SecretsError> {
    let r = request_point(sealed)?;
    let mut sum = ProjectivePoint::IDENTITY;
    for p in partials {
        sum += point(p)?;
    }
    if sum == ProjectivePoint::IDENTITY {
        return Err(SecretsError::DoesNotOpen);
    }
    let nonce = &sealed[33..HEAD];
    let aad = record.bytes();
    cipher(&sum, &xor3(parts), &r, recipient, &aad)
        .decrypt(Nonce::from_slice(nonce), Payload { msg: &sealed[HEAD..], aad: &aad })
        .map_err(|_| SecretsError::DoesNotOpen)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Hash {
    Sha1,
    Sha256,
    Sha512,
}

/// One-time code of RFC 6238 (RFC 4226 with the time as counter). `period` is seconds, `digits` 6 to 8.
pub fn totp(seed: &[u8], hash: Hash, digits: u32, period: u64, unix_time: u64) -> Option<String> {
    if !(6..=8).contains(&digits) || period == 0 || seed.is_empty() {
        return None;
    }
    let counter = (unix_time / period).to_be_bytes();
    let mac = match hash {
        Hash::Sha1 => {
            let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(seed).ok()?;
            m.update(&counter);
            m.finalize().into_bytes().to_vec()
        }
        Hash::Sha256 => {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(seed).ok()?;
            m.update(&counter);
            m.finalize().into_bytes().to_vec()
        }
        Hash::Sha512 => {
            let mut m = <Hmac<Sha512> as Mac>::new_from_slice(seed).ok()?;
            m.update(&counter);
            m.finalize().into_bytes().to_vec()
        }
    };
    let offset = (mac[mac.len() - 1] & 0x0f) as usize;
    let code = u32::from_be_bytes(mac[offset..offset + 4].try_into().ok()?) & 0x7fff_ffff;
    Some(format!("{:0width$}", code % 10u32.pow(digits), width = digits as usize))
}

/// Seconds until the code changes.
pub fn totp_left(period: u64, unix_time: u64) -> u64 {
    period - unix_time % period
}

// The seed of a one-time code, kept as the text of a record.

/// The longest seed of a one-time code.
pub const MAX_SEED: usize = 64;

/// What an `otpauth://totp/` address says about a one-time code.
pub struct Otp {
    pub seed: Zeroizing<Vec<u8>>,
    pub hash: Hash,
    pub digits: u32,
    pub period: u64,
}

impl Otp {
    pub fn code(&self, unix_time: u64) -> Option<String> {
        totp(&self.seed, self.hash, self.digits, self.period, unix_time)
    }
}

/// Reads the text of a record of one-time codes. Only codes by time: six to eight digits, a period of 30 or 60 seconds.
/// The label and the issuer are not read: the title of the record says what it is for.
pub fn parse_otpauth(uri: &str) -> Option<Otp> {
    let rest = uri.strip_prefix("otpauth://totp/")?;
    let (_, query) = rest.split_once('?')?;
    let (mut seed, mut hash, mut digits, mut period) = (None, Hash::Sha1, 6u32, 30u64);
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=')?;
        match name {
            "secret" => seed = Some(base32(&Zeroizing::new(percent_decode(value)?))?),
            "algorithm" => {
                hash = match value {
                    "SHA1" => Hash::Sha1,
                    "SHA256" => Hash::Sha256,
                    "SHA512" => Hash::Sha512,
                    _ => return None,
                }
            }
            "digits" => digits = value.parse().ok()?,
            "period" => period = value.parse().ok()?,
            _ => {}
        }
    }
    let seed = seed?;
    if seed.is_empty() || seed.len() > MAX_SEED || !(6..=8).contains(&digits) || !(period == 30 || period == 60) {
        return None;
    }
    Some(Otp { seed, hash, digits, period })
}

fn percent_decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        let pair = [bytes.next()?, bytes.next()?];
        out.push(u8::from_str_radix(std::str::from_utf8(&pair).ok()?, 16).ok()?);
    }
    String::from_utf8(out).ok()
}

/// RFC 4648 base32, in either case, the padding left out or not.
fn base32(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() * 5 / 8));
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in s.trim_end_matches('=').bytes() {
        let value = match c.to_ascii_uppercase() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}
