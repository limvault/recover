//! The 20-byte account address of a public key, the same for EVM networks and TRON.

use k256::elliptic_curve::sec1::ToSec1Point;
use sha3::{Digest, Keccak256};

/// The address of a compressed public key (TRON puts `0x41` in front of the same bytes).
pub fn address_of(public: &[u8; 33]) -> [u8; 20] {
    let key = k256::PublicKey::from_sec1_bytes(public).expect("a vault key is a curve point");
    let point = key.to_sec1_point(false);
    let hash = Keccak256::digest(&point.as_bytes()[1..]);
    hash[12..].try_into().expect("20 bytes")
}
