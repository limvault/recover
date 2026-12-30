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

/// The public key `m/i` (not hardened) of a vault key and its chain code: the same step as in an HD wallet, and the same as
/// the one the cabinet and the servers take, so that the phone can work out an address without anyone's word for it.
/// `None` for an index that is hardened or for a key that is not a curve point.
pub fn child_public(public: &[u8; 33], chain_code: &[u8; 32], index: u32) -> Option<[u8; 33]> {
    use hmac::{Hmac, Mac};
    use k256::elliptic_curve::ops::Reduce;
    use k256::elliptic_curve::sec1::ToSec1Point;
    use k256::{ProjectivePoint, Scalar};
    if index >= 0x8000_0000 {
        return None;
    }
    let parent = k256::PublicKey::from_sec1_bytes(public).ok()?.to_projective();
    let mut mac = Hmac::<sha2::Sha512>::new_from_slice(chain_code).ok()?;
    mac.update(public);
    mac.update(&index.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let left: [u8; 32] = digest[..32].try_into().ok()?;
    let tweak = <Scalar as Reduce<k256::U256>>::reduce(&k256::U256::from_be_slice(&left));
    // A tweak that does not fit under the group order is not a valid step (BIP-32 says to skip such an index).
    if tweak.to_bytes().as_slice() != left.as_slice() {
        return None;
    }
    let child = parent + ProjectivePoint::GENERATOR * tweak;
    child.to_affine().to_sec1_point(true).as_bytes().try_into().ok()
}

/// The address `m/i` of a vault: what a payment from wallet number `i` is sent from.
pub fn child_address(public: &[u8; 33], chain_code: &[u8; 32], index: u32) -> Option<[u8; 20]> {
    child_public(public, chain_code, index).map(|key| address_of(&key))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "021431c01261635df7364c1fcc7ce872cc6d76573e047d7be59277aebfe02ca7ad";
    const CODE: &str = "6fd7983c12c9b388b71dac9bb29851694188b806bd9af196f2db539afdff7592";

    fn arrays() -> ([u8; 33], [u8; 32]) {
        (hex::decode(KEY).unwrap().try_into().unwrap(), hex::decode(CODE).unwrap().try_into().unwrap())
    }

    /// The expected addresses were produced by the site's own derivation (`site/src/chain.ts`) for the same key.
    #[test]
    fn the_addresses_are_the_ones_the_cabinet_shows() {
        let (key, code) = arrays();
        for (index, expected) in [
            (0u32, "ce9926e8d2fa6019c706e8d19da05ddca088d377"),
            (1, "ad0ced8cca214a3afc129b806a77c295ce33bc2c"),
            (7, "f7e62fbdd1545decb9bd1473fe594eb29678e63c"),
            (0x7fff_ffff, "966a5d306e1020c77ff25d2c4f5e65049b1555a7"),
        ] {
            assert_eq!(hex::encode(child_address(&key, &code, index).unwrap()), expected, "index {index}");
        }
    }

    #[test]
    fn a_hardened_index_or_a_bad_key_gives_nothing() {
        let (key, code) = arrays();
        assert!(child_address(&key, &code, 0x8000_0000).is_none());
        assert!(child_address(&[0u8; 33], &code, 0).is_none());
    }
}
