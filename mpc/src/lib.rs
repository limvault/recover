//! What the recovery program shares with the Limvault apps: the DKLs23 wrapper, the recovery key wrapping, the sealing of
//! records, the checks of ML-KEM keys and the address of a key.

pub mod address;
pub mod dkls;
pub mod kem;
pub mod recovery;
pub mod secrets;
