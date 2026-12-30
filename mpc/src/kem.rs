//! Checks of ML-KEM-768 keys that the library does not make itself (FIPS 203 sections 7.2 and 7.3).

/// Length of the ML-KEM-768 decapsulation key.
pub const DK_LEN: usize = 2400;
/// Length of the ML-KEM-768 encapsulation key.
pub const EK_LEN: usize = 1184;

/// FIPS 203 check of an encapsulation key: right length and every 12-bit coefficient below q = 3329.
pub fn kem_ek_valid(ek: &[u8]) -> bool {
    if ek.len() != EK_LEN {
        return false;
    }
    ek[..EK_LEN - 32].chunks_exact(3).all(|c| {
        let a = u16::from(c[0]) | (u16::from(c[1] & 0x0f) << 8);
        let b = u16::from(c[1] >> 4) | (u16::from(c[2]) << 4);
        a < 3329 && b < 3329
    })
}

/// FIPS 203 check of a decapsulation key: right length, the embedded encapsulation key is well formed and
/// its SHA3-256 hash is the one stored in the key.
pub fn kem_dk_valid(dk: &[u8]) -> bool {
    if dk.len() != DK_LEN {
        return false;
    }
    let ek = &dk[1152..1152 + EK_LEN];
    let stored = &dk[1152 + EK_LEN..1152 + EK_LEN + 32];
    kem_ek_valid(ek) && aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA3_256, ek).as_ref() == stored
}
