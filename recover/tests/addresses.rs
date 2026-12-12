use limvault_recover::cli::{evm_address, tron_address};

#[test]
fn addresses_are_written_as_the_networks_write_them() {
    // The test vector of EIP-55.
    let a: [u8; 20] = hex::decode("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap().try_into().unwrap();
    assert_eq!(evm_address(&a), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
    // A TRON address of the same bytes, and the one of the zero bytes.
    assert_eq!(tron_address(&a), "TJEh7TX8sNj5uq4hXKyYdTrnGmeeG48top");
    assert_eq!(tron_address(&[0u8; 20]), "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb");
}
