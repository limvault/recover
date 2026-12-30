use limvault_recover::cli::{btc_address, btc_wif, evm_address, tron_address};

#[test]
fn addresses_are_written_as_the_networks_write_them() {
    // The test vector of EIP-55.
    let a: [u8; 20] = hex::decode("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap().try_into().unwrap();
    assert_eq!(evm_address(&a), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
    // A TRON address of the same bytes, and the one of the zero bytes.
    assert_eq!(tron_address(&a), "TJEh7TX8sNj5uq4hXKyYdTrnGmeeG48top");
    assert_eq!(tron_address(&[0u8; 20]), "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb");
}

#[test]
fn bitcoin_addresses_and_keys_are_written_as_wallets_read_them() {
    // The key of BIP-173's P2WPKH example: the generator point, the private key one.
    let public: [u8; 33] = hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap().try_into().unwrap();
    assert_eq!(btc_address(&public), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    let mut one = [0u8; 32];
    one[31] = 1;
    assert_eq!(btc_wif(&one), "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn");
}
