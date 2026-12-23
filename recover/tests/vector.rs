//! The test vector: a package of a vault that never held money, made by the full system, opened here with nothing but this
//! crate. The recovery phrase and the password in `tests/vector/secrets.txt` are public test values: never put money on
//! anything derived from them.

use k256::ecdsa::{signature::hazmat::PrehashVerifier, RecoveryId, Signature, VerifyingKey};
use limvault_recover::cli;
use limvault_recover::package::{recover, PackageFile};
use limvault_recover::phrase::{recovery_client, recovery_server, ArgonCost};
use std::sync::Mutex;

// The password hashing of the real cost takes a quarter of a gigabyte of memory: one test at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn read(name: &str) -> Vec<u8> {
    std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vector").join(name)).expect("a vector file")
}

fn text(name: &str) -> String {
    String::from_utf8(read(name)).unwrap()
}

fn run(args: &[&str], secrets: &str) -> Result<String, String> {
    cli::run(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &read("package.lvp"), secrets)
}

#[test]
fn the_program_prints_what_the_vector_says() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secrets = text("secrets.txt");
    assert_eq!(run(&["info", "--index", "0", "--index", "1", "--index", "5"], &secrets).unwrap(), text("info.txt"));
    assert_eq!(run(&["key", "--index", "5", "--show-secret"], &secrets).unwrap(), text("key-5.txt"));
    assert_eq!(run(&["key", "--index", "vault", "--show-secret"], &secrets).unwrap(), text("key-vault.txt"));
}

#[test]
fn the_records_open_from_the_package_and_the_downloaded_archive() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secrets = text("secrets.txt");
    let (package, archive) = (read("records.lvp"), read("records-archive.json"));
    let out = cli::records(&package, &archive, &secrets, true).unwrap();
    assert_eq!(out, text("records.txt"));
    // Without being asked for by name, the texts stay hidden.
    let titles = cli::records(&package, &archive, &secrets, false).unwrap();
    assert!(titles.contains("Bank") && !titles.contains("correct horse"), "{titles}");
    // The package of another vault does not open this archive.
    assert!(cli::records(&read("package.lvp"), &archive, &secrets, true).is_err());
}

#[test]
fn a_private_key_is_printed_only_when_asked_for_by_name() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    assert!(run(&["key", "--index", "5"], &text("secrets.txt")).is_err());
}

#[test]
fn a_signature_made_from_the_three_shares_verifies_under_the_address_key() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secrets = text("secrets.txt");
    let key = text("key-5.txt");
    let public = key.lines().find_map(|l| l.strip_prefix("public ")).unwrap();
    let verifying = VerifyingKey::from_sec1_bytes(&hex::decode(public).unwrap()).unwrap();

    let hash = [0x77u8; 32];
    let out = run(&["sign", "--index", "5", "--hash", &hex::encode(hash)], &secrets).unwrap();
    let field = |k: &str| out.lines().find_map(|l| l.strip_prefix(&format!("{k} "))).unwrap().to_string();
    let mut bytes = hex::decode(field("r")).unwrap();
    bytes.extend(hex::decode(field("s")).unwrap());
    let signature = Signature::from_slice(&bytes).unwrap();
    verifying.verify_prehash(&hash, &signature).expect("the signature verifies");
    // The recovery id points at the same key.
    let id = RecoveryId::from_byte(field("v").parse().unwrap()).unwrap();
    assert_eq!(VerifyingKey::recover_from_prehash(&hash, &signature, id).unwrap(), verifying);
}

#[test]
fn a_wrong_phrase_or_password_opens_nothing() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secrets = text("secrets.txt");
    let (phrase, password) = secrets.split_once('\n').unwrap();
    let other = "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
    assert!(run(&["info"], &format!("{other}\n{password}")).is_err());
    assert!(run(&["info"], &format!("{phrase}\nwrong password\n")).is_err());
    assert!(run(&["info"], "").is_err());
}

#[test]
fn a_damaged_or_foreign_file_is_refused() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secrets = text("secrets.txt");
    let good = read("package.lvp");
    assert!(cli::run(&["info".into()], b"not a package", &secrets).is_err());
    assert!(cli::run(&["info".into()], &[], &secrets).is_err());
    let mut flipped = good.clone();
    flipped[good.len() / 2] ^= 1;
    assert!(cli::run(&["info".into()], &flipped, &secrets).is_err());
    assert!(cli::run(&["info".into()], &good[..good.len() - 1], &secrets).is_err());
}

#[test]
fn shares_that_do_not_belong_together_are_refused() {
    let _g = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let secrets = text("secrets.txt");
    let (phrase, password) = secrets.split_once('\n').unwrap();
    let client = recovery_client(phrase).unwrap();
    let server = recovery_server(phrase, password.trim_end(), ArgonCost::PRODUCTION).unwrap();
    let file = PackageFile::from_bytes(&read("package.lvp")).unwrap();
    assert!(recover(&file, &client, &server).is_ok());

    // The two servers' shares swapped: each is bound to its own server and place.
    let mut swapped = file.clone();
    std::mem::swap(&mut swapped.server_g, &mut swapped.server_a);
    assert!(recover(&swapped, &client, &server).is_err());
    // A server share taken under another server key.
    let mut mixed = file.clone();
    mixed.key_g = mixed.key_a.clone();
    assert!(recover(&mixed, &client, &server).is_err());
    // A package that names another vault.
    let mut foreign = file;
    foreign.vault[1] ^= 1;
    assert!(recover(&foreign, &client, &server).is_err());
}
