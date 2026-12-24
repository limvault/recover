//! The commands of the recovery program: open a package file with the recovery phrase and the password and give back what the
//! vault holds, with no service and no site. It only reads; it sends nothing anywhere.
//!
//! Secrets come from standard input, never from the command line: the first line is the recovery phrase, the second the password.
//!
//!   recover info <package> [--index N]...        the vault key and the addresses of the given indexes (default 0)
//!   recover key <package> --index N|vault --show-secret   the private key of an address, or of the vault itself
//!   recover sign <package> --index N|vault --hash <64 hex>  one signature over a hash
//!   recover records <package> <archive> [--show-secret]     the records of the archive: titles, and with the flag texts

use crate::archive::Archive;
use crate::package::{recover, PackageFile, Recovered};
use crate::phrase::{recovery_client, recovery_server, ArgonCost};
use limvault_mpc::address::address_of;
use ripemd::Ripemd160;
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;

const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58(data: &[u8]) -> String {
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::new();
    for &byte in data {
        let mut carry = u32::from(byte);
        for d in digits.iter_mut() {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::new();
    out.extend(std::iter::repeat('1').take(zeros));
    out.extend(digits.iter().rev().map(|&d| ALPHABET[d as usize] as char));
    out
}

/// The Bitcoin address of a key: native SegWit over its hash (P2WPKH), the `bc1q…` form.
pub fn btc_address(public: &[u8; 33]) -> String {
    let hash = Ripemd160::digest(Sha256::digest(public));
    bech32::segwit::encode_v0(bech32::hrp::BC, &hash).expect("a 20-byte program")
}

/// A private key the way Bitcoin wallets import it (WIF, for a compressed public key).
pub fn btc_wif(secret: &[u8; 32]) -> String {
    let mut raw = vec![0x80];
    raw.extend_from_slice(secret);
    raw.push(0x01);
    let check = Sha256::digest(Sha256::digest(&raw));
    raw.extend_from_slice(&check[..4]);
    base58(&raw)
}

/// A TRON address: `0x41` and the 20 bytes, with a four-byte double SHA-256 check, in base58.
pub fn tron_address(a: &[u8; 20]) -> String {
    let mut raw = vec![0x41];
    raw.extend_from_slice(a);
    let check = Sha256::digest(Sha256::digest(&raw));
    raw.extend_from_slice(&check[..4]);
    base58(&raw)
}

/// An EVM address with the EIP-55 capitals.
pub fn evm_address(a: &[u8; 20]) -> String {
    let lower = hex::encode(a);
    let hash = hex::encode(Keccak256::digest(lower.as_bytes()));
    let mut out = String::from("0x");
    for (c, h) in lower.chars().zip(hash.chars()) {
        out.push(if c.is_ascii_alphabetic() && h >= '8' { c.to_ascii_uppercase() } else { c });
    }
    out
}

fn open(package: &[u8], phrase: &str, password: &str) -> Result<Recovered, String> {
    let cost = if std::env::var("LIMVAULT_RECOVERY_COST").as_deref() == Ok("test") { ArgonCost::TEST } else { ArgonCost::PRODUCTION };
    let file = PackageFile::from_bytes(package).map_err(|e| e.to_string())?;
    let client = recovery_client(phrase).map_err(|e| e.to_string())?;
    let server = recovery_server(phrase, password, cost).map_err(|e| e.to_string())?;
    recover(&file, &client, &server).map_err(|e| e.to_string())
}

fn indexes(args: &[String]) -> Result<Vec<Option<u32>>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--index" {
            let v = args.get(i + 1).ok_or("--index needs a value")?;
            out.push(if v == "vault" { None } else { Some(v.parse::<u32>().map_err(|_| "the index is not a number")?) });
            i += 1;
        }
        i += 1;
    }
    Ok(out)
}

/// Titles and texts were typed by people: what could steer a terminal is written out instead of being sent to it.
fn printable(s: &str) -> String {
    s.chars().map(|c| if c.is_control() && c != '\n' && c != '\t' { c.escape_unicode().to_string() } else { c.to_string() }).collect()
}

/// The records of an archive, opened with the package of their vault. A record that does not open is named and the rest
/// are still read.
pub fn records(package: &[u8], archive: &[u8], secrets: &str, show: bool) -> Result<String, String> {
    let mut lines = secrets.lines();
    let phrase = lines.next().unwrap_or("").trim();
    let password = lines.next().unwrap_or("");
    let rec = open(package, phrase, password)?;
    rec.record_keys().map_err(|e| e.to_string())?;
    let archive = Archive::from_bytes(archive).map_err(|e| e.to_string())?;
    if archive.vault != rec.vault() {
        return Err("the archive is of another vault".into());
    }
    let mut out = format!("vault {}\n{} records\n", hex::encode(rec.vault()), archive.records.len());
    let mut closed = 0;
    for r in &archive.records {
        out += &format!("\nrecord {}{}\n", hex::encode(r.id), if r.erased { "  (erased)" } else { "" });
        match rec.record_title(&r.id, &r.title) {
            Ok(title) => out += &format!("title  {}\n", printable(&title).replace('\n', " ")),
            Err(e) => {
                out += &format!("{e}\n");
                closed += 1;
                continue;
            }
        }
        if !show {
            continue;
        }
        match rec.record_text(&r.id, &r.sealed) {
            Ok(text) => {
                for line in printable(&text).split('\n') {
                    out += &format!("  | {line}\n");
                }
            }
            Err(e) => {
                out += &format!("{e}\n");
                closed += 1;
            }
        }
    }
    if closed > 0 {
        out += &format!("\n{closed} records did not open\n");
    }
    if !show {
        out += "\nadd --show-secret to print the texts\n";
    }
    Ok(out)
}

/// Runs a command. `package` is the content of the file, `secrets` the two lines from standard input. Returns what to print.
pub fn run(args: &[String], package: &[u8], secrets: &str) -> Result<String, String> {
    let mut lines = secrets.lines();
    let phrase = lines.next().unwrap_or("").trim();
    let password = lines.next().unwrap_or("");
    let rec = open(package, phrase, password)?;
    let list = indexes(args)?;
    let mut out = String::new();
    match args.first().map(String::as_str) {
        Some("info") => {
            out += &format!("vault {}\n", hex::encode(rec.vault()));
            for i in if list.is_empty() { vec![Some(0)] } else { list } {
                let Some(i) = i else { continue };
                let (_, public) = rec.child_key(Some(i)).map_err(|e| e.to_string())?;
                let a = address_of(&public);
                out += &format!("index {i}  evm {}  tron {}  btc {}\n", evm_address(&a), tron_address(&a), btc_address(&public));
            }
        }
        Some("key") => {
            if !args.iter().any(|a| a == "--show-secret") {
                return Err("this prints a private key: add --show-secret if you mean it".into());
            }
            let [index] = list[..] else { return Err("exactly one --index is required".into()) };
            let (sk, public) = rec.child_key(index).map_err(|e| e.to_string())?;
            out += &format!("public {}\nprivate {}\nbtc-wif {}\n", hex::encode(public), hex::encode(*sk), btc_wif(&sk));
        }
        Some("sign") => {
            let [index] = list[..] else { return Err("exactly one --index is required".into()) };
            let at = args.iter().position(|a| a == "--hash").ok_or("--hash is required")?;
            let hash: [u8; 32] = hex::decode(args.get(at + 1).ok_or("--hash needs a value")?)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("the hash is 64 hex characters")?;
            let mut id = [0u8; 16];
            getrandom::getrandom(&mut id).map_err(|e| e.to_string())?;
            let s = rec.sign(index, &id, hash).map_err(|e| e.to_string())?;
            out += &format!("r {}\ns {}\nv {}\n", hex::encode(s.r), hex::encode(s.s), s.recovery_id);
        }
        _ => return Err("commands: info, key, sign, records".into()),
    }
    Ok(out)
}
