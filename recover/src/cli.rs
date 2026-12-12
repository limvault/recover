//! The commands of the recovery program: open a package file with the recovery phrase and the password and give back what the
//! vault holds, with no service and no site. It only reads; it sends nothing anywhere.
//!
//! Secrets come from standard input, never from the command line: the first line is the recovery phrase, the second the password.
//!
//!   recover info <package> [--index N]...        the vault key and the addresses of the given indexes (default 0)
//!   recover key <package> --index N|vault --show-secret   the private key of an address, or of the vault itself
//!   recover sign <package> --index N|vault --hash <64 hex>  one signature over a hash

use crate::package::{recover, PackageFile, Recovered};
use crate::phrase::{recovery_client, recovery_server, ArgonCost};
use limvault_mpc::address::address_of;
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
                out += &format!("index {i}  evm {}  tron {}\n", evm_address(&a), tron_address(&a));
            }
        }
        Some("key") => {
            if !args.iter().any(|a| a == "--show-secret") {
                return Err("this prints a private key: add --show-secret if you mean it".into());
            }
            let [index] = list[..] else { return Err("exactly one --index is required".into()) };
            let (sk, public) = rec.child_key(index).map_err(|e| e.to_string())?;
            out += &format!("public {}\nprivate {}\n", hex::encode(public), hex::encode(*sk));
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
        _ => return Err("commands: info, key, sign".into()),
    }
    Ok(out)
}
