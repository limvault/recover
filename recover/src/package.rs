//! The recovery package: one file that, with the recovery phrase (and the password for the server half), brings the vault key
//! back with no service. It holds the three key shares of the vault, each wrapped for a recovery key: the client share for the
//! client half, the two server shares for the server half. It carries no secret in the open and is safe to store in several
//! places. The shares in it are a whole set and add up to the vault key; mixing them with newer shares does not work.
//!
//! A package of a vault that keeps records (`LVP2`) also holds the three symmetric secrets over them, wrapped the same way:
//! the phone's beside the client share, the servers' beside theirs. The records themselves are not in the package: they are
//! in the archive the owner downloads, and the package opens them.

use crate::error::RecoverError;
use dkls23::secp256k1::Party;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::elliptic_curve::PrimeField;
use k256::{ProjectivePoint, Scalar};
use limvault_mpc::dkls::{self, Packets, Signature, Signing, Step, PHONE, SHARE_A, SHARE_G};
use limvault_mpc::recovery::{items_key_context, package_context, unwrap, wrap, RecoverySecret};
use limvault_mpc::secrets::{self, Record};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"LVP1";
/// The same with the keys of the records.
const MAGIC_RECORDS: &[u8; 4] = b"LVP2";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PackageFile {
    /// The vault key and the chain code: public, kept for the check after the shares are put together.
    pub vault: Vec<u8>,
    pub chain_code: Vec<u8>,
    pub generation: u64,
    /// The keys of the two servers the shares came from (they are part of what each wrapped share is bound to).
    pub key_g: Vec<u8>,
    pub key_a: Vec<u8>,
    pub client: Vec<u8>,
    pub server_g: Vec<u8>,
    pub server_a: Vec<u8>,
    /// Written after the rest, and only into a package of a vault that keeps records.
    #[serde(skip)]
    pub records: Option<RecordKeys>,
}

/// The three symmetric secrets over the records, each wrapped for its half of the recovery key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RecordKeys {
    pub client: Vec<u8>,
    pub server_g: Vec<u8>,
    pub server_a: Vec<u8>,
}

fn client_context(vault: &[u8; 33]) -> Vec<u8> {
    let mut c = b"limvault/package-client/v1".to_vec();
    c.extend(vault);
    c
}

fn client_records_context(vault: &[u8; 33]) -> Vec<u8> {
    let mut c = client_context(vault);
    c.extend(b"/items");
    c
}

fn secret_of(plain: Vec<u8>) -> Result<Zeroizing<[u8; 32]>, RecoverError> {
    let plain = Zeroizing::new(plain);
    <[u8; 32]>::try_from(plain.as_slice()).map(Zeroizing::new).map_err(|_| RecoverError::Package("a key of the records is malformed".into()))
}

impl PackageFile {
    /// Builds the file from the client's own share and the wrapped shares the servers gave.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        vault: &[u8; 33],
        chain_code: &[u8; 32],
        generation: u64,
        keys: [&[u8; 32]; 2],
        client_public: &[u8],
        client_share: &[u8],
        server_wrapped: [Vec<u8>; 2],
    ) -> Result<PackageFile, RecoverError> {
        let client = wrap(client_public, &client_context(vault), client_share).map_err(RecoverError::Package)?;
        let [server_g, server_a] = server_wrapped;
        Ok(PackageFile {
            vault: vault.to_vec(),
            chain_code: chain_code.to_vec(),
            generation,
            key_g: keys[0].to_vec(),
            key_a: keys[1].to_vec(),
            client,
            server_g,
            server_a,
            records: None,
        })
    }

    /// Adds the keys of the records: the phone's own secret, and what the two servers wrapped beside their shares.
    pub fn add_records(&mut self, client_public: &[u8], phone_secret: &[u8; 32], server_wrapped: [Vec<u8>; 2]) -> Result<(), RecoverError> {
        let vault = self.vault_key()?;
        let client = wrap(client_public, &client_records_context(&vault), phone_secret).map_err(RecoverError::Package)?;
        let [server_g, server_a] = server_wrapped;
        self.records = Some(RecordKeys { client, server_g, server_a });
        Ok(())
    }

    fn vault_key(&self) -> Result<[u8; 33], RecoverError> {
        self.vault.as_slice().try_into().map_err(|_| RecoverError::Package("the vault key is malformed".into()))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = if self.records.is_some() { MAGIC_RECORDS } else { MAGIC }.to_vec();
        out.extend(postcard::to_stdvec(self).expect("the package encodes"));
        if let Some(records) = &self.records {
            out.extend(postcard::to_stdvec(records).expect("the package encodes"));
        }
        let sum = Sha256::digest(&out);
        out.extend(sum);
        out
    }

    /// The client share alone, as a new phone of the creator takes it back: the client half of the recovery key is enough,
    /// and the server shares stay shut.
    pub fn open_client(&self, client: &RecoverySecret) -> Result<Zeroizing<Vec<u8>>, RecoverError> {
        let bad = |m: &str| RecoverError::Package(m.to_string());
        let vault = self.vault_key()?;
        unwrap(client, &client_context(&vault), &self.client).map(Zeroizing::new).ok_or_else(|| bad("the client share does not open"))
    }

    /// The phone's secret over the records, which a new phone takes back together with the share. `None` for a package of a
    /// vault without records.
    pub fn open_client_records(&self, client: &RecoverySecret) -> Result<Option<Zeroizing<[u8; 32]>>, RecoverError> {
        let Some(records) = &self.records else { return Ok(None) };
        let plain = unwrap(client, &client_records_context(&self.vault_key()?), &records.client)
            .ok_or_else(|| RecoverError::Package("the client key of the records does not open".into()))?;
        secret_of(plain).map(Some)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<PackageFile, RecoverError> {
        let bad = || RecoverError::Package("the file is not a recovery package".into());
        if bytes.len() < MAGIC.len() + 32 || (&bytes[..4] != MAGIC && &bytes[..4] != MAGIC_RECORDS) {
            return Err(bad());
        }
        let (body, sum) = bytes.split_at(bytes.len() - 32);
        if Sha256::digest(body).as_slice() != sum {
            return Err(RecoverError::Package("the file is damaged".into()));
        }
        let (mut file, rest): (PackageFile, &[u8]) = postcard::take_from_bytes(&body[4..]).map_err(|_| bad())?;
        if &body[..4] == MAGIC_RECORDS {
            file.records = Some(postcard::from_bytes(rest).map_err(|_| bad())?);
        }
        Ok(file)
    }
}

/// The three shares of a vault, put back in one place. Whoever holds this holds the vault: it lives in memory for the
/// length of the recovery and nowhere else.
pub struct Recovered {
    vault: [u8; 33],
    parties: BTreeMap<u8, Party>,
    /// The secrets over the records, the phone's and the two servers', or why there are none.
    records: Result<[Zeroizing<[u8; 32]>; 3], String>,
}

/// Opens the package with both halves of the recovery key and checks that the shares belong together.
pub fn recover(file: &PackageFile, client: &RecoverySecret, server: &RecoverySecret) -> Result<Recovered, RecoverError> {
    let bad = |m: &str| RecoverError::Package(m.to_string());
    let vault: [u8; 33] = file.vault.as_slice().try_into().map_err(|_| bad("the vault key is malformed"))?;
    let server_key = |b: &Vec<u8>| -> Result<[u8; 32], RecoverError> { b.as_slice().try_into().map_err(|_| bad("a server key is malformed")) };
    let (mg, ma) = (server_key(&file.key_g)?, server_key(&file.key_a)?);
    let open = |secret: &RecoverySecret, context: Vec<u8>, wrapped: &[u8], what: &str| -> Result<Party, RecoverError> {
        let plain = Zeroizing::new(unwrap(secret, &context, wrapped).ok_or_else(|| bad(&format!("the {what} share does not open")))?);
        dkls::share_from_bytes(&plain).map_err(|_| bad("a share is malformed"))
    };
    let mut parties = BTreeMap::new();
    parties.insert(PHONE, open(client, client_context(&vault), &file.client, "client")?);
    parties.insert(SHARE_G, open(server, package_context(&vault, &mg, SHARE_G), &file.server_g, "first server")?);
    parties.insert(SHARE_A, open(server, package_context(&vault, &ma, SHARE_A), &file.server_a, "second server")?);
    for (index, p) in &parties {
        if p.party_index.as_u8() != *index || dkls::public_key(p) != vault {
            return Err(bad("the shares do not belong to this vault"));
        }
    }
    // The keys of the records come after the shares: a part of them that does not open must not keep the funds shut.
    let records = (|| -> Result<[Zeroizing<[u8; 32]>; 3], RecoverError> {
        let none = || bad("this package holds no keys for records");
        let keys = file.records.as_ref().ok_or_else(none)?;
        let phone = file.open_client_records(client)?.ok_or_else(none)?;
        let server_secret = |context: Vec<u8>, wrapped: &[u8], what: &str| -> Result<Zeroizing<[u8; 32]>, RecoverError> {
            secret_of(unwrap(server, &context, wrapped).ok_or_else(|| bad(&format!("the {what} key of the records does not open")))?)
        };
        let g = server_secret(items_key_context(&vault, &mg, SHARE_G), &keys.server_g, "first server")?;
        let a = server_secret(items_key_context(&vault, &ma, SHARE_A), &keys.server_a, "second server")?;
        Ok([phone, g, a])
    })()
    .map_err(|e| e.to_string());
    let r = Recovered { vault, parties, records };
    // The shares must also add up to the key: a wrong or mixed-generation set would fail here, not at a payment.
    let (sk, pk) = r.child_key(None)?;
    if pk != vault || point_of(&sk) != vault {
        return Err(bad("the shares do not add up to the vault key"));
    }
    Ok(r)
}

fn point_of(secret: &[u8; 32]) -> [u8; 33] {
    let s = Option::<Scalar>::from(Scalar::from_repr((*secret).into())).expect("a scalar");
    (ProjectivePoint::GENERATOR * s).to_affine().to_sec1_point(true).as_bytes().try_into().expect("33 bytes")
}

impl Recovered {
    pub fn vault(&self) -> [u8; 33] {
        self.vault
    }

    /// The keys of the records, or what keeps them shut.
    pub fn record_keys(&self) -> Result<&[Zeroizing<[u8; 32]>; 3], RecoverError> {
        self.records.as_ref().map_err(|why| RecoverError::Package(why.clone()))
    }

    /// The title of a record of this vault.
    pub fn record_title(&self, id: &[u8; 16], sealed_title: &[u8]) -> Result<String, RecoverError> {
        let record = Record { vault: &self.vault, id };
        secrets::open_title(&self.record_keys()?[0], record, sealed_title).map_err(|_| RecoverError::Package("the title does not open".into()))
    }

    /// The text of a record of this vault, opened with the three shares and the three secrets in this process.
    pub fn record_text(&self, id: &[u8; 16], sealed: &[u8]) -> Result<Zeroizing<String>, RecoverError> {
        let closed = || RecoverError::Package("the record does not open".into());
        let record = Record { vault: &self.vault, id };
        let keys = self.record_keys()?;
        let point = secrets::request_point(sealed).map_err(|_| closed())?;
        let mut partials = [[0u8; 33]; 3];
        let mut parts = [[0u8; 32]; 3];
        for (slot, party) in [PHONE, SHARE_G, SHARE_A].into_iter().enumerate() {
            partials[slot] = secrets::partial(&self.parties[&party], &point).map_err(|_| closed())?;
            parts[slot] = secrets::record_part(&keys[slot], record);
        }
        let recipient = secrets::secrets_public(&self.parties[&PHONE]).map_err(|_| closed())?;
        let content = Zeroizing::new(secrets::open(sealed, &partials, &parts, &recipient, record).map_err(|_| closed())?);
        secrets::content_text(&content).map(|t| Zeroizing::new(t.to_string())).map_err(|_| closed())
    }

    /// The private key of the vault (`None`) or of its child `m/index` (not hardened), and the matching public key.
    /// Lagrange at zero over the points 1, 2, 3: `3*x1 - 3*x2 + x3`.
    pub fn child_key(&self, index: Option<u32>) -> Result<(Zeroizing<[u8; 32]>, [u8; 33]), RecoverError> {
        let mut shares = vec![];
        let mut public = self.vault;
        for p in self.parties.values() {
            let p = match index {
                Some(i) => dkls::derive(p, i).map_err(|e| RecoverError::Package(format!("{e:?}")))?,
                None => p.clone(),
            };
            public = dkls::public_key(&p);
            shares.push(p.poly_point);
        }
        let (x1, x2, x3) = (shares[0], shares[1], shares[2]);
        let three = Scalar::from(3u64);
        let sk = three * x1 - three * x2 + x3;
        Ok((Zeroizing::new(sk.to_repr().into()), public))
    }

    /// Signs one hash with the three shares in this process: for getting money out when the service is gone.
    pub fn sign(&self, index: Option<u32>, sign_id: &[u8], hash: [u8; 32]) -> Result<Signature, RecoverError> {
        let order = [PHONE, SHARE_G, SHARE_A];
        let mut signers = BTreeMap::new();
        let mut out = BTreeMap::new();
        for p in order {
            let share = match index {
                Some(i) => dkls::derive(&self.parties[&p], i),
                None => Ok(self.parties[&p].clone()),
            }
            .map_err(|e| RecoverError::Package(format!("{e:?}")))?;
            let (s, o) = Signing::start(share, sign_id, hash).map_err(|e| RecoverError::Package(format!("{e:?}")))?;
            signers.insert(p, s);
            out.insert(p, o);
        }
        for _ in 0..4 {
            let mut inbox: BTreeMap<u8, Packets> = order.iter().map(|&p| (p, Packets::new())).collect();
            for (from, packets) in &out {
                for (to, bytes) in packets {
                    inbox.get_mut(to).expect("a party").insert(*from, bytes.clone());
                }
            }
            out = BTreeMap::new();
            for p in order {
                match signers.get_mut(&p).expect("a signer").step(&inbox[&p]).map_err(|e| RecoverError::Package(format!("{e:?}")))? {
                    Step::Send(o) => {
                        out.insert(p, o);
                    }
                    Step::Done(sig) => return Ok(sig),
                }
            }
        }
        Err(RecoverError::Package("the local signing did not finish".into()))
    }
}
