//! Threshold ECDSA between the three holders of a vault key: the client (party 1) and the two servers (parties 2 and 3).
//!
//! A thin wrapper over the `dkls23` library. The library gives the cryptography and the order of the phases; this module
//! turns each phase into byte packets addressed to a party, so any transport can carry them, and checks that
//! every packet comes from the party it is attributed to. Every pair of parties talks directly in every round.
//!
//! The library has not been independently audited.

use dkls23::protocols::dkg::{
    BroadcastDerivationPhase2to4, BroadcastDerivationPhase3to4, KeepInitMulPhase3to4, KeepInitZeroSharePhase2to3,
    KeepInitZeroSharePhase3to4, ProofCommitment, TransmitInitMulPhase3to4, TransmitInitZeroSharePhase2to4,
    TransmitInitZeroSharePhase3to4,
};
use dkls23::protocols::signing::{
    verify_ecdsa_signature, Broadcast3to4, KeepPhase1to2, KeepPhase2to3, SignData, TransmitPhase1to2, TransmitPhase2to3,
    UniqueKeep1to2, UniqueKeep2to3,
};
use dkls23::protocols::{Abort, AbortKind, Parameters, PartyIndex};
use dkls23::secp256k1::Party;
use dkls23::DkgSession;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::Secp256k1;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PHONE: u8 = 1;
pub const SHARE_G: u8 = 2;
pub const SHARE_A: u8 = 3;
const PARTIES: [u8; 3] = [PHONE, SHARE_G, SHARE_A];

/// Packets of one round: receiver party to the bytes to send it.
pub type Packets = BTreeMap<u8, Vec<u8>>;

#[derive(Debug, PartialEq)]
pub enum DklsError {
    /// The library stopped the protocol. `ban` is set when the other side cheated in a way that makes
    /// any further work with it dangerous: the pair must be refreshed before the next round.
    Abort { culprit: Option<u8>, ban: Option<u8>, reason: String },
    /// A packet did not decode, came from the wrong party or was missing.
    Packet(String),
    Order(&'static str),
}

impl From<Abort> for DklsError {
    fn from(a: Abort) -> Self {
        let ban = match a.kind {
            AbortKind::BanCounterparty(p) => Some(p.as_u8()),
            _ => None,
        };
        DklsError::Abort { culprit: ban, ban, reason: a.description() }
    }
}

fn pi(i: u8) -> PartyIndex {
    PartyIndex::new(i).expect("party indices are 1 to 3")
}

fn enc<T: Serialize>(v: &T) -> Vec<u8> {
    postcard::to_stdvec(v).expect("encoding to memory cannot fail")
}

/// Decodes a packet and requires that nothing is left over: one message has one encoding, so a packet cannot be padded.
fn dec<'a, T: Deserialize<'a>>(b: &'a [u8], from: u8) -> Result<T, DklsError> {
    let bad = || DklsError::Packet(format!("bad packet from party {from}"));
    let (value, rest) = postcard::take_from_bytes(b).map_err(|_| bad())?;
    if !rest.is_empty() {
        return Err(bad());
    }
    Ok(value)
}

/// The packets must be exactly one from each other party.
fn expect_from<'a>(me: u8, incoming: &'a Packets) -> Result<Vec<(u8, &'a [u8])>, DklsError> {
    let want: Vec<u8> = PARTIES.iter().copied().filter(|&p| p != me).collect();
    let got: Vec<u8> = incoming.keys().copied().collect();
    if got != want {
        return Err(DklsError::Packet(format!("expected packets from {want:?}, got {got:?}")));
    }
    Ok(incoming.iter().map(|(k, v)| (*k, v.as_slice())).collect())
}

fn others(me: u8) -> impl Iterator<Item = u8> {
    PARTIES.into_iter().filter(move |&p| p != me)
}

pub enum Step<T> {
    /// Packets to send; the next call to `step` wants the answers.
    Send(Packets),
    Done(T),
}

// Key generation.

#[derive(Serialize, Deserialize)]
struct K0 {
    fragment: k256::Scalar,
}
#[derive(Serialize, Deserialize)]
struct K1 {
    proof: ProofCommitment<Secp256k1>,
    zero: TransmitInitZeroSharePhase2to4,
    bip: BroadcastDerivationPhase2to4,
}
#[derive(Serialize, Deserialize)]
struct K2 {
    zero: TransmitInitZeroSharePhase3to4,
    mul: TransmitInitMulPhase3to4<Secp256k1>,
    bip: BroadcastDerivationPhase3to4,
}

pub struct Keygen {
    me: u8,
    session: Option<DkgSession<Secp256k1>>,
    own_fragment: k256::Scalar,
    round: u8,
    own_proof: Option<ProofCommitment<Secp256k1>>,
    own_bip2: Option<BroadcastDerivationPhase2to4>,
    own_bip3: Option<BroadcastDerivationPhase3to4>,
    proofs: Vec<ProofCommitment<Secp256k1>>,
    zero2: Vec<TransmitInitZeroSharePhase2to4>,
    bip2: BTreeMap<PartyIndex, BroadcastDerivationPhase2to4>,
}

impl Keygen {
    /// Starts key generation. `session_id` must be the same fresh value at all three parties.
    pub fn start(me: u8, session_id: &[u8]) -> (Keygen, Packets) {
        assert!(PARTIES.contains(&me));
        let session = DkgSession::<Secp256k1>::new(Parameters { threshold: 3, share_count: 3 }, pi(me), session_id.to_vec());
        let row = session.phase1();
        let out = others(me).map(|j| (j, enc(&K0 { fragment: row[j as usize - 1] }))).collect();
        let k = Keygen {
            me,
            own_fragment: row[me as usize - 1],
            session: Some(session),
            round: 0,
            own_proof: None,
            own_bip2: None,
            own_bip3: None,
            proofs: vec![],
            zero2: vec![],
            bip2: BTreeMap::new(),
        };
        (k, out)
    }

    pub fn step(&mut self, incoming: &Packets) -> Result<Step<Party>, DklsError> {
        let me = self.me;
        let from = expect_from(me, incoming)?;
        match self.round {
            0 => {
                // Fragments of the secret polynomial, in party order, our own among them.
                let mut frags = vec![];
                for p in PARTIES {
                    frags.push(if p == me { self.own_fragment } else { dec::<K0>(incoming[&p].as_slice(), p)?.fragment });
                }
                let s = self.session.as_mut().ok_or(DklsError::Order("no session"))?;
                let (proof, zero_out, bip) = s.phase2(&frags)?;
                let mut out = Packets::new();
                for j in others(me) {
                    let zero = zero_out
                        .iter()
                        .find(|z| z.parties.receiver == pi(j))
                        .ok_or(DklsError::Order("missing zero-share message"))?
                        .clone();
                    out.insert(j, enc(&K1 { proof: proof.clone(), zero, bip: bip.clone() }));
                }
                self.own_proof = Some(proof);
                self.own_bip2 = Some(bip);
                self.round = 1;
                Ok(Step::Send(out))
            }
            1 => {
                let mut proofs = vec![self.own_proof.clone().ok_or(DklsError::Order("round 1"))?];
                let mut bip2 = BTreeMap::new();
                bip2.insert(pi(me), self.own_bip2.clone().ok_or(DklsError::Order("round 1"))?);
                let mut zero2 = vec![];
                for (p, bytes) in from {
                    let k: K1 = dec(bytes, p)?;
                    if k.proof.index != pi(p) || k.zero.parties.sender != pi(p) || k.zero.parties.receiver != pi(me) {
                        return Err(DklsError::Packet(format!("packet of party {p} names another sender")));
                    }
                    proofs.push(k.proof);
                    zero2.push(k.zero);
                    bip2.insert(pi(p), k.bip);
                }
                proofs.sort_by_key(|p| p.index);
                let s = self.session.as_mut().ok_or(DklsError::Order("no session"))?;
                let (zero_out, mul_out, bip3) = s.phase3()?;
                let mut out = Packets::new();
                for j in others(me) {
                    let zero = zero_out.iter().find(|z| z.parties.receiver == pi(j)).ok_or(DklsError::Order("zero"))?.clone();
                    let mul = mul_out.iter().find(|m| m.parties.receiver == pi(j)).ok_or(DklsError::Order("mul"))?.clone();
                    out.insert(j, enc(&K2 { zero, mul, bip: bip3.clone() }));
                }
                self.proofs = proofs;
                self.zero2 = zero2;
                self.bip2 = bip2;
                self.round = 2;
                // Our own third-phase broadcast is needed in phase 4 too: keep it with the received ones below.
                self.own_bip3 = Some(bip3);
                Ok(Step::Send(out))
            }
            2 => {
                let mut zero3 = vec![];
                let mut mul3 = vec![];
                let mut bip3 = BTreeMap::new();
                bip3.insert(pi(me), self.own_bip3.take().ok_or(DklsError::Order("round 2"))?);
                for (p, bytes) in from {
                    let k: K2 = dec(bytes, p)?;
                    if k.zero.parties.sender != pi(p) || k.zero.parties.receiver != pi(me) || k.mul.parties.sender != pi(p) || k.mul.parties.receiver != pi(me) {
                        return Err(DklsError::Packet(format!("packet of party {p} names another sender")));
                    }
                    zero3.push(k.zero);
                    mul3.push(k.mul);
                    bip3.insert(pi(p), k.bip);
                }
                let s = self.session.take().ok_or(DklsError::Order("no session"))?;
                let (party, _) = s.phase4(&self.proofs, &self.zero2, &zero3, &mul3, &self.bip2, &bip3, |_| String::new())?;
                self.round = 3;
                Ok(Step::Done(party))
            }
            _ => Err(DklsError::Order("key generation already finished")),
        }
    }
}

// Share refresh: the same public key, new shares for everybody.

#[derive(Serialize, Deserialize)]
struct R1 {
    proof: ProofCommitment<Secp256k1>,
    zero: TransmitInitZeroSharePhase2to4,
}
#[derive(Serialize, Deserialize)]
struct R2 {
    zero: TransmitInitZeroSharePhase3to4,
    mul: TransmitInitMulPhase3to4<Secp256k1>,
}

/// The "complete refresh" of the library: a key generation whose secret is forced to zero, added to the old share, so
/// the public key and the chain code stay and every share and every pairwise setup is new. The old and the new shares
/// do not work together: all three parties must switch, which is why the caller keeps the result aside until the
/// phone confirms that everybody has it.
pub struct Refresh {
    me: u8,
    party: Party,
    sid: Vec<u8>,
    round: u8,
    own_fragment: k256::Scalar,
    correction: Option<k256::Scalar>,
    own_proof: Option<ProofCommitment<Secp256k1>>,
    zero_keep2: BTreeMap<PartyIndex, KeepInitZeroSharePhase2to3>,
    zero_keep3: BTreeMap<PartyIndex, KeepInitZeroSharePhase3to4>,
    mul_keep: BTreeMap<PartyIndex, KeepInitMulPhase3to4<Secp256k1>>,
    proofs: Vec<ProofCommitment<Secp256k1>>,
    zero2: Vec<TransmitInitZeroSharePhase2to4>,
}

impl Refresh {
    /// `session_id` must be the same fresh value at all three parties.
    pub fn start(party: Party, me: u8, session_id: &[u8]) -> (Refresh, Packets) {
        assert!(PARTIES.contains(&me));
        let row = party.refresh_complete_phase1();
        let out = others(me).map(|j| (j, enc(&K0 { fragment: row[j as usize - 1] }))).collect();
        let r = Refresh {
            me,
            party,
            sid: session_id.to_vec(),
            round: 0,
            own_fragment: row[me as usize - 1],
            correction: None,
            own_proof: None,
            zero_keep2: BTreeMap::new(),
            zero_keep3: BTreeMap::new(),
            mul_keep: BTreeMap::new(),
            proofs: vec![],
            zero2: vec![],
        };
        (r, out)
    }

    pub fn step(&mut self, incoming: &Packets) -> Result<Step<Party>, DklsError> {
        let me = self.me;
        let from = expect_from(me, incoming)?;
        match self.round {
            0 => {
                let mut frags = vec![];
                for p in PARTIES {
                    frags.push(if p == me { self.own_fragment } else { dec::<K0>(incoming[&p].as_slice(), p)?.fragment });
                }
                let (correction, proof, keep, zero_out) = self.party.refresh_complete_phase2(&self.sid, &frags);
                let mut out = Packets::new();
                for j in others(me) {
                    let zero = zero_out
                        .iter()
                        .find(|z| z.parties.receiver == pi(j))
                        .ok_or(DklsError::Order("missing zero-share message"))?
                        .clone();
                    out.insert(j, enc(&R1 { proof: proof.clone(), zero }));
                }
                self.correction = Some(correction);
                self.own_proof = Some(proof);
                self.zero_keep2 = keep;
                self.round = 1;
                Ok(Step::Send(out))
            }
            1 => {
                let mut proofs = vec![self.own_proof.clone().ok_or(DklsError::Order("round 1"))?];
                let mut zero2 = vec![];
                for (p, bytes) in from {
                    let k: R1 = dec(bytes, p)?;
                    if k.proof.index != pi(p) || k.zero.parties.sender != pi(p) || k.zero.parties.receiver != pi(me) {
                        return Err(DklsError::Packet(format!("packet of party {p} names another sender")));
                    }
                    proofs.push(k.proof);
                    zero2.push(k.zero);
                }
                proofs.sort_by_key(|p| p.index);
                let (zero_keep3, zero_out, mul_keep, mul_out) = self.party.refresh_complete_phase3(&self.sid, &self.zero_keep2);
                let mut out = Packets::new();
                for j in others(me) {
                    let zero = zero_out.iter().find(|z| z.parties.receiver == pi(j)).ok_or(DklsError::Order("zero"))?.clone();
                    let mul = mul_out.iter().find(|m| m.parties.receiver == pi(j)).ok_or(DklsError::Order("mul"))?.clone();
                    out.insert(j, enc(&R2 { zero, mul }));
                }
                self.proofs = proofs;
                self.zero2 = zero2;
                self.zero_keep3 = zero_keep3;
                self.mul_keep = mul_keep;
                self.round = 2;
                Ok(Step::Send(out))
            }
            2 => {
                let mut zero3 = vec![];
                let mut mul3 = vec![];
                for (p, bytes) in from {
                    let k: R2 = dec(bytes, p)?;
                    if k.zero.parties.sender != pi(p) || k.zero.parties.receiver != pi(me) || k.mul.parties.sender != pi(p) || k.mul.parties.receiver != pi(me) {
                        return Err(DklsError::Packet(format!("packet of party {p} names another sender")));
                    }
                    zero3.push(k.zero);
                    mul3.push(k.mul);
                }
                let correction = self.correction.ok_or(DklsError::Order("round 2"))?;
                let party = self.party.refresh_complete_phase4(
                    &self.sid,
                    &correction,
                    &self.proofs,
                    &self.zero_keep3,
                    &self.zero2,
                    &zero3,
                    &self.mul_keep,
                    &mul3,
                )?;
                self.round = 3;
                Ok(Step::Done(party))
            }
            _ => Err(DklsError::Order("refresh already finished")),
        }
    }
}

// Signing.

#[derive(Serialize, Deserialize)]
struct S1(TransmitPhase1to2);
#[derive(Serialize, Deserialize)]
struct S2(TransmitPhase2to3<Secp256k1>);
#[derive(Serialize, Deserialize)]
struct S3 {
    broadcast: Broadcast3to4<Secp256k1>,
    /// What this party saw as the nonce and key points of everybody, hashed. All three must agree.
    echo: [u8; 32],
}

enum Stage {
    One(UniqueKeep1to2<Secp256k1>, BTreeMap<PartyIndex, KeepPhase1to2<Secp256k1>>),
    Two(UniqueKeep2to3<Secp256k1>, BTreeMap<PartyIndex, KeepPhase2to3<Secp256k1>>),
    Three(String, Broadcast3to4<Secp256k1>, [u8; 32]),
    Over,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub recovery_id: u8,
}

pub struct Signing {
    me: u8,
    party: Party,
    data: SignData,
    stage: Stage,
}

impl Signing {
    /// Starts a signature of `message_hash` with `party` (the share of the vault key or of a child of it).
    /// `sign_id` must be the same fresh value at all three parties and never reused for another attempt.
    pub fn start(party: Party, sign_id: &[u8], message_hash: [u8; 32]) -> Result<(Signing, Packets), DklsError> {
        let me = party.party_index.as_u8();
        let data = SignData { sign_id: sign_id.to_vec(), counterparties: others(me).map(pi).collect(), message_hash };
        let (u, k, out) = party.sign_phase1(&data)?;
        let mut packets = Packets::new();
        for t in out {
            packets.insert(t.parties.receiver.as_u8(), enc(&S1(t)));
        }
        Ok((Signing { me, party, data, stage: Stage::One(u, k) }, packets))
    }

    pub fn step(&mut self, incoming: &Packets) -> Result<Step<Signature>, DklsError> {
        let me = self.me;
        let from = expect_from(me, incoming)?;
        match std::mem::replace(&mut self.stage, Stage::Over) {
            Stage::One(u, k) => {
                let mut received = vec![];
                for (p, bytes) in from {
                    let m: S1 = dec(bytes, p)?;
                    if m.0.parties.sender != pi(p) || m.0.parties.receiver != pi(me) {
                        return Err(DklsError::Packet(format!("packet of party {p} names another sender")));
                    }
                    received.push(m.0);
                }
                let (u2, k2, out) = self.party.sign_phase2(&self.data, u, k, &received)?;
                let mut packets = Packets::new();
                for t in out {
                    packets.insert(t.parties.receiver.as_u8(), enc(&S2(t)));
                }
                self.stage = Stage::Two(u2, k2);
                Ok(Step::Send(packets))
            }
            Stage::Two(u, k) => {
                let mut received = vec![];
                for (p, bytes) in from {
                    let m: S2 = dec(bytes, p)?;
                    if m.0.parties.sender != pi(p) || m.0.parties.receiver != pi(me) {
                        return Err(DklsError::Packet(format!("packet of party {p} names another sender")));
                    }
                    received.push(m.0);
                }
                let echo = nonce_echo(&self.data.sign_id, me, &u, &received);
                let (x, own) = self.party.sign_phase3(&self.data, u, k, &received)?;
                let packets = others(me).map(|j| (j, enc(&S3 { broadcast: own.clone(), echo }))).collect();
                self.stage = Stage::Three(x, own, echo);
                Ok(Step::Send(packets))
            }
            Stage::Three(x, own, echo) => {
                let mut all = vec![own];
                for (p, bytes) in from {
                    let m: S3 = dec(bytes, p)?;
                    // A party that showed different nonce points to different people is caught here: nobody completes
                    // a signature from a round in which the parties did not see the same points.
                    if m.echo != echo {
                        return Err(DklsError::Abort { culprit: None, ban: None, reason: "nonce_inconsistent".into() });
                    }
                    all.push(m.broadcast);
                }
                let (s_hex, recovery_id) = self.party.sign_phase4(&self.data, &x, &all, true)?;
                let (mut r, mut s) = ([0u8; 32], [0u8; 32]);
                hex::decode_to_slice(&x, &mut r).map_err(|_| DklsError::Packet("bad r".into()))?;
                hex::decode_to_slice(&s_hex, &mut s).map_err(|_| DklsError::Packet("bad s".into()))?;
                if !verify_ecdsa_signature::<Secp256k1>(&self.data.message_hash, &self.party.pk, &x, &s_hex) {
                    return Err(DklsError::Packet("the assembled signature does not verify".into()));
                }
                Ok(Step::Done(Signature { r, s, recovery_id }))
            }
            Stage::Over => Err(DklsError::Order("signing already finished")),
        }
    }
}

/// Several signatures with one key in the same steps: a Bitcoin payment needs one for every input it spends. Each is a whole
/// signing session of its own, with its own id (the session and the number of the input); only the packets travel together.
pub struct BatchSigning {
    me: u8,
    items: Vec<Signing>,
}

impl BatchSigning {
    pub fn start(party: &Party, session: &[u8], digests: &[[u8; 32]]) -> Result<(BatchSigning, Packets), DklsError> {
        let me = party.party_index.as_u8();
        if digests.is_empty() {
            return Err(DklsError::Order("nothing to sign"));
        }
        let mut items = Vec::with_capacity(digests.len());
        let mut outs = Vec::with_capacity(digests.len());
        for (i, digest) in digests.iter().enumerate() {
            let id = [session, &(i as u32).to_be_bytes()].concat();
            let (signing, out) = Signing::start(party.clone(), &id, *digest)?;
            items.push(signing);
            outs.push(out);
        }
        Ok((BatchSigning { me, items }, bundle(me, outs)?))
    }

    /// One step of every session. They move together: all send, or all are done.
    pub fn step(&mut self, incoming: &Packets) -> Result<Step<Vec<Signature>>, DklsError> {
        let n = self.items.len();
        let mut split: Vec<Packets> = vec![Packets::new(); n];
        for (from, bytes) in expect_from(self.me, incoming)? {
            let parts: Vec<Vec<u8>> = dec(bytes, from)?;
            if parts.len() != n {
                return Err(DklsError::Packet(format!("party {from} sent another number of parts")));
            }
            for (packets, part) in split.iter_mut().zip(parts) {
                packets.insert(from, part);
            }
        }
        let mut outs = vec![];
        let mut done = vec![];
        for (signing, packets) in self.items.iter_mut().zip(&split) {
            match signing.step(packets)? {
                Step::Send(out) => outs.push(out),
                Step::Done(signature) => done.push(signature),
            }
        }
        if done.len() == n {
            return Ok(Step::Done(done));
        }
        if !done.is_empty() {
            return Err(DklsError::Order("the sessions fell out of step"));
        }
        Ok(Step::Send(bundle(self.me, outs)?))
    }
}

/// One packet for each receiver out of the packets of all sessions.
fn bundle(me: u8, outs: Vec<Packets>) -> Result<Packets, DklsError> {
    others(me)
        .map(|j| {
            let parts: Vec<&Vec<u8>> = outs.iter().map(|o| o.get(&j).ok_or(DklsError::Order("a packet is missing"))).collect::<Result<_, _>>()?;
            Ok((j, enc(&parts)))
        })
        .collect()
}

/// A digest of the nonce points and key-share points of all three parties as this party saw them in the second round.
/// Equal digests at all parties mean nobody told two parties two different stories.
fn nonce_echo(sign_id: &[u8], me: u8, own: &UniqueKeep2to3<Secp256k1>, received: &[TransmitPhase2to3<Secp256k1>]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut seen: BTreeMap<u8, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
    let pt = |p: &k256::AffinePoint| p.to_sec1_point(true).as_bytes().to_vec();
    seen.insert(me, (pt(&own.instance_point), pt(&own.public_share)));
    for m in received {
        seen.insert(m.parties.sender.as_u8(), (pt(&m.instance_point), pt(&m.public_share)));
    }
    let mut h = Sha256::new();
    h.update(b"limvault/v1/nonce-echo");
    h.update((sign_id.len() as u32).to_be_bytes());
    h.update(sign_id);
    for (p, (r, k)) in seen {
        h.update([p]);
        h.update(r);
        h.update(k);
    }
    h.finalize().into()
}

// Keys and shares.

/// The share as bytes for a file. Secret: seal it before it touches a disk.
pub fn share_to_bytes(p: &Party) -> Vec<u8> {
    enc(p)
}

pub fn share_from_bytes(b: &[u8]) -> Result<Party, DklsError> {
    postcard::from_bytes(b).map_err(|_| DklsError::Packet("the share file does not decode".into()))
}

pub fn public_key(p: &Party) -> [u8; 33] {
    p.pk.to_sec1_point(true).as_bytes().try_into().expect("a compressed point is 33 bytes")
}

pub fn chain_code(p: &Party) -> [u8; 32] {
    p.derivation_data.chain_code
}

/// The share of the child key `m/i` (not hardened) of the vault key.
pub fn derive(p: &Party, index: u32) -> Result<Party, DklsError> {
    p.derive_child(index, |_| String::new()).map_err(|e| DklsError::Packet(format!("derivation: {e:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(out: &BTreeMap<u8, Packets>) -> BTreeMap<u8, Packets> {
        let mut inbox: BTreeMap<u8, Packets> = PARTIES.iter().map(|&p| (p, Packets::new())).collect();
        for (from, packets) in out {
            for (to, bytes) in packets {
                inbox.get_mut(to).unwrap().insert(*from, bytes.clone());
            }
        }
        inbox
    }

    fn keygen() -> BTreeMap<u8, Party> {
        let mut gens = BTreeMap::new();
        let mut out = BTreeMap::new();
        for p in PARTIES {
            let (g, o) = Keygen::start(p, &[11u8; 32]);
            gens.insert(p, g);
            out.insert(p, o);
        }
        let mut done = BTreeMap::new();
        while done.len() < 3 {
            let inbox = route(&out);
            out = BTreeMap::new();
            for p in PARTIES {
                match gens.get_mut(&p).unwrap().step(&inbox[&p]).unwrap() {
                    Step::Send(o) => {
                        out.insert(p, o);
                    }
                    Step::Done(party) => {
                        done.insert(p, party);
                    }
                }
            }
        }
        done
    }

    #[test]
    fn a_party_whose_nonce_story_differs_from_the_others_stops_the_signature() {
        let parties = keygen();
        let mut signers = BTreeMap::new();
        let mut out = BTreeMap::new();
        for p in PARTIES {
            let (s, o) = Signing::start(parties[&p].clone(), &[1u8; 32], [7u8; 32]).unwrap();
            signers.insert(p, s);
            out.insert(p, o);
        }
        // Two honest rounds, then the third round with the packets of party 3 to the phone altered: its echo is changed.
        for round in 0..3 {
            let mut inbox = route(&out);
            if round == 2 {
                let bytes = inbox.get_mut(&PHONE).unwrap().get_mut(&SHARE_A).unwrap();
                let mut m: S3 = postcard::from_bytes(bytes).unwrap();
                m.echo[0] ^= 1;
                *bytes = enc(&m);
            }
            out = BTreeMap::new();
            for p in PARTIES {
                let r = signers.get_mut(&p).unwrap().step(&inbox[&p]);
                match (round, p, r) {
                    (2, PHONE, r) => {
                        assert_eq!(r.err(), Some(DklsError::Abort { culprit: None, ban: None, reason: "nonce_inconsistent".into() }));
                    }
                    (_, _, Ok(Step::Send(o))) => {
                        out.insert(p, o);
                    }
                    (_, _, Ok(Step::Done(_))) => {}
                    (_, _, Err(e)) => panic!("party {p}: {e:?}"),
                }
            }
        }
    }
}
