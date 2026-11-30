//! Leaf verification: §7.9 rules 1 (decode), 5 (transfer hash, `m`) and 6 (prechecks, both
//! proofs), ycash6 `yugen-leafverify verify`, called in-process (M5-D1).
//!
//! The two verifiers are configured exactly as the helper (and the wallet's provers): System A
//! `e2::verify_wallet04_with` under `CAT1_TREE_LEAF_SALTED` over `Params::wallet04_masked`;
//! System B `Public::precheck(0)` then `ZkLeaf::verify_words` of `WALLET_MODE0`, rate 1/8,
//! consensus build `cat1t,blake3`, proof at most [`LEAF_PROOF_MAX_B`]. Both setups are built
//! once per process and shared. Anchors, nullifiers and W4 are the caller's (contextual rules).

use std::sync::OnceLock;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use yugen_ref::falcon::sig_digest;
use yugen_ref::transfer::{transfer_hash, Transfer, TxContext};

use super::{classify, contained, hx, Outcome, Why};

/// The most a leaf transfer's System B proof may be (spec §2 `LEAF_PROOF_MAX_B`, W4; the
/// helper's own constant, 817,736 bytes).
pub const LEAF_PROOF_MAX_B: usize = 817_736;

/// Everything a leaf's proof check reads: the transfer's committed bytes, the context of spec
/// §7.2 the node supplies, and the two proofs (sidecar data, outside the txid, N-D7). The
/// fields are those of ycashd's request document (`VerifyProofs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafInput {
    /// The transfer's encoding (the Yugen field's transfer).
    pub transfer: Vec<u8>,
    /// The consensus branch ID at the block's height.
    pub branch_id: u32,
    /// The network byte: 0 mainnet, 1 testnet, 2 regtest.
    pub network: u8,
    /// The resolved anchor height.
    pub anchor_height: u32,
    /// The note-tree root after the anchor block.
    pub anchor_root: [u8; 48],
    /// The hash of the anchor block.
    pub anchor_block_hash: [u8; 32],
    /// The exit-registry root (ycashd passes the empty registry's root).
    pub reg_root: [u8; 48],
    /// The transaction's serialized output vector.
    pub vout: Vec<u8>,
    /// The authorisation mode (ycashd writes 0).
    pub auth_mode: u64,
    /// System A's proof.
    pub proof_a: Vec<u8>,
    /// System B's proof.
    pub proof_b: Vec<u8>,
}

impl LeafInput {
    /// The verified-proof cache key: SHA-256 over every field, each length-prefixed. It covers
    /// all that ycashd's key (the SHA-256d of its request document) covers.
    pub fn cache_key(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"kogany-yugen leaf v1");
        for part in [
            self.transfer.as_slice(),
            &self.branch_id.to_le_bytes(),
            &[self.network],
            &self.anchor_height.to_le_bytes(),
            &self.anchor_root,
            &self.anchor_block_hash,
            &self.reg_root,
            &self.vout,
            &self.auth_mode.to_le_bytes(),
            &self.proof_a,
            &self.proof_b,
        ] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part);
        }
        h.finalize().into()
    }
}

/// Verifies a leaf's proofs: accept, reject (a verdict on these bytes) or failure.
pub fn verify(input: &LeafInput) -> Outcome<()> {
    contained(|| {
        let r = (|| -> Result<(), Why> {
            let t = Transfer::decode(&input.transfer).map_err(|e| format!("decode {e:?}"))?;
            let ctx = TxContext {
                branch_id: input.branch_id,
                network: input.network,
                anchor_height: input.anchor_height,
                anchor_root: input.anchor_root,
                anchor_block_hash: input.anchor_block_hash,
                vout: input.vout.clone(),
            };
            check(
                &t,
                &ctx,
                Ok(input.reg_root),
                input.auth_mode,
                &input.proof_a,
                &input.proof_b,
            )
        })();
        classify(r, false)
    })
}

/// Verifies a request in the helper's JSON form (`yugen-leafverify verify <request.json>`),
/// with the helper's order of checks: a missing or badly encoded field the node writes is a
/// failure, found where the helper finds it. Used to replay ycash6's verifier corpus.
pub fn verify_request(req: &Value) -> Outcome<()> {
    contained(|| classify(request(req), false))
}

fn request(req: &Value) -> Result<(), Why> {
    let t =
        Transfer::decode(&fail(bytes(req, "transfer"))?).map_err(|e| format!("decode {e:?}"))?;
    let num = |k: &str| fail(req.get(k).and_then(Value::as_u64).ok_or(k.to_string()));
    // The helper's casts: the node writes these fields itself, in range.
    let ctx = TxContext {
        branch_id: num("branch_id")? as u32,
        network: num("network")? as u8,
        anchor_height: num("anchor_height")? as u32,
        anchor_root: fail(field(req, "anchor_root"))?,
        anchor_block_hash: fail(field(req, "anchor_block_hash"))?,
        vout: fail(bytes(req, "vout"))?,
    };
    let auth_mode = req.get("auth_mode").and_then(Value::as_u64).unwrap_or(0);
    let pa = fail(bytes(req, "proof_a"))?;
    let pb = fail(bytes(req, "proof_b"))?;
    // The helper passes `reg_root` through to the public inputs, which System A parses after
    // the length check.
    check(&t, &ctx, field(req, "reg_root"), auth_mode, &pa, &pb)
}

/// Rules 5 and 6 after the decode: the transfer hash and `m`, the public inputs, the length of
/// proof B, then System A, then System B (the helper's `verify` from `transfer_hash` on).
fn check(
    t: &Transfer,
    ctx: &TxContext,
    reg_root: Result<[u8; 48], String>,
    auth_mode: u64,
    pa: &[u8],
    pb: &[u8],
) -> Result<(), Why> {
    let th = transfer_hash(t, ctx);
    let m = sig_digest(&th);
    let (vb_in, vb_out) = t.vb_split();
    let reg_root_json = match &reg_root {
        Ok(r) => Value::String(hx(r)),
        Err(_) => Value::Null,
    };
    let [nf_1, nf_2] = &t.nf;
    let [cm_1, cm_2] = &t.cm;
    let public = json!({
        "anchor_root": hx(&ctx.anchor_root), "nf_1": hx(nf_1), "nf_2": hx(nf_2),
        "cm_1": hx(cm_1), "cm_2": hx(cm_2), "fee": t.fee().to_string(),
        "vb_in": vb_in.to_string(), "vb_out": vb_out.to_string(),
        "sig_digest": hx(&m), "auth_mode": auth_mode, "reg_root": reg_root_json,
    });
    if pb.len() > LEAF_PROOF_MAX_B {
        return Err(format!(
            "proof B: {} bytes, above LEAF_PROOF_MAX_B {}",
            pb.len(),
            LEAF_PROOF_MAX_B
        )
        .into());
    }
    a::verify(a::setup(), &public, pa).map_err(|e| {
        if e.starts_with("FAIL") {
            e
        } else {
            format!("proof A: {e}")
        }
    })?;
    b::verify(b::setup(), &public, pb).map_err(|e| format!("proof B: {e}"))?;
    Ok(())
}

/// A request field the node writes itself: its absence or a bad encoding is this node's fault.
fn fail<T>(r: Result<T, String>) -> Result<T, String> {
    r.map_err(|e| format!("FAIL request: {e}"))
}

pub(crate) fn bytes(v: &Value, k: &str) -> Result<Vec<u8>, String> {
    hex::decode(
        v.get(k)
            .and_then(Value::as_str)
            .ok_or(format!("{k} missing"))?,
    )
    .map_err(|_| format!("{k}: hex"))
}

pub(crate) fn field<const L: usize>(v: &Value, k: &str) -> Result<[u8; L], String> {
    let b = bytes(v, k)?;
    b.try_into()
        .map_err(|b: Vec<u8>| format!("{k}: {} bytes, {L} needed", b.len()))
}

/// System A's leaf verifier (helper `mod a`).
pub(crate) mod a {
    use super::*;
    use yugen_proof_a::circuit::{build, Circuit, Params};
    use yugen_proof_a::e2;
    use yugen_proof_a::wallet::v04::Public;

    /// The masked wallet 0.4 circuit and its key, built once.
    pub(crate) struct Setup {
        pub(crate) circuit: Circuit,
        pub(crate) key: e2::Key,
    }

    static SETUP: OnceLock<Setup> = OnceLock::new();

    /// The shared setup (built on first use).
    pub(crate) fn setup() -> &'static Setup {
        SETUP.get_or_init(|| {
            let circuit = build(&Params::wallet04_masked(), &[]);
            let key = e2::Key::new(&circuit);
            Setup { circuit, key }
        })
    }

    fn public(p: &Value) -> Result<Public, String> {
        public_of(p).map_err(|e| format!("FAIL public inputs: {e}"))
    }

    fn public_of(p: &Value) -> Result<Public, String> {
        let n = |k: &str| {
            p.get(k)
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(k.to_string())
        };
        Ok(Public {
            anchor_root: field(p, "anchor_root")?,
            nf: [field(p, "nf_1")?, field(p, "nf_2")?],
            cm: [field(p, "cm_1")?, field(p, "cm_2")?],
            fee: n("fee")?,
            vb_in: n("vb_in")?,
            vb_out: n("vb_out")?,
            m: field(p, "sig_digest")?,
            // The helper's cast: ycashd writes mode 0.
            auth_mode: p.get("auth_mode").and_then(Value::as_u64).unwrap_or(0) as u8,
            reg_root: field(p, "reg_root")?,
        })
    }

    pub(crate) fn verify(s: &Setup, p: &Value, proof: &[u8]) -> Result<(), String> {
        let p = public(p)?;
        let proof = verifier_e2::Proof::from_bytes(proof).ok_or("proof A does not decode")?;
        e2::verify_wallet04_with(
            &verifier_e2::params::CAT1_TREE_LEAF_SALTED,
            &s.key,
            &s.circuit,
            &p,
            &proof,
        )
    }
}

/// System B's leaf verifier (helper `mod b`).
mod b {
    use super::*;
    use binius_core::word::Word;
    use yugen_proof_b2::prove::{ZkLeaf, WALLET_MODE0};
    use yugen_proof_b2::statement04;
    use yugen_proof_b2::witness04::Public;

    static SETUP: OnceLock<ZkLeaf> = OnceLock::new();

    /// The mode-0 wallet leaf verifier at rate 1/8, built once.
    pub(super) fn setup() -> &'static ZkLeaf {
        SETUP.get_or_init(|| {
            let st = statement04::build(None);
            ZkLeaf::setup(WALLET_MODE0, st.circuit.constraint_system(), 3)
        })
    }

    pub(super) fn verify(leaf: &ZkLeaf, p: &Value, proof: &[u8]) -> Result<(), String> {
        let p = Public::from_json(p).map_err(|e| format!("FAIL public inputs: {e:?}"))?;
        p.precheck(0).map_err(|e| e.to_string())?;
        let words: Vec<Word> = p.words().into_iter().map(Word::from_u64).collect();
        leaf.verify_words(&words, proof)
            .map_err(|e| format!("{e:?}"))
    }
}
