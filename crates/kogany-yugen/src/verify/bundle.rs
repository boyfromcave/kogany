//! Bundle verification: §15.6 B1 (`Bundle::decode`), B2 – B4 (`bundle_views` with the network's
//! activation height), B5 (the proof hashes, then System A's `bundle2::verify` and System B's
//! root through a child process, [`super::root`]) and B8's pay for the applied mask; ycash6
//! `yugen-leafverify bundle`, called in-process (M5-D1) except the root (M5-D2).
//!
//! `resolve` and `bundle_views` are the helper's functions over `yugen-ref` types, ported
//! verbatim (yugen-ref's own `bundle_views` resolves anchors with its fixed activation height;
//! a devnet activates elsewhere). `proofs_bound` decides verdict versus non-verdict exactly as
//! the helper (reviews H-1, P-1): set once both proofs hash to the hashes the bundle commits to,
//! and set whatever the proofs when the committed bytes themselves are refused (B1 – B4). B2's
//! comparison with the chain, B6, B7 and the coinbase are the caller's (contextual rules).

use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use yugen_ref::bundle::{
    bundle_statement, leaf_pi_digest, proof_hash, Bundle, BundleError, LeafView, Node,
};
use yugen_ref::falcon::sig_digest;
use yugen_ref::statement::Public;
use yugen_ref::transfer::{transfer_hash, TxContext};

use super::leaf::bytes;
use super::root::{self, RootConfig};
use super::{classify, contained, hx, stub, Outcome, Why};

/// Everything a bundle's check reads (the fields of ycashd's `BundleHelper` request).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleInput {
    /// The bundle's encoding (the Yugen field's transfer).
    pub bundle: Vec<u8>,
    /// The block height the bundle is judged at.
    pub height: u32,
    /// The consensus branch ID at that height.
    pub branch_id: u32,
    /// The network byte: 0 mainnet, 1 testnet, 2 regtest.
    pub network: u8,
    /// The network's Yugen activation height.
    pub activation: u32,
    /// The authorisation mode (ycashd writes 0).
    pub mode: u8,
    /// System A's bundle proof (sidecar data).
    pub proof_a: Vec<u8>,
    /// System B's bundle proof in the wire form (sidecar data).
    pub proof_b: Vec<u8>,
    /// Check the proofs (B5). `false` only on the second pass of a bundle with skips, whose
    /// proofs were checked for the same bytes (with [`BundleInput::applied`] given).
    pub check_proofs: bool,
    /// TEST-ONLY regtest stub proofs ([`super::stub`]); a failure on any other network.
    pub stub: bool,
    /// The applied mask, one entry a record (S1 – S3 skips); `None`: every record applied.
    pub applied: Option<Vec<bool>>,
}

impl BundleInput {
    /// The bundle-result cache key: SHA-256 over every field and the root verifier's plan path
    /// (ycashd keys with `-yugenb2verify` and `-yugenbplan`, round 3). The height stands for the
    /// resolved anchor heights ycashd keys with; the key is never coarser than ycashd's.
    pub fn cache_key(&self, root: &RootConfig) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"kogany-yugen bundle v1");
        let mask: Vec<u8> = match &self.applied {
            None => vec![2],
            Some(m) => m.iter().map(|&a| u8::from(a)).collect(),
        };
        let plan = root
            .plan
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        for part in [
            self.bundle.as_slice(),
            &self.height.to_le_bytes(),
            &self.branch_id.to_le_bytes(),
            &[
                self.network,
                self.mode,
                u8::from(self.check_proofs),
                u8::from(self.stub),
            ],
            &self.activation.to_le_bytes(),
            &self.proof_a,
            &self.proof_b,
            &mask,
            plan.as_bytes(),
        ] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part);
        }
        h.finalize().into()
    }
}

/// One anchor of an accepted bundle, as the helper reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorOut {
    /// The resolved anchor height.
    pub height: u32,
    /// The note-tree root the bundle names.
    pub anchor_root: [u8; 48],
    /// The exit-registry root the bundle names.
    pub reg_root: [u8; 48],
    /// The anchor block hash the bundle names.
    pub block_hash: [u8; 32],
}

/// One transfer of an accepted bundle, as the helper reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferOut {
    /// The two nullifiers.
    pub nf: [[u8; 32]; 2],
    /// The two commitments.
    pub cm: [[u8; 48]; 2],
    /// The transfer's fee.
    pub fee: u64,
    /// The value balance (positive: value leaves the pool).
    pub vb: i64,
    /// The resolved anchor height.
    pub anchor_height: u32,
    /// The transfer's own encoding.
    pub transfer: Vec<u8>,
    /// The transfer hash (B3), which a deposit's inputs sign (B6).
    pub transfer_hash: [u8; 48],
}

/// A claimed record's pay (B8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordOut {
    /// The payout script.
    pub script: Vec<u8>,
    /// What the bundle owes it.
    pub pay: u64,
}

/// What an accepted bundle yields (the helper's `ACCEPT` document).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleAccept {
    /// The bundle statement `bstmt`.
    pub stmt: [u8; 32],
    /// The anchor table, resolved.
    pub anchors: Vec<AnchorOut>,
    /// The bundled transfers, in order.
    pub transfers: Vec<TransferOut>,
    /// The claimed records and their pay.
    pub records: Vec<RecordOut>,
    /// `F_b`: the applied transfers' fees.
    pub fees: u64,
    /// `POT_b`: the provers' pot.
    pub pot: u64,
}

impl BundleAccept {
    /// The helper's `ACCEPT` document (the JSON after `ACCEPT `).
    pub fn to_json(&self) -> Value {
        let anchors: Vec<Value> = self
            .anchors
            .iter()
            .map(|a| {
                json!({"height": a.height, "anchor_root": hx(&a.anchor_root),
                       "reg_root": hx(&a.reg_root), "block_hash": hx(&a.block_hash)})
            })
            .collect();
        let transfers: Vec<Value> = self
            .transfers
            .iter()
            .map(|t| {
                let [nf_1, nf_2] = &t.nf;
                let [cm_1, cm_2] = &t.cm;
                json!({
                    "nf": [hx(nf_1), hx(nf_2)], "cm": [hx(cm_1), hx(cm_2)],
                    "fee": t.fee, "vb": t.vb, "anchor_height": t.anchor_height,
                    "transfer": hx(&t.transfer), "transfer_hash": hx(&t.transfer_hash),
                })
            })
            .collect();
        let records: Vec<Value> = self
            .records
            .iter()
            .map(|r| json!({"script": hx(&r.script), "pay": r.pay}))
            .collect();
        json!({"stmt": hx(&self.stmt), "anchors": anchors, "transfers": transfers,
               "records": records, "fees": self.fees, "pot": self.pot})
    }
}

/// Verifies a bundle: accept with its result, reject (a verdict on the block only when
/// `proofs_bound`) or failure. `timeout` bounds the root verification's child.
pub fn verify(input: &BundleInput, root: &RootConfig, timeout: Duration) -> Outcome<BundleAccept> {
    contained(|| {
        let mut bound = false;
        let r = check(input, root, timeout, &mut bound);
        classify(r, bound)
    })
}

/// Verifies a request in the helper's JSON form (`yugen-leafverify bundle <request.json>`),
/// with the helper's order of checks. The request's `b2verify` path is not read: the root
/// verifier is this binary, configured by `root`. Used to replay ycash6's verifier corpus.
pub fn verify_request(req: &Value, root: &RootConfig, timeout: Duration) -> Outcome<BundleAccept> {
    contained(|| {
        let mut bound = false;
        let r = request(req).and_then(|input| check(&input, root, timeout, &mut bound));
        classify(r, bound)
    })
}

fn request(req: &Value) -> Result<BundleInput, Why> {
    let num = |k: &str| fail(req.get(k).and_then(Value::as_u64).ok_or(k.to_string()));
    let bundle = fail(bytes(req, "bundle"))?;
    // The helper's casts: the node writes these fields itself, in range.
    let height = num("height")? as u32;
    let branch_id = num("branch_id")? as u32;
    let network = num("network")? as u8;
    let activation = num("activation")? as u32;
    let mode = req.get("mode").and_then(Value::as_u64).unwrap_or(0) as u8;
    let proof_a = fail(bytes(req, "proof_a"))?;
    let proof_b = fail(bytes(req, "proof_b"))?;
    let applied = req.get("applied").and_then(Value::as_array).map(|a| {
        a.iter()
            .map(|x| x.as_bool().unwrap_or(false))
            .collect::<Vec<bool>>()
    });
    Ok(BundleInput {
        bundle,
        height,
        branch_id,
        network,
        activation,
        mode,
        proof_a,
        proof_b,
        check_proofs: req
            .get("check_proofs")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        stub: req.get("stub").and_then(Value::as_bool) == Some(true),
        applied,
    })
}

/// A request field the node writes itself: its absence or a bad encoding is this node's fault.
fn fail<T>(r: Result<T, String>) -> Result<T, String> {
    r.map_err(|e| format!("FAIL request: {e}"))
}

/// §8.2 with the network's activation height `act` (the helper's `resolve`).
pub fn resolve(slot: u8, h: u32, act: u32) -> Option<u32> {
    let g = yugen_ref::params::ANCHOR_GRID;
    let mut ha = h.checked_sub(1)?.checked_div(g)?.checked_mul(g)?;
    loop {
        if !(ha >= act
            && ha.checked_rem(g) == Some(0)
            && ha < h
            && h.checked_sub(ha)? <= yugen_ref::params::ANCHOR_WINDOW)
        {
            return None;
        }
        // The low byte of the grid index is the slot (truncation intended).
        if (ha.checked_div(g)? & 0xff) as u8 == slot {
            return Some(ha);
        }
        ha = ha.checked_sub(g)?;
    }
}

/// yugen-ref `bundle_views` (rules B2 to B4) with [`resolve`] in place of its anchor
/// resolution (the helper's `bundle_views`).
pub fn bundle_views(
    b: &Bundle,
    branch_id: u32,
    network: u8,
    h: u32,
    act: u32,
    mode: u8,
) -> Result<(Vec<LeafView>, [u8; 32]), BundleError> {
    let mut heights = Vec::new();
    for a in &b.anchors {
        heights.push(resolve(a.slot, h, act).ok_or(BundleError::AnchorExpired)?);
    }
    if heights.windows(2).any(|w| matches!(w, [x, y] if x >= y)) {
        return Err(BundleError::AnchorOrder);
    }
    let mut views = Vec::new();
    for r in &b.records {
        let i = b
            .anchors
            .iter()
            .position(|a| a.slot == r.transfer.anchor_slot)
            .ok_or(BundleError::AnchorMissing)?;
        let (Some(anchor), Some(&height)) = (b.anchors.get(i), heights.get(i)) else {
            return Err(BundleError::AnchorMissing);
        };
        let ctx = TxContext {
            branch_id,
            network,
            anchor_height: height,
            anchor_root: anchor.anchor_root,
            anchor_block_hash: anchor.block_hash,
            vout: r.vout.clone().unwrap_or_default(),
        };
        let th = transfer_hash(&r.transfer, &ctx);
        let (vb_in, vb_out) = r.transfer.vb_split();
        let public = Public {
            anchor_root: anchor.anchor_root,
            nf: r.transfer.nf,
            cm: r.transfer.cm,
            fee: r.transfer.fee(),
            vb_in,
            vb_out,
            sig_digest: sig_digest(&th),
            auth_mode: mode,
            reg_root: anchor.reg_root,
        };
        let lpi = leaf_pi_digest(&public);
        views.push(LeafView {
            anchor_height: height,
            transfer_hash: th,
            public,
            lpi,
        });
    }
    let lpis: Vec<[u8; 32]> = views.iter().map(|v| v.lpi).collect();
    let stmt = bundle_statement(&b.tree, &lpis, mode);
    Ok((views, stmt))
}

/// The helper's `bundle`, on typed input. `bound` is set once both proofs are confirmed to be
/// the ones the bundle commits to (B5's hashes), before anything else about them is judged, and
/// for a refusal of the committed bytes (B1 – B4) whatever the proofs.
fn check(
    input: &BundleInput,
    root_cfg: &RootConfig,
    timeout: Duration,
    bound: &mut bool,
) -> Result<BundleAccept, Why> {
    *bound = false;
    // kogany: the stub switch is refused outside regtest inside the verifier too; a node so
    // configured judges nothing.
    if input.stub && !stub::allowed(input.network) {
        return Err("FAIL stub proofs outside regtest".into());
    }
    let (h, act, mode) = (input.height, input.activation, input.mode);
    let (pa, pb) = (&input.proof_a, &input.proof_b);
    let b = Bundle::decode(&input.bundle).map_err(|e| {
        *bound = true;
        format!("bundle {e:?}")
    })?;
    if input.check_proofs {
        // B5 first: the proofs are sidecar data. A bundle proof may be up to PROOF_BYTES_MAX
        // (§15.1, §16.2 W1); LEAF_PROOF_MAX_B is a leaf's limit (W4) and never applies here.
        let max = yugen_ref::params::PROOF_BYTES_MAX;
        if pa.is_empty() || pb.is_empty() {
            return Err("proof missing".into());
        }
        if pa.len() as u64 > max || pb.len() as u64 > max {
            return Err("proof too long".into());
        }
        let [ha, hb] = &b.proof_hash;
        if proof_hash(1, pa) != *ha || proof_hash(2, pb) != *hb {
            return Err("proof hash".into());
        }
        *bound = true;
    }
    let (views, stmt) =
        bundle_views(&b, input.branch_id, input.network, h, act, mode).map_err(|e| {
            *bound = true;
            format!("bundle {e:?}")
        })?;
    if input.check_proofs {
        if input.stub {
            if !stub::accepts(pa, pb, &stmt) {
                return Err("stub proof".into());
            }
        } else {
            system_a(&stmt, pa)?;
            root::verify(
                root_cfg,
                matches!(b.tree, Node::Sub { .. }),
                &stmt,
                pb,
                timeout,
            )?;
        }
    }
    let applied: Vec<bool> = match &input.applied {
        Some(a) => a.clone(),
        None => vec![true; b.records.len()],
    };
    if applied.len() != b.records.len() {
        return Err("applied mask length".into());
    }
    let mut mask: Vec<Option<(u64, u64)>> = Vec::with_capacity(b.records.len());
    for (r, &a) in b.records.iter().zip(&applied) {
        mask.push(if a {
            let class = yugen_ref::params::BASE_FEE
                .checked_shl(u32::from(r.transfer.fee_class))
                .ok_or("FAIL fee class")?;
            Some((r.transfer.fee(), class))
        } else {
            None
        });
    }
    let pay = yugen_ref::safety::bundle_pay(&b.tree, &mask);
    let anchors = b
        .anchors
        .iter()
        .map(|a| AnchorOut {
            height: resolve(a.slot, h, act).unwrap_or(0),
            anchor_root: a.anchor_root,
            reg_root: a.reg_root,
            block_hash: a.block_hash,
        })
        .collect();
    let transfers = b
        .records
        .iter()
        .zip(&views)
        .map(|(r, v)| TransferOut {
            nf: r.transfer.nf,
            cm: r.transfer.cm,
            fee: r.transfer.fee(),
            vb: r.transfer.value_balance,
            anchor_height: v.anchor_height,
            transfer: r.transfer.encode(),
            transfer_hash: v.transfer_hash,
        })
        .collect();
    let records = pay
        .records
        .iter()
        .filter(|r| !r.script.is_empty())
        .map(|r| RecordOut {
            script: r.script.clone(),
            pay: r.pay,
        })
        .collect();
    Ok(BundleAccept {
        stmt,
        anchors,
        transfers,
        records,
        fees: pay.fees,
        pot: pay.pot,
    })
}

/// System A's bundle (root node) verifier, configured as bundler-verify's SystemA (yugen-bundler
/// decision C-29): masked leaf row 8, node row 9, mode 0 (the helper's `ba::verify`). The leaf
/// circuit and key are the leaf verifier's, built once.
fn system_a(stmt: &[u8; 32], bytes: &[u8]) -> Result<(), Why> {
    use yugen_proof_a::bundle2::{self as bundle, BundleProof, LeafProgram, Programs};
    let s = super::leaf::a::setup();
    let lp = || LeafProgram {
        circuit: &s.circuit,
        key: &s.key,
    };
    let programs = Programs::build(
        &verifier_e2::params::CAT1_TREE_LEAF_SALTED,
        &verifier_e2::params::CAT1_TREE_NODE,
        lp(),
    )
    .map_err(|e| format!("FAIL proof A programs: {e}"))?;
    if !programs.is_consensus() {
        return Err("FAIL proof A: not the consensus programs".into());
    }
    let proof = BundleProof::from_bytes(bytes).ok_or("proof A does not decode")?;
    let kind = proof.points.kind();
    bundle::verify(&programs, lp(), 0, stmt, kind, &proof)
        .map_err(|e| Why::from(format!("proof A: {e}")))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    fn no_root() -> RootConfig {
        RootConfig {
            program: "/nonexistent".into(),
            prefix_args: vec![],
            plan: None,
        }
    }

    /// The helper's `structurally_invalid_bundle_is_bound` (review P-1): a bundle the reference
    /// refuses at decode is a verdict on the block whatever the proofs, and a missing request
    /// field is a failure, never a verdict.
    #[test]
    fn structurally_invalid_bundle_is_bound() {
        for enc in [vec![0x80u8], vec![0x80, 0x01, 0x00], vec![0x00; 8]] {
            let req = json!({"bundle": hex::encode(&enc), "height": 100, "branch_id": 1,
                             "network": 2, "activation": 16, "proof_a": "00", "proof_b": "00"});
            match verify_request(&req, &no_root(), Duration::from_secs(1)) {
                Outcome::Reject(r) => {
                    assert!(r.reason.starts_with("bundle "), "{r:?}");
                    assert!(r.proofs_bound, "{r:?}");
                }
                o => panic!("{o:?}"),
            }
        }
        match verify_request(&json!({"bundle": "80"}), &no_root(), Duration::from_secs(1)) {
            Outcome::Failure(f) => assert!(f.reason.starts_with("FAIL"), "{f:?}"),
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn resolve_follows_the_grid_and_the_window() {
        // h = 33, act = 16: the grid heights below 33 are 32 and 16 (slot = index & 0xff).
        assert_eq!(resolve(2, 33, 16), Some(32));
        assert_eq!(resolve(1, 33, 16), Some(16));
        assert_eq!(resolve(0, 33, 16), None);
        assert_eq!(resolve(0, 0, 0), None);
        // Beyond the window (96): none.
        assert_eq!(resolve(1, 200, 16), None);
    }
}
