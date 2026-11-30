//! The Yugen pool state (package Y6; ycash6 `src/yugen/state.{h,cpp}` `PoolState`,
//! `BlockRecord`, `ApplyBlockInner`'s state updates; plan §2.7, M5-D5, M5-D6).
//!
//! ycash6 holds the pool state in memory, saves it to `state.dat` and undoes a block from its
//! `BlockRecord`. kogany stores it in `zakura-state` column families and undoes nothing on
//! disk: a fork lives in memory as each block's [`YugenBlock`], and the finalized state is
//! irreversible (M5-D5). This module holds what both paths share: the values stored, their
//! encodings, and the [`Transition`] that turns the parent's state into the block's.
//!
//! The rules that decide *which* transfers apply (anchors, caps, proofs, bundles' S1 – S3,
//! the record run) are packages Y7 and Y8; the transition enforces only the invariants the
//! stored state depends on: a nullifier is added once (ycash6 `bad-yugen-nullifier-spent`), and
//! the turnstile keeps `B` in `[0, MAX_MONEY]` (§13.3.2, `bad-yugen-turnstile`).
//!
//! # Stored forms and the K-1 fields
//!
//! [`PoolTip`] and [`BlockRecord`] are stored as tagged fields (`tag || LE32(len) || bytes`,
//! tags strictly increasing). Tags `0x01`–`0x3f` are this package's. Tags in [`K1_TAGS`] are
//! reserved for the K-1 parity packages YK1 – YK4, after ycash6 `fix/k1-withdrawal-class`
//! (WP-1 `658b4d050`, under review): on the tip the window `w(h)` and its gross and immediate
//! outflow `G`, `I`, then the fee outflow and the bounty and reserve balances `Rb`, `Rc`; on a
//! block record what the block counted to `G` and its fee excess (the maturity trigger reads
//! the last `OUTFLOW_WINDOW` records). An absent tag reads as its default (zero, empty), so those
//! packages add fields to records already on disk without a format break; a decoder refuses a
//! tag it does not know (a database written by a newer rule set is never read as if the field
//! were absent). The output locks and the withdrawal queue are keyed per outpoint and per
//! position and get column families of their own (YK1); ycash6's undo-only fields (the locks
//! before, the entries served) have no counterpart, as the rest of `BlockRecord`'s undo has none.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use crate::params::{ANCHOR_GRID, MAX_MONEY};
use crate::reject::Reject;
use crate::tree::{Frontier, Node};

/// A nullifier (§5).
pub type Nullifier = [u8; 32];
/// A note commitment (48 bytes since 0.4).
pub type Commitment = [u8; 48];
/// A note-tree root.
pub type Root = Node;
/// A block hash or txid, in internal byte order.
pub type Hash32 = [u8; 32];

/// The tags reserved for the K-1 packages (YK1 – YK4) in [`PoolTip`] and [`BlockRecord`].
pub const K1_TAGS: core::ops::RangeInclusive<u8> = 0x40..=0x7f;

/// `B` at activation: 0 on this rule set (ycash6 decision N-D6: the funded canary is not built,
/// withdrawals are bounded by deposits). YK3 sets it to `CANARY_VALUE` with ycash6 WP-3.
pub const INITIAL_BALANCE: i64 = 0;

/// The registry root every anchor names (`Registry::default().root()`, computed once).
pub fn registry_root() -> Root {
    static ROOT: OnceLock<Root> = OnceLock::new();
    *ROOT.get_or_init(|| yugen_ref::registry::Registry::default().root())
}

/// cm*, the canary commitment at leaf 0 (the helper's `root` appends it first).
pub fn canary_commitment() -> Commitment {
    static CM: OnceLock<Commitment> = OnceLock::new();
    *CM.get_or_init(|| yugen_ref::tree::canary_nullifier().1)
}

/// Is `height` an anchor height (§8.1: on the grid, at or above activation)?
pub fn is_anchor_height(height: u32, activation: u32) -> bool {
    height >= activation && height.checked_rem(ANCHOR_GRID) == Some(0)
}

/// Why a stored value could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The bytes end inside a field or a field has the wrong length.
    Malformed,
    /// Tags out of order or repeated.
    TagOrder,
    /// A tag this code does not know (a newer rule set wrote it).
    UnknownTag(u8),
    /// A required field is absent.
    Missing(u8),
}

/// The pool state after a block: ycash6 `PoolState` less what kogany keeps in column families
/// (the commitments, the nullifiers, the per-block records).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolTip {
    /// The height of the last block applied.
    pub height: u32,
    /// Its hash.
    pub hash: Hash32,
    /// The note tree's frontier, cm* at leaf 0.
    pub frontier: Frontier,
    /// `B`, the turnstile balance (§13.3.2), in zatoshi.
    pub balance: i64,
}

/// One block's record (ycash6 `BlockRecord` without its undo-only parts, plus the applied
/// masks ycash6 keeps in `CTxUndo`; mapping M5-I6). The transfers' bytes are the block's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRecord {
    /// Leaves before the block, cm* included (0 at the activation block).
    pub tree_size_before: u64,
    /// The note-tree root after the block.
    pub root_after: Root,
    /// The block's hash.
    pub hash: Hash32,
    /// The nullifiers the block added, in order.
    pub nfs_added: Vec<Nullifier>,
    /// The commitments the block appended.
    pub cms_added: u64,
    /// `B` before the block.
    pub balance_before: i64,
    /// `B` after the block.
    pub balance_after: i64,
    /// Per bundle, in block order: its txid and its applied mask (§15.6 B9; Y8).
    pub masks: Vec<(Hash32, Vec<bool>)>,
}

impl Default for BlockRecord {
    fn default() -> Self {
        BlockRecord {
            tree_size_before: 0,
            root_after: [0; 48],
            hash: [0; 32],
            nfs_added: Vec::new(),
            cms_added: 0,
            balance_before: 0,
            balance_after: 0,
            masks: Vec::new(),
        }
    }
}

/// An anchor (§8.1): the state a transfer anchored at a grid height proves against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorRecord {
    /// The note-tree root after the block at the anchor height.
    pub root: Root,
    /// That block's hash.
    pub block_hash: Hash32,
    /// The registry root.
    pub reg_root: Root,
}

/// A block's whole Yugen transition: what the finalized batch writes and what a non-finalized
/// chain pushes and pops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YugenBlock {
    /// The pool state after the block.
    pub tip: PoolTip,
    /// The block's record.
    pub record: BlockRecord,
    /// The commitments appended, in order, at positions from `record.tree_size_before`.
    pub commitments: Vec<Commitment>,
    /// The block's anchor, at an anchor height.
    pub anchor: Option<AnchorRecord>,
}

impl YugenBlock {
    /// The block's height.
    pub fn height(&self) -> u32 {
        self.tip.height
    }
}

/// The state the transition reads: whether a nullifier is in the pool after the parent.
pub trait PoolRead {
    /// The height of the block that added `nf`, if the parent's chain holds it.
    fn nullifier_height(&self, nf: &Nullifier) -> Option<u32>;
}

/// Why a transition could not begin: the parent state does not fit the block (a node-local
/// inconsistency, never a verdict on the block).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BeginError {
    /// The block is below the activation height.
    BeforeActivation,
    /// Above activation the parent's state is missing.
    MissingParent,
    /// The parent's state is not at the block's parent height.
    ParentHeight {
        /// The parent state's height.
        have: u32,
    },
}

/// Why a bundle could not be applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleApplyError {
    /// A verdict on the block.
    Rejected(Reject),
    /// The coin decisions disagree with the pool (ycashd `yugen-bundle-coins: …`): a fault of
    /// this node, never a verdict.
    State(&'static str),
}

impl From<Reject> for BundleApplyError {
    fn from(r: Reject) -> Self {
        BundleApplyError::Rejected(r)
    }
}

/// A block's transition over its parent's state, built transfer by transfer in block order.
#[derive(Clone, Debug)]
pub struct Transition {
    tip: PoolTip,
    record: BlockRecord,
    commitments: Vec<Commitment>,
    block_nfs: BTreeSet<Nullifier>,
    activation: u32,
    /// `cap(h)`: the pool cap in force at the block's height (§13.3.6).
    cap: i64,
    /// `D`: the block's running debit so far (SPEC-228).
    debited: i64,
}

impl Transition {
    /// Begins the block at `height` with hash `hash` over `parent` (the state after the block's
    /// parent; `None` at the activation height, where the tree starts with cm* and `B` with
    /// [`INITIAL_BALANCE`]). `cap` is the pool cap in force at `height` (§13.3.6: the network's
    /// schedule read at the block's height, ycash6 `PoolCap(vYugenPoolCap, h)`).
    pub fn begin(
        parent: Option<&PoolTip>,
        height: u32,
        hash: Hash32,
        activation: u32,
        cap: i64,
    ) -> Result<Self, BeginError> {
        if height < activation {
            return Err(BeginError::BeforeActivation);
        }
        let (tip, tree_size_before) = if height == activation {
            let mut frontier = Frontier::new();
            // An empty tree has room for cm*.
            let _ = frontier.append(&canary_commitment());
            let tip = PoolTip {
                height,
                hash,
                frontier,
                balance: INITIAL_BALANCE,
            };
            (tip, 0)
        } else {
            let parent = parent.ok_or(BeginError::MissingParent)?;
            if parent.height.checked_add(1) != Some(height) {
                return Err(BeginError::ParentHeight {
                    have: parent.height,
                });
            }
            let size = parent.frontier.size();
            (
                PoolTip {
                    height,
                    hash,
                    ..parent.clone()
                },
                size,
            )
        };
        let record = BlockRecord {
            tree_size_before,
            hash,
            balance_before: tip.balance,
            ..Default::default()
        };
        Ok(Transition {
            tip,
            record,
            commitments: Vec::new(),
            block_nfs: BTreeSet::new(),
            activation,
            cap,
            debited: 0,
        })
    }

    /// Is `nf` spent after the parent or by an earlier transfer of this block (a bundle's S1)?
    pub fn is_spent(&self, view: &impl PoolRead, nf: &Nullifier) -> bool {
        self.block_nfs.contains(nf) || view.nullifier_height(nf).is_some()
    }

    /// `B` so far in the block.
    pub fn balance(&self) -> i64 {
        self.tip.balance
    }

    /// `D` so far in the block: the sum of `vb + fee` over its applied transfers (SPEC-228).
    pub fn running_debit(&self) -> i64 {
        self.debited
    }

    /// `cap(h)` of the block's height.
    pub fn cap(&self) -> i64 {
        self.cap
    }

    /// Applies one transfer, all or nothing: its nullifiers join the set, its commitments the
    /// tree, and `B` falls by `transparent_delta` (its value balance plus its fee, ycash6
    /// `Transfer::TransparentDelta`). SPEC-228: the block's running debit stays in
    /// `[-MAX_MONEY, MAX_MONEY]`, `bad-yugen-turnstile` (ycash6 `AddDebit` in the coins pass).
    pub fn apply_transfer(
        &mut self,
        view: &impl PoolRead,
        nfs: &[Nullifier],
        cms: &[Commitment],
        transparent_delta: i64,
    ) -> Result<(), Reject> {
        for (i, nf) in nfs.iter().enumerate() {
            let repeated = nfs.get(..i).is_some_and(|earlier| earlier.contains(nf));
            if repeated || self.is_spent(view, nf) {
                return Err(Reject::consensus("bad-yugen-nullifier-spent", 100));
            }
        }
        let mut debited = self.debited;
        if !crate::caps::add_debit(&mut debited, transparent_delta) {
            return Err(Reject::consensus("bad-yugen-turnstile", 100));
        }
        let balance = self
            .tip
            .balance
            .checked_sub(transparent_delta)
            .filter(|b| (0..=MAX_MONEY).contains(b))
            .ok_or(Reject::consensus("bad-yugen-turnstile", 100))?;
        let mut frontier = self.tip.frontier.clone();
        for cm in cms {
            frontier
                .append(cm)
                .map_err(|_| Reject::consensus("bad-yugen-tree-full", 100))?;
        }
        self.tip.frontier = frontier;
        self.tip.balance = balance;
        self.debited = debited;
        for nf in nfs {
            self.block_nfs.insert(*nf);
            self.record.nfs_added.push(*nf);
        }
        self.commitments.extend_from_slice(cms);
        Ok(())
    }

    /// The block's height.
    pub fn height(&self) -> u32 {
        self.tip.height
    }

    /// Applies one leaf transfer under the leaf rules of ycash6 `ApplyBlockInner`, in its order
    /// and with its reasons (plan §2.5; package Y7), all or nothing:
    ///
    /// 1. §8.2: the anchor slot resolves at this height and the chain has the anchor block's
    ///    record (`anchor_on_chain`), else `bad-yugen-anchor`;
    /// 2. no nullifier is in the pool or earlier in the block, `bad-yugen-nullifier-spent`;
    /// 3. §13.3.2: the running debit stays in `[-MAX_MONEY, MAX_MONEY]` (SPEC-228) and `B`
    ///    falls by the value balance plus the fee and stays in `[0, MAX_MONEY]`,
    ///    `bad-yugen-turnstile` (the only bound on a withdrawal);
    /// 4. §13.3.6: after a deposit `B` is at most `cap(h)`, `bad-yugen-value-cap`. A
    ///    withdrawal is never tested against the cap.
    ///
    /// Every refusal is a verdict (DoS 100). The proofs are verified in the semantic block
    /// verifier (M5-D4), against the anchor this rule confirms. Returns the resolved anchor
    /// height.
    pub fn apply_leaf(
        &mut self,
        view: &impl PoolRead,
        t: &yugen_ref::transfer::Transfer,
        anchor_on_chain: impl FnOnce(u32) -> bool,
    ) -> Result<u32, Reject> {
        let height = self.tip.height;
        let ha = crate::envelope::resolve_anchor(t.anchor_slot, height, self.activation)
            .filter(|ha| anchor_on_chain(*ha))
            .ok_or(Reject::consensus("bad-yugen-anchor", 100))?;
        for (i, nf) in t.nf.iter().enumerate() {
            let repeated = t.nf.get(..i).is_some_and(|earlier| earlier.contains(nf));
            if repeated || self.is_spent(view, nf) {
                return Err(Reject::consensus("bad-yugen-nullifier-spent", 100));
            }
        }
        let vb = t.value_balance;
        let delta = crate::leaf::transparent_delta(t)
            .ok_or(Reject::consensus("bad-yugen-turnstile", 100))?;
        let mut debited = self.debited;
        if !crate::caps::add_debit(&mut debited, delta) {
            return Err(Reject::consensus("bad-yugen-turnstile", 100));
        }
        let after = self
            .tip
            .balance
            .checked_sub(delta)
            .filter(|b| (0..=MAX_MONEY).contains(b))
            .ok_or(Reject::consensus("bad-yugen-turnstile", 100))?;
        if vb < 0 && after > self.cap {
            return Err(Reject::consensus("bad-yugen-value-cap", 100));
        }
        self.apply_transfer(view, &t.nf, &t.cm, delta)?;
        Ok(ha)
    }

    /// The pool as this transition stands, for a bundle's coin decisions
    /// ([`crate::bundle::decide`]).
    pub fn pool_at<'a>(&'a self, view: &'a impl PoolRead) -> impl crate::bundle::PoolAtBundle + 'a {
        struct At<'a, V> {
            t: &'a Transition,
            view: &'a V,
        }
        impl<V: PoolRead> crate::bundle::PoolAtBundle for At<'_, V> {
            fn nullifier_spent(&self, nf: &Nullifier) -> bool {
                self.t.is_spent(self.view, nf)
            }
            fn balance(&self) -> i64 {
                self.t.balance()
            }
            fn running_debit(&self) -> i64 {
                self.t.running_debit()
            }
        }
        At { t: self, view }
    }

    /// Records a bundle's applied mask (Y8).
    pub fn record_mask(&mut self, txid: Hash32, mask: Vec<bool>) {
        self.record.masks.push((txid, mask));
    }

    /// Applies one bundle under ycash6 `ApplyBlockInner`'s bundle rules, in its order and with
    /// its reasons (plan §2.6; package Y8), all or nothing, given the bundle's coin decisions
    /// (`decision`, [`crate::bundle::decide`] where the bundle stands in the block):
    ///
    /// 1. B2: every anchor table slot resolves at this height to a block whose record the chain
    ///    holds, else `bad-yugen-bundle-anchor`; the entry names that record's root, the
    ///    registry root and that block's hash (`anchor`: the chain's root after and block hash
    ///    at an anchor height), else `bad-yugen-bundle-anchor-root`;
    /// 2. per transfer in list order: S1 again over the pool and the block so far, which must
    ///    agree with the decision; an applied transfer's nullifiers and commitments join and
    ///    `B` falls by its value balance plus its fee (`bad-yugen-turnstile`); an applied
    ///    deposit leaves `B` at most `cap(h)` (S3 agreement);
    /// 3. at least one transfer applied, `bad-yugen-bundle-none-applied`.
    ///
    /// A decision that disagrees is a node fault ([`BundleApplyError::State`], ycashd's
    /// `yugen-bundle-coins` errors), never a verdict. The mask is recorded (B9). Returns the
    /// resolved anchor heights, in table order (the bundle verifier's input).
    pub fn apply_bundle(
        &mut self,
        view: &impl PoolRead,
        txid: Hash32,
        b: &yugen_ref::bundle::Bundle,
        decision: &crate::bundle::Decision,
        anchor: impl Fn(u32) -> Option<(Root, Hash32)>,
    ) -> Result<Vec<u32>, BundleApplyError> {
        let height = self.tip.height;
        let mut heights = Vec::with_capacity(b.anchors.len());
        for e in &b.anchors {
            let ha = crate::envelope::resolve_anchor(e.slot, height, self.activation);
            let (root, hash) = ha
                .and_then(&anchor)
                .ok_or(Reject::consensus("bad-yugen-bundle-anchor", 100))?;
            if e.anchor_root != root || e.reg_root != registry_root() || e.block_hash != hash {
                return Err(Reject::consensus("bad-yugen-bundle-anchor-root", 100).into());
            }
            heights.extend(ha);
        }
        if decision.applied.len() != b.records.len() {
            return Err(BundleApplyError::State("yugen-bundle-coins: mask length"));
        }
        let cap = self.cap;
        let mut next = self.clone();
        for (r, applied) in b.records.iter().zip(&decision.applied) {
            let t = &r.transfer;
            let s1 = t.nf.iter().any(|nf| next.is_spent(view, nf));
            if s1 && *applied {
                return Err(BundleApplyError::State("yugen-bundle-coins: S1 differs"));
            }
            if !*applied {
                continue;
            }
            let delta = crate::leaf::transparent_delta(t)
                .ok_or(Reject::consensus("bad-yugen-turnstile", 100))?;
            next.apply_transfer(view, &t.nf, &t.cm, delta)?;
            if t.value_balance < 0 && next.tip.balance > cap {
                return Err(BundleApplyError::State("yugen-bundle-coins: S3 differs"));
            }
        }
        if decision.none_applied() {
            return Err(Reject::consensus("bad-yugen-bundle-none-applied", 100).into());
        }
        next.record_mask(txid, decision.applied.clone());
        *self = next;
        Ok(heights)
    }

    /// Ends the block: the root after it (ycash6 recomputes it at activation and when the block
    /// appended commitments, else keeps the parent's), the record and the anchor.
    pub fn finish(mut self, parent_root: Option<Root>) -> YugenBlock {
        let height = self.tip.height;
        let appended = !self.commitments.is_empty();
        self.record.root_after = match parent_root {
            Some(root) if height != self.activation && !appended => root,
            _ => self.tip.frontier.root(),
        };
        self.record.cms_added = u64::try_from(self.commitments.len()).unwrap_or(u64::MAX);
        self.record.balance_after = self.tip.balance;
        let anchor = is_anchor_height(height, self.activation).then(|| AnchorRecord {
            root: self.record.root_after,
            block_hash: self.tip.hash,
            reg_root: registry_root(),
        });
        YugenBlock {
            tip: self.tip,
            record: self.record,
            commitments: self.commitments,
            anchor,
        }
    }
}

// The tagged-field codec.

fn put(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Splits tagged fields, checking their order; `known` says which tags this code reads.
fn fields(mut bytes: &[u8], known: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, DecodeError> {
    let mut out: Vec<(u8, Vec<u8>)> = Vec::new();
    while let Some((tag, rest)) = bytes.split_first() {
        let (len, rest) = rest
            .split_first_chunk::<4>()
            .ok_or(DecodeError::Malformed)?;
        let len = usize::try_from(u32::from_le_bytes(*len)).map_err(|_| DecodeError::Malformed)?;
        if rest.len() < len {
            return Err(DecodeError::Malformed);
        }
        let (value, rest) = rest.split_at(len);
        if out.last().is_some_and(|(last, _)| last >= tag) {
            return Err(DecodeError::TagOrder);
        }
        if !known.contains(tag) {
            return Err(DecodeError::UnknownTag(*tag));
        }
        out.push((*tag, value.to_vec()));
        bytes = rest;
    }
    Ok(out)
}

fn field(fields: &[(u8, Vec<u8>)], tag: u8) -> Result<&[u8], DecodeError> {
    fields
        .iter()
        .find(|(t, _)| *t == tag)
        .map(|(_, v)| v.as_slice())
        .ok_or(DecodeError::Missing(tag))
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], DecodeError> {
    bytes.try_into().map_err(|_| DecodeError::Malformed)
}

const TIP_HEIGHT: u8 = 0x01;
const TIP_HASH: u8 = 0x02;
const TIP_FRONTIER: u8 = 0x03;
const TIP_BALANCE: u8 = 0x04;

impl PoolTip {
    /// The stored form (tagged fields).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, TIP_HEIGHT, &self.height.to_le_bytes());
        put(&mut out, TIP_HASH, &self.hash);
        put(&mut out, TIP_FRONTIER, &self.frontier.encode());
        put(&mut out, TIP_BALANCE, &self.balance.to_le_bytes());
        out
    }

    /// Reads [`Self::encode`]'s form.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let f = fields(bytes, &[TIP_HEIGHT, TIP_HASH, TIP_FRONTIER, TIP_BALANCE])?;
        Ok(PoolTip {
            height: u32::from_le_bytes(fixed(field(&f, TIP_HEIGHT)?)?),
            hash: fixed(field(&f, TIP_HASH)?)?,
            frontier: Frontier::decode(field(&f, TIP_FRONTIER)?)
                .map_err(|_| DecodeError::Malformed)?,
            balance: i64::from_le_bytes(fixed(field(&f, TIP_BALANCE)?)?),
        })
    }
}

const REC_TREE_SIZE: u8 = 0x01;
const REC_ROOT: u8 = 0x02;
const REC_HASH: u8 = 0x03;
const REC_NFS: u8 = 0x04;
const REC_CMS: u8 = 0x05;
const REC_BALANCE_BEFORE: u8 = 0x06;
const REC_BALANCE_AFTER: u8 = 0x07;
const REC_MASKS: u8 = 0x08;

impl BlockRecord {
    /// The stored form (tagged fields; the masks only when the block has a bundle).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(
            &mut out,
            REC_TREE_SIZE,
            &self.tree_size_before.to_le_bytes(),
        );
        put(&mut out, REC_ROOT, &self.root_after);
        put(&mut out, REC_HASH, &self.hash);
        put(&mut out, REC_NFS, &self.nfs_added.concat());
        put(&mut out, REC_CMS, &self.cms_added.to_le_bytes());
        put(
            &mut out,
            REC_BALANCE_BEFORE,
            &self.balance_before.to_le_bytes(),
        );
        put(
            &mut out,
            REC_BALANCE_AFTER,
            &self.balance_after.to_le_bytes(),
        );
        if !self.masks.is_empty() {
            let mut m = Vec::new();
            for (txid, mask) in &self.masks {
                m.extend_from_slice(txid);
                m.extend_from_slice(&u32::try_from(mask.len()).unwrap_or(u32::MAX).to_le_bytes());
                m.extend(mask.iter().map(|&a| u8::from(a)));
            }
            put(&mut out, REC_MASKS, &m);
        }
        out
    }

    /// Reads [`Self::encode`]'s form.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let f = fields(
            bytes,
            &[
                REC_TREE_SIZE,
                REC_ROOT,
                REC_HASH,
                REC_NFS,
                REC_CMS,
                REC_BALANCE_BEFORE,
                REC_BALANCE_AFTER,
                REC_MASKS,
            ],
        )?;
        let nfs = field(&f, REC_NFS)?;
        if nfs.len() % 32 != 0 {
            return Err(DecodeError::Malformed);
        }
        let nfs_added = nfs.as_chunks::<32>().0.to_vec();
        let mut masks = Vec::new();
        if let Ok(mut m) = field(&f, REC_MASKS) {
            while !m.is_empty() {
                let (txid, rest) = m.split_first_chunk::<32>().ok_or(DecodeError::Malformed)?;
                let (n, rest) = rest
                    .split_first_chunk::<4>()
                    .ok_or(DecodeError::Malformed)?;
                let n =
                    usize::try_from(u32::from_le_bytes(*n)).map_err(|_| DecodeError::Malformed)?;
                if rest.len() < n {
                    return Err(DecodeError::Malformed);
                }
                let (bits, rest) = rest.split_at(n);
                let mask = bits
                    .iter()
                    .map(|b| match b {
                        0 => Ok(false),
                        1 => Ok(true),
                        _ => Err(DecodeError::Malformed),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                masks.push((*txid, mask));
                m = rest;
            }
        }
        Ok(BlockRecord {
            tree_size_before: u64::from_le_bytes(fixed(field(&f, REC_TREE_SIZE)?)?),
            root_after: fixed(field(&f, REC_ROOT)?)?,
            hash: fixed(field(&f, REC_HASH)?)?,
            nfs_added,
            cms_added: u64::from_le_bytes(fixed(field(&f, REC_CMS)?)?),
            balance_before: i64::from_le_bytes(fixed(field(&f, REC_BALANCE_BEFORE)?)?),
            balance_after: i64::from_le_bytes(fixed(field(&f, REC_BALANCE_AFTER)?)?),
            masks,
        })
    }
}

impl AnchorRecord {
    /// The stored form: `root || block_hash || reg_root` (128 bytes).
    pub fn encode(&self) -> Vec<u8> {
        [&self.root[..], &self.block_hash[..], &self.reg_root[..]].concat()
    }

    /// Reads [`Self::encode`]'s form.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let (root, rest) = bytes
            .split_first_chunk::<48>()
            .ok_or(DecodeError::Malformed)?;
        let (block_hash, rest) = rest
            .split_first_chunk::<32>()
            .ok_or(DecodeError::Malformed)?;
        let reg_root: [u8; 48] = fixed(rest)?;
        Ok(AnchorRecord {
            root: *root,
            block_hash: *block_hash,
            reg_root,
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use yugen_ref::tree::Tree;

    /// Every network's pool cap from the activation: 1,000,000 YEC.
    const CAP: i64 = 100_000_000_000_000;

    #[derive(Default)]
    struct Nfs(BTreeMap<Nullifier, u32>);
    impl PoolRead for Nfs {
        fn nullifier_height(&self, nf: &Nullifier) -> Option<u32> {
            self.0.get(nf).copied()
        }
    }

    fn nf(i: u8) -> Nullifier {
        [i; 32]
    }
    fn cm(i: u8) -> Commitment {
        [i; 48]
    }

    /// ycash6 `ApplyBlockInner`: tree size before (0 at activation), the root with cm* first,
    /// the parent's root kept when nothing is appended, B, the anchor at grid heights.
    #[test]
    fn a_chain_of_blocks_matches_the_reference_tree() {
        let act = 32;
        let mut view = Nfs::default();
        let mut reference = Tree::new();
        reference.append(&canary_commitment());
        let mut parent: Option<YugenBlock> = None;
        for h in act..act + 40 {
            let mut t =
                Transition::begin(parent.as_ref().map(|p| &p.tip), h, [h as u8; 32], act, CAP)
                    .unwrap();
            if h % 3 == 0 {
                let i = (h % 251) as u8;
                t.apply_transfer(
                    &view,
                    &[nf(i), nf(i ^ 0x80)],
                    &[cm(i), cm(i ^ 0x80)],
                    -1_000,
                )
                .unwrap();
                reference.append(&cm(i));
                reference.append(&cm(i ^ 0x80));
            }
            let b = t.finish(parent.as_ref().map(|p| p.record.root_after));
            assert_eq!(b.record.root_after, reference.root(), "height {h}");
            assert_eq!(b.tip.frontier.size(), reference.len());
            let expected_before = if h == act {
                0
            } else {
                parent.as_ref().unwrap().tip.frontier.size()
            };
            assert_eq!(b.record.tree_size_before, expected_before);
            assert_eq!(b.anchor.is_some(), h % 16 == 0);
            for n in &b.record.nfs_added {
                view.0.insert(*n, h);
            }
            assert_eq!(BlockRecord::decode(&b.record.encode()).unwrap(), b.record);
            assert_eq!(PoolTip::decode(&b.tip.encode()).unwrap(), b.tip);
            if let Some(a) = b.anchor {
                assert_eq!(AnchorRecord::decode(&a.encode()).unwrap(), a);
            }
            parent = Some(b);
        }
        assert_eq!(parent.unwrap().tip.balance, 13 * 1_000);
    }

    #[test]
    fn a_transfer_applies_all_or_nothing() {
        let view = Nfs([(nf(1), 5)].into_iter().collect());
        let mut t = Transition::begin(None, 10, [0; 32], 10, CAP).unwrap();
        let before = t.clone().finish(None);
        // A nullifier spent after the parent, one repeated in the transfer, one in the block.
        let spent = Reject::consensus("bad-yugen-nullifier-spent", 100);
        assert_eq!(t.apply_transfer(&view, &[nf(1)], &[cm(1)], -5), Err(spent));
        assert_eq!(
            t.apply_transfer(&view, &[nf(2), nf(2)], &[cm(2)], -5),
            Err(spent)
        );
        t.apply_transfer(&view, &[nf(3)], &[cm(3)], -5).unwrap();
        assert_eq!(t.apply_transfer(&view, &[nf(3)], &[], -5), Err(spent));
        // The turnstile: B never goes below zero nor above MAX_MONEY.
        let turnstile = Reject::consensus("bad-yugen-turnstile", 100);
        assert_eq!(
            t.apply_transfer(&view, &[nf(4)], &[cm(4)], 6),
            Err(turnstile)
        );
        assert_eq!(
            t.apply_transfer(&view, &[nf(4)], &[cm(4)], -MAX_MONEY),
            Err(turnstile)
        );
        let after = t.finish(None);
        assert_eq!(after.tip.balance, 5);
        assert_eq!(after.record.nfs_added, vec![nf(3)]);
        assert_eq!(after.commitments, vec![cm(3)]);
        assert_eq!(after.tip.frontier.size(), before.tip.frontier.size() + 1);
    }

    /// ycash6 `ApplyBlockInner` for a bundle: B2 against the chain's anchor records, the
    /// decisions' S1 agreement, the turnstile, none-applied, the mask recorded.
    #[test]
    fn a_bundle_applies_its_decided_transfers() {
        use crate::bundle::Decision;
        use yugen_ref::bundle::{AnchorEntry, Bundle, Node as Tree, Record};
        let (act, h) = (32, 50);
        let (slot, ha) = (0..=u8::MAX)
            .find_map(|s| crate::envelope::resolve_anchor(s, h, act).map(|ha| (s, ha)))
            .unwrap();
        let (root, hash) = ([7u8; 48], [8u8; 32]);
        let anchor = |at: u32| (at == ha).then_some((root, hash));
        let record = |n: u8, vb: i64| Record {
            transfer: yugen_ref::transfer::Transfer {
                fee_class: 0,
                anchor_slot: slot,
                nf: [nf(n), nf(n.wrapping_add(100))],
                cm: [cm(n), cm(n.wrapping_add(100))],
                otag: [[0; 8]; 2],
                orec: [[0; 12]; 2],
                itag: [[0; 6]; 2],
                iamt: [[0; 8]; 2],
                value_balance: vb,
                pkg: [None, None],
                canary: false,
                aux_flags: 0,
            },
            vout: None,
            vin: Vec::new(),
        };
        let b = Bundle {
            anchors: vec![AnchorEntry {
                slot,
                anchor_root: root,
                reg_root: registry_root(),
                block_hash: hash,
            }],
            tree: Tree::Sub {
                count: 2,
                recs: Vec::new(),
            },
            records: vec![record(1, 0), record(2, -1_000_000)],
            proof_hash: [[0; 32]; 2],
        };
        let view = Nfs([(nf(1), 40)].into_iter().collect());
        let parent = Transition::begin(None, act, [0; 32], act, CAP)
            .unwrap()
            .finish(None);
        let mut parent_tip = parent.tip.clone();
        parent_tip.height = h - 1;
        let begin = || Transition::begin(Some(&parent_tip), h, [9; 32], act, CAP).unwrap();
        let decided = |applied: Vec<bool>| Decision {
            applied,
            ..Default::default()
        };
        // S1 skips the first; the deposit applies and B rises by its value less its fee.
        let mut t = begin();
        let heights = t
            .apply_bundle(&view, [5; 32], &b, &decided(vec![false, true]), anchor)
            .unwrap();
        assert_eq!(heights, vec![ha]);
        let done = t.finish(None);
        assert_eq!(done.tip.balance, 1_000_000 - 100_000);
        assert_eq!(done.record.masks, vec![([5; 32], vec![false, true])]);
        assert_eq!(done.commitments, vec![cm(2), cm(102)]);
        // A decision that applies an S1 skip is a node fault, and nothing is applied.
        let mut t = begin();
        let before = t.clone().finish(None);
        assert_eq!(
            t.apply_bundle(&view, [5; 32], &b, &decided(vec![true, true]), anchor),
            Err(BundleApplyError::State("yugen-bundle-coins: S1 differs"))
        );
        assert_eq!(t.finish(None), before);
        // None applied; an anchor off the chain; a wrong root.
        let rejected = |r: &str| {
            Err(BundleApplyError::Rejected(Reject::consensus(
                match r {
                    "none" => "bad-yugen-bundle-none-applied",
                    "anchor" => "bad-yugen-bundle-anchor",
                    _ => "bad-yugen-bundle-anchor-root",
                },
                100,
            )))
        };
        assert_eq!(
            begin().apply_bundle(&view, [5; 32], &b, &decided(vec![false, false]), anchor),
            rejected("none")
        );
        assert_eq!(
            begin().apply_bundle(&view, [5; 32], &b, &decided(vec![false, true]), |_| None),
            rejected("anchor")
        );
        assert_eq!(
            begin().apply_bundle(&view, [5; 32], &b, &decided(vec![false, true]), |_| {
                Some(([0; 48], hash))
            }),
            rejected("root")
        );
        // The turnstile: a withdrawal the pool cannot pay.
        let mut w = b.clone();
        w.records[1] = record(2, 5_000_000);
        w.records[1].vout = Some(vec![0]);
        assert_eq!(
            begin().apply_bundle(&view, [5; 32], &w, &decided(vec![false, true]), anchor),
            Err(BundleApplyError::Rejected(Reject::consensus(
                "bad-yugen-turnstile",
                100
            )))
        );
    }

    #[test]
    fn begin_refuses_a_parent_that_does_not_fit() {
        let first = Transition::begin(None, 10, [0; 32], 10, CAP)
            .unwrap()
            .finish(None);
        assert_eq!(
            Transition::begin(None, 9, [0; 32], 10, CAP).err(),
            Some(BeginError::BeforeActivation)
        );
        assert_eq!(
            Transition::begin(None, 11, [0; 32], 10, CAP).err(),
            Some(BeginError::MissingParent)
        );
        assert_eq!(
            Transition::begin(Some(&first.tip), 12, [0; 32], 10, CAP).err(),
            Some(BeginError::ParentHeight { have: 10 })
        );
    }

    /// ycash6 `Yugen.ResolveAnchor`: activation 4096, the window 96, h - ha >= 1; and the
    /// anchor heights the state records are exactly the ones a slot can resolve to.
    #[test]
    fn resolve_anchor_matches_ycash6() {
        use crate::envelope::resolve_anchor;
        let slot = |ha: u32| ((ha / 16) & 0xff) as u8;
        assert_eq!(resolve_anchor(slot(4096), 4100, 4096), Some(4096));
        assert_eq!(resolve_anchor(slot(4096), 4096, 4096), None);
        assert_eq!(resolve_anchor(slot(4112), 4200, 4096), Some(4112));
        assert_eq!(resolve_anchor(slot(4096), 4096 + 97, 4096), None);
        for h in 4097..4400 {
            for s in 0..=255u8 {
                if let Some(ha) = resolve_anchor(s, h, 4096) {
                    assert!(is_anchor_height(ha, 4096));
                }
            }
        }
    }

    /// The K-1 extension rule: unknown tags (a newer rule set) and disordered tags are refused;
    /// a record without masks reads as one with none.
    #[test]
    fn the_codec_refuses_unknown_and_disordered_tags() {
        let b = Transition::begin(None, 16, [7; 32], 16, CAP)
            .unwrap()
            .finish(None);
        let mut bytes = b.tip.encode();
        put(&mut bytes, *K1_TAGS.start(), &[1]);
        assert_eq!(PoolTip::decode(&bytes), Err(DecodeError::UnknownTag(0x40)));
        let mut twice = b.tip.encode();
        put(&mut twice, TIP_BALANCE, &0i64.to_le_bytes());
        assert_eq!(PoolTip::decode(&twice), Err(DecodeError::TagOrder));
        let mut short = b.tip.encode();
        short.pop();
        assert_eq!(PoolTip::decode(&short), Err(DecodeError::Malformed));
        let mut rec = b.record.clone();
        rec.masks.push(([9; 32], vec![true, false, true]));
        assert_eq!(BlockRecord::decode(&rec.encode()).unwrap(), rec);
        assert!(b.record.masks.is_empty());
    }
}
