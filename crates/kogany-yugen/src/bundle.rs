//! Bundle decoding and the bundle rules' decisions (package Y8; ycash6 `upgrade/yugen`
//! `DecodeBundleTransfers`, `src/primitives/yugen.h`; `BundleFailure`, `ConnectBundleCoins`,
//! `RecordOutputs`, `RecordPrevouts`, `DepositSighash` and the record run of `ApplyBlockInner`,
//! `src/yugen/state.cpp`; spec 0.5.5 §15).
//!
//! Everything here is a pure function of its inputs: the node supplies the coins a deposit
//! spends as the block stands at the bundle ([`DepositCoins`]), the nullifier set, the YED
//! module's answer ([`ModuleAnswer`]) and the vault primitive's output shapes, and applies the
//! [`Decision`] to its own UTXO set and pool state.
//!
//! # Decoding (B1)
//!
//! kogany decodes with `yugen_ref::bundle::Bundle::decode`, the full §15.1 decoding (plan §2.6
//! row B0/B1). ycashd's node decodes in part and leaves the rest of B1 to its helper, which runs
//! when the block connects: a bundle the node's reading accepts and the helper refuses at decode
//! is `bad-yugen-bundle-proof` there, a verdict (review P-1: `proofs_bound` is set for a decode
//! refusal). kogany refuses it in the structural rules, a verdict too: the classes agree, the
//! reasons differ (`testdata/yugen/CHECKLIST.md`, the bundle reason table).

use std::collections::BTreeSet;

use yugen_ref::bundle::{Bundle, BundleError, Outpoint, Record};
use yugen_ref::transfer::{DecodeError, Transfer};

use crate::reject::Reject;
use crate::state::Nullifier;

pub use yugen_ref::bundle::{deposit_script_ok, deposit_sighash};

/// The most outputs a block's record run may have (§13.3.12, `RECORD_RUN_MAX`).
pub const RECORD_RUN_MAX: usize = yugen_ref::params::RECORD_RUN_MAX;

/// §15.1 decoding of a bundle encoding, with ycashd's reasons where its node names the error
/// (`DecodeBundleTransfers`: `bundle-truncated`, `-vout`, `-vin`, `-withdrawal-sum`, `-canary`,
/// `-transfer-<why>`), `bad-yugen-bundle-encoding` otherwise. Every refusal is a verdict (DoS
/// 100): the bytes are committed by the txid.
pub fn decode(transfer: &[u8]) -> Result<Bundle, Reject> {
    Bundle::decode(transfer).map_err(|e| Reject::consensus(decode_reason(e), 100))
}

/// ycashd's reason for a decode refusal.
pub fn decode_reason(e: BundleError) -> &'static str {
    match e {
        BundleError::Truncated => "bad-yugen-bundle-truncated",
        BundleError::Vout => "bad-yugen-bundle-vout",
        BundleError::Vin => "bad-yugen-bundle-vin",
        BundleError::WithdrawalSum => "bad-yugen-bundle-withdrawal-sum",
        BundleError::CanaryFlag => "bad-yugen-bundle-canary",
        BundleError::Transfer(t) => match t {
            DecodeError::Truncated | DecodeError::TrailingBytes => {
                "bad-yugen-bundle-transfer-length"
            }
            DecodeError::FeeClass => "bad-yugen-bundle-transfer-fee-class",
            DecodeError::Flags => "bad-yugen-bundle-transfer-reserved-flag",
            DecodeError::EqualNullifiers => "bad-yugen-bundle-transfer-nf-equal",
            DecodeError::ZeroValueBalance => "bad-yugen-bundle-transfer-vb-zero",
            DecodeError::ValueBalanceRange => "bad-yugen-bundle-transfer-vb-range",
            DecodeError::PkgBucket => "bad-yugen-bundle-transfer-pkg-bucket",
        },
        _ => "bad-yugen-bundle-encoding",
    }
}

/// The first of `CheckLeafTransferStructure`'s bundle rules: the encoding decodes (B1).
pub fn check_encoding(transfer: &[u8]) -> Result<(), Reject> {
    decode(transfer).map(|_| ())
}

/// A transfer's value balance plus its fee (ycash6 `Transfer::TransparentDelta`): what `B`
/// falls by when it applies. `None` out of range (the structural rules bound both).
pub fn transparent_delta(t: &Transfer) -> Option<i64> {
    crate::leaf::transparent_delta(t)
}

/// A record's transparent outputs, in order (its `vout`, when it has flag `VB`).
pub fn record_vout(r: &Record) -> Vec<(u64, Vec<u8>)> {
    r.vout
        .as_deref()
        .and_then(|v| yugen_ref::bundle::parse_vout(v).ok())
        .unwrap_or_default()
}

/// ycash6 `BundleFailure`: a transfer's own failure of the bundle, skipped or not, as a pure
/// function of the transfer: N-D12, a record output the vault primitive or the YED module
/// would read (`reads_output`: an act, a V- or I-shaped script),
/// `bad-yugen-bundle-record-output`: neither sees record outputs, so such a payment goes by a
/// leaf. (No withdrawal is above a maximum: ycash6 `8fb8b48b7` removed B6's `K` clause.)
pub fn failure(r: &Record, reads_output: &dyn Fn(&[u8]) -> bool) -> Option<Reject> {
    if record_vout(r)
        .iter()
        .any(|(_, script)| reads_output(script))
    {
        return Some(Reject::consensus("bad-yugen-bundle-record-output", 100));
    }
    None
}

/// `W_once = ANCHOR_WINDOW - 1`: the blocks below a block that rule B1b reads (SPEC-234).
pub const BUNDLE_ONCE_WINDOW: u32 = crate::params::ANCHOR_WINDOW - 1;

/// §15.6 rule B1b (SPEC-234; ycash6 `b5/free-movement`, the first test of
/// `ConnectBundleCoins` for a bundle): a bundle transaction is mined at most once. A block at
/// `height` is invalid if it holds a bundle with txid `t` and an earlier transaction of the
/// same block has txid `t` (`earlier_in_block`), or a block of the same chain at a height in
/// `[height - 95, height - 1]` holds a transaction with txid `t` (`mined_at`),
/// `bad-yugen-bundle-duplicate` (DoS 100). Tested per bundle, in block order, before anything
/// of that bundle is decided or applied.
///
/// A bundle is valid only at heights in `[E - 95, E]`, `E` its expiry height (B1a, B2), so the
/// window makes this "at most once in a chain". A spent nullifier is a skip (S1), not a
/// failure, so without the rule a copy of a mined bundle could apply the transfers the first
/// one skipped; a leaf needs no such rule (its nullifiers refuse the copy).
pub fn check_once(
    height: u32,
    earlier_in_block: bool,
    mined_at: impl Fn(u32) -> bool,
) -> Result<(), Reject> {
    let lowest = height.saturating_sub(BUNDLE_ONCE_WINDOW);
    if earlier_in_block || (lowest..height).any(mined_at) {
        return Err(Reject::consensus("bad-yugen-bundle-duplicate", 100));
    }
    Ok(())
}

/// A coin a deposit may spend, as the block stands at the bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    /// Its value, in zatoshi.
    pub value: u64,
    /// Its script.
    pub script: Vec<u8>,
    /// The height of the block that created it.
    pub height: u32,
    /// Created by a coinbase.
    pub coinbase: bool,
}

/// The unspent coins as the block stands at the bundle: the parent chain's UTXO set with the
/// block's earlier transactions (and earlier bundles) applied. The decision itself tracks the
/// coins its own deposits spend.
pub trait DepositCoins {
    /// The unspent coin at `outpoint`, if any.
    fn coin(&self, outpoint: &Outpoint) -> Option<Coin>;
}

/// The YED module's answer for the deposit coins asked about (ycash6 `g_moduleTracks`, N-D12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModuleAnswer {
    /// One flag per coin asked, in order: does the module track it after the parent?
    Known(Vec<bool>),
    /// The module cannot say. ycashd then takes a re-verified block's recorded mask, and
    /// otherwise reports a state error; kogany re-verifies nothing (no `VerifyDB`), so the
    /// answer stops the node (M24-18, M5-D9).
    Unknown,
}

/// Why a bundle's coin decisions could not be made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecideError {
    /// A verdict on the block (DoS 100).
    Rejected(Reject),
    /// The module could not answer (ycashd `yugen-module-unknown`): a fault of this node,
    /// never a verdict.
    ModuleUnknown,
}

impl From<Reject> for DecideError {
    fn from(r: Reject) -> Self {
        DecideError::Rejected(r)
    }
}

/// The pool state a bundle's decisions read, as the block's earlier transfers left it.
pub trait PoolAtBundle {
    /// Is `nf` in the pool after the parent, or spent by an earlier transfer of the block?
    fn nullifier_spent(&self, nf: &Nullifier) -> bool;
    /// `B` as the block's earlier transfers left it.
    fn balance(&self) -> i64;
    /// `D`, the block's running debit as its earlier transfers left it (SPEC-228).
    fn running_debit(&self) -> i64;
}

/// A bundle's S1 – S3 decisions and coin movements (ycash6 `ConnectBundleCoins`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decision {
    /// One flag per transfer, in list order: applied (B9's mask).
    pub applied: Vec<bool>,
    /// Per transfer, the coins its deposit spent (empty for a skip or a non-deposit), with
    /// their outpoints, in input order.
    pub spent: Vec<Vec<(Outpoint, Coin)>>,
    /// The fees of the skipped transfers (ycash6 `skippedFees`; the miner may not claim them).
    pub skipped_fees: u64,
    /// The transparent value the bundle moves: record outputs created less coins spent.
    pub transparent_delta: i64,
}

impl Decision {
    /// Did no transfer apply (`bad-yugen-bundle-none-applied`)?
    pub fn none_applied(&self) -> bool {
        !self.applied.iter().any(|a| *a)
    }

    /// The outpoints the applied deposits spent (ycash6 `RecordPrevouts`).
    pub fn prevouts(&self) -> Vec<Outpoint> {
        self.spent
            .iter()
            .flat_map(|coins| coins.iter().map(|(o, _)| *o))
            .collect()
    }
}

/// The record outputs of `bundle` under `applied` (ycash6 `RecordOutputs`, spec §15.5): one
/// entry per output of every record, indexed across all records in list order at the bundle's
/// txid; a skipped transfer's are `None` (never created), so indices never move.
pub fn record_outputs(bundle: &Bundle, applied: &[bool]) -> Vec<Option<(u64, Vec<u8>)>> {
    let mut out = Vec::new();
    for (i, r) in bundle.records.iter().enumerate() {
        let on = applied.get(i).copied().unwrap_or(false);
        for o in record_vout(r) {
            out.push(on.then_some(o));
        }
    }
    out
}

/// The outpoints a coin of the bundle's deposit `r` names.
fn prevouts(r: &Record) -> impl Iterator<Item = Outpoint> + '_ {
    r.vin.iter().map(|i| i.prevout)
}

/// ycash6 `ConnectBundleCoins`'s decisions for a bundle at height `height`, in its order and
/// with its reasons, all or nothing:
///
/// - the pre-scan asks the module (N-D12) once, about the coins of every deposit before the
///   first transfer that fails the bundle whose nullifiers are unspent and whose every coin
///   exists, is no coinbase's and is older than this block; any other deposit is skipped below
///   whatever the module says, so the decisions are those of asking about every coin;
/// - per transfer: [`failure`] (a verdict); S1 (a nullifier spent on chain, earlier in the
///   block or earlier in the bundle); S2 (a deposit coin missing or spent, a coinbase's (N-D13),
///   created in this block, or tracked by the module); S3 (a deposit that would take `B` above
///   `cap`, the pool cap in force at `height`, §13.3.6); SPEC-228 (an applied transfer takes
///   the block's running debit out of `[-MAX_MONEY, MAX_MONEY]`, `bad-yugen-turnstile`: a
///   bundle's withdrawals are applied here before any turnstile); an applied deposit's coins are P2PKH or `TX_PQPKH` (`bad-yugen-bundle-deposit-coin`)
///   and balance exactly (`bad-yugen-bundle-deposit-balance`), and are spent.
///
/// K-1 (package YK1, ycash6 `fix/k1-withdrawal-class` WP-1): a deposit coin locked at `height`
/// (`LockedAt`) is an S2 skip too, in the pre-scan and in the loop; the hook is `locked`, which
/// answers `false` until YK1 lands.
#[allow(clippy::too_many_arguments)]
pub fn decide(
    bundle: &Bundle,
    height: u32,
    cap: i64,
    pool: &impl PoolAtBundle,
    coins: &impl DepositCoins,
    reads_output: &dyn Fn(&[u8]) -> bool,
    locked: &dyn Fn(&Outpoint) -> bool,
    module: impl FnOnce(&[Outpoint]) -> ModuleAnswer,
) -> Result<Decision, DecideError> {
    let records = &bundle.records;
    let usable = |c: &Option<Coin>| c.as_ref().is_some_and(|c| !c.coinbase && c.height < height);
    // The pre-scan (N-D12).
    let mut asked: Vec<Outpoint> = Vec::new();
    let mut asked_at: Vec<Option<usize>> = vec![None; records.len()];
    for (j, r) in records.iter().enumerate() {
        if failure(r, reads_output).is_some() {
            break;
        }
        if r.transfer.value_balance >= 0 {
            continue;
        }
        let eligible = !r.transfer.nf.iter().any(|nf| pool.nullifier_spent(nf))
            && prevouts(r).all(|p| usable(&coins.coin(&p)) && !locked(&p));
        if eligible {
            if let Some(at) = asked_at.get_mut(j) {
                *at = Some(asked.len());
            }
            asked.extend(prevouts(r));
        }
    }
    let tracked = if asked.is_empty() {
        Some(Vec::new())
    } else {
        match module(&asked) {
            ModuleAnswer::Known(t) if t.len() == asked.len() => Some(t),
            _ => None,
        }
    };

    let mut d = Decision::default();
    let mut bundle_nfs: BTreeSet<Nullifier> = BTreeSet::new();
    let mut spent_here: BTreeSet<Outpoint> = BTreeSet::new();
    let mut debited: i64 = 0;
    let mut running = pool.running_debit();
    let deposit_coin = Reject::consensus("bad-yugen-bundle-deposit-coin", 100);
    let deposit_balance = Reject::consensus("bad-yugen-bundle-deposit-balance", 100);
    let turnstile = Reject::consensus("bad-yugen-turnstile", 100);
    for (j, r) in records.iter().enumerate() {
        let t = &r.transfer;
        if let Some(why) = failure(r, reads_output) {
            return Err(why.into());
        }
        let delta = transparent_delta(t).ok_or(turnstile)?;
        // S1.
        let mut skip =
            t.nf.iter()
                .any(|nf| pool.nullifier_spent(nf) || bundle_nfs.contains(nf));
        // S2 (N-D13, N-D12; YK1's locks).
        if !skip && t.value_balance < 0 {
            let mut module_asked = false;
            for (n, p) in prevouts(r).enumerate() {
                let coin = if spent_here.contains(&p) {
                    None
                } else {
                    coins.coin(&p)
                };
                if !usable(&coin) || locked(&p) {
                    skip = true;
                    break;
                }
                let Some(tracked) = &tracked else {
                    // ycashd decides every other coin first: a later coin's skip stands.
                    module_asked = true;
                    continue;
                };
                let at = asked_at
                    .get(j)
                    .copied()
                    .flatten()
                    .and_then(|a| a.checked_add(n));
                if at.and_then(|a| tracked.get(a)).copied().unwrap_or(false) {
                    skip = true;
                    break;
                }
            }
            if !skip && module_asked {
                return Err(DecideError::ModuleUnknown);
            }
        }
        // S3, `B` as the block's earlier transfers and this bundle's applied ones left it.
        if !skip && t.value_balance < 0 {
            let after = pool
                .balance()
                .checked_sub(debited)
                .and_then(|b| b.checked_sub(delta))
                .ok_or(turnstile)?;
            if after > cap {
                skip = true;
            }
        }
        d.applied.push(!skip);
        d.spent.push(Vec::new());
        if skip {
            d.skipped_fees = d.skipped_fees.saturating_add(t.fee());
            continue;
        }
        // SPEC-228: the block's running debit in range (ycash6 `AddDebit`).
        if !crate::caps::add_debit(&mut running, delta) {
            return Err(turnstile.into());
        }
        debited = debited.checked_add(delta).ok_or(turnstile)?;
        bundle_nfs.extend(t.nf.iter().copied());
        if t.value_balance >= 0 {
            continue;
        }
        // B6, a deposit: each coin P2PKH or TX_PQPKH (§15.5), the values balancing exactly.
        let mut owed = u128::from(t.value_balance.unsigned_abs());
        for (value, _) in record_vout(r) {
            owed = owed.saturating_add(u128::from(value));
        }
        let mut input: u128 = 0;
        let mut spent = Vec::new();
        for p in prevouts(r) {
            let coin = coins.coin(&p).ok_or(deposit_coin)?;
            if !deposit_script_ok(&coin.script) {
                return Err(deposit_coin.into());
            }
            input = input.saturating_add(u128::from(coin.value));
            d.transparent_delta = d
                .transparent_delta
                .checked_sub(i64::try_from(coin.value).map_err(|_| deposit_balance)?)
                .ok_or(deposit_balance)?;
            spent_here.insert(p);
            spent.push((p, coin));
        }
        if input != owed {
            return Err(deposit_balance.into());
        }
        if let Some(last) = d.spent.last_mut() {
            *last = spent;
        }
    }
    for (value, _) in record_outputs(bundle, &d.applied).into_iter().flatten() {
        d.transparent_delta = d
            .transparent_delta
            .checked_add(i64::try_from(value).map_err(|_| deposit_balance)?)
            .ok_or(deposit_balance)?;
    }
    Ok(d)
}

/// The record run of a block (§13.3.3, §13.3.12; ycash6 `ApplyBlockInner`): the claimed
/// records' scripts in first-paid order over the block's bundles, their pay summed, zero pays
/// left out. At most [`RECORD_RUN_MAX`] outputs, `bad-yugen-record-run-count`.
pub fn record_run<'a>(
    pays: impl IntoIterator<Item = (&'a [u8], u64)>,
) -> Result<Vec<(Vec<u8>, u64)>, Reject> {
    let mut run: Vec<(Vec<u8>, u64)> = Vec::new();
    for (script, pay) in pays {
        if pay == 0 {
            continue;
        }
        match run.iter_mut().find(|(s, _)| s.as_slice() == script) {
            Some((_, v)) => *v = v.saturating_add(pay),
            None => run.push((script.to_vec(), pay)),
        }
    }
    if run.len() > RECORD_RUN_MAX {
        return Err(Reject::consensus("bad-yugen-record-run-count", 100));
    }
    Ok(run)
}

/// The record run's bytes in W5 (`9 + len(script)` an output).
pub fn record_run_bytes(run: &[(Vec<u8>, u64)]) -> u64 {
    run.iter().fold(0u64, |acc, (s, _)| {
        acc.saturating_add(9)
            .saturating_add(u64::try_from(s.len()).unwrap_or(u64::MAX))
    })
}

/// An upper bound of the bytes a bundle may add to the coinbase's record run, from its payee
/// table, as the coinbase serializes the outputs (template policy; ycash6
/// `yugen::TxRunBytesMax`): `8 + compact_size(len) + len` an entry (3 bytes of compact size
/// for a script of 253 bytes or more), and 2 bytes for the output count's compact size
/// passing 252. Never smaller than W5's own measure, `9 + len` an output
/// ([`record_run_bytes`]).
pub fn run_bytes_max(bundle: &Bundle) -> u64 {
    let payees = bundle.tree.payees();
    let count = if payees.is_empty() { 0u64 } else { 2 };
    payees.iter().fold(count, |acc, script| {
        let prefix = if script.len() < 253 { 1u64 } else { 3 };
        acc.saturating_add(8)
            .saturating_add(prefix)
            .saturating_add(u64::try_from(script.len()).unwrap_or(u64::MAX))
    })
}

/// The coinbase's last outputs are the record run, in order, script and value
/// (`bad-yugen-coinbase-records-missing`, `bad-yugen-coinbase-record-output`).
pub fn check_coinbase<'a>(
    outputs: impl ExactSizeIterator<Item = (i64, &'a [u8])>,
    run: &[(Vec<u8>, u64)],
) -> Result<(), Reject> {
    let n = outputs.len();
    let skip = n
        .checked_sub(run.len())
        .ok_or(Reject::consensus("bad-yugen-coinbase-records-missing", 100))?;
    for ((value, script), (want_script, want_value)) in outputs.skip(skip).zip(run) {
        if script != want_script.as_slice() || u64::try_from(value).ok() != Some(*want_value) {
            return Err(Reject::consensus("bad-yugen-coinbase-record-output", 100));
        }
    }
    Ok(())
}
