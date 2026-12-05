//! The Yugen relay policy of the mempool (package Y9, M5-Q8: ycashd's defaults exactly).
//!
//! Four-part check (AGENTS.md rule 4): ycashd bounds the proof verification its peers can cause
//! with a token bucket shared fairly between the peers that asked within the last minute
//! (`yugen::VerifyBudget`, `-yugenpeerverifyrate` 6 a minute), backs off a peer whose Yugen
//! transaction the helper judged and refused (`yugen::RefusalBackoff`: 10 s doubling to 10 min,
//! a peer quiet for 20 min starts again), and tells a judged refusal from an unjudged one
//! (`PeerVerifyScope::Judged`) and a remembered one from a retried one (the refusal cache) in
//! `yugen::CheckMempoolTx` (ycash6 `src/yugen/state.cpp:1433-1551`, `src/main.cpp:9017-9128` at
//! `upgrade/yugen` `2e17f797b`). Zakura's mempool has its own concurrency limits and IP
//! cooldowns, none of them Yugen-aware. So the adaptation is ycashd's rules here as pure
//! functions over the caller's clock and peer key, used by the mempool's download task
//! (`zakurad`) and the mempool check (`zakura-consensus`). Rung: policy only, no consensus rule.

use std::collections::BTreeMap;

use crate::verify::Fault;

/// ycashd `DEFAULT_PEER_VERIFY_RATE`: verification tokens a minute (`0`: unlimited).
pub const DEFAULT_PEER_VERIFY_RATE: i64 = 6;

/// The reject reason of a candidate that found no token: not a refusal, asked for again
/// (ycashd `VERIFY_DEFERRED`).
pub const VERIFY_DEFERRED: &str = "yugen-verify-deferred";

/// ycashd `DEFAULT_LEAF_POOL_BYTES`: the bytes of leaf transactions (transfers and deposits,
/// never bundles) the mempool holds at most (`-yugenleafpoolbytes`, `0`: no cap). Mempool
/// policy (lead architect, 2026-12-04): about 11 leaves of about 1.41 MB, a fifth of the 80 MB
/// mempool cost limit, so leaves cannot fill the pool.
pub const DEFAULT_LEAF_POOL_BYTES: u64 = 16_000_000;

/// The reject reason of a leaf refused at the leaf byte cap (ycashd `LEAF_POOL_FULL`): capacity,
/// not a verdict, so it is never remembered as a rejection and starts no back-off.
pub const LEAF_POOL_FULL: &str = "yugen-leaf-pool-full";

/// ycashd `CheckLeafPoolCap`: whether a leaf of `size` bytes is over the cap `cap` (`0`: none)
/// while the pool holds `held` leaf bytes. Exactly at the cap still fits.
pub fn leaf_pool_full(held: u64, size: u64, cap: u64) -> bool {
    cap > 0 && held.saturating_add(size) > cap
}

/// ycashd's in-pool ancestor bound of the relay order (`YugenRelayDepth`).
pub const RELAY_DEPTH_MAX: u64 = 100;

const MINUTE: i64 = 60 * 1_000_000;

/// One peer's use of the budget (ycashd `VerifyBudget::Peer`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BudgetPeer {
    window_start: i64,
    used: i64,
    last_ask: i64,
    last_wait: i64,
}

/// ycashd `VerifyBudget`: a token bucket of `per_minute` tokens refilled continuously, shared
/// fairly: a peer that took its share (`per_minute` / the peers that asked within the last
/// minute) within its last minute takes a token only while one is left for each other peer that
/// waited within the last minute. Times are microseconds. ycashd counts tokens in a `double`;
/// kogany counts them exactly, in token-microseconds per minute (one token is `MINUTE` units),
/// so every comparison ycashd makes gives the same answer.
#[derive(Clone, Debug)]
pub struct VerifyBudget<K: Ord + Clone> {
    /// Tokens times [`MINUTE`].
    tokens: i128,
    last: i64,
    peers: BTreeMap<K, BudgetPeer>,
}

impl<K: Ord + Clone> VerifyBudget<K> {
    /// An empty budget (full at the first ask).
    pub fn new() -> Self {
        VerifyBudget {
            tokens: 0,
            last: 0,
            peers: BTreeMap::new(),
        }
    }

    /// Takes a token for `peer` at `now` (ycashd `VerifyBudget::Take`).
    pub fn take(&mut self, now: i64, per_minute: i64, peer: K) -> bool {
        if per_minute <= 0 {
            return true;
        }
        let one = i128::from(MINUTE);
        let cap = i128::from(per_minute).saturating_mul(one);
        self.tokens = if self.last == 0 {
            cap
        } else {
            let elapsed = i128::from(now.saturating_sub(self.last));
            cap.min(
                self.tokens
                    .saturating_add(i128::from(per_minute).saturating_mul(elapsed)),
            )
        };
        self.last = now;
        self.peers
            .retain(|_, p| now.saturating_sub(p.last_ask) <= MINUTE);
        let peers = self
            .peers
            .len()
            .saturating_add(usize::from(!self.peers.contains_key(&peer)))
            .max(1);
        let waiting = self
            .peers
            .iter()
            .filter(|(id, p)| {
                **id != peer && p.last_wait != 0 && now.saturating_sub(p.last_wait) <= MINUTE
            })
            .count();
        let me = self.peers.entry(peer).or_default();
        me.last_ask = now;
        if now.saturating_sub(me.window_start) > MINUTE {
            me.window_start = now;
            me.used = 0;
        }
        // `used >= max(1, per_minute / peers)`, exactly.
        let peers = i64::try_from(peers).unwrap_or(i64::MAX);
        let over_share = me.used >= 1 && me.used.saturating_mul(peers) >= per_minute;
        let waiting = i128::try_from(waiting).unwrap_or(i128::MAX);
        if self.tokens < one
            || (over_share && self.tokens < one.saturating_mul(waiting.saturating_add(1)))
        {
            me.last_wait = now;
            return false;
        }
        self.tokens = self.tokens.saturating_sub(one);
        me.used = me.used.saturating_add(1);
        true
    }
}

/// ycashd `RefusalBackoff`: the end of the back-off after a refusal at `now`: 10 s, doubled per
/// refusal in a row up to 10 min; a peer quiet for 20 min starts again at 10 s. Updates the
/// counters.
pub fn refusal_backoff(refusals: &mut u32, last_refusal: &mut i64, now: i64) -> i64 {
    const BASE: i64 = 10 * 1_000_000;
    const MAX: i64 = 600 * 1_000_000;
    if *last_refusal != 0 && now.saturating_sub(*last_refusal) > 2 * MAX {
        *refusals = 0;
    }
    *refusals = refusals.saturating_add(1).min(30);
    *last_refusal = now;
    let mut b = BASE;
    let mut i = 1;
    while i < *refusals && b < MAX {
        b = b.saturating_mul(2);
        i = i.saturating_add(1);
    }
    now.saturating_add(b.min(MAX))
}

/// One peer's back-off (ycashd `CNodeState::nYugenRefusedUntil`, `nYugenRefusals`,
/// `nYugenLastRefusal`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Backoff {
    /// Until when the peer's Yugen transactions are not judged.
    pub until: i64,
    /// The refusals in a row.
    pub refusals: u32,
    /// The last refusal's time.
    pub last_refusal: i64,
}

/// The peers' back-offs. ycashd keeps them per connection; kogany keys them by the caller's
/// peer key (the relaying address), bounded like the cooldowns.
#[derive(Clone, Debug)]
pub struct BackoffTable<K: Ord + Clone> {
    peers: BTreeMap<K, Backoff>,
}

impl<K: Ord + Clone> Default for BackoffTable<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord + Clone> Default for VerifyBudget<K> {
    fn default() -> Self {
        Self::new()
    }
}

/// The most peers with a back-off history (Zakura's `MAX_COOLDOWN_PEERS`).
pub const BACKOFF_PEERS_MAX: usize = 20_000;

impl<K: Ord + Clone> BackoffTable<K> {
    /// An empty table.
    pub fn new() -> Self {
        BackoffTable {
            peers: BTreeMap::new(),
        }
    }

    /// Is `peer` backed off at `now` (its Yugen transaction is deferred, not judged)?
    pub fn deferred(&self, peer: &K, now: i64) -> bool {
        self.peers.get(peer).is_some_and(|b| now < b.until)
    }

    /// A refusal of `peer`'s transaction that the helper judged, at `now`.
    pub fn refused(&mut self, peer: K, now: i64) {
        if self.peers.len() >= BACKOFF_PEERS_MAX && !self.peers.contains_key(&peer) {
            // Quiet peers first: a history older than the reset window is forgotten anyway.
            self.peers
                .retain(|_, b| now.saturating_sub(b.last_refusal) <= 2 * 600 * 1_000_000);
            if self.peers.len() >= BACKOFF_PEERS_MAX {
                return;
            }
        }
        let b = self.peers.entry(peer).or_default();
        b.until = refusal_backoff(&mut b.refusals, &mut b.last_refusal, now);
    }

    /// The peer's back-off, if it has one.
    pub fn get(&self, peer: &K) -> Option<Backoff> {
        self.peers.get(peer).copied()
    }
}

/// How a mempool candidate's Yugen check ended (ycashd `CheckMempoolTx`'s branches).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckEnd {
    /// A refusal by the rules at the tip (the pool state, the masks, the proofs): a verdict on
    /// these bytes at this tip.
    Refused,
    /// The helper failed (`yugen-verifier-failed`) with this fault.
    HelperFailed(Fault),
    /// A node-local fault before the helper (the pool state, the YED module, the coins).
    NodeFault,
}

/// What ycashd does after a mempool candidate's Yugen check ended as `end`, the candidate
/// having taken a token (`judged_scope`: it came from a peer and reached the helper's stage).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Judgement {
    /// The refusal cache keeps it (until the tip changes).
    pub remembered: bool,
    /// The relaying peer's back-off counts it (`PeerVerifyScope::Judged`).
    pub judged: bool,
}

/// ycashd `CheckMempoolTx`: a refusal is remembered and judged; a helper failure in which the
/// helper ran on the bytes (a panic, a bad exit, a malformed answer) is remembered for a peer's
/// candidate and judged; a timeout is judged but not remembered; a helper that never ran
/// (`HELPER_NOT_RUN`) and a node-local fault are neither.
pub fn judge(end: &CheckEnd, from_peer: bool) -> Judgement {
    let (remembered, judged) = match end {
        CheckEnd::Refused => (true, true),
        CheckEnd::HelperFailed(Fault::None) => (from_peer, true),
        CheckEnd::HelperFailed(Fault::Timeout) => (false, true),
        CheckEnd::HelperFailed(Fault::NotRun) | CheckEnd::NodeFault => (false, false),
    };
    Judgement {
        remembered,
        judged: judged && from_peer,
    }
}

/// ycashd's relay order (`CTxMemPool::YugenRelayDepth`, `src/main.cpp:9629`): announce ids
/// sorted by their in-pool Yugen ancestor depth (0 for a transaction with no Yugen ancestor and
/// not Yugen itself), so a Yugen parent precedes its child even when the child pays more.
/// Stable: equal depths keep their order.
pub fn relay_order<T>(batch: &mut [T], depth: impl Fn(&T) -> u64) {
    batch.sort_by_key(|t| depth(t).min(RELAY_DEPTH_MAX));
}

/// The relay order for a node that announces sets, not sequences (Zakura's inv batches): the
/// ids at the shallowest relay depth of `batch` go now, the deeper ones in a later
/// announcement, so every peer hears a Yugen parent before its child. A batch of one depth
/// goes whole.
pub fn shallowest_first<T>(batch: Vec<T>, depth: impl Fn(&T) -> u64) -> (Vec<T>, Vec<T>) {
    let Some(shallowest) = batch.iter().map(|t| depth(t).min(RELAY_DEPTH_MAX)).min() else {
        return (batch, Vec::new());
    };
    batch
        .into_iter()
        .partition(|t| depth(t).min(RELAY_DEPTH_MAX) == shallowest)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_parent_is_announced_before_its_child() {
        use super::shallowest_first;
        // 'a' and 'x' have no Yugen ancestor in the pool, 'b' one, 'c' two.
        let depth = |c: &char| match c {
            'b' => 1,
            'c' => 2,
            _ => 0,
        };
        let (now, later) = shallowest_first(vec!['c', 'a', 'b', 'x'], depth);
        assert_eq!((now, later.clone()), (vec!['a', 'x'], vec!['c', 'b']));
        let (now, later) = shallowest_first(later, depth);
        assert_eq!((now, later.clone()), (vec!['b'], vec!['c']));
        let (now, later) = shallowest_first(later, depth);
        assert_eq!((now, later), (vec!['c'], vec![]));
        let (now, later) = shallowest_first(Vec::<char>::new(), depth);
        assert!(now.is_empty() && later.is_empty());
    }

    use super::*;

    const S: i64 = 1_000_000;

    /// ycash6 `Yugen.PeerVerifyBudget`: six a minute, refilled continuously.
    #[test]
    fn peer_verify_budget() {
        let mut b = VerifyBudget::new();
        let t0 = 1_000 * S;
        for _ in 0..6 {
            assert!(b.take(t0, 6, 1));
        }
        assert!(!b.take(t0, 6, 1));
        assert!(b.take(t0 + 10 * S, 6, 1), "one token after ten seconds");
        assert!(!b.take(t0 + 10 * S, 6, 1));
        assert!(b.take(t0, 0, 1), "0: unlimited");
    }

    /// ycash6 `Yugen.PeerVerifyBudgetFairShare`: a peer over its share leaves a token for each
    /// other peer that waited.
    #[test]
    fn peer_verify_budget_fair_share() {
        let mut b = VerifyBudget::new();
        let t0 = 1_000 * S;
        for _ in 0..6 {
            assert!(b.take(t0, 6, 1));
        }
        assert!(!b.take(t0 + S, 6, 2), "peer 2 waits: the bucket is empty");
        // Refilled to one token: peer 1 is over its share (6 / 2 peers) and peer 2 waited.
        assert!(!b.take(t0 + 11 * S, 6, 1));
        assert!(b.take(t0 + 11 * S, 6, 2), "the waiting peer takes it");
    }

    /// ycash6 `Yugen.RefusalBackoffDoubles`.
    #[test]
    fn refusal_backoff_doubles() {
        let (mut n, mut last) = (0u32, 0i64);
        let t0 = 1_000 * S;
        assert_eq!(refusal_backoff(&mut n, &mut last, t0) - t0, 10 * S);
        assert_eq!(refusal_backoff(&mut n, &mut last, t0) - t0, 20 * S);
        assert_eq!(refusal_backoff(&mut n, &mut last, t0) - t0, 40 * S);
        for _ in 0..10 {
            refusal_backoff(&mut n, &mut last, t0);
        }
        assert_eq!(
            refusal_backoff(&mut n, &mut last, t0) - t0,
            600 * S,
            "capped"
        );
        let quiet = t0 + 1_201 * S;
        assert_eq!(
            refusal_backoff(&mut n, &mut last, quiet) - quiet,
            10 * S,
            "20 quiet minutes reset it"
        );
    }

    #[test]
    fn backoff_table_defers_until_the_end() {
        let mut t = BackoffTable::new();
        let t0 = 1_000 * S;
        assert!(!t.deferred(&7, t0));
        t.refused(7, t0);
        assert!(t.deferred(&7, t0 + 9 * S));
        assert!(!t.deferred(&7, t0 + 10 * S));
        assert!(!t.deferred(&8, t0));
    }

    /// ycash6 `Yugen.MempoolHelperFailureIsRemembered`, `MempoolLocalHelperFaultIsNotRemembered`,
    /// `MempoolModuleFaultIsNotJudged`, `MempoolBundleSkipsIsRemembered` (the policy half).
    #[test]
    fn judgement_follows_ycashd() {
        let j = |end, peer| judge(&end, peer);
        assert_eq!(
            j(CheckEnd::Refused, true),
            Judgement {
                remembered: true,
                judged: true
            }
        );
        assert_eq!(
            j(CheckEnd::HelperFailed(Fault::None), true),
            Judgement {
                remembered: true,
                judged: true
            }
        );
        assert_eq!(
            j(CheckEnd::HelperFailed(Fault::None), false),
            Judgement {
                remembered: false,
                judged: false
            },
            "the node's own transaction is never refused by a failure"
        );
        assert_eq!(
            j(CheckEnd::HelperFailed(Fault::Timeout), true),
            Judgement {
                remembered: false,
                judged: true
            }
        );
        assert_eq!(
            j(CheckEnd::HelperFailed(Fault::NotRun), true),
            Judgement {
                remembered: false,
                judged: false
            }
        );
        assert_eq!(
            j(CheckEnd::NodeFault, true),
            Judgement {
                remembered: false,
                judged: false
            }
        );
    }

    #[test]
    fn relay_order_puts_yugen_parents_first() {
        let mut batch = vec![("child", 2u64), ("plain", 0), ("parent", 1)];
        relay_order(&mut batch, |t| t.1);
        assert_eq!(
            batch.iter().map(|t| t.0).collect::<Vec<_>>(),
            ["plain", "parent", "child"]
        );
    }

    #[test]
    fn leaf_pool_cap_as_ycashd() {
        assert_eq!(DEFAULT_LEAF_POOL_BYTES, 16_000_000);
        assert!(!leaf_pool_full(0, 1_410_000, DEFAULT_LEAF_POOL_BYTES));
        assert!(!leaf_pool_full(10, 10, 20)); // exactly at the cap
        assert!(leaf_pool_full(11, 10, 20));
        assert!(leaf_pool_full(0, 2, 1)); // below one leaf: bundles only
        assert!(!leaf_pool_full(u64::MAX, u64::MAX, 0)); // 0: no cap
        assert!(leaf_pool_full(u64::MAX, 1, u64::MAX - 1));
    }
}
