//! The bounded caches around the verifiers (ycashd `src/yugen/state.cpp`, review M-4).
//!
//! - [`Verifiers`]: the verified-proof cache shared by the mempool and block verifiers. A leaf
//!   verified once (50,000 entries, ycashd `VERIFIED_MAX`) and a bundle verified once (4,096,
//!   `BUNDLE_OK_MAX`) are not verified again when their block connects. The keys cover every
//!   input of the check and the verifier options, so a hit returns exactly what a fresh run
//!   would (the verifiers are pure functions of their input).
//! - [`RefusalCache`]: the mempool's refusals of candidates by everything they carry, proofs
//!   included, at one tip (20,000, `REFUSED_CACHE_MAX`), emptied whenever the tip moves; the
//!   admission rule is ycashd's `CheckMempoolTx` ([`RefusalCache::admits`]).
//!
//! Only accepts enter [`Verifiers`]; no failure is ever remembered as a verdict.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::verify::bundle::{self, BundleAccept, BundleInput};
use crate::verify::leaf::{self, LeafInput};
use crate::verify::root::RootConfig;
use crate::verify::{Fault, Outcome, DEFAULT_MEMPOOL_VERIFY_TIMEOUT, DEFAULT_VERIFY_TIMEOUT};

/// Verified leaf requests kept (ycashd `VERIFIED_MAX`).
pub const VERIFIED_MAX: usize = 50_000;

/// Verified bundle results kept (ycashd `BUNDLE_OK_MAX`).
pub const BUNDLE_OK_MAX: usize = 4_096;

/// Mempool refusals kept (ycashd `REFUSED_CACHE_MAX`).
pub const REFUSED_CACHE_MAX: usize = 20_000;

/// The longest refusal reason kept (ycashd `REFUSED_REASON_MAX`).
pub const REFUSED_REASON_MAX: usize = 200;

/// A bounded map, oldest insertion out first (ycashd `BoundedMap`).
#[derive(Clone, Debug)]
pub struct BoundedMap<K: Ord + Clone, V> {
    max: usize,
    map: BTreeMap<K, V>,
    order: VecDeque<K>,
}

impl<K: Ord + Clone, V> BoundedMap<K, V> {
    /// An empty map holding at most `max` entries.
    pub fn new(max: usize) -> Self {
        BoundedMap {
            max,
            map: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Inserts or replaces; a new key may push the oldest out.
    pub fn put(&mut self, k: K, v: V) {
        if self.map.insert(k.clone(), v).is_none() {
            self.order.push_back(k);
        }
        while self.order.len() > self.max {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
    }

    /// The value of `k`, if kept.
    pub fn get(&self, k: &K) -> Option<&V> {
        self.map.get(k)
    }

    /// Removes `k`.
    pub fn erase(&mut self, k: &K) {
        if self.map.remove(k).is_some() {
            self.order.retain(|x| x != k);
        }
    }

    /// Removes everything.
    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether the map is empty.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Where a verification is asked for: it decides the root verification's timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    /// A block's transaction (`-yugenverifytimeout`).
    Block,
    /// A mempool candidate (`-yugenmempoolverifytimeout`, review M-2).
    Mempool,
}

/// The verifiers' configuration (the node's `yugen` section; ycashd's `-yugenbplan`,
/// `-yugenverifytimeout`, `-yugenmempoolverifytimeout`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// How System B root verifications run.
    pub root: RootConfig,
    /// The root verification timeout for a block.
    pub verify_timeout: Duration,
    /// The root verification timeout for a mempool candidate.
    pub mempool_verify_timeout: Duration,
}

impl Config {
    /// The defaults, with root verification by `root`.
    pub fn new(root: RootConfig) -> Self {
        Config {
            root,
            verify_timeout: DEFAULT_VERIFY_TIMEOUT,
            mempool_verify_timeout: DEFAULT_MEMPOOL_VERIFY_TIMEOUT,
        }
    }

    fn timeout(&self, ctx: Context) -> Duration {
        match ctx {
            Context::Block => self.verify_timeout,
            // At most the block's timeout (ycashd's override takes the mempool value as given).
            Context::Mempool => self.mempool_verify_timeout,
        }
    }
}

/// The verifiers with their shared verified-proof cache: one per node, used by both the
/// mempool and the block verifier.
#[derive(Debug)]
pub struct Verifiers {
    config: Config,
    leaves: Mutex<BoundedMap<[u8; 32], ()>>,
    bundles: Mutex<BoundedMap<[u8; 32], BundleAccept>>,
}

impl Verifiers {
    /// Verifiers configured by `config`, with empty caches.
    pub fn new(config: Config) -> Self {
        Verifiers {
            config,
            leaves: Mutex::new(BoundedMap::new(VERIFIED_MAX)),
            bundles: Mutex::new(BoundedMap::new(BUNDLE_OK_MAX)),
        }
    }

    /// The configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// [`leaf::verify`], answered from the cache when these exact inputs verified before.
    pub fn verify_leaf(&self, input: &LeafInput) -> Outcome<()> {
        let key = input.cache_key();
        if lock(&self.leaves).get(&key).is_some() {
            return Outcome::Accept(());
        }
        let o = leaf::verify(input);
        if matches!(o, Outcome::Accept(())) {
            lock(&self.leaves).put(key, ());
        }
        o
    }

    /// [`bundle::verify`], answered from the cache when these exact inputs verified before.
    pub fn verify_bundle(&self, input: &BundleInput, ctx: Context) -> Outcome<BundleAccept> {
        let key = input.cache_key(&self.config.root);
        if let Some(hit) = lock(&self.bundles).get(&key) {
            return Outcome::Accept(hit.clone());
        }
        let o = bundle::verify(input, &self.config.root, self.config.timeout(ctx));
        if let Outcome::Accept(a) = &o {
            lock(&self.bundles).put(key, a.clone());
        }
        o
    }

    /// The number of cached leaf and bundle results.
    pub fn cached(&self) -> (usize, usize) {
        (lock(&self.leaves).len(), lock(&self.bundles).len())
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The mempool's refusal cache (ycashd `g_refused`, review item 4): one copy replayed from many
/// peers is judged once per tip; a copy with other proofs has another key.
#[derive(Debug)]
pub struct RefusalCache {
    tip: Option<[u8; 32]>,
    map: BoundedMap<[u8; 32], String>,
}

impl Default for RefusalCache {
    fn default() -> Self {
        RefusalCache {
            tip: None,
            map: BoundedMap::new(REFUSED_CACHE_MAX),
        }
    }
}

impl RefusalCache {
    /// The key of a candidate (ycashd `RefusalKey`): the tip, the txid, the authorizing data
    /// digest and every proof the candidate carries (a leaf's two, or a bundle's sidecar entry).
    pub fn key(tip: &[u8; 32], txid: &[u8; 32], auth_digest: &[u8], proofs: &[&[u8]]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"kogany-yugen refusal v1");
        for part in [&tip[..], &txid[..], auth_digest] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part);
        }
        h.update((proofs.len() as u64).to_le_bytes());
        for p in proofs {
            h.update((p.len() as u64).to_le_bytes());
            h.update(p);
        }
        h.finalize().into()
    }

    /// Moves the cache to `tip`, emptying it when the tip changed (ycashd empties it on every
    /// connect and disconnect: the tip in the key alone would bring an entry back after a
    /// reorganisation to the same tip).
    pub fn set_tip(&mut self, tip: [u8; 32]) {
        if self.tip != Some(tip) {
            self.map.clear();
            self.tip = Some(tip);
        }
    }

    /// The remembered refusal reason of `key`, answered only for a peer's candidate (the node's
    /// own transactions are always checked).
    pub fn get(&self, key: &[u8; 32], from_peer: bool) -> Option<&str> {
        from_peer
            .then(|| self.map.get(key).map(String::as_str))
            .flatten()
    }

    /// Whether `outcome` is remembered (ycashd `CheckMempoolTx`): a refusal always; a failure
    /// only when the verifier ran on the bytes and failed (a panic, a bad exit, a malformed
    /// answer) and the candidate came from a peer; never a timeout or a failure in which the
    /// verifier never ran (node-local, retried), so a transient fault never blocks this node's
    /// own transaction.
    pub fn admits<T>(outcome: &Outcome<T>, from_peer: bool) -> bool {
        match outcome {
            Outcome::Accept(_) => false,
            Outcome::Reject(_) => true,
            Outcome::Failure(f) => from_peer && f.fault == Fault::None,
        }
    }

    /// Remembers `reason` for `key` when [`RefusalCache::admits`] says so; the reason is cut to
    /// [`REFUSED_REASON_MAX`] bytes at a character boundary.
    pub fn record<T>(
        &mut self,
        key: [u8; 32],
        outcome: &Outcome<T>,
        from_peer: bool,
        reason: &str,
    ) {
        if Self::admits(outcome, from_peer) {
            let mut end = reason.len().min(REFUSED_REASON_MAX);
            while !reason.is_char_boundary(end) {
                end = end.saturating_sub(1);
            }
            self.map
                .put(key, reason.get(..end).unwrap_or_default().to_string());
        }
    }

    /// The number of remembered refusals.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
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
    use crate::verify::{Failure, Reject};

    /// ycash6 `Yugen.BundleCacheKeyHasVerifierOptions`: the root verifier's configuration is
    /// part of a bundle result's key, as every input is.
    #[test]
    fn bundle_cache_key_has_verifier_options() {
        let input = BundleInput {
            bundle: vec![0x80, 1],
            height: 33,
            branch_id: crate::params::BRANCH_ID,
            network: 2,
            activation: 16,
            mode: 0,
            proof_a: vec![1],
            proof_b: vec![2],
            check_proofs: true,
            stub: false,
            applied: None,
        };
        let root = |plan: &str| RootConfig {
            program: "koganyd".into(),
            prefix_args: vec![],
            plan: Some(plan.into()),
        };
        let k = input.cache_key(&root("/a"));
        assert_eq!(k, input.cache_key(&root("/a")));
        assert_ne!(k, input.cache_key(&root("/b")));
        let mut other = input.clone();
        other.applied = Some(vec![true]);
        assert_ne!(k, other.cache_key(&root("/a")), "the mask is in the key");
        other = input.clone();
        other.stub = true;
        assert_ne!(
            k,
            other.cache_key(&root("/a")),
            "the stub switch is in the key"
        );
    }

    #[test]
    fn bounded_map_drops_the_oldest() {
        let mut m = BoundedMap::new(2);
        m.put(1, "a");
        m.put(2, "b");
        m.put(1, "a2");
        m.put(3, "c");
        assert_eq!(
            (m.get(&1), m.get(&2), m.get(&3)),
            (None, Some(&"b"), Some(&"c"))
        );
        m.erase(&2);
        assert_eq!(m.len(), 1);
        m.clear();
        assert!(m.is_empty());
    }

    #[test]
    fn refusal_cache_follows_ycashd() {
        let rej: Outcome<()> = Outcome::Reject(Reject {
            reason: "proof A: x".into(),
            proofs_bound: false,
        });
        let fail = |fault| -> Outcome<()> {
            Outcome::Failure(Failure {
                reason: "FAIL".into(),
                fault,
            })
        };
        assert!(RefusalCache::admits(&rej, false) && RefusalCache::admits(&rej, true));
        assert!(RefusalCache::admits(&fail(Fault::None), true));
        assert!(!RefusalCache::admits(&fail(Fault::None), false));
        assert!(!RefusalCache::admits(&fail(Fault::Timeout), true));
        assert!(!RefusalCache::admits(&fail(Fault::NotRun), true));
        assert!(!RefusalCache::admits(&Outcome::Accept(()), true));
        // Judged: everything but "never ran".
        assert!(fail(Fault::Timeout).judged() && fail(Fault::None).judged() && rej.judged());
        assert!(!fail(Fault::NotRun).judged());

        let mut c = RefusalCache::default();
        c.set_tip([1; 32]);
        let k = RefusalCache::key(&[1; 32], &[2; 32], b"auth", &[b"pa", b"pb"]);
        let other = RefusalCache::key(&[1; 32], &[2; 32], b"auth", &[b"pa", b"pB"]);
        assert_ne!(k, other, "a copy with other proofs has another key");
        c.record(k, &rej, true, &"x".repeat(300));
        assert_eq!(c.get(&k, true).map(str::len), Some(REFUSED_REASON_MAX));
        assert_eq!(
            c.get(&k, false),
            None,
            "the node's own transaction is always checked"
        );
        c.set_tip([1; 32]);
        assert_eq!(c.len(), 1);
        c.set_tip([3; 32]);
        assert!(c.is_empty(), "a new tip empties the cache");
    }
}
