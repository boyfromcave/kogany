//! Per-IP peer misbehavior scores, and the bans they lead to.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex},
};

#[cfg(feature = "ycash")]
use crate::protocol::external::canonical_peer_addr;
use crate::{
    config::UnconditionalPeers, constants, protocol::external::canonical_ip, BannedIps,
    PeerSocketAddr,
};

/// Records peer misbehavior and bans an IP address once its score reaches
/// [`MAX_PEER_MISBEHAVIOR_SCORE`](constants::MAX_PEER_MISBEHAVIOR_SCORE).
///
/// A report updates the score in place and returns: it never waits, and it is never
/// dropped. Only the report that crosses the threshold does more work, by adding the
/// IP address to the shared [`BannedIps`] list. The peer set watches that list and
/// disconnects the IP's peers, and the address book stops dialing and gossiping it.
///
/// Scores are kept per IP address, like bans, so a peer can't reset its score by
/// reconnecting from another port. Configured unconditional peers are never scored.
///
/// The handle is cheap to clone, so every component that reports misbehavior can hold
/// a copy.
#[derive(Clone, Debug)]
pub struct MisbehaviorReporter {
    /// Scores of IP addresses that have misbehaved since they last reached the ban
    /// threshold.
    scores: Arc<Mutex<ScoreTable>>,

    /// The ban list shared with the address book and the peer set.
    bans: BannedIps,

    /// Peers that are never scored or banned.
    unconditional_peers: UnconditionalPeers,

    /// kogany: the scores of local peers, which are never banned.
    #[cfg(feature = "ycash")]
    local_scores: Arc<Mutex<LocalScores>>,

    /// kogany: closes the connection of a local peer.
    #[cfg(feature = "ycash")]
    peer_registry: Option<crate::peer_registry::PeerRegistry>,
}

impl MisbehaviorReporter {
    /// Returns a reporter that bans IP addresses in `bans`, and never scores
    /// `unconditional_peers`.
    pub fn new(bans: BannedIps, unconditional_peers: UnconditionalPeers) -> Self {
        Self {
            scores: Default::default(),
            bans,
            unconditional_peers,
            #[cfg(feature = "ycash")]
            local_scores: Default::default(),
            #[cfg(feature = "ycash")]
            peer_registry: None,
        }
    }

    /// kogany: attaches the registry that closes a local peer's connection.
    #[cfg(feature = "ycash")]
    pub(crate) fn with_peer_registry(
        mut self,
        peer_registry: Option<crate::peer_registry::PeerRegistry>,
    ) -> Self {
        self.peer_registry = peer_registry;
        self
    }

    /// Adds `score_increment` to the misbehavior score of `addr`'s IP address, and bans
    /// the IP address if its score reaches the ban threshold.
    ///
    /// Reports for an IP address that is already banned are scored like any other,
    /// rather than checked against the ban list first. Banned peers are disconnected,
    /// so those reports only come from work that was in flight when the ban happened,
    /// and banning the IP address again changes nothing.
    pub fn report(&self, addr: PeerSocketAddr, score_increment: u32) {
        let ip = canonical_ip(addr.ip());

        if score_increment == 0 {
            return;
        }

        if self.unconditional_peers.contains(ip) {
            tracing::debug!(
                score_increment,
                "ignored misbehavior report for an unconditional peer"
            );
            metrics::counter!("address_book.misbehavior.unconditional_ignored.total").increment(1);
            return;
        }

        #[cfg(not(feature = "ycash"))]
        let reached_ban_threshold = self
            .scores
            .lock()
            .expect("score table lock should not be poisoned")
            .add(ip, score_increment);

        #[cfg(feature = "ycash")]
        if crate::ycash::is_local(ip) {
            self.report_local_peer(addr, score_increment);
            return;
        }

        // Ycash (S5): ycashd's line for the same event (`src/main.cpp:2720` `Misbehaving`), which
        // the shared regtest scripts read from the log.
        #[cfg(feature = "ycash")]
        let reached_ban_threshold = {
            let (previous, reached) = {
                let mut scores = self
                    .scores
                    .lock()
                    .expect("score table lock should not be poisoned");
                (scores.get(ip), scores.add(ip, score_increment))
            };
            // Late reports on an IP that is banned already are no new event.
            if reached && !self.bans.contains(ip) {
                log_ban_threshold(addr, previous, previous.saturating_add(score_increment));
            }
            reached
        };

        // The ban list is the record of a banned IP from now on.
        if reached_ban_threshold && self.bans.insert(ip) {
            metrics::counter!("address_book.misbehavior.banned.total").increment(1);
            tracing::warn!(
                score_increment,
                "banned the IP address of a misbehaving peer"
            );
        }
    }

    /// Ycash: ycashd disconnects a local peer at the ban threshold and does not ban it
    /// (`src/main.cpp:9507-9508`, `CNetAddr::IsLocal`). Its score is its address's own, since the
    /// nodes of one host share an IP address, and is kept.
    #[cfg(feature = "ycash")]
    fn report_local_peer(&self, addr: PeerSocketAddr, score_increment: u32) {
        let previous = self
            .local_scores
            .lock()
            .expect("local score lock should not be poisoned")
            .add(addr, score_increment);
        self.disconnect_local_peer(addr, previous, previous.saturating_add(score_increment));
    }

    /// Ycash: closes a new connection of a local peer whose score is at the ban threshold.
    #[cfg(feature = "ycash")]
    pub(crate) fn recheck_local_peer(&self, addr: PeerSocketAddr) {
        if crate::ycash::is_local(addr.ip()) {
            let score = self.peer_score(addr);
            self.disconnect_local_peer(addr, score, score);
        }
    }

    #[cfg(feature = "ycash")]
    fn disconnect_local_peer(&self, addr: PeerSocketAddr, previous: u32, score: u32) {
        if score < constants::MAX_PEER_MISBEHAVIOR_SCORE {
            return;
        }
        let addr = canonical_peer_addr(addr);
        log_ban_threshold(addr, previous, score);
        tracing::info!("Warning: not banning local peer {}!", addr);
        if let Some(registry) = self.peer_registry.as_ref() {
            registry.disconnect(addr);
        }
    }

    /// Ycash: the misbehavior score of the peer at `addr`: a local peer's own, or its IP's.
    #[cfg(feature = "ycash")]
    pub fn peer_score(&self, addr: PeerSocketAddr) -> u32 {
        if crate::ycash::is_local(addr.ip()) {
            return self
                .local_scores
                .lock()
                .expect("local score lock should not be poisoned")
                .get(addr);
        }
        self.score(addr.ip())
    }

    /// Returns the misbehavior score of `ip`, or zero if it has none.
    ///
    /// Reaching the ban threshold clears the score. A banned IP address only has a
    /// score again if it is reported after its ban.
    pub fn score(&self, ip: IpAddr) -> u32 {
        self.scores
            .lock()
            .expect("score table lock should not be poisoned")
            .get(canonical_ip(ip))
    }

    /// Runs `f` with read access to every misbehavior score, under one lock.
    ///
    /// Use this to check many addresses at once. Reports wait while `f` runs, so keep
    /// it to score lookups. `f` must not report misbehavior: the lock is not reentrant.
    pub(crate) fn with_scores<T>(&self, f: impl FnOnce(&Scores<'_>) -> T) -> T {
        let table = self
            .scores
            .lock()
            .expect("score table lock should not be poisoned");
        f(&Scores { table: &table })
    }

    /// Returns the ban list this reporter bans IP addresses in.
    pub(crate) fn bans(&self) -> BannedIps {
        self.bans.clone()
    }

    /// Returns whether `ip` is banned.
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.bans.contains(ip)
    }
}

/// Read access to the misbehavior scores, from [`MisbehaviorReporter::with_scores`].
pub(crate) struct Scores<'a> {
    /// The locked score table.
    table: &'a ScoreTable,
}

impl Scores<'_> {
    /// Returns whether `ip` has a misbehavior score.
    pub(crate) fn is_scored(&self, ip: IpAddr) -> bool {
        self.table.get(canonical_ip(ip)) != 0
    }
}

#[cfg(feature = "ycash")]
fn log_ban_threshold(addr: PeerSocketAddr, previous: u32, score: u32) {
    tracing::info!(
        "Misbehaving: {} ({} -> {}) BAN THRESHOLD EXCEEDED",
        canonical_peer_addr(addr),
        previous,
        score,
    );
}

/// Ycash: a bounded table of the scores of local peers, by address and port. It forgets the
/// address that was scored first when it is full.
#[cfg(feature = "ycash")]
#[derive(Debug, Default)]
struct LocalScores(indexmap::IndexMap<PeerSocketAddr, u32>);

#[cfg(feature = "ycash")]
impl LocalScores {
    /// Adds `score_increment` to the score of `addr`, and returns the score before it.
    fn add(&mut self, addr: PeerSocketAddr, score_increment: u32) -> u32 {
        let score = self.0.entry(canonical_peer_addr(addr)).or_insert(0);
        let previous = *score;
        *score = previous.saturating_add(score_increment);
        if self.0.len() > constants::MAX_BANNED_IPS {
            self.0.shift_remove_index(0);
        }
        previous
    }

    fn get(&self, addr: PeerSocketAddr) -> u32 {
        self.0.get(&canonical_peer_addr(addr)).copied().unwrap_or(0)
    }
}

/// A bounded table of misbehavior scores below the ban threshold.
///
/// Peers choose their IP addresses, so the table keeps at most
/// [`MAX_BANNED_IPS`](constants::MAX_BANNED_IPS) of them, and forgets the IP address
/// that was scored first when it is full.
#[derive(Debug, Default)]
struct ScoreTable {
    /// The score of each IP address.
    scores: HashMap<IpAddr, u32>,

    /// The scored IP addresses in the order they were first scored.
    insertion_order: VecDeque<IpAddr>,
}

impl ScoreTable {
    /// Adds `score_increment` to the score of `ip`.
    ///
    /// Returns `true` if this reaches the ban threshold. The IP address is then removed
    /// from the table, so it reaches the threshold only once.
    fn add(&mut self, ip: IpAddr, score_increment: u32) -> bool {
        let score = self.scores.entry(ip).or_insert_with(|| {
            self.insertion_order.push_back(ip);
            0
        });
        *score = score.saturating_add(score_increment);

        if *score >= constants::MAX_PEER_MISBEHAVIOR_SCORE {
            self.remove(ip);
            return true;
        }

        if self.scores.len() > constants::MAX_BANNED_IPS {
            let oldest = self
                .insertion_order
                .pop_front()
                .expect("the insertion order has an entry for every scored IP");
            self.scores.remove(&oldest);
        }

        false
    }

    /// Returns the score of `ip`, or zero if it has none.
    fn get(&self, ip: IpAddr) -> u32 {
        self.scores.get(&ip).copied().unwrap_or(0)
    }

    /// Removes `ip` and its score.
    fn remove(&mut self, ip: IpAddr) {
        if self.scores.remove(&ip).is_some() {
            self.insertion_order.retain(|scored_ip| *scored_ip != ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;

    fn reporter() -> MisbehaviorReporter {
        MisbehaviorReporter::new(BannedIps::default(), UnconditionalPeers::default())
    }

    fn peer_addr(ip: [u8; 4], port: u16) -> PeerSocketAddr {
        SocketAddr::from((ip, port)).into()
    }

    /// Scores add up per IP address across ports, and the report that reaches the
    /// threshold bans the IP and clears its score.
    #[test]
    fn scores_add_up_per_ip_until_the_ban() {
        let reporter = reporter();
        let first_port = peer_addr([1, 0, 0, 1], 8233);
        let second_port = peer_addr([1, 0, 0, 1], 51234);
        let other_ip = peer_addr([1, 0, 0, 2], 8233);

        reporter.report(first_port, 40);
        reporter.report(second_port, 40);
        reporter.report(other_ip, 40);
        assert_eq!(reporter.score(first_port.ip()), 80);
        assert!(!reporter.is_banned(first_port.ip()));

        reporter.report(second_port, 20);
        assert!(reporter.is_banned(first_port.ip()));
        assert_eq!(reporter.score(first_port.ip()), 0);

        assert_eq!(reporter.score(other_ip.ip()), 40);
        assert!(!reporter.is_banned(other_ip.ip()));
    }

    /// Reports that arrive after a ban keep the IP banned, and reaching the threshold
    /// again doesn't notify ban watchers a second time.
    #[test]
    fn reports_after_the_ban_do_not_ban_again() {
        let reporter = reporter();
        let addr = peer_addr([1, 0, 0, 1], 8233);
        let mut ban_changes = reporter.bans().subscribe();

        reporter.report(addr, constants::MAX_PEER_MISBEHAVIOR_SCORE);
        assert!(reporter.is_banned(addr.ip()));
        assert!(ban_changes
            .has_changed()
            .expect("the reporter holds the sender"));
        ban_changes.mark_unchanged();

        reporter.report(addr, 1);
        assert_eq!(reporter.score(addr.ip()), 1);

        reporter.report(addr, constants::MAX_PEER_MISBEHAVIOR_SCORE);
        assert!(reporter.is_banned(addr.ip()));
        assert_eq!(reporter.score(addr.ip()), 0);
        assert!(!ban_changes
            .has_changed()
            .expect("the reporter holds the sender"));
    }

    /// An IPv4-mapped IPv6 report scores and bans the canonical IPv4 address that the
    /// handshake and the address book use.
    #[test]
    fn ipv4_mapped_reports_score_the_canonical_ip() {
        let reporter = reporter();
        let mapped = PeerSocketAddr::from(SocketAddr::new(
            Ipv4Addr::new(1, 0, 0, 1).to_ipv6_mapped().into(),
            8233,
        ));

        reporter.report(mapped, 1);
        assert_eq!(reporter.score(Ipv4Addr::new(1, 0, 0, 1).into()), 1);

        reporter.report(mapped, constants::MAX_PEER_MISBEHAVIOR_SCORE);
        assert!(reporter.is_banned(Ipv4Addr::new(1, 0, 0, 1).into()));
    }

    /// Score lookups match the canonical IP of a scored address, and miss IPs whose
    /// ban cleared their score.
    #[test]
    fn with_scores_looks_up_canonical_scored_ips() {
        let reporter = reporter();
        let localhost = Ipv4Addr::new(1, 0, 0, 1);
        let mapped = PeerSocketAddr::from(SocketAddr::new(localhost.to_ipv6_mapped().into(), 8233));
        let banned = peer_addr([1, 0, 0, 2], 8233);
        let unscored = peer_addr([1, 0, 0, 3], 8233);

        reporter.report(mapped, 1);
        reporter.report(banned, constants::MAX_PEER_MISBEHAVIOR_SCORE);

        reporter.with_scores(|scores| {
            assert!(scores.is_scored(localhost.into()));
            assert!(scores.is_scored(mapped.ip()));
            assert!(!scores.is_scored(banned.ip()));
            assert!(!scores.is_scored(unscored.ip()));
        });
    }

    /// Reports from many threads at once all count: none of them is dropped.
    #[test]
    fn concurrent_reports_are_not_dropped() {
        // 99 reports in total: one short of the ban threshold, which would clear the score.
        const THREADS: u32 = 9;
        const REPORTS_PER_THREAD: u32 = 11;
        const _: () = assert!(THREADS * REPORTS_PER_THREAD < constants::MAX_PEER_MISBEHAVIOR_SCORE);

        let reporter = reporter();
        let addr = peer_addr([1, 0, 0, 1], 8233);

        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    for _ in 0..REPORTS_PER_THREAD {
                        reporter.report(addr, 1);
                    }
                });
            }
        });

        assert_eq!(reporter.score(addr.ip()), THREADS * REPORTS_PER_THREAD);
    }

    /// The table forgets the IP address scored first once it holds too many.
    #[test]
    fn score_table_is_bounded() {
        let mut table = ScoreTable::default();
        let ip = |index: usize| -> IpAddr {
            let index = u32::try_from(index).expect("the table bound fits in a u32");
            Ipv4Addr::from(index).into()
        };

        for index in 0..=constants::MAX_BANNED_IPS {
            assert!(!table.add(ip(index), 1));
        }

        assert_eq!(table.scores.len(), constants::MAX_BANNED_IPS);
        assert_eq!(table.insertion_order.len(), constants::MAX_BANNED_IPS);
        assert_eq!(table.get(ip(0)), 0, "the first scored IP is forgotten");
        assert_eq!(table.get(ip(constants::MAX_BANNED_IPS)), 1);
    }

    /// Ycash: the nodes of one host share an IP address and no score, and a local peer keeps its
    /// score at the threshold.
    #[cfg(feature = "ycash")]
    #[test]
    fn local_peers_have_their_own_scores() {
        let reporter = reporter();
        let first = peer_addr([127, 0, 0, 1], 18344);
        let second = peer_addr([127, 0, 0, 1], 18345);

        reporter.report(first, 60);
        reporter.report(second, 60);
        assert_eq!(reporter.peer_score(first), 60);
        assert_eq!(reporter.peer_score(second), 60);

        reporter.report(first, 60);
        assert_eq!(reporter.peer_score(first), 120);
        assert_eq!(reporter.peer_score(second), 60);
        assert!(!reporter.is_banned(first.ip()));

        let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), 18345);
        assert_eq!(reporter.peer_score(mapped.into()), 60);
    }
}
