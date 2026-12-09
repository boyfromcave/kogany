//! Long-lived root verifiers (`yugen.bundle_workers`; ycashd's `-yugenbundleworkers`, ycash6
//! PR #219): `koganyd yugen-verify-root serve <plan> 2 0`, each loading System B's plan once
//! (about 9.6 GB; the load is about 14 s of a 17 s one-shot check) and answering one request at
//! a time on its standard input with the line the one-shot child prints.
//!
//! The answer is mapped exactly as the one-shot child's output is ([`super::outcome`]): `ACCEPT
//! <label>` accepts, `REJECT <label>: <reason>` rejects, anything else is a failure. A worker that
//! never says `READY` (no plan, a crash while loading) is a failure in which the verifier never
//! ran ([`Fault::NotRun`]); one that dies or runs out of time on a request is killed, that check
//! is a failure, and the worker is started again on its next use. A failure is never a pass.
//!
//! The request is one line, `<id> <t|t0> <digest hex|-> <wire form hex>`, and the answer is
//! `<id> <line>`: an answer whose id is not the request's (a stray line on the worker's output)
//! is a failure and the worker is killed, so no answer is ever read as another proof's. A panic
//! ends the worker. A worker exits at the end of its standard input, so the workers end with the
//! node, whatever way the node ends (after its current plan load or request).

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::{outcome, RootConfig, ROOT_RATE, SUBCOMMAND};
use crate::verify::{Fault, Why, HELPER_NOT_RUN};

/// The argument after [`SUBCOMMAND`] that starts a long-lived worker.
pub const SERVE: &str = "serve";

/// The line a worker prints once its plan is loaded.
pub const READY: &str = "READY";

/// The most workers a node runs (each holds about 9.6 GB), as ycashd caps `-yugenbundleworkers`.
pub const MAX_WORKERS: usize = 8;

/// The time a worker started at node startup has for its plan load (about 14 s on an idle
/// machine, 40 – 48 s seen on a loaded node), whatever the verification timeouts are.
pub const WARM_LOAD_TIMEOUT: Duration = Duration::from_secs(600);

/// One started worker.
struct Worker {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    /// The id of the last request.
    next: u64,
}

impl Worker {
    /// Starts a worker and waits up to `load` for its `READY`. `Err` is the reason it never
    /// became ready (it is killed).
    fn start(cfg: &RootConfig, plan: &std::path::Path, load: Duration) -> Result<Worker, String> {
        let mut child = Command::new(&cfg.program)
            .args(&cfg.prefix_args)
            .arg(SUBCOMMAND)
            .arg(SERVE)
            .arg(plan)
            .arg(ROOT_RATE.to_string())
            .arg("0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn failed: {e}"))?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("no pipes".into());
        };
        let (tx, lines) = mpsc::channel();
        let reader = std::thread::Builder::new()
            .name("yugen-root-worker".into())
            .spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
        let w = Worker {
            child,
            stdin,
            lines,
            next: 0,
        };
        if let Err(e) = reader {
            return Err(format!("reader thread: {e}"));
        }
        // On every error path `w` is dropped, which kills it.
        let why = match w.lines.recv_timeout(load) {
            Ok(l) if l == READY => return Ok(w),
            Ok(l) => format!("serve: {l}"),
            Err(RecvTimeoutError::Timeout) => "serve: no READY in time".into(),
            Err(RecvTimeoutError::Disconnected) => "serve: exited before READY".into(),
        };
        Err(why)
    }

    fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A slot: a ready worker, or none (not started yet, or dead: started on its next use).
type Slot = Option<Worker>;

/// A bounded set of long-lived root verifiers for one [`RootConfig`].
pub struct RootPool {
    cfg: RootConfig,
    /// Idle slots; a caller takes one and gives it back. Fewer than `size` while busy or loading.
    idle: Mutex<VecDeque<Slot>>,
    free: Condvar,
}

impl RootPool {
    /// A pool of `workers` (at most [`MAX_WORKERS`]) for `cfg`, none started.
    pub fn new(cfg: RootConfig, workers: usize) -> Arc<RootPool> {
        let n = workers.min(MAX_WORKERS);
        Arc::new(RootPool {
            cfg,
            idle: Mutex::new((0..n).map(|_| None).collect()),
            free: Condvar::new(),
        })
    }

    /// The configuration the workers serve.
    pub fn config(&self) -> &RootConfig {
        &self.cfg
    }

    /// Starts the idle workers that are not running, one after another on a background thread
    /// (one plan load at a time), allowing `load` for each plan (node startup). A worker that
    /// does not load stays unstarted and is tried again on its next use. Each slot is back in
    /// the pool as soon as its worker is ready, so checks are served while the rest load.
    pub fn warm(self: &Arc<Self>, load: Duration) {
        let mut g = self.idle.lock().unwrap_or_else(|p| p.into_inner());
        let cold = g.iter().filter(|s| s.is_none()).count();
        g.retain(|s| s.is_some());
        drop(g);
        let pool = Arc::clone(self);
        let warm = move || {
            for _ in 0..cold {
                let w = pool
                    .cfg
                    .plan
                    .as_deref()
                    .and_then(|p| Worker::start(&pool.cfg, p, load).ok());
                pool.give_back(w);
            }
        };
        // Without a thread the slots go back unstarted (started on first use): none is lost.
        if std::thread::Builder::new()
            .name("yugen-root-warm".into())
            .spawn(warm)
            .is_err()
        {
            for _ in 0..cold {
                self.give_back(None);
            }
        }
    }

    fn give_back(&self, slot: Slot) {
        self.idle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push_back(slot);
        self.free.notify_one();
    }

    /// Takes an idle slot, preferring a ready worker, waiting up to `wait`.
    fn take(&self, deadline: Instant) -> Option<Slot> {
        let mut g = self.idle.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(i) = g.iter().position(Option::is_some) {
                return g.remove(i);
            }
            if let Some(s) = g.pop_front() {
                return Some(s);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            g = self
                .free
                .wait_timeout(g, left)
                .map(|(g, _)| g)
                .unwrap_or_else(|p| p.into_inner().0);
        }
    }

    /// One root verification on a worker: the one-shot child's result for the same input.
    /// `timeout` bounds the wait for a free worker and a cold worker's plan load together, and,
    /// from the moment a worker is ready, the verification itself (as ycashd's bundle workers).
    pub(crate) fn verify(
        &self,
        top0: bool,
        stmt: Option<&[u8; 32]>,
        blob: &[u8],
        timeout: Duration,
    ) -> Result<(), Why> {
        let not_run = |m: String| Why {
            msg: format!("{HELPER_NOT_RUN}{m}"),
            fault: Fault::NotRun,
        };
        let plan = self
            .cfg
            .plan
            .as_deref()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or("FAIL no yugen.b_plan")?;
        // A timeout too large for the clock waits as long as the clock allows.
        let now = Instant::now();
        let deadline = now
            .checked_add(timeout)
            .or_else(|| now.checked_add(Duration::from_secs(86_400 * 365)))
            .unwrap_or(now);
        let Some(slot) = self.take(deadline) else {
            return Err(not_run("no root worker free".into()));
        };
        let live = slot.and_then(|mut w| w.alive().then_some(w));
        let mut w = match live {
            Some(w) => w,
            None => match Worker::start(
                &self.cfg,
                plan,
                deadline.saturating_duration_since(Instant::now()),
            ) {
                Ok(w) => w,
                Err(e) => {
                    self.give_back(None);
                    return Err(not_run(e));
                }
            },
        };
        // A line left over from earlier (never expected) would be read as this answer: drop it.
        while w.lines.try_recv().is_ok() {}
        w.next = w.next.wrapping_add(1);
        let id = w.next.to_string();
        let line = format!(
            "{id} {} {} {}\n",
            if top0 { "t0" } else { "t" },
            stmt.map_or_else(|| "-".to_string(), hex::encode),
            hex::encode(blob)
        );
        if w.stdin
            .write_all(line.as_bytes())
            .and_then(|()| w.stdin.flush())
            .is_err()
        {
            drop(w);
            self.give_back(None);
            return Err(not_run("serve: write failed".into()));
        }
        // The check's own time starts once it holds a ready worker.
        match w.lines.recv_timeout(timeout) {
            Ok(answer) => match answer
                .strip_prefix(id.as_str())
                .and_then(|a| a.strip_prefix(' '))
            {
                Some(a) => {
                    let r = map_answer(a);
                    self.give_back(Some(w));
                    r
                }
                None => {
                    // Not this request's answer: the worker is out of step. A failure.
                    drop(w);
                    self.give_back(None);
                    Err(Why {
                        msg: format!("FAIL b2verify (serve): out of step: {answer}"),
                        fault: Fault::None,
                    })
                }
            },
            Err(e) => {
                // Timed out or died: killed, started again on its next use. A failure.
                drop(w);
                self.give_back(None);
                Err(match e {
                    RecvTimeoutError::Timeout => Why {
                        msg: "timeout".into(),
                        fault: Fault::Timeout,
                    },
                    RecvTimeoutError::Disconnected => Why {
                        msg: "FAIL b2verify (serve): the worker died".into(),
                        fault: Fault::None,
                    },
                })
            }
        }
    }
}

impl RootPool {
    /// [`RootPool::verify`] for callers outside the bundle check (tests, tooling): `Ok`, or the
    /// message and fault, as [`super::verify_root`] answers.
    pub fn verify_root(
        &self,
        top0: bool,
        stmt: Option<&[u8; 32]>,
        blob: &[u8],
        timeout: Duration,
    ) -> Result<(), (String, Fault)> {
        self.verify(top0, stmt, blob, timeout)
            .map_err(|w| (w.msg, w.fault))
    }
}

/// A worker's answer line, read as the one-shot child's output: `ACCEPT …` as exit 0, `REJECT …`
/// as exit 1, anything else a failure.
fn map_answer(line: &str) -> Result<(), Why> {
    let code = if line.starts_with("ACCEPT ") {
        Some(0)
    } else if line.starts_with("REJECT ") {
        Some(1)
    } else {
        None
    };
    outcome(code, line, "").map_err(Why::from)
}

/// The node's pool, set once at startup when `yugen.bundle_workers` is above 0.
static NODE_POOL: OnceLock<Arc<RootPool>> = OnceLock::new();

/// Sets the node's pool to `workers` long-lived verifiers for `cfg` and starts them (each
/// allowed `load` for its plan). The first call wins; returns whether it was this one.
pub fn start_node_pool(cfg: RootConfig, workers: usize, load: Duration) -> bool {
    if workers == 0 {
        return false;
    }
    let pool = RootPool::new(cfg, workers);
    if NODE_POOL.set(Arc::clone(&pool)).is_err() {
        return false;
    }
    pool.warm(load);
    true
}

/// The node's pool, if it serves `cfg` (any other configuration keeps the one-shot child).
pub(crate) fn node_pool_for(cfg: &RootConfig) -> Option<&'static Arc<RootPool>> {
    NODE_POOL.get().filter(|p| p.cfg == *cfg)
}

/// The worker: `serve <plan dir> <rate> <auth mode>`. Loads the plan, prints [`READY`], then
/// answers each request line with the line the one-shot child prints, until its input ends.
/// Exits 2 without `READY` if the plan does not load.
#[allow(clippy::print_stdout)]
pub(super) fn serve_main(args: &[String]) -> i32 {
    use yugen_proof_b2::nodeverify::{Plan, RootVerifier};
    let [plan_dir, rate, mode] = args else {
        println!("FAIL usage: {SUBCOMMAND} {SERVE} <plan dir> <rate> <auth mode>");
        return 2;
    };
    let loaded = (|| {
        let rate: usize = rate.parse().map_err(|_| "rate".to_string())?;
        let mode: u8 = mode.parse().map_err(|_| "auth mode".to_string())?;
        let plan = Plan::load(plan_dir, rate, mode).map_err(|e| format!("plan: {e}"))?;
        RootVerifier::new(plan, super::LEAF_RATE).map_err(|e| format!("root verifier: {e}"))
    })();
    let root = match loaded {
        Ok(r) => r,
        Err(e) => {
            println!("FAIL {}", e.replace('\n', " "));
            return 2;
        }
    };
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{READY}").and_then(|()| out.flush()).is_err() {
        return 2;
    }
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { return 2 };
        // A panic ends the worker (exit 101): the node reads a failure and starts a fresh one.
        let (id, request) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        let answer = serve_one(&root, request);
        if writeln!(out, "{id} {}", answer.replace('\n', " "))
            .and_then(|()| out.flush())
            .is_err()
        {
            return 2;
        }
    }
    0
}

/// One request line: the one-shot child's output line for it.
fn serve_one(root: &yugen_proof_b2::nodeverify::RootVerifier, line: &str) -> String {
    use binius_core::word::Word;
    use yugen_proof_b2::nodeverify::Kind;
    let mut parts = line.split(' ');
    let (Some(kind), Some(digest), Some(blob), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return "FAIL request: <t|t0> <digest|-> <hex>".into();
    };
    let Some(kind) = Kind::parse(kind) else {
        return format!("FAIL kind {kind}: t0 | t");
    };
    let digest = match digest {
        "-" => None,
        h => match hex::decode(h)
            .ok()
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
        {
            Some(d) => Some(d),
            None => return "FAIL digest: 64 hex characters".into(),
        },
    };
    let Ok(blob) = hex::decode(blob) else {
        return "FAIL input: hex".into();
    };
    let (words, proof) = match super::split_wire(&blob) {
        Ok(s) => s,
        Err(e) => return format!("FAIL input: {e}"),
    };
    let inout: Vec<Word> = words
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| Word::from_u64(u64::from_le_bytes(*c)))
        .collect();
    let label = format!("root {kind:?}");
    match root.verify(kind, &inout, proof, digest.as_ref()) {
        Ok(()) => format!("ACCEPT {label}"),
        Err(e) => format!("REJECT {label}: {e}"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn answers_map_as_the_one_shot_output() {
        assert!(map_answer("ACCEPT root Top").is_ok());
        let r = map_answer("REJECT root Top: bad sumcheck").unwrap_err();
        assert_eq!(r.msg, "proof B: REJECT root Top: bad sumcheck");
        for l in [
            "",
            "READY",
            "FAIL panic",
            "FAIL input: hex",
            "ACCEPT",
            "accept root",
        ] {
            let w = map_answer(l).unwrap_err();
            assert!(w.msg.starts_with("FAIL"), "{l:?}: {}", w.msg);
        }
    }

    #[test]
    fn workers_are_capped() {
        let cfg = RootConfig {
            program: "/nonexistent".into(),
            prefix_args: vec![],
            plan: Some("/plan".into()),
        };
        let p = RootPool::new(cfg, 100);
        assert_eq!(p.idle.lock().unwrap().len(), MAX_WORKERS);
    }
}
