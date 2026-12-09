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
//! The request is one line: `<t|t0> <digest hex|-> <wire form hex>`. A worker exits at the end
//! of its standard input, so the workers end with the node, whatever way the node ends.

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

/// One started worker.
struct Worker {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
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
        std::thread::spawn(move || {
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
        };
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

    /// Starts every idle worker that is not running, each on its own thread, allowing `load`
    /// for its plan (node startup). A worker that does not load stays unstarted and is tried
    /// again on its next use.
    pub fn warm(self: &Arc<Self>, load: Duration) {
        let mut g = self.idle.lock().unwrap_or_else(|p| p.into_inner());
        let cold = g.iter().filter(|s| s.is_none()).count();
        g.retain(|s| s.is_some());
        drop(g);
        for _ in 0..cold {
            let pool = Arc::clone(self);
            std::thread::spawn(move || {
                let w = pool
                    .cfg
                    .plan
                    .as_deref()
                    .and_then(|p| Worker::start(&pool.cfg, p, load).ok());
                pool.give_back(w);
            });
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
    fn take(&self, wait: Duration) -> Option<Slot> {
        let deadline = Instant::now().checked_add(wait);
        let mut g = self.idle.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(i) = g.iter().position(Option::is_some) {
                return g.remove(i);
            }
            if let Some(s) = g.pop_front() {
                return Some(s);
            }
            let left = match deadline {
                Some(d) => d.saturating_duration_since(Instant::now()),
                None => Duration::from_secs(1),
            };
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
    /// `timeout` bounds the wait for a free worker, a cold worker's plan load, and, from the
    /// moment a worker is ready, the verification itself.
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
        let Some(slot) = self.take(timeout) else {
            return Err(not_run("no root worker free".into()));
        };
        let live = slot.and_then(|mut w| w.alive().then_some(w));
        let mut w = match live {
            Some(w) => w,
            None => match Worker::start(&self.cfg, plan, timeout) {
                Ok(w) => w,
                Err(e) => {
                    self.give_back(None);
                    return Err(not_run(e));
                }
            },
        };
        let line = format!(
            "{} {} {}\n",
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
            Ok(answer) => {
                self.give_back(Some(w));
                map_answer(&answer)
            }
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
        let answer =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| serve_one(&root, &line)))
                .unwrap_or_else(|_| "FAIL panic".into());
        if writeln!(out, "{}", answer.replace('\n', " "))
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
