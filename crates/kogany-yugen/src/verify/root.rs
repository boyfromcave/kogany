//! System B root verification in a child process of koganyd itself, one at a time behind a
//! node-wide semaphore (M5-D2, decision M5-Q1).
//!
//! The root verifier loads about 9.57 GB of verifying systems (yugen-proof-b2
//! `docs/b2verify.md`). Rust aborts a process on an allocation failure and kogany verifies a
//! block's transactions concurrently, so the verification runs in a child: an out-of-memory, a
//! panic or a kill ends the child, never the node, and is a failure, never a verdict. The child
//! is the node's own binary (`koganyd yugen-verify-root …`, [`subcommand_main`]), linking
//! `yugen_proof_b2::nodeverify` at the PINS revision, so there is no second build and no path to
//! a foreign `b2verify`.
//!
//! The child does what `b2verify root <plan> 2 0 t|t0 <inout> <proof> <bstmt>` does, with the
//! helper's wire form of proof B (`LE32(n) ‖ n × LE64 public word ‖ proof bytes`) on its standard
//! input instead of two temporary files. Its result is read as the helper reads `b2verify`'s
//! ([`outcome`], review H-2): exit 0 with only `ACCEPT` lines accepts; exit 1 with only `REJECT`
//! lines rejects; anything else (exit 1 without a `REJECT` line, 2, 101, a signal) is a failure.
//! A spawn failure is a failure in which the verifier never ran ([`Fault::NotRun`]); running out
//! of time kills the child and is [`Fault::Timeout`].

// The timeout reads the clock: it only ever turns a verification into a failure (never a
// verdict), so no consensus result depends on it.
#![allow(clippy::disallowed_types)]

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::{Fault, Why, HELPER_NOT_RUN};

pub mod pool;

/// The hidden koganyd subcommand that runs one root verification.
pub const SUBCOMMAND: &str = "yugen-verify-root";

/// The rate of the root proofs (`2` in every recorded chain; the helper's argument).
pub const ROOT_RATE: usize = 2;

/// The rate of the wallet leaf proofs inside a root (`b2verify`'s `LEAF_RATE`).
pub const LEAF_RATE: usize = 3;

/// The documented peak footprint of one root verification, in bytes (9.57 GB).
pub const ROOT_FOOTPRINT_BYTES: u64 = 9_570_000_000;

/// How root verifications are run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootConfig {
    /// The program to run: koganyd itself ([`RootConfig::own_binary`]).
    pub program: PathBuf,
    /// Arguments placed before [`SUBCOMMAND`] (empty for koganyd).
    pub prefix_args: Vec<OsString>,
    /// The verifying plan directory (`yugen.b_plan`; ycashd's `-yugenbplan`): the 18 files of the
    /// published plan `yugen-bplan-v1`. `None`: every root verification is a failure.
    pub plan: Option<PathBuf>,
}

impl RootConfig {
    /// Root verification by this process's own binary, with the plan in `plan`.
    pub fn own_binary(plan: Option<PathBuf>) -> std::io::Result<Self> {
        Ok(RootConfig {
            program: std::env::current_exe()?,
            prefix_args: Vec::new(),
            plan,
        })
    }
}

/// One root verification at a time in this process (M5-D2): two bundles in a block, or a block
/// and a mempool candidate, never hold two root verifiers' memory at once.
static ROOT_SLOT: Mutex<()> = Mutex::new(());

/// Verifies System B's root proof of a bundle whose tree is a sub-bundle (`t0`) or a merge (`t`)
/// against the bundle statement `stmt` (the helper's `bb::verify`). `blob` is proof B in the
/// wire form. Waiting for the slot does not count against `timeout`.
pub(crate) fn verify(
    cfg: &RootConfig,
    top0: bool,
    stmt: &[u8; 32],
    blob: &[u8],
    timeout: Duration,
) -> Result<(), Why> {
    run_root(cfg, top0, Some(stmt), blob, timeout)
}

/// [`verify`] for callers outside the bundle check (tests, tooling): `Ok`, or the helper's
/// message and fault. A message that starts with `FAIL`, or a fault, is a failure; any other a
/// verdict.
pub fn verify_root(
    cfg: &RootConfig,
    top0: bool,
    stmt: &[u8; 32],
    blob: &[u8],
    timeout: Duration,
) -> Result<(), (String, Fault)> {
    run_root(cfg, top0, Some(stmt), blob, timeout).map_err(|w| (w.msg, w.fault))
}

/// [`verify_root`] without the statement digest check (`b2verify root` without `<digest>`):
/// for a root proof whose bundle statement is not at hand (the proof-system bench chain).
pub fn verify_root_undigested(
    cfg: &RootConfig,
    top0: bool,
    blob: &[u8],
    timeout: Duration,
) -> Result<(), (String, Fault)> {
    run_root(cfg, top0, None, blob, timeout).map_err(|w| (w.msg, w.fault))
}

fn run_root(
    cfg: &RootConfig,
    top0: bool,
    stmt: Option<&[u8; 32]>,
    blob: &[u8],
    timeout: Duration,
) -> Result<(), Why> {
    let plan = cfg
        .plan
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("FAIL no yugen.b_plan")?;
    // The helper's checks of the wire form, verdicts on the proof bytes, before any child runs.
    split_wire(blob)?;
    // `yugen.bundle_workers` above 0: the same verification on a long-lived worker that holds
    // the plan ([`pool`]); the answer is read as this child's output is.
    if let Some(p) = pool::node_pool_for(cfg) {
        return p.verify(top0, stmt, blob, timeout);
    }
    let kind = if top0 { "t0" } else { "t" };
    let _slot = ROOT_SLOT.lock().unwrap_or_else(|p| p.into_inner());
    let mut cmd = Command::new(&cfg.program);
    cmd.args(&cfg.prefix_args)
        .arg(SUBCOMMAND)
        .arg(plan)
        .arg(ROOT_RATE.to_string())
        .arg("0")
        .arg(kind)
        .args(stmt.map(hex::encode))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let run = run_child(cmd, blob.to_vec(), timeout)?;
    outcome(run.code, &run.stdout, &run.stderr).map_err(Why::from)
}

/// Splits the wire form `LE32(n) ‖ n × LE64 ‖ proof` into the public words' bytes and the
/// proof; the helper's refusals of a short blob ("proof B: truncated", "proof B: words").
pub(crate) fn split_wire(blob: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let head: [u8; 4] = blob
        .get(..4)
        .and_then(|h| h.try_into().ok())
        .ok_or("proof B: truncated")?;
    let n = u32::from_le_bytes(head) as usize;
    let end = n
        .checked_mul(8)
        .and_then(|w| w.checked_add(4))
        .ok_or("proof B: words")?;
    if blob.len() <= end {
        return Err("proof B: truncated".into());
    }
    match (blob.get(4..end), blob.get(end..)) {
        (Some(words), Some(proof)) => Ok((words, proof)),
        _ => Err("proof B: truncated".into()),
    }
}

/// `b2verify`'s result (yugen-proof-b2 `docs/b2verify.md`: exit 0 all accepted, 1 any rejected,
/// 2 usage, plan or build error). Exit 1 is a verdict only with the `REJECT <label>: <reason>`
/// line it prints for a rejected proof and no `ACCEPT` line: a Rust `main` that returns `Err`
/// also exits 1, and a panic exits 101 (review H-2). The helper's `bb::outcome`, verbatim.
pub fn outcome(code: Option<i32>, stdout: &str, stderr: &str) -> Result<(), String> {
    let rejected = stdout.lines().any(|l| l.starts_with("REJECT "));
    let accepted = stdout.lines().any(|l| l.starts_with("ACCEPT "));
    match code {
        Some(0) if accepted && !rejected => Ok(()),
        Some(1) if rejected && !accepted => Err(format!("proof B: {}", stdout.trim())),
        _ => Err(format!(
            "FAIL b2verify (exit {code:?}): {} {}",
            stdout.trim(),
            stderr.trim()
        )),
    }
}

/// What a finished child left.
struct ChildRun {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Runs `cmd` with `input` on its standard input, collecting its output, killing it after
/// `timeout`.
fn run_child(mut cmd: Command, input: Vec<u8>, timeout: Duration) -> Result<ChildRun, Why> {
    let not_run = |what: &str, e: std::io::Error| Why {
        msg: format!("{HELPER_NOT_RUN}{what}: {e}"),
        fault: Fault::NotRun,
    };
    let mut child = cmd.spawn().map_err(|e| not_run("spawn failed", e))?;
    let (Some(mut stdin), Some(mut stdout), Some(mut stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(Why {
            msg: format!("{HELPER_NOT_RUN}no pipes"),
            fault: Fault::NotRun,
        });
    };
    // The proof is larger than a pipe buffer: write it, and read both outputs, on their own
    // threads, so a child that prints before it reads cannot block either side.
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let out = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = stdout.read_to_end(&mut s);
        s
    });
    let err = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = stderr.read_to_end(&mut s);
        s
    });
    let deadline = Instant::now().checked_add(timeout);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(_) => break None,
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = writer.join();
            let _ = out.join();
            let _ = err.join();
            return Err(Why {
                msg: "timeout".into(),
                fault: Fault::Timeout,
            });
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let status = match status {
        Some(s) => Some(s),
        None => {
            let _ = child.kill();
            child.wait().ok()
        }
    };
    let _ = writer.join();
    let stdout = out.join().unwrap_or_default();
    let stderr = err.join().unwrap_or_default();
    Ok(ChildRun {
        code: status.and_then(|s| s.code()),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

/// The child: `koganyd yugen-verify-root <plan dir> <rate> <auth mode> <kind> [<digest hex>]`,
/// proof B in the wire form on standard input. `args` are those after [`SUBCOMMAND`]. Prints
/// `ACCEPT <label>` or `REJECT <label>: <reason>` and returns the exit code `b2verify` would:
/// 0 accepted, 1 rejected, 2 a usage, input or plan error (nothing verified).
#[allow(clippy::print_stdout, clippy::print_stderr)]
pub fn subcommand_main(args: &[OsString]) -> i32 {
    if args.first().is_some_and(|a| a == pool::SERVE) {
        let rest: Option<Vec<String>> = args
            .get(1..)
            .unwrap_or_default()
            .iter()
            .map(|s| s.to_str().map(str::to_string))
            .collect();
        return rest.map_or(2, |r| pool::serve_main(&r));
    }
    match child(args) {
        Ok(Ok(label)) => {
            println!("ACCEPT {label}");
            0
        }
        Ok(Err((label, reason))) => {
            println!("REJECT {label}: {}", reason.replace('\n', " "));
            1
        }
        Err(e) => {
            eprintln!("{SUBCOMMAND}: {e}");
            2
        }
    }
}

type Verdict = Result<String, (String, String)>;

fn child(args: &[OsString]) -> Result<Verdict, String> {
    use binius_core::word::Word;
    use yugen_proof_b2::nodeverify::{Kind, Plan, RootVerifier};

    let a: Vec<String> = args
        .iter()
        .map(|s| s.to_str().map(str::to_string).ok_or("arguments: not UTF-8"))
        .collect::<Result<_, _>>()?;
    let (plan_dir, rate, mode, kind, digest) = match a.as_slice() {
        [p, r, m, k] => (p, r, m, k, None),
        [p, r, m, k, d] => (p, r, m, k, Some(d)),
        _ => {
            return Err(format!(
                "usage: {SUBCOMMAND} <plan dir> <rate> <auth mode> <kind> [<digest hex>]"
            ))
        }
    };
    let rate: usize = rate.parse().map_err(|_| "rate")?;
    let mode: u8 = mode.parse().map_err(|_| "auth mode")?;
    let kind = Kind::parse(kind).ok_or_else(|| format!("kind {kind}: t0 | t"))?;
    let digest = match digest {
        Some(h) => Some(
            hex::decode(h)
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok())
                .ok_or("digest: 64 hex characters")?,
        ),
        None => None,
    };
    let mut blob = Vec::new();
    std::io::stdin()
        .read_to_end(&mut blob)
        .map_err(|e| format!("standard input: {e}"))?;
    let (words, proof) = split_wire(&blob).map_err(|e| format!("input: {e}"))?;
    let inout: Vec<Word> = words
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| Word::from_u64(u64::from_le_bytes(*c)))
        .collect();
    let plan = Plan::load(plan_dir, rate, mode).map_err(|e| format!("plan: {e}"))?;
    let root = RootVerifier::new(plan, LEAF_RATE).map_err(|e| format!("root verifier: {e}"))?;
    let label = format!("root {kind:?}");
    Ok(match root.verify(kind, &inout, proof, digest.as_ref()) {
        Ok(()) => Ok(label),
        Err(e) => Err((label, e)),
    })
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

    /// The helper's `b2verify_exit_one_without_a_reject_line_is_a_failure`, on the port.
    #[test]
    fn b2verify_exit_one_without_a_reject_line_is_a_failure() {
        assert!(outcome(Some(0), "ACCEPT root\n", "").is_ok());
        let v = outcome(Some(1), "REJECT root: bad sumcheck\n", "").unwrap_err();
        assert!(v.starts_with("proof B: "), "{v}");
        for (code, out) in [
            (Some(1), ""),
            (Some(1), "Error: plan unreadable"),
            (Some(101), ""),
            (Some(2), ""),
            (None, ""),
            (Some(0), ""),
            (Some(1), "ACCEPT root\nREJECT root: x\n"),
        ] {
            let e = outcome(code, out, "").unwrap_err();
            assert!(e.starts_with("FAIL"), "{code:?} {out:?}: {e}");
        }
    }

    #[test]
    fn the_wire_form_is_split_as_the_helper_splits_it() {
        assert_eq!(split_wire(&[]).unwrap_err(), "proof B: truncated");
        assert_eq!(split_wire(&[1, 0, 0]).unwrap_err(), "proof B: truncated");
        // n = 1 word and no proof byte: truncated (the helper's `blob.len() <= end`).
        let mut b = vec![1, 0, 0, 0];
        b.extend_from_slice(&[9; 8]);
        assert_eq!(split_wire(&b).unwrap_err(), "proof B: truncated");
        b.push(0xaa);
        let (w, p) = split_wire(&b).unwrap();
        assert_eq!((w, p), (&[9u8; 8][..], &[0xaa][..]));
        // n = 0: no words, the rest is the proof.
        assert_eq!(split_wire(&[0, 0, 0, 0, 5]).unwrap(), (&[][..], &[5u8][..]));
        // A huge n never overflows.
        assert_eq!(
            split_wire(&[0xff, 0xff, 0xff, 0xff, 1]).unwrap_err(),
            "proof B: truncated"
        );
    }
}
