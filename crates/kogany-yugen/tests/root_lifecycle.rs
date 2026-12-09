//! The root verifier's child process (M5-D2, plan Y5 acceptance): spawn, verdicts, a crash, an
//! abort (what an out-of-memory does to the child), a timeout, a missing binary, and one root
//! verification at a time. This test binary is its own child: run with [`SUBCOMMAND`] as its
//! first argument it behaves as `koganyd yugen-verify-root` would, either through the real
//! [`subcommand_main`] (`KOGANY_YUGEN_CHILD=real`) or as a scripted stand-in.
//!
//! The heavy case (`KOGANY_YUGEN_B_PLAN=<plan dir> KOGANY_YUGEN_B_CHAIN=<dir with v-t.* and
//! bad-t.*>`) verifies a real System B root against the published plan in the child (about
//! 9.6 GB, run it through the heavy slot only); without those variables it is skipped.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::disallowed_types,
    missing_docs
)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use kogany_yugen::verify::root::pool::RootPool;
use kogany_yugen::verify::root::{outcome, subcommand_main, RootConfig, SUBCOMMAND};
use kogany_yugen::verify::Fault;

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.get(1).map(|a| a == SUBCOMMAND) == Some(true) {
        std::process::exit(child(args.get(2..).unwrap_or_default()));
    }
    let tests: [(&str, fn()); 15] = [
        ("accept", accept),
        ("reject_is_a_verdict", reject_is_a_verdict),
        (
            "exit_one_without_reject_line_is_a_failure",
            exit_one_without_reject_line,
        ),
        ("panic_is_a_failure", panic_is_a_failure),
        ("abort_is_a_failure", abort_is_a_failure),
        ("timeout_kills_the_child", timeout_kills_the_child),
        ("missing_binary_is_not_run", missing_binary_is_not_run),
        ("one_root_verification_at_a_time", one_at_a_time),
        (
            "real_subcommand_without_a_plan_is_a_failure",
            real_without_plan,
        ),
        ("pool_answers_as_the_one_shot", pool_answers),
        ("pool_timeout_restarts_the_worker", pool_timeout_restarts),
        ("pool_dead_worker_is_restarted", pool_dead_restarts),
        ("pool_never_loaded_is_not_run", pool_never_loaded),
        ("pool_bad_answer_is_a_failure", pool_bad_answer),
        ("pool_out_of_step_is_a_failure", pool_out_of_step),
    ];
    // The libtest protocol cargo-nextest speaks to a `harness = false` binary: `--list`
    // (`--ignored` lists nothing: no test here is ignored) and one exact name per run.
    let rest: Vec<String> = args
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if rest.iter().any(|a| a == "--list") {
        if !rest.iter().any(|a| a == "--ignored") {
            for (name, _) in tests {
                println!("{name}: test");
            }
            println!("heavy_real_root: test");
        }
        return;
    }
    let filter = rest.iter().find(|a| !a.starts_with("--"));
    let selected = |name: &str| filter.is_none_or(|f| f == name);
    for (name, t) in tests {
        if selected(name) {
            t();
            println!("test {name} ... ok");
        }
    }
    if selected("heavy_real_root") {
        heavy();
    }
    println!("root_lifecycle: all passed");
}

/// The scripted child: `KOGANY_YUGEN_CHILD` says what it does.
fn child(args: &[OsString]) -> i32 {
    use std::io::Read;
    let mode = std::env::var("KOGANY_YUGEN_CHILD").unwrap_or_default();
    if mode == "real" {
        return subcommand_main(args);
    }
    if args.first().is_some_and(|a| a == "serve") {
        return serve_child(&mode);
    }
    let mut input = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut input);
    match mode.as_str() {
        "accept" => {
            // The arguments and the whole wire form arrived.
            let kind = args.get(3).and_then(|a| a.to_str()).unwrap_or("");
            println!("ACCEPT root {kind} {}", input.len());
            0
        }
        "reject" => {
            println!("REJECT root Top: the sumcheck fails");
            1
        }
        "exit1" => {
            eprintln!("Error: plan unreadable");
            1
        }
        "panic" => panic!("verifier bug"),
        "abort" => std::process::abort(),
        "sleep" => {
            std::thread::sleep(Duration::from_secs(30));
            0
        }
        "exclusive" => {
            let lock = PathBuf::from(std::env::var("KOGANY_YUGEN_LOCK").unwrap_or_default());
            if std::fs::create_dir(&lock).is_err() {
                println!("REJECT root Top: two root verifications at once");
                return 1;
            }
            std::thread::sleep(Duration::from_millis(300));
            let _ = std::fs::remove_dir(&lock);
            println!("ACCEPT root Top");
            0
        }
        _ => 2,
    }
}

fn cfg(plan: Option<PathBuf>) -> RootConfig {
    RootConfig {
        program: std::env::current_exe().expect("current exe"),
        prefix_args: vec![],
        plan,
    }
}

/// Runs a root verification through the bundle verifier's root step with a fake plan.
fn run(mode: &str, timeout: Duration) -> Result<(), (String, Fault)> {
    run_with(mode, cfg(Some("/plan".into())), timeout, &wire(3, 100))
}

fn run_with(
    mode: &str,
    c: RootConfig,
    timeout: Duration,
    blob: &[u8],
) -> Result<(), (String, Fault)> {
    std::env::set_var("KOGANY_YUGEN_CHILD", mode);
    kogany_yugen::verify::root::verify_root(&c, false, &[7; 32], blob, timeout)
}

/// A wire-form proof B: `n` words and `proof` bytes.
fn wire(n: u32, proof: usize) -> Vec<u8> {
    let mut b = n.to_le_bytes().to_vec();
    b.extend(std::iter::repeat_n(1u8, (n as usize) * 8 + proof));
    b
}

fn accept() {
    assert_eq!(run("accept", Duration::from_secs(30)), Ok(()));
}

fn reject_is_a_verdict() {
    let (msg, fault) = run("reject", Duration::from_secs(30)).unwrap_err();
    assert_eq!(fault, Fault::None);
    assert!(msg.starts_with("proof B: REJECT"), "{msg}");
}

fn exit_one_without_reject_line() {
    let (msg, fault) = run("exit1", Duration::from_secs(30)).unwrap_err();
    assert!(msg.starts_with("FAIL b2verify (exit Some(1))"), "{msg}");
    assert_eq!(fault, Fault::None);
}

fn panic_is_a_failure() {
    let (msg, fault) = run("panic", Duration::from_secs(30)).unwrap_err();
    assert!(msg.starts_with("FAIL b2verify (exit Some(101))"), "{msg}");
    assert_eq!(fault, Fault::None);
}

fn abort_is_a_failure() {
    let (msg, fault) = run("abort", Duration::from_secs(30)).unwrap_err();
    assert!(msg.starts_with("FAIL b2verify (exit None)"), "{msg}");
    assert_eq!(fault, Fault::None);
}

fn timeout_kills_the_child() {
    let t0 = Instant::now();
    let (msg, fault) = run("sleep", Duration::from_millis(500)).unwrap_err();
    assert_eq!((msg.as_str(), fault), ("timeout", Fault::Timeout));
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "the child was killed"
    );
}

fn missing_binary_is_not_run() {
    let mut c = cfg(Some("/plan".into()));
    c.program = "/nonexistent/koganyd".into();
    let (msg, fault) = run_with("accept", c, Duration::from_secs(5), &wire(1, 1)).unwrap_err();
    assert_eq!(fault, Fault::NotRun);
    assert!(msg.starts_with("helper not run: "), "{msg}");
    // No plan configured: a failure before any child.
    let (msg, fault) =
        run_with("accept", cfg(None), Duration::from_secs(5), &wire(1, 1)).unwrap_err();
    assert_eq!((msg.as_str(), fault), ("FAIL no yugen.b_plan", Fault::None));
    // A truncated wire form: a verdict, before any child.
    let (msg, _) = run_with(
        "accept",
        cfg(Some("/plan".into())),
        Duration::from_secs(5),
        &[1, 0],
    )
    .unwrap_err();
    assert_eq!(msg, "proof B: truncated");
}

fn one_at_a_time() {
    let lock = std::env::temp_dir().join(format!("kogany-yugen-root-lock-{}", std::process::id()));
    let _ = std::fs::remove_dir(&lock);
    std::env::set_var("KOGANY_YUGEN_LOCK", &lock);
    std::env::set_var("KOGANY_YUGEN_CHILD", "exclusive");
    let threads: Vec<_> = (0..3)
        .map(|_| {
            std::thread::spawn(|| {
                kogany_yugen::verify::root::verify_root(
                    &cfg(Some("/plan".into())),
                    false,
                    &[7; 32],
                    &wire(1, 1),
                    Duration::from_secs(30),
                )
            })
        })
        .collect();
    for t in threads {
        assert_eq!(t.join().expect("thread"), Ok(()));
    }
}

fn real_without_plan() {
    // The real subcommand with a plan directory that does not exist: exit 2, a failure.
    let c = cfg(Some("/nonexistent/yugen-bplan".into()));
    let (msg, fault) = run_with("real", c, Duration::from_secs(60), &wire(2, 8)).unwrap_err();
    assert!(msg.starts_with("FAIL b2verify (exit Some(2))"), "{msg}");
    assert_eq!(fault, Fault::None);
    // `outcome` is the helper's own reading.
    assert!(outcome(Some(0), "ACCEPT root Top\n", "").is_ok());
}

/// A scripted long-lived worker: `KOGANY_YUGEN_CHILD` says what it does. Each start appends a
/// line to `KOGANY_YUGEN_STARTS` (when set), so a test counts restarts.
fn serve_child(mode: &str) -> i32 {
    use std::io::{BufRead, Write};
    if let Ok(f) = std::env::var("KOGANY_YUGEN_STARTS") {
        let mut o = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(f)
            .expect("starts file");
        let _ = writeln!(o, "start");
    }
    if mode == "noplan" {
        println!("FAIL plan: no such directory");
        return 2;
    }
    println!("READY");
    let mut served = 0;
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("line");
        served += 1;
        let mut f = line.split(' ');
        let (id, kind) = (f.next().unwrap_or(""), f.next().unwrap_or(""));
        match mode {
            "serve" if kind == "t0" => println!("{id} REJECT root Top0: the sumcheck fails"),
            "serve" => println!("{id} ACCEPT root Top {}", line.len()),
            // The first request hangs, the next is answered.
            "hang" if served == 1 => std::thread::sleep(Duration::from_secs(30)),
            "hang" => println!("{id} ACCEPT root Top"),
            "die" => std::process::exit(3),
            "garbage" => println!("{id} ACCEPT"),
            // A stray line before the answer: never read as the answer.
            "stray" => println!("ACCEPT root Top\n{id} REJECT root Top: x"),
            _ => return 2,
        }
    }
    0
}

fn pool(mode: &str, workers: usize) -> (std::sync::Arc<RootPool>, PathBuf) {
    std::env::set_var("KOGANY_YUGEN_CHILD", mode);
    let starts =
        std::env::temp_dir().join(format!("kogany-yugen-starts-{}-{mode}", std::process::id()));
    let _ = std::fs::remove_file(&starts);
    std::env::set_var("KOGANY_YUGEN_STARTS", &starts);
    (RootPool::new(cfg(Some("/plan".into())), workers), starts)
}

fn starts(f: &PathBuf) -> usize {
    std::fs::read_to_string(f).map_or(0, |s| s.lines().count())
}

fn pool_answers() {
    let (p, f) = pool("serve", 2);
    p.warm(Duration::from_secs(30));
    for _ in 0..5 {
        assert_eq!(
            p.verify_root(
                false,
                Some(&[7; 32]),
                &wire(3, 100),
                Duration::from_secs(30)
            ),
            Ok(())
        );
    }
    let (msg, fault) = p
        .verify_root(true, None, &wire(1, 1), Duration::from_secs(30))
        .unwrap_err();
    assert_eq!(fault, Fault::None);
    assert_eq!(msg, "proof B: REJECT root Top0: the sumcheck fails");
    // Loaded once each: two workers (warmed one after the other) served six requests.
    let t0 = Instant::now();
    while starts(&f) < 2 && t0.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(starts(&f), 2);
    // No plan: a failure before any worker.
    let p = RootPool::new(cfg(None), 1);
    let (msg, _) = p
        .verify_root(false, None, &wire(1, 1), Duration::from_secs(5))
        .unwrap_err();
    assert_eq!(msg, "FAIL no yugen.b_plan");
}

fn pool_timeout_restarts() {
    let (p, f) = pool("hang", 1);
    let t0 = Instant::now();
    let (msg, fault) = p
        .verify_root(false, None, &wire(1, 1), Duration::from_millis(500))
        .unwrap_err();
    assert_eq!((msg.as_str(), fault), ("timeout", Fault::Timeout));
    assert!(t0.elapsed() < Duration::from_secs(10));
    // The hung worker was killed; a new one answers (its first request hangs again, so the
    // restart is what the count shows).
    let _ = p.verify_root(false, None, &wire(1, 1), Duration::from_millis(500));
    assert_eq!(starts(&f), 2);
}

fn pool_dead_restarts() {
    let (p, f) = pool("die", 1);
    for _ in 0..2 {
        let (msg, fault) = p
            .verify_root(false, None, &wire(1, 1), Duration::from_secs(30))
            .unwrap_err();
        assert!(msg.starts_with("FAIL"), "{msg}");
        assert_eq!(fault, Fault::None);
    }
    assert_eq!(
        starts(&f),
        2,
        "a dead worker is started again on its next use"
    );
}

fn pool_never_loaded() {
    let (p, f) = pool("noplan", 1);
    p.warm(Duration::from_secs(30));
    let (msg, fault) = p
        .verify_root(false, None, &wire(1, 1), Duration::from_secs(30))
        .unwrap_err();
    assert_eq!(fault, Fault::NotRun);
    assert!(msg.starts_with("helper not run: serve: FAIL plan"), "{msg}");
    assert!(starts(&f) >= 2);
    // A missing binary is never run, never a pass.
    let mut c = cfg(Some("/plan".into()));
    c.program = "/nonexistent/koganyd".into();
    let (_, fault) = RootPool::new(c, 1)
        .verify_root(false, None, &wire(1, 1), Duration::from_secs(5))
        .unwrap_err();
    assert_eq!(fault, Fault::NotRun);
}

fn pool_bad_answer() {
    let (p, _) = pool("garbage", 1);
    let (msg, fault) = p
        .verify_root(false, None, &wire(1, 1), Duration::from_secs(30))
        .unwrap_err();
    assert!(msg.starts_with("FAIL"), "{msg}");
    assert_eq!(fault, Fault::None);
}

fn pool_out_of_step() {
    let (p, f) = pool("stray", 1);
    let (msg, fault) = p
        .verify_root(false, None, &wire(1, 1), Duration::from_secs(30))
        .unwrap_err();
    assert!(
        msg.starts_with("FAIL b2verify (serve): out of step"),
        "{msg}"
    );
    assert_eq!(fault, Fault::None);
    // The worker was killed: the next check starts a fresh one.
    let _ = p.verify_root(false, None, &wire(1, 1), Duration::from_secs(30));
    assert_eq!(starts(&f), 2);
}

/// The real root: the public bench chain's `v-t` (accepted) and `bad-t` (refused) against the
/// published plan, each in its own child.
fn heavy() {
    let (Ok(plan), Ok(chain)) = (
        std::env::var("KOGANY_YUGEN_B_PLAN"),
        std::env::var("KOGANY_YUGEN_B_CHAIN"),
    ) else {
        println!(
            "test heavy_real_root ... skipped (KOGANY_YUGEN_B_PLAN, KOGANY_YUGEN_B_CHAIN unset)"
        );
        return;
    };
    let blob = |stem: &str| {
        let words = std::fs::read(format!("{chain}/{stem}.inout")).expect("inout");
        let proof = std::fs::read(format!("{chain}/{stem}.proof")).expect("proof");
        let n = u32::try_from(words.len() / 8).expect("word count");
        let mut b = n.to_le_bytes().to_vec();
        b.extend_from_slice(&words);
        b.extend_from_slice(&proof);
        b
    };
    let c = cfg(Some(plan.into()));
    for (stem, accept) in [("v-t", true), ("bad-t", false)] {
        let t0 = Instant::now();
        std::env::set_var("KOGANY_YUGEN_CHILD", "real");
        let r = kogany_yugen::verify::root::verify_root_undigested(
            &c,
            false,
            &blob(stem),
            Duration::from_secs(900),
        );
        println!("heavy {stem}: {r:?} ({} s)", t0.elapsed().as_secs());
        match (accept, r) {
            (true, Ok(())) => {}
            (false, Err((msg, Fault::None))) if msg.starts_with("proof B: REJECT") => {}
            (_, r) => panic!("{stem}: {r:?}"),
        }
    }
    // The same two proofs on one long-lived worker: the plan loads once, the answers match.
    let p = RootPool::new(c, 1);
    let t0 = Instant::now();
    p.warm(Duration::from_secs(900));
    for (stem, accept) in [("v-t", true), ("bad-t", false), ("v-t", true)] {
        let t1 = Instant::now();
        let r = p.verify_root(false, None, &blob(stem), Duration::from_secs(900));
        println!(
            "heavy pool {stem}: {r:?} ({} ms, {} s since start)",
            t1.elapsed().as_millis(),
            t0.elapsed().as_secs()
        );
        match (accept, r) {
            (true, Ok(())) => {}
            (false, Err((msg, Fault::None))) if msg.starts_with("proof B: REJECT") => {}
            (_, r) => panic!("pool {stem}: {r:?}"),
        }
    }
    println!("test heavy_real_root ... ok");
}
