//! The linked verifiers (M5-D1): the same functions, at the same revisions and with the same
//! configuration, as ycash6's `yugen-leafverify` helper (`contrib/yugen-leafverify/src/main.rs`).
//!
//! Outcomes are three-valued, as ycashd reads the helper (`src/yugen/state.cpp` `RunHelper`,
//! `VerifyProofs`, `BundleHelper`):
//!
//! - [`Outcome::Accept`]: the helper's exit 0;
//! - [`Outcome::Reject`]: exit 10 with a `REJECT` line, a verdict on the input. A bundle reject
//!   carries `proofs_bound` (reviews H-1, P-1): only a bound reject is a verdict on the block;
//! - [`Outcome::Failure`]: anything else, a fault of this node and never a verdict (reviews H-1,
//!   H-2, M-2). Its [`Fault`] says whether the verifier never ran on the bytes
//!   ([`Fault::NotRun`], ycashd's `HELPER_NOT_RUN`) or ran out of time ([`Fault::Timeout`]); the
//!   mempool's refusal cache and back-off read it ([`crate::cache::RefusalCache`]).
//!
//! The ported code keeps the helper's convention: an error message that starts with `FAIL` is a
//! failure, any other error a reject. A panic inside a linked proof crate is caught and is a
//! failure, as the helper's exit 101 is (the release profile unwinds, kogany's `Cargo.toml`).

pub mod bundle;
pub mod leaf;
pub mod root;
pub mod stub;

use std::time::Duration;

/// ycashd's reason prefix for a verifier failure (`VERIFIER_FAILED`, `src/yugen/state.h`): a
/// refusal that starts with it is never a verdict on the block.
pub const VERIFIER_FAILED: &str = "yugen-verifier-failed";

/// Within a failure's reason: the verifier never ran on the bytes (`HELPER_NOT_RUN`).
pub const HELPER_NOT_RUN: &str = "helper not run: ";

/// The default time a block's root verification may take (`-yugenverifytimeout`, 600 s).
pub const DEFAULT_VERIFY_TIMEOUT: Duration = Duration::from_secs(600);

/// The default time a mempool candidate's root verification may take
/// (`-yugenmempoolverifytimeout`, `DEFAULT_MEMPOOL_VERIFY_TIMEOUT` 120 s).
pub const DEFAULT_MEMPOOL_VERIFY_TIMEOUT: Duration = Duration::from_secs(120);

/// Why a failure is no verdict on the bytes (ycashd `HelperResult::Fault`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The verifier ran on the bytes and failed (a panic, a bad exit, a malformed answer).
    None,
    /// The verifier never ran on the bytes (a spawn failure): node-local, retried.
    NotRun,
    /// The verifier ran out of time: node-local, retried.
    Timeout,
}

/// A refusal of the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reject {
    /// The helper's reason, after `REJECT `.
    pub reason: String,
    /// A bundle reject only: both proofs had been confirmed to be the ones the bundle commits to
    /// (or the refusal is of committed bytes, P-1), so the reject is a verdict on the block.
    /// Always `false` for a leaf (its proofs are outside the txid, N-D7).
    pub proofs_bound: bool,
}

/// A fault of this node, never a verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The helper's failure line (it starts with `FAIL`, or with [`HELPER_NOT_RUN`], or is
    /// `timeout`).
    pub reason: String,
    /// Which kind of fault.
    pub fault: Fault,
}

/// A verifier's three-valued outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome<T> {
    /// Accepted, with the verifier's result.
    Accept(T),
    /// Refused: a verdict on the input.
    Reject(Reject),
    /// Not judged: a fault of this node.
    Failure(Failure),
}

impl<T> Outcome<T> {
    /// The helper's exit code for this outcome: 0, 10, or 3 (`EXIT_FAIL`) for a failure.
    pub fn exit_code(&self) -> i32 {
        match self {
            Outcome::Accept(_) => 0,
            Outcome::Reject(_) => 10,
            Outcome::Failure(_) => 3,
        }
    }

    /// The helper's outcome word: `accept`, `reject` or `failure`.
    pub fn word(&self) -> &'static str {
        match self {
            Outcome::Accept(_) => "accept",
            Outcome::Reject(_) => "reject",
            Outcome::Failure(_) => "failure",
        }
    }

    /// Whether the bytes were judged (ycashd `PeerVerifyScope::Judged`): everything but a
    /// failure in which the verifier never ran on them. A timeout counts, since a peer's bytes
    /// can make the verifier run out of time.
    pub fn judged(&self) -> bool {
        !matches!(
            self,
            Outcome::Failure(Failure {
                fault: Fault::NotRun,
                ..
            })
        )
    }
}

/// An internal error: the helper's message and, for a failure, its fault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Why {
    pub(crate) msg: String,
    pub(crate) fault: Fault,
}

impl From<String> for Why {
    fn from(msg: String) -> Self {
        Why {
            msg,
            fault: Fault::None,
        }
    }
}

impl From<&str> for Why {
    fn from(msg: &str) -> Self {
        Why::from(msg.to_string())
    }
}

/// The helper's `main`: an error that starts with `FAIL` (or is a fault) is a failure, any
/// other a reject; newlines become spaces, as the helper prints one line.
pub(crate) fn classify<T>(r: Result<T, Why>, proofs_bound: bool) -> Outcome<T> {
    match r {
        Ok(v) => Outcome::Accept(v),
        Err(w) if w.fault != Fault::None || w.msg.starts_with("FAIL") => {
            Outcome::Failure(Failure {
                reason: w.msg.replace('\n', " "),
                fault: w.fault,
            })
        }
        Err(w) => Outcome::Reject(Reject {
            reason: w.msg.replace('\n', " "),
            proofs_bound,
        }),
    }
}

/// Runs `f`, turning a panic into a failure (the helper's exit 101).
pub(crate) fn contained<T>(f: impl FnOnce() -> Outcome<T>) -> Outcome<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(o) => o,
        Err(p) => {
            let what = p
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            Outcome::Failure(Failure {
                reason: format!("FAIL verifier panicked: {what}").replace('\n', " "),
                fault: Fault::None,
            })
        }
    }
}

/// Hex of `b` (the helper's `hx`).
pub(crate) fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    /// The counterpart of ycash6 `Yugen.BundleMalformedAcceptIsAHelperFailure`: in-process there
    /// is no answer to parse, so the helper's other "ran and failed" case, a panic in a linked
    /// proof crate, is a failure (fault `None`: the bytes were judged), never a verdict.
    #[test]
    fn a_panic_is_a_failure_never_a_verdict() {
        let o: Outcome<()> = contained(|| panic!("index out of bounds"));
        match &o {
            Outcome::Failure(f) => {
                assert!(f.reason.starts_with("FAIL verifier panicked"), "{f:?}");
                assert_eq!(f.fault, Fault::None);
            }
            o => panic!("{o:?}"),
        }
        assert!(o.judged());
        assert_eq!((o.exit_code(), o.word()), (3, "failure"));
    }

    #[test]
    fn fail_messages_and_faults_are_failures_and_the_rest_rejects() {
        assert!(matches!(
            classify::<()>(Err("FAIL x".into()), true),
            Outcome::Failure(_)
        ));
        let t = classify::<()>(
            Err(Why {
                msg: "timeout".into(),
                fault: Fault::Timeout,
            }),
            true,
        );
        assert!(matches!(
            t,
            Outcome::Failure(Failure {
                fault: Fault::Timeout,
                ..
            })
        ));
        assert_eq!(
            classify::<()>(Err("proof A: a\nb".into()), true),
            Outcome::Reject(Reject {
                reason: "proof A: a b".into(),
                proofs_bound: true
            })
        );
    }
}
