//! A Yugen refusal: ycashd's reject reason and how it may be acted on (verdict classes of plan
//! §0.2 rule 4; decision M5-D7).

/// How a refusal may be acted on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// A verdict on bytes the txid commits to: ycashd `state.DoS(dos, …)` without
    /// `BodyCorruption::Possible`. `dos` is ycashd's score (100 for every structural rule).
    Consensus {
        /// ycashd's DoS score.
        dos: u32,
    },
    /// The refusal depends on proof bytes, which neither the txid nor the block hash covers
    /// (ycashd `BodyCorruption::Possible`, N-D7, N-D8): never a verdict on the block or the
    /// transaction, never scored; the body is fetched again (M5-D7).
    CorruptionPossible,
}

/// A Yugen refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reject {
    /// ycashd's reject reason, verbatim (`bad-yugen-…`).
    pub reason: &'static str,
    /// How the refusal may be acted on.
    pub class: Class,
}

impl Reject {
    /// A verdict with ycashd's DoS score.
    pub const fn consensus(reason: &'static str, dos: u32) -> Self {
        Reject {
            reason,
            class: Class::Consensus { dos },
        }
    }

    /// A proof-dependent refusal (ycashd `BodyCorruption::Possible`).
    pub const fn corruption_possible(reason: &'static str) -> Self {
        Reject {
            reason,
            class: Class::CorruptionPossible,
        }
    }

    /// The peer misbehaviour score: ycashd's DoS score for a verdict, 0 otherwise.
    pub fn misbehavior_score(&self) -> u32 {
        match self.class {
            Class::Consensus { dos } => dos,
            Class::CorruptionPossible => 0,
        }
    }

    /// Is this a verdict on the committed bytes (the block or transaction is invalid)?
    pub fn is_verdict(&self) -> bool {
        matches!(self.class, Class::Consensus { .. })
    }
}

impl core::fmt::Display for Reject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.reason)
    }
}
