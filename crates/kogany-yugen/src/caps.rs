//! The pool cap `cap(h)` and the block's running debit (yugen-spec 0.6.0 §13.3.6, SPEC-227;
//! §13.3.2 rule DR, SPEC-228; ycash6 `PoolCap`, `AddDebit` in `src/primitives/yugen.h`).
//!
//! The cap is a height-keyed schedule in each network's consensus parameters
//! (`zakura_chain::parameters::yugen_pool_cap`, ycash6 `Consensus::Params::vYugenPoolCap`): the
//! rules here take `cap(h)` of the block's height from their caller. A leaf deposit that takes
//! the pool balance above it is invalid and a bundled one is skipped (S3); a withdrawal is never
//! tested against it, and no rule bounds a withdrawal by an amount of its own (the ruling of
//! 2026-11-30, free movement out of the pool).

use crate::params::MAX_MONEY;

/// SPEC-228 (rule DR; ycash6 `AddDebit`): a block's running debit, the sum of `vb + fee` over
/// its leaf transfers and its applied bundled transfers so far, stays in
/// `[-MAX_MONEY, MAX_MONEY]`. The turnstile implies it (`B` stays in `[0, MAX_MONEY]`); it is
/// checked where the sum is formed, so that it, `B - D` and S3's `B - D - d` stay inside 64
/// bits whatever the cap. `d` is one transfer's `vb + fee`. `false`: out of range (the block
/// is invalid, `bad-yugen-turnstile`); `debited` then holds a saturated sum.
#[must_use]
pub fn add_debit(debited: &mut i64, d: i64) -> bool {
    *debited = debited.saturating_add(d);
    (-MAX_MONEY..=MAX_MONEY).contains(debited)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_running_debit_stays_within_max_money_both_ways() {
        let mut d = 0;
        assert!(add_debit(&mut d, -MAX_MONEY));
        assert!(!add_debit(&mut d, -1));
        let mut d = 0;
        assert!(add_debit(&mut d, MAX_MONEY));
        assert!(add_debit(&mut d, -MAX_MONEY));
        assert!(add_debit(&mut d, MAX_MONEY));
        assert!(!add_debit(&mut d, 1));
        // No sum leaves 64 bits.
        let mut d = i64::MAX;
        assert!(!add_debit(&mut d, i64::MAX));
        assert_eq!(d, i64::MAX);
    }
}
