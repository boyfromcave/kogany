//! The ratchet value cap `cap(h)` and the window's gross cap `K` (spec §13.3.5, §13.3.6; ycash6
//! `RatchetCap`, `ValueCap`, `OutflowK`, `GrossCap` in `src/primitives/yugen.h`; N-D11), in
//! checked `u128` arithmetic where ycashd uses `unsigned __int128`. Package Y7.
//!
//! The constants are §13.3.1's provisional values, as ycash6 holds them. The K-1 parameters
//! (`τ`, `Ks`, `M`, the maturity doubling) are package YK1's and join this module there.

/// `C0`: the cap at activation, 21,000 YEC in zatoshi.
pub const RATCHET_C0: u64 = 2_100_000_000_000;
/// `P`: the cap doubles every `P` blocks, linear in between.
pub const RATCHET_P: u32 = 103_680;
/// `CMAX`: the cap never exceeds 64 × `C0`.
pub const RATCHET_CMAX: u64 = 134_400_000_000_000;
/// The outflow window, in blocks.
pub const OUTFLOW_WINDOW: u32 = 1_152;
/// `K` is this many thousandths of the cap at the window's start.
pub const OUTFLOW_CAP_PERMILLE: u64 = 125;

/// §13.3.6: `cap(h)` from `c0` at `h0`, doubling every `p` blocks, linear in between, never above
/// `cmax` (no frozen mode on this line, so `h' = h`; `yugen-ref` `safety::ratchet_cap`).
pub fn ratchet_cap(h: i64, h0: i64, c0: u64, p: u32, cmax: u64) -> u64 {
    if h <= h0 || p == 0 {
        return c0;
    }
    let d = h.abs_diff(h0);
    let p64 = u64::from(p);
    let (Some(q), Some(r)) = (d.checked_div(p64), d.checked_rem(p64)) else {
        return c0;
    };
    if q >= 64 {
        return cmax;
    }
    let x = u128::from(c0) << q;
    if x >= u128::from(cmax) {
        return cmax;
    }
    // x < cmax ≤ u64::MAX and r < p, so x × r fits in u128.
    let step = x
        .saturating_mul(u128::from(r))
        .checked_div(u128::from(p))
        .unwrap_or(0);
    let cap = x.saturating_add(step);
    u64::try_from(cap).map_or(cmax, |c| c.min(cmax))
}

/// `cap(h)` on a network where Yugen activates at `act` (ycash6 `ValueCap`).
pub fn value_cap(h: u32, act: u32) -> u64 {
    ratchet_cap(
        i64::from(h),
        i64::from(act),
        RATCHET_C0,
        RATCHET_P,
        RATCHET_CMAX,
    )
}

/// §13.3.5: `K = floor(cap(h_w) × OUTFLOW_CAP_PERMILLE / 1000)` (ycash6 `OutflowK`).
pub fn outflow_k(cap_at_window_start: u64) -> u64 {
    let k = u128::from(cap_at_window_start)
        .saturating_mul(u128::from(OUTFLOW_CAP_PERMILLE))
        .checked_div(1000)
        .unwrap_or(0);
    u64::try_from(k).unwrap_or(u64::MAX)
}

/// The first height of `h`'s outflow window (`act` itself at and below activation).
pub fn window_start(h: u32, act: u32) -> u32 {
    if h <= act {
        return act;
    }
    let offset = h
        .saturating_sub(act)
        .checked_div(OUTFLOW_WINDOW)
        .unwrap_or(0)
        .saturating_mul(OUTFLOW_WINDOW);
    act.saturating_add(offset)
}

/// The window's gross cap `K` at height `h` (ycash6 `GrossCap`).
pub fn gross_cap(h: u32, act: u32) -> u64 {
    outflow_k(value_cap(window_start(h, act), act))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_match_ycash6_at_and_after_activation() {
        // ycash6 `Yugen.LeafValueCapAndGrossCap`'s constants, at activation 32.
        assert_eq!(value_cap(32, 32), RATCHET_C0);
        assert_eq!(
            value_cap(33, 32),
            RATCHET_C0 + RATCHET_C0 / u64::from(RATCHET_P)
        );
        assert_eq!(gross_cap(33, 32), RATCHET_C0 / 8);
        assert_eq!(value_cap(32 + 64 * RATCHET_P, 32), RATCHET_CMAX);
        assert_eq!(value_cap(u32::MAX, 0), RATCHET_CMAX);
        assert_eq!(window_start(32 + OUTFLOW_WINDOW, 32), 32 + OUTFLOW_WINDOW);
        assert_eq!(
            window_start(31 + 2 * OUTFLOW_WINDOW, 32),
            32 + OUTFLOW_WINDOW
        );
    }
}
