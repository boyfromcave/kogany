//! The leaf and bundle envelope rules (ycash6 `CheckLeafEnvelope`, N-D9; spec 0.5.3 §7.9 rule
//! 1a for a leaf, spec 0.5.4 rule B1a for a bundle; package Y3). They fix every field of the
//! transaction that no signature covers to what wallets write, so no relay can change it.

use yugen_ref::transfer::FLAG_VB;

use crate::{
    kind::is_bundle_encoding,
    leaf::decode_transfer,
    params::{ANCHOR_GRID, ANCHOR_WINDOW},
    reject::Reject,
};

/// The transaction fields the envelope rules read.
#[derive(Clone, Copy, Debug)]
pub struct Envelope {
    /// The transaction has a transparent input.
    pub has_inputs: bool,
    /// The transaction has a transparent output.
    pub has_outputs: bool,
    /// The transaction has a Sprout or Sapling part.
    pub has_shielded_parts: bool,
    /// The raw `nLockTime`.
    pub lock_time: u32,
    /// The raw `nExpiryHeight`.
    pub expiry_height: u32,
}

/// §8.1: anchor height `ha` is valid in a block at height `h`, Yugen active from `act`
/// (ycash6 `AnchorValid`).
pub fn anchor_valid(ha: u32, h: u32, act: u32) -> bool {
    ha >= act && ha.is_multiple_of(ANCHOR_GRID) && ha < h && h.saturating_sub(ha) <= ANCHOR_WINDOW
}

/// §8.2: the one valid anchor height with this slot for a block at height `h`, if any (ycash6
/// `ResolveAnchor`, which takes the network's activation height where `yugen-ref` fixes 4096).
pub fn resolve_anchor(slot: u8, h: u32, act: u32) -> Option<u32> {
    let mut ha = h
        .checked_sub(1)?
        .checked_div(ANCHOR_GRID)?
        .checked_mul(ANCHOR_GRID)?;
    loop {
        if !anchor_valid(ha, h, act) {
            return None;
        }
        if ha.checked_div(ANCHOR_GRID)? & 0xff == u32::from(slot) {
            return Some(ha);
        }
        ha = ha.checked_sub(ANCHOR_GRID)?;
    }
}

fn no_shielded_parts(env: &Envelope) -> Result<(), Reject> {
    if env.has_shielded_parts {
        return Err(Reject::consensus("bad-yugen-tx-shielded-parts", 100));
    }
    Ok(())
}

fn expiry_matches(slot: u8, env: &Envelope, height: u32, activation: u32) -> bool {
    match resolve_anchor(slot, height, activation) {
        Some(ha) => ha.checked_add(ANCHOR_WINDOW) == Some(env.expiry_height),
        // No valid anchor: the anchor rule refuses the transfer, not the envelope.
        None => true,
    }
}

/// ycash6 `CheckLeafEnvelope` for a Yugen transaction in a block at `height`, Yugen active from
/// `activation`. Every refusal is a verdict (DoS 100).
pub fn check(transfer: &[u8], env: &Envelope, height: u32, activation: u32) -> Result<(), Reject> {
    if is_bundle_encoding(transfer) {
        // Rule B1a: no Sprout or Sapling part, lock time 0, expiry h_a + ANCHOR_WINDOW of the
        // first anchor table entry (its slot is the bundle's third byte).
        no_shielded_parts(env)?;
        if env.lock_time != 0 {
            return Err(Reject::consensus("bad-yugen-bundle-locktime", 100));
        }
        let Some(&slot) = transfer.get(2) else {
            // Refused by the structural rules.
            return Ok(());
        };
        if !expiry_matches(slot, env, height, activation) {
            return Err(Reject::consensus("bad-yugen-bundle-expiry", 100));
        }
        return Ok(());
    }
    let Ok(t) = decode_transfer(transfer) else {
        // The transfer is refused by the structural rules.
        return no_shielded_parts(env);
    };
    // §7.9 rule 1a: without VB the transaction moves no transparent value.
    if t.flags() & FLAG_VB == 0 && (env.has_inputs || env.has_outputs) {
        return Err(Reject::consensus(
            "bad-yugen-leaf-transparent-without-vb",
            100,
        ));
    }
    no_shielded_parts(env)?;
    if !env.has_inputs {
        if env.lock_time != 0 {
            return Err(Reject::consensus("bad-yugen-leaf-locktime", 100));
        }
        if !expiry_matches(t.anchor_slot, env, height, activation) {
            return Err(Reject::consensus("bad-yugen-leaf-expiry", 100));
        }
    }
    Ok(())
}
