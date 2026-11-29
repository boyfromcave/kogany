//! The structural leaf-transfer rules (ycash6 `CheckLeafTransferStructure`, `src/yugen/leaf.cpp`;
//! package Y3). The transfer decodes under §7.1 through `yugen_ref::transfer::Transfer::decode`
//! (M5-D1), and ycashd's own checks follow in ycashd's order, with its reject reasons.

use yugen_ref::transfer::{
    DecodeError, Transfer, FLAG_CANARY, FLAG_CANARY_A, FLAG_CANARY_ANY, FLAG_CANARY_B,
    FLAG_LEAFFEE, FLAG_PKG1, FLAG_PKG1_MEMO, FLAG_PKG2, FLAG_PKG2_MEMO,
};

use crate::{
    bundle,
    params::{LEAF_BYTES_RESERVE, LEAF_PROOF_MAX_A, LEAF_PROOF_MAX_B, LEAF_RESERVE, MAX_MONEY},
    reject::Reject,
    weight::BUNDLE_BYTES_MAX,
};

/// What the structural rules read from a Yugen transaction.
#[derive(Clone, Copy, Debug)]
pub struct Fields<'a> {
    /// The Yugen field's transfer bytes.
    pub transfer: &'a [u8],
    /// The length of the inline proof A.
    pub proof_a_len: usize,
    /// The length of the inline proof B.
    pub proof_b_len: usize,
    /// The transaction has a transparent input or output of its own.
    pub has_transparent: bool,
    /// The transaction's network serialization length (ycashd `GetSerializeSize(tx,
    /// SER_NETWORK)`), proofs included.
    pub serialized_size: usize,
}

/// Decodes a leaf transfer under §7.1, with ycashd's reject reasons
/// (`bad-yugen-transfer-<why>`, ycash6 `yugen::Decode`).
pub fn decode_transfer(transfer: &[u8]) -> Result<Transfer, Reject> {
    Transfer::decode(transfer).map_err(|e| {
        let reason = match e {
            DecodeError::Truncated | DecodeError::TrailingBytes => "bad-yugen-transfer-length",
            DecodeError::FeeClass => "bad-yugen-transfer-fee-class",
            DecodeError::Flags => flags_reason(transfer),
            DecodeError::EqualNullifiers => "bad-yugen-transfer-nf-equal",
            DecodeError::ZeroValueBalance => "bad-yugen-transfer-vb-zero",
            DecodeError::ValueBalanceRange => "bad-yugen-transfer-vb-range",
            DecodeError::PkgBucket => "bad-yugen-transfer-pkg-bucket",
        };
        Reject::consensus(reason, 100)
    })
}

/// ycashd's reason for a flags refusal, in ycashd's order (reserved, memo, canary).
fn flags_reason(transfer: &[u8]) -> &'static str {
    let lo = transfer.get(2).copied().unwrap_or(0);
    let hi = transfer.get(3).copied().unwrap_or(0);
    let flags = u16::from_le_bytes([lo, hi]);
    let memo_without_pkg = (flags & FLAG_PKG1_MEMO != 0 && flags & FLAG_PKG1 == 0)
        || (flags & FLAG_PKG2_MEMO != 0 && flags & FLAG_PKG2 == 0);
    if flags & 0xfe00 != 0 {
        "bad-yugen-transfer-reserved-flag"
    } else if memo_without_pkg {
        "bad-yugen-transfer-memo-flag"
    } else {
        "bad-yugen-transfer-canary-flags"
    }
}

/// What a decoded leaf gives to the transaction's transparent value: its value balance plus
/// its fee (ycash6 `Transfer::TransparentDelta`). Positive: a withdrawal and the fee, given as
/// inputs give; negative beyond the fee: a deposit, taken as outputs take.
pub fn transparent_delta(t: &Transfer) -> Option<i64> {
    i64::try_from(t.fee()).ok()?.checked_add(t.value_balance)
}

/// ycash6 `CheckLeafTransferStructure` for a leaf (the transfer's first byte is not `0x80`).
pub fn check_leaf(fields: &Fields<'_>) -> Result<Transfer, Reject> {
    let t = decode_transfer(fields.transfer)?;
    // Review L-3: vb and the fee together within MAX_MONEY, so no value sum can overflow.
    let fee = i64::try_from(t.fee()).unwrap_or(i64::MAX);
    let room = MAX_MONEY.saturating_sub(fee);
    if t.value_balance > room || t.value_balance < room.saturating_neg() {
        return Err(Reject::consensus("bad-yugen-vb-range", 100));
    }
    let flags = t.flags();
    if flags & FLAG_LEAFFEE == 0 {
        return Err(Reject::consensus("bad-yugen-leaf-without-leaffee", 100));
    }
    if flags & (FLAG_CANARY | FLAG_CANARY_A | FLAG_CANARY_B) & FLAG_CANARY_ANY != 0 {
        // §13.2 / §13.2.1 decide canary claims; not implemented on this line yet (ycashd DoS 0).
        return Err(Reject::consensus("bad-yugen-canary-unsupported", 0));
    }
    if fields.proof_a_len == 0 || fields.proof_b_len == 0 {
        return Err(Reject::corruption_possible("bad-yugen-proof-missing"));
    }
    if fields.proof_a_len > LEAF_PROOF_MAX_A || fields.proof_b_len > LEAF_PROOF_MAX_B {
        return Err(Reject::corruption_possible("bad-yugen-proof-too-long"));
    }
    let proofs = fields.proof_a_len.saturating_add(fields.proof_b_len);
    if fields.serialized_size.saturating_sub(proofs) > LEAF_BYTES_RESERVE {
        // The excess is in bytes the txid commits to: a verdict on the transaction.
        return Err(Reject::consensus("bad-yugen-leaf-weight", 100));
    }
    if fields.serialized_size > LEAF_RESERVE {
        // The excess is in the proofs, outside the txid (N-D7).
        return Err(Reject::corruption_possible("bad-yugen-leaf-weight"));
    }
    Ok(t)
}

/// ycash6 `CheckLeafTransferStructure` for a bundle (the transfer's first byte is `0x80`):
/// §15.1 decoding, rule B1a's first part (no transparent input or output of its own), no
/// inline proof, and W5's byte bound.
pub fn check_bundle(fields: &Fields<'_>) -> Result<(), Reject> {
    bundle::check_encoding(fields.transfer)?;
    if fields.has_transparent {
        return Err(Reject::consensus("bad-yugen-bundle-transparent", 100));
    }
    if fields.proof_a_len != 0 || fields.proof_b_len != 0 {
        return Err(Reject::corruption_possible(
            "bad-yugen-bundle-inline-proofs",
        ));
    }
    if fields.serialized_size > BUNDLE_BYTES_MAX {
        return Err(Reject::consensus("bad-yugen-bundle-weight", 100));
    }
    Ok(())
}

/// The structural rules for either kind (ycash6 `CheckLeafTransferStructure`).
pub fn check_structure(fields: &Fields<'_>) -> Result<(), Reject> {
    if crate::kind::is_bundle_encoding(fields.transfer) {
        check_bundle(fields)
    } else {
        check_leaf(fields).map(|_| ())
    }
}
