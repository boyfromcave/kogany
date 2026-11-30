//! Regtest stub proofs (`YUGEN-TEST-STUB-A/B ‖ bstmt ‖ zero padding`), refused on every other
//! network (ycashd refuses `-yugenteststubproofs` outside regtest at start, `state.cpp`; kogany
//! checks it again inside the verifier).
//!
//! TEST-ONLY: the "proof" is a tag and the bundle statement. Zero padding after it is allowed,
//! so tests can build blocks of full proof weight (helper `bundle`, the `stub` branch). The
//! harness keeps building stub bundles with ycash6's `testbundle`, so both lines judge the same
//! bytes.

/// System A's stub tag.
pub const STUB_A: &[u8] = b"YUGEN-TEST-STUB-A";

/// System B's stub tag.
pub const STUB_B: &[u8] = b"YUGEN-TEST-STUB-B";

/// The network byte of regtest (ycashd `NetworkByte`: 0 mainnet, 1 testnet, 2 regtest).
pub const REGTEST_NETWORK: u8 = 2;

/// Whether stub proofs may be judged on `network` at all: regtest only.
pub fn allowed(network: u8) -> bool {
    network == REGTEST_NETWORK
}

/// The stub proof of `tag` over the bundle statement `stmt` (no padding).
pub fn stub(tag: &[u8], stmt: &[u8; 32]) -> Vec<u8> {
    [tag, &stmt[..]].concat()
}

/// Whether `proof` is `tag ‖ stmt` followed by zero bytes only.
pub fn matches(proof: &[u8], tag: &[u8], stmt: &[u8; 32]) -> bool {
    let s = stub(tag, stmt);
    match (proof.get(..s.len()), proof.get(s.len()..)) {
        (Some(head), Some(tail)) => head == s.as_slice() && tail.iter().all(|&x| x == 0),
        _ => false,
    }
}

/// Whether both proofs are the stubs of `stmt` (the helper's `ok(&pa, STUB_A) && ok(&pb, STUB_B)`).
pub fn accepts(proof_a: &[u8], proof_b: &[u8], stmt: &[u8; 32]) -> bool {
    matches(proof_a, STUB_A, stmt) && matches(proof_b, STUB_B, stmt)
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

    #[test]
    fn stub_with_zero_padding_matches_and_nothing_else_does() {
        let stmt = [7u8; 32];
        let mut p = stub(STUB_A, &stmt);
        assert!(matches(&p, STUB_A, &stmt));
        p.extend_from_slice(&[0, 0, 0]);
        assert!(matches(&p, STUB_A, &stmt));
        p.push(1);
        assert!(!matches(&p, STUB_A, &stmt));
        assert!(!matches(&stub(STUB_B, &stmt), STUB_A, &stmt));
        assert!(!matches(&stub(STUB_A, &[8u8; 32]), STUB_A, &stmt));
        assert!(!matches(STUB_A, STUB_A, &stmt));
        assert!(allowed(2) && !allowed(0) && !allowed(1));
    }
}
