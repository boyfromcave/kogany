// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Bonsai (ZPQ-B2SB-160), `OP_CHECKPQSIG` scheme 0x03 (ycash6 `src/crypto/pq/bonsai.cpp` over
//! `src/rust/src/bonsai.rs`): verification by the `zpq-blake2-160` crate, built without its
//! signer.
//!
//! [`verify`] is consensus code. A script reaches it only under the flag that admits scheme
//! 0x03.

use crate::MSG_SIZE;

/// The scheme byte (ycash6 `pq::SCHEME_BONSAI`).
pub const SCHEME: u8 = 0x03;

/// The public key size in bytes.
pub const PUBKEY_SIZE: usize = 40;

/// The signature size in bytes.
pub const SIG_SIZE: usize = 7812;

/// The context every Ycash transparent Bonsai signature is made under.
pub const CONTEXT: &[u8] = b"YcashT";

// The library's sizes are the consensus sizes.
const _: () = assert!(zpq_blake2_160::PUBLIC_KEY_BYTES == PUBKEY_SIZE);
const _: () = assert!(zpq_blake2_160::SIGNATURE_BYTES == SIG_SIZE);

/// Verifies `sig` (without hashtype) by `pk` over `msg` under [`CONTEXT`] (ycash6
/// `pq::BonsaiVerify`). False for a key that is not 40 bytes or a signature that is not 7,812.
///
/// A signature with a larger qualifying counter verifies: the smallest counter is a rule for
/// signers, not for nodes.
pub fn verify(pk: &[u8], msg: &[u8; MSG_SIZE], sig: &[u8]) -> bool {
    verify_with_context(pk, msg, CONTEXT, sig)
}

/// [`verify`] over a message of any length under the caller's context, for the library's known
/// answers (ycash6 `test_only_bonsai_verify`). Consensus code uses [`verify`].
pub fn verify_with_context(pk: &[u8], msg: &[u8], context: &[u8], sig: &[u8]) -> bool {
    if pk.len() != PUBKEY_SIZE || sig.len() != SIG_SIZE {
        return false;
    }
    zpq_blake2_160::verify(pk, msg, context, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registry_keeps_bonsai_for_plain_coins_only() {
        assert!(crate::is_plain_scheme(SCHEME) && !crate::is_known_scheme(SCHEME));
        for scheme in 0..=255u8 {
            assert_eq!(
                crate::is_plain_scheme(scheme),
                matches!(scheme, 1..=3),
                "{scheme}"
            );
            assert_eq!(crate::is_known_scheme(scheme), matches!(scheme, 1 | 2));
        }
        assert_eq!(
            (crate::pubkey_size(SCHEME), crate::sig_size(SCHEME)),
            (0, 0)
        );
        assert_eq!(CONTEXT, [0x59, 0x63, 0x61, 0x73, 0x68, 0x54]);
    }

    #[test]
    fn bytes_that_are_no_signature_are_refused() {
        assert!(!verify(&[0; PUBKEY_SIZE], &[0; MSG_SIZE], &[0; SIG_SIZE]));
        assert!(!crate::verify_plain(
            SCHEME,
            &[0; PUBKEY_SIZE],
            &[0; MSG_SIZE],
            &[0; SIG_SIZE]
        ));
        assert!(!verify(&[], &[0; MSG_SIZE], &[]));
    }
}
