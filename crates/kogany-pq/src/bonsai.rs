// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Bonsai (ZPQ-B2SB-160), `OP_CHECKPQSIG` scheme 0x03 (ycash6 `src/crypto/pq/bonsai.cpp`).
//!
//! Not implemented yet: [`verify`] refuses every signature. No script reaches it, because the
//! script flag that admits scheme 0x03 is never set while the feature is not built.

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

/// Verifies `sig` by `pk` over `msg` under [`CONTEXT`]. Always `false` until the primitive is
/// implemented.
pub fn verify(_pk: &[u8], _msg: &[u8; MSG_SIZE], _sig: &[u8]) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stub_refuses_and_plain_is_not_known() {
        assert!(!verify(&[0; PUBKEY_SIZE], &[0; MSG_SIZE], &[0; SIG_SIZE]));
        assert!(!crate::verify_plain(
            SCHEME,
            &[0; PUBKEY_SIZE],
            &[0; MSG_SIZE],
            &[0; SIG_SIZE]
        ));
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
    }
}
