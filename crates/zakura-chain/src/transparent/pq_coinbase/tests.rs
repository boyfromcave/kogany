// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The coinbase-eligible script predicate: each registered scheme, an unregistered one, wrong
//! lengths, the legacy shapes, a scheme registered by the test, and agreement with the registry.

use super::{eligible_scheme, is_registered_scheme, OP_CHECKPQSIG};
use crate::transparent::Script;

/// `0x20 <hash:32> <scheme_op> OP_CHECKPQSIG` with a hash of `hash_len` bytes of 0x11.
fn pqpkh(hash_len: u8, scheme_op: u8) -> Vec<u8> {
    let mut script = vec![hash_len];
    script.extend(std::iter::repeat_n(0x11, usize::from(hash_len)));
    script.extend([scheme_op, OP_CHECKPQSIG]);
    script
}

fn eligible(script: &[u8]) -> bool {
    Script::new(script).is_pq_coinbase_eligible()
}

/// Every scheme number a TX_PQPKH can push is eligible exactly when the registry knows it, and
/// the registry is the node's (`kogany_vault::template::is_known_pq_scheme`): the rule lists no
/// scheme of its own.
#[test]
fn the_predicate_agrees_with_the_registry_for_every_scheme_number() {
    for scheme in 1u8..=16 {
        let script = pqpkh(32, 0x50 + scheme);
        assert_eq!(
            eligible(&script),
            is_registered_scheme(scheme),
            "scheme {scheme}"
        );
        assert_eq!(
            eligible_scheme(&script, is_registered_scheme),
            is_registered_scheme(scheme).then_some(scheme)
        );
    }
}

/// SLH-DSA-SHA2-128s (1) and FN-DSA-512 (2) are the registered schemes of a `ycash` build; a
/// Zcash build registers none, so nothing is eligible there.
#[test]
fn each_registered_scheme_is_eligible() {
    for scheme_op in [0x51, 0x52] {
        assert_eq!(eligible(&pqpkh(32, scheme_op)), cfg!(feature = "ycash"));
    }
}

/// In a `ycash` build the shape is the one the rest of the node calls TX_PQPKH: the script
/// `pq_key_script` builds, the one `Script::pq_key_id` matches.
#[cfg(feature = "ycash")]
#[test]
fn the_shape_is_the_nodes_tx_pqpkh() {
    use kogany_vault::{
        bytes::{Hash32, PqOwner},
        template::{PQ_SCHEME_FN_DSA_512, PQ_SCHEME_SLH_DSA_SHA2_128S},
    };
    use kogany_yellowback::codecs::script::pq_key_script;

    for scheme in [PQ_SCHEME_SLH_DSA_SHA2_128S, PQ_SCHEME_FN_DSA_512] {
        let owner = PqOwner {
            scheme,
            hash: Hash32([0x11; 32]),
        };
        let script = pq_key_script(&owner).expect("a registered scheme has a script");
        assert_eq!(script, pqpkh(32, 0x50 + scheme));
        assert!(eligible(&script));
        assert!(Script::new(&script).pq_key_id().is_some());
    }
}

#[test]
fn an_unregistered_scheme_is_not_eligible() {
    // Scheme numbers 3..16: a shape match, no registered scheme.
    for scheme_op in 0x53..=0x60 {
        assert!(!eligible(&pqpkh(32, scheme_op)), "opcode {scheme_op:#x}");
    }
    // Not a small-integer opcode 1..16 at all: OP_0, OP_1NEGATE, OP_RESERVED, OP_NOP, a one-byte
    // push length.
    for scheme_op in [0x00, 0x4f, 0x50, 0x61, 0x01] {
        assert!(!eligible(&pqpkh(32, scheme_op)), "opcode {scheme_op:#x}");
        assert_eq!(eligible_scheme(&pqpkh(32, scheme_op), |_| true), None);
    }
}

#[test]
fn a_wrong_length_is_not_eligible() {
    // A 31- or 33-byte key hash, under an honest push length.
    assert!(!eligible(&pqpkh(31, 0x51)));
    assert!(!eligible(&pqpkh(33, 0x51)));
    // A push length that disagrees with the bytes that follow.
    let mut lying = pqpkh(32, 0x51);
    lying[0] = 0x21;
    assert!(!eligible(&lying));
    // A byte more, a byte less, at either end.
    let good = pqpkh(32, 0x51);
    let mut longer = good.clone();
    longer.push(0x61);
    assert!(!eligible(&longer));
    let mut prefixed = vec![0x61];
    prefixed.extend(&good);
    assert!(!eligible(&prefixed));
    assert!(!eligible(&good[..good.len() - 1]));
    assert!(!eligible(&good[1..]));
    // Another opcode where OP_CHECKPQSIG stands.
    let mut checksig = good.clone();
    *checksig.last_mut().expect("non-empty") = 0xac;
    assert!(!eligible(&checksig));
    assert!(!eligible(&[]));
    for script in [&good, &lying, &longer, &prefixed, &checksig] {
        // The shape, not the registry, refuses the malformed ones.
        assert_eq!(eligible_scheme(script, |_| true).is_some(), script == &good,);
    }
}

#[test]
fn the_legacy_shapes_are_not_eligible() {
    let mut p2pkh = vec![0x76, 0xa9, 0x14];
    p2pkh.extend([0x22; 20]);
    p2pkh.extend([0x88, 0xac]);
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend([0x22; 20]);
    p2sh.push(0x87);
    let mut p2pk = vec![33, 0x02];
    p2pk.extend([0x22; 32]);
    p2pk.push(0xac);
    let op_return = vec![0x6a, 0x04, 1, 2, 3, 4];
    for script in [p2pkh, p2sh, p2pk, op_return] {
        assert!(!eligible(&script));
        assert_eq!(eligible_scheme(&script, |_| true), None);
    }
}

/// A scheme registered after this rule was written qualifies with no change to the rule: the
/// test registers scheme 3 and the same predicate accepts it.
#[test]
fn a_newly_registered_scheme_qualifies_without_a_rule_change() {
    let with_scheme_3 = |scheme: u8| is_registered_scheme(scheme) || scheme == 3;
    let script = pqpkh(32, 0x53);
    assert_eq!(eligible_scheme(&script, is_registered_scheme), None);
    assert_eq!(eligible_scheme(&script, with_scheme_3), Some(3));
    assert_eq!(eligible_scheme(&pqpkh(32, 0x54), with_scheme_3), None);
}
