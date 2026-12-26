// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The hooks of the beta7 post-quantum features in the script verifier: each is reached, and
//! with its stub answer the verdict of a post-quantum spend is the one before the hooks. Scheme
//! 3 (Bonsai) has its verifier: both of the checker's branches reach it.

use std::{path::PathBuf, sync::Arc};

use serde_json::Value;

use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights, RegtestParameters},
        Network, NetworkUpgrade, PqFeature,
    },
    serialization::ZcashDeserializeInto,
    transaction::Transaction,
    transparent,
};
use zcash_script::{
    interpreter::{self, CallbackTransactionSignatureChecker, Flags},
    script, signature,
};

use crate::{
    pq_shared::{
        tests::{FORCED_PRECHECK, FORCED_ROLES},
        PqPrecheck,
    },
    script_flags,
    ycash::script_flags_if,
    CachedFfiTransaction, Error, PqShareRole, ScriptContext, YcashSignatureChecker,
    SIGHASH_PQ_SHARED,
};

const PQREADY_HEIGHT: u32 = 10;

/// A configured testnet with PQREADY at `PQREADY_HEIGHT` and no Vault.
fn network() -> Network {
    testnet::Parameters::build()
        .with_activation_heights(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            pqready: Some(PQREADY_HEIGHT),
            ..Default::default()
        })
        .expect("a valid PQREADY schedule")
        .clear_funding_streams()
        .to_network()
        .expect("a valid configured testnet")
}

/// The SLH-DSA spend ycash6 signed for the PQREADY epoch, with `edit` applied to its scriptSig.
fn spend(network: &Network, edit: impl FnOnce(&mut Vec<u8>)) -> CachedFfiTransaction {
    spend_n(network, 1, edit)
}

/// [`spend`] with input 0 and its coin repeated to `count` inputs (later outpoint indexes), each
/// with the edited scriptSig. With more than one input no signature verifies.
fn spend_n(network: &Network, count: u32, edit: impl FnOnce(&mut Vec<u8>)) -> CachedFfiTransaction {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/pqready/pqready_spend_vectors.json");
    let vectors: Value =
        serde_json::from_slice(&std::fs::read(path).expect("the vector file")).expect("JSON");
    let spend = vectors["spends"]
        .as_array()
        .expect("spends")
        .iter()
        .find(|spend| spend["scheme"] == 1 && spend["branch"] == "pqready")
        .expect("an SLH-DSA spend signed for PQREADY");
    let field = |key: &str| hex::decode(spend[key].as_str().expect("hex")).expect("hex");
    let mut transaction: Transaction = field("tx").zcash_deserialize_into().expect("parses");
    let Transaction::V4 { inputs, .. } = &mut transaction else {
        panic!("a v4 transaction");
    };
    let transparent::Input::PrevOut {
        outpoint,
        unlock_script,
        sequence,
    } = inputs[0].clone()
    else {
        panic!("input 0 spends a prevout");
    };
    let mut script_sig = unlock_script.as_raw_bytes().to_vec();
    edit(&mut script_sig);
    *inputs = (0..count)
        .map(|index| transparent::Input::PrevOut {
            outpoint: transparent::OutPoint {
                hash: outpoint.hash,
                index: outpoint.index + index,
            },
            unlock_script: transparent::Script::new(&script_sig),
            sequence,
        })
        .collect();
    let coin = transparent::Output {
        value: Amount::try_from(spend["amount"].as_u64().expect("an amount")).expect("valid"),
        lock_script: transparent::Script::new(&field("scriptPubKey")),
    };
    let outputs = Arc::new(vec![coin; count as usize]);
    CachedFfiTransaction::new_on(
        network,
        Arc::new(transaction),
        outputs,
        NetworkUpgrade::PqReady,
    )
    .expect("a v4 transaction")
}

fn context(network: &Network) -> ScriptContext {
    ScriptContext::new(network.clone(), Height(PQREADY_HEIGHT), None)
}

/// Sets the signature's last byte, where its hash type is. The scriptSig ends in the last
/// signature chunk, `OP_16` (16 chunks), the 32-byte key and `OP_1` (one chunk).
fn set_hash_type(script_sig: &mut [u8], byte: u8) {
    let at = script_sig.len() - 36;
    assert_eq!(script_sig[at..=at + 2], [0x01, 0x60, 0x20]);
    script_sig[at] = byte;
}

fn interpreter_error(result: Result<(), Error>) -> Option<interpreter::Error> {
    match result {
        Err(Error::Interpreter {
            error: script::Error::Interpreter(_, error),
            ..
        }) => Some(error),
        _ => None,
    }
}

/// A spend without an empty scriptSig has no group and verifies as before the hooks. With shared
/// signatures built, an empty scriptSig on a post-quantum coin that no leader signs for is the
/// shared-signature error (ycash6 `PQSharedPrecheck`, `SCRIPT_ERR_PQ_SHARED`), not the stack
/// error of the node before the rule.
#[test]
fn the_stubs_change_no_verdict() {
    let network = network();
    let cached = spend(&network, |_| {});
    assert_eq!(cached.pq_share_roles, None);
    assert_eq!(cached.is_valid_in(0, &context(&network)), Ok(()));
    assert_eq!(cached.sighasher().pq_shared_sighash(&[0x51]), None);

    // An empty scriptSig on a post-quantum coin, alone: no group.
    let empty = spend(&network, Vec::clear);
    assert_eq!(empty.pq_share_roles, None);
    assert!(zakura_chain::parameters::PqFeature::Shared.is_built());
    assert!(matches!(
        empty.is_valid_in(0, &context(&network)),
        Err(Error::PqShared)
    ));
    // Without a context there is no post-quantum opcode at all.
    assert_eq!(
        interpreter_error(cached.is_valid(0)),
        Some(interpreter::Error::BadOpcode)
    );
}

/// Both constructors keep the roles `pq_share_roles` gives.
#[test]
fn both_constructors_keep_the_roles() {
    let network = network();
    let roles = vec![PqShareRole::Leader];
    FORCED_ROLES.with(|forced| *forced.borrow_mut() = Some(roles.clone()));
    let on = spend(&network, |_| {});
    let plain = CachedFfiTransaction::new(
        on.transaction.clone(),
        on.all_previous_outputs.clone(),
        NetworkUpgrade::PqReady,
    );
    FORCED_ROLES.with(|forced| *forced.borrow_mut() = None);
    assert_eq!(on.pq_share_roles, Some(roles.clone()));
    assert_eq!(plain.expect("a v4 transaction").pq_share_roles, Some(roles));
}

/// `verify_input` asks the precheck before any script runs, and follows each answer.
#[test]
fn the_precheck_is_asked_first() {
    let network = network();
    let valid = spend(&network, |_| {});
    let empty = spend(&network, Vec::clear);
    let forced = |answer: Option<PqPrecheck>| FORCED_PRECHECK.with(|f| *f.borrow_mut() = answer);

    forced(Some(PqPrecheck::Refuse(Error::PqShared)));
    let refused = valid.is_valid_in(0, &context(&network));
    forced(Some(PqPrecheck::Accept));
    let accepted = empty.is_valid_in(0, &context(&network));
    forced(Some(PqPrecheck::Continue));
    let continued = (
        valid.is_valid_in(0, &context(&network)),
        empty.is_valid_in(0, &context(&network)).is_err(),
    );
    forced(None);

    assert_eq!(refused, Err(Error::PqShared));
    assert!(Error::PqShared.is_script_failure());
    assert_eq!(
        crate::script_error_string(&Error::PqShared),
        "OP_CHECKPQSIG shared signature group not valid"
    );
    assert_eq!(accepted, Ok(()));
    assert_eq!(continued, (Ok(()), true));
}

/// A leader's `OP_CHECKPQSIG` verifies only the byte `SIGHASH_PQ_SHARED` over the group's
/// message, and `StrictEnc` is cleared for a leader and for no other input.
#[test]
fn a_leader_is_checked_over_the_shared_message_only() {
    let network = network();
    let leader = |mut cached: CachedFfiTransaction| {
        cached.pq_share_roles = Some(vec![PqShareRole::Leader]);
        cached
    };

    // An ordinary signature (hash type 0x01) does not satisfy a leader.
    let ordinary = leader(spend(&network, |_| {}));
    assert_eq!(
        ordinary.is_valid_in(0, &context(&network)),
        Err(Error::ScriptInvalid)
    );
    // Any other role leaves the ordinary check in place.
    let mut member = spend(&network, |_| {});
    member.pq_share_roles = Some(vec![PqShareRole::Member]);
    assert_eq!(member.is_valid_in(0, &context(&network)), Ok(()));
    let mut short = spend(&network, |_| {});
    short.pq_share_roles = Some(Vec::new());
    assert_eq!(short.is_valid_in(0, &context(&network)), Ok(()));

    // The shared byte under the relay flags: an encoding error for an ordinary input, and for a
    // leader a signature that fails (the stub has no message to verify over).
    let policy = context(&network).with_standard_policy();
    let shared_byte = |script_sig: &mut Vec<u8>| set_hash_type(script_sig, SIGHASH_PQ_SHARED);
    assert!(matches!(
        interpreter_error(spend(&network, shared_byte).is_valid_in(0, &policy)),
        Some(interpreter::Error::SignatureEncoding(
            signature::Error::SigHashType(_)
        ))
    ));
    assert_eq!(
        leader(spend(&network, shared_byte)).is_valid_in(0, &policy),
        Err(Error::ScriptInvalid)
    );
    assert_eq!(spend(&network, |_| {}).is_valid_in(0, &policy), Ok(()));

    // A member keeps `StrictEnc`: the shared byte is an encoding error, as for an ordinary input.
    let mut member = spend(&network, shared_byte);
    member.pq_share_roles = Some(vec![PqShareRole::Member]);
    assert!(matches!(
        interpreter_error(member.is_valid_in(0, &policy)),
        Some(interpreter::Error::SignatureEncoding(
            signature::Error::SigHashType(_)
        ))
    ));
}

/// The role is read at the input's own index: of two inputs with the shared byte under the relay
/// flags, the leader fails on its signature and the other on the encoding.
#[test]
fn the_role_is_the_inputs_own() {
    let network = network();
    let policy = context(&network).with_standard_policy();
    let shared_byte = |script_sig: &mut Vec<u8>| set_hash_type(script_sig, SIGHASH_PQ_SHARED);
    let encoding = |result| {
        matches!(
            interpreter_error(result),
            Some(interpreter::Error::SignatureEncoding(
                signature::Error::SigHashType(_)
            ))
        )
    };
    for leader in [0, 1] {
        let mut two = spend_n(&network, 2, shared_byte);
        let mut roles = vec![PqShareRole::None; 2];
        roles[leader] = PqShareRole::Leader;
        two.pq_share_roles = Some(roles);
        assert_eq!(
            two.is_valid_in(leader, &policy),
            Err(Error::ScriptInvalid),
            "{leader}"
        );
        assert!(encoding(two.is_valid_in(1 - leader, &policy)), "{leader}");
    }
}

/// Below PQREADY there is no `OP_CHECKPQSIG`, so nothing is waived for a leader: an ECDSA
/// signature with the shared byte, checked in the scriptSig, is the encoding error ycash6 gives
/// ("Signature hash type missing or not understood").
#[test]
fn a_leader_keeps_strict_encoding_without_the_pq_flag() {
    let network = network();
    let below = ScriptContext::new(network.clone(), Height(PQREADY_HEIGHT - 1), None)
        .with_standard_policy();
    // `<DER signature, hash type 0x11> <compressed key> OP_CHECKSIG`.
    let mut der = vec![0x30, 0x44, 0x02, 0x20];
    der.extend([0x01; 32]);
    der.extend([0x02, 0x20]);
    der.extend([0x01; 32]);
    der.push(SIGHASH_PQ_SHARED);
    let mut script_sig = vec![u8::try_from(der.len()).expect("small")];
    script_sig.extend(der);
    script_sig.push(33);
    script_sig.push(0x02);
    script_sig.extend([0x11; 32]);
    script_sig.push(0xac);
    for role in [PqShareRole::Leader, PqShareRole::None] {
        let mut cached = spend(&network, |sig| *sig = script_sig.clone());
        cached.pq_share_roles = Some(vec![role]);
        let result = cached.is_valid_in(0, &below);
        assert_eq!(
            crate::script_error_string(result.as_ref().expect_err("refused")),
            "Signature hash type missing or not understood",
            "{role:?}"
        );
        assert!(
            matches!(
                interpreter_error(result),
                Some(interpreter::Error::SignatureEncoding(
                    signature::Error::SigHashType(_)
                ))
            ),
            "{role:?}"
        );
    }
}

/// The leader's check itself: the group's message verifies under the byte `SIGHASH_PQ_SHARED`
/// and under no other, and not without a message or over another one.
#[test]
fn a_leaders_signature_verifies_over_the_message_under_the_shared_byte_only() {
    use zcash_script::interpreter::SignatureChecker;

    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yellowback/pq_vectors.json");
    let vectors: Value =
        serde_json::from_slice(&std::fs::read(path).expect("the vector file")).expect("JSON");
    let key = &vectors["keys"][0];
    let field = |name: &str| hex::decode(key[name].as_str().expect("hex")).expect("hex");
    let scheme = u8::try_from(key["scheme"].as_u64().expect("a scheme")).expect("small");
    let (pk, sig) = (field("pk"), field("sig"));
    let message: [u8; 32] = field("msg").try_into().expect("32 bytes");

    let network = network();
    let any = spend(&network, |_| {});
    let ctx = context(&network);
    // The ordinary sighash is another value: only the leader's branch can verify.
    let sighash = |_: &script::Code, _: &signature::HashType| Some([0u8; 32]);
    let checker = |digest: Option<Option<[u8; 32]>>| {
        let base = CallbackTransactionSignatureChecker {
            sighash: &sighash,
            lock_time: 0,
            is_final: true,
        };
        let checker = YcashSignatureChecker::new(base, &any.transaction, 0, &ctx)
            .expect("input 0 spends a prevout");
        match digest {
            Some(digest) => checker.with_pq_shared(digest),
            None => checker,
        }
    };
    let code = script::Code(Vec::new());
    let verifies = |digest, byte: u8| {
        let hash_type = signature::HashType::from_bits(i32::from(byte), false).expect("lax");
        checker(digest).check_pq_sig(scheme, &sig, &hash_type, &pk, &code)
    };
    assert!(verifies(Some(Some(message)), SIGHASH_PQ_SHARED));
    for byte in [0x01, 0x02, 0x03, 0x81, 0x10, 0x91] {
        assert!(!verifies(Some(Some(message)), byte), "{byte:#x}");
    }
    assert!(!verifies(Some(None), SIGHASH_PQ_SHARED));
    assert!(!verifies(Some(Some([0u8; 32])), SIGHASH_PQ_SHARED));
    // No leader: the ordinary sighash, which this signature is not over.
    assert!(!verifies(None, SIGHASH_PQ_SHARED));
    assert!(!verifies(None, 0x01));
}

/// A regtest with PQREADY at `PQREADY_HEIGHT`, a Bonsai height 5 blocks above it and a first-use
/// height 30 blocks above it.
fn bonsai_regtest() -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready: Some(PQREADY_HEIGHT),
        pq_bonsai: Some(PQREADY_HEIGHT + 5),
        // Policy only: the flag below must not wait for it.
        pq_features_use: Some(PQREADY_HEIGHT + 30),
        ..Default::default()
    }))
}

/// The Bonsai flag: never while Bonsai is not built, and from the network's Bonsai height once
/// it is, as in this build (ycash6 `GetVaultScriptFlags`, `SCRIPT_VERIFY_PQ_BONSAI`).
#[test]
fn the_bonsai_flag_follows_the_switch_and_the_height() {
    let network = bonsai_regtest();
    let all: fn(PqFeature) -> bool = |_| true;
    let none: fn(PqFeature) -> bool = |_| false;
    assert!(PqFeature::Bonsai.is_built());
    for height in [
        1,
        PQREADY_HEIGHT,
        PQREADY_HEIGHT + 4,
        PQREADY_HEIGHT + 5,
        u32::MAX,
    ] {
        let at = Height(height);
        assert!(!script_flags_if(&network, at, none).contains(Flags::PqBonsai));
        assert_eq!(
            script_flags(&network, at).contains(Flags::PqBonsai),
            height >= PQREADY_HEIGHT + 5,
            "{height}"
        );
        assert_eq!(
            script_flags_if(&network, at, all),
            script_flags(&network, at)
        );
        assert_eq!(
            script_flags(&network, at) - Flags::PqBonsai,
            script_flags_if(&network, at, none) - Flags::PqBonsai
        );
        assert!(
            !script_flags_if(&self::network(), at, all).contains(Flags::PqBonsai),
            "a network without a Bonsai height"
        );
    }
}

/// A spend of a scheme 3 coin with well-formed sizes and bytes that are no signature. Without
/// the Bonsai flag it is refused as before, `PqScheme`; with the flag it reaches the verifier,
/// which refuses the signature.
#[test]
fn scheme_3_is_refused_and_reaches_the_verifier_only_with_its_flag() {
    use sha2::{Digest, Sha256};

    let network = bonsai_regtest();
    let key = [0x42u8; kogany_pq::bonsai::PUBKEY_SIZE];
    let signature = [0x24u8; kogany_pq::bonsai::SIG_SIZE];
    let key_hash: [u8; 32] = Sha256::new()
        .chain_update([kogany_pq::bonsai::SCHEME])
        .chain_update(key)
        .finalize()
        .into();
    let mut script_pub_key = vec![0x20];
    script_pub_key.extend(key_hash);
    script_pub_key.extend([0x53, 0xc2]);
    // The signature and its hash type in 520-byte chunks (PUSHDATA2), their count, the key, 1.
    let mut signed = signature.to_vec();
    signed.push(0x01);
    let mut script_sig = Vec::new();
    let chunks: Vec<&[u8]> = signed.chunks(520).collect();
    for chunk in &chunks {
        if chunk.len() > 75 {
            script_sig.push(0x4d);
            script_sig.extend(u16::try_from(chunk.len()).expect("small").to_le_bytes());
        } else {
            script_sig.push(u8::try_from(chunk.len()).expect("small"));
        }
        script_sig.extend(*chunk);
    }
    assert_eq!(chunks.len(), 16);
    script_sig.push(0x60);
    script_sig.push(u8::try_from(key.len()).expect("small"));
    script_sig.extend(key);
    script_sig.push(0x51);

    let any = spend(&self::network(), |_| {});
    let raw = script::Raw::from_raw_parts(script_sig, script_pub_key);
    let eval = |flags: Flags| {
        let sighash = |_: &script::Code, _: &signature::HashType| Some([0u8; 32]);
        let base = CallbackTransactionSignatureChecker {
            sighash: &sighash,
            lock_time: 0,
            is_final: true,
        };
        let ctx = ScriptContext::new(network.clone(), Height(PQREADY_HEIGHT + 5), None);
        let checker = YcashSignatureChecker::new(base, &any.transaction, 0, &ctx)
            .expect("input 0 spends a prevout");
        raw.eval(flags, &checker)
    };
    let none: fn(PqFeature) -> bool = |_| false;
    let consensus = script_flags_if(&network, Height(PQREADY_HEIGHT + 5), none);
    assert!(consensus.contains(Flags::Pq) && !consensus.contains(Flags::PqBonsai));
    assert!(matches!(
        eval(consensus),
        Err((
            _,
            script::Error::Interpreter(_, interpreter::Error::PqScheme)
        ))
    ));
    assert_eq!(eval(consensus | Flags::PqBonsai), Ok(false));
}

/// Key, signature (hash type cut off) and digest of the honest scheme 3 spend `all-regular` of
/// ycash6's Bonsai vectors: 16 signature chunks, `OP_16`, the key, `OP_1`.
fn bonsai_spend() -> (Vec<u8>, Vec<u8>, [u8; 32]) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/yellowback/pq_bonsai_vectors.json");
    let vectors: Value =
        serde_json::from_slice(&std::fs::read(path).expect("the vector file")).expect("JSON");
    let row = vectors["spends"]
        .as_array()
        .expect("spends")
        .iter()
        .find(|row| row["name"] == "all-regular")
        .expect("the spend all-regular");
    let field = |name: &str| hex::decode(row[name].as_str().expect("hex")).expect("hex");
    let script_sig = field("scriptSig");
    let (mut at, mut signature) = (0, Vec::new());
    for _ in 0..16 {
        let len = match script_sig[at] {
            0x4d => {
                at += 3;
                usize::from(u16::from_le_bytes([script_sig[at - 2], script_sig[at - 1]]))
            }
            len @ 0x01..=0x4b => {
                at += 1;
                usize::from(len)
            }
            op => panic!("opcode {op:#04x} among the signature chunks"),
        };
        signature.extend(&script_sig[at..at + len]);
        at += len;
    }
    let size = kogany_pq::bonsai::PUBKEY_SIZE;
    assert_eq!(
        script_sig[at..at + 2],
        [0x60, u8::try_from(size).expect("small")]
    );
    let key = script_sig[at + 2..at + 2 + size].to_vec();
    assert_eq!(script_sig[at + 2 + size..], [0x51]);
    assert_eq!(signature.pop(), Some(0x01));
    assert_eq!(signature.len(), kogany_pq::bonsai::SIG_SIZE);
    (
        key,
        signature,
        field("digest").try_into().expect("32 bytes"),
    )
}

/// Both branches of the checker verify a plain coin's scheme, scheme 3 included (ycash6
/// `CheckPQSig`, and `interpreter.cpp` for a leader: `pq::Verify` of any plain scheme): a
/// leader's Bonsai signature over the group's message under the byte `SIGHASH_PQ_SHARED`, and
/// an ordinary one over the input's sighash. The registry's `verify`, which the vault's owners
/// use, refuses the same bytes.
#[test]
fn a_scheme_3_signature_verifies_in_both_branches_of_the_checker() {
    use zcash_script::interpreter::SignatureChecker;

    let scheme = kogany_pq::bonsai::SCHEME;
    let (pk, sig, digest) = bonsai_spend();
    assert!(!kogany_pq::verify(scheme, &pk, &digest, &sig));

    let network = bonsai_regtest();
    let any = spend(&self::network(), |_| {});
    let ctx = ScriptContext::new(network, Height(PQREADY_HEIGHT + 5), None);
    let code = script::Code(Vec::new());
    let verifies = |ordinary: [u8; 32], shared: Option<Option<[u8; 32]>>, byte: u8| {
        let sighash = |_: &script::Code, _: &signature::HashType| Some(ordinary);
        let base = CallbackTransactionSignatureChecker {
            sighash: &sighash,
            lock_time: 0,
            is_final: true,
        };
        let checker = YcashSignatureChecker::new(base, &any.transaction, 0, &ctx)
            .expect("input 0 spends a prevout");
        let checker = match shared {
            Some(shared) => checker.with_pq_shared(shared),
            None => checker,
        };
        let hash_type = signature::HashType::from_bits(i32::from(byte), false).expect("lax");
        checker.check_pq_sig(scheme, &sig, &hash_type, &pk, &code)
    };
    let other = [0u8; 32];

    // A leader: the group's message, whatever the input's own sighash is.
    assert!(verifies(other, Some(Some(digest)), SIGHASH_PQ_SHARED));
    assert!(!verifies(digest, Some(Some(other)), SIGHASH_PQ_SHARED));
    assert!(!verifies(digest, Some(Some(digest)), 0x01));
    assert!(!verifies(digest, Some(None), SIGHASH_PQ_SHARED));
    // Any other input: its own sighash.
    assert!(verifies(digest, None, 0x01));
    assert!(!verifies(other, None, 0x01));
}
