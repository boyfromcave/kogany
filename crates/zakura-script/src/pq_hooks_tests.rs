// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The hooks of the beta7 post-quantum features in the script verifier: each is reached, and
//! with its stub answer the verdict of a post-quantum spend is the one before the hooks.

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
    pq_shared::{tests::FORCED_PRECHECK, PqPrecheck},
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
    let transparent::Input::PrevOut { unlock_script, .. } = &mut transaction.inputs_mut()[0] else {
        panic!("input 0 spends a prevout");
    };
    let mut script_sig = unlock_script.as_raw_bytes().to_vec();
    edit(&mut script_sig);
    *unlock_script = transparent::Script::new(&script_sig);
    let outputs = Arc::new(vec![transparent::Output {
        value: Amount::try_from(spend["amount"].as_u64().expect("an amount")).expect("valid"),
        lock_script: transparent::Script::new(&field("scriptPubKey")),
    }]);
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

/// With the stubs no transaction has a group, and the spend verifies as before.
#[test]
fn the_stubs_change_no_verdict() {
    let network = network();
    let cached = spend(&network, |_| {});
    assert_eq!(cached.pq_share_roles, None);
    assert_eq!(cached.is_valid_in(0, &context(&network)), Ok(()));
    assert_eq!(cached.sighasher().pq_shared_sighash(&[0x51]), None);

    // An empty scriptSig on a post-quantum coin: refused as before the hook.
    let empty = spend(&network, Vec::clear);
    assert_eq!(empty.pq_share_roles, None);
    assert!(matches!(
        interpreter_error(empty.is_valid_in(0, &context(&network))),
        Some(interpreter::Error::InvalidStackOperation(_))
    ));
    // Without a context there is no post-quantum opcode at all.
    assert_eq!(
        interpreter_error(cached.is_valid(0)),
        Some(interpreter::Error::BadOpcode)
    );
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
}

/// A regtest with PQREADY at `PQREADY_HEIGHT` and a Bonsai height 5 blocks above it.
fn bonsai_regtest() -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready: Some(PQREADY_HEIGHT),
        pq_bonsai: Some(PQREADY_HEIGHT + 5),
        ..Default::default()
    }))
}

/// The Bonsai flag: never while Bonsai is not built, and from the network's Bonsai height once
/// it is (ycash6 `GetVaultScriptFlags`, `SCRIPT_VERIFY_PQ_BONSAI`).
#[test]
fn the_bonsai_flag_follows_the_switch_and_the_height() {
    let network = bonsai_regtest();
    let all: fn(PqFeature) -> bool = |_| true;
    assert!(!PqFeature::Bonsai.is_built());
    for height in [
        1,
        PQREADY_HEIGHT,
        PQREADY_HEIGHT + 4,
        PQREADY_HEIGHT + 5,
        u32::MAX,
    ] {
        let at = Height(height);
        assert!(!script_flags(&network, at).contains(Flags::PqBonsai));
        assert_eq!(
            script_flags_if(&network, at, all).contains(Flags::PqBonsai),
            height >= PQREADY_HEIGHT + 5,
            "{height}"
        );
        assert_eq!(
            script_flags_if(&network, at, all) - Flags::PqBonsai,
            script_flags(&network, at)
        );
        assert!(
            !script_flags_if(&self::network(), at, all).contains(Flags::PqBonsai),
            "a network without a Bonsai height"
        );
    }
}

/// A spend of a scheme 3 coin with well-formed sizes. Without the Bonsai flag it is refused as
/// before, `PqScheme`; with the flag it reaches the checker, whose stub verifies nothing.
#[test]
fn scheme_3_is_refused_and_reaches_the_stub_only_with_its_flag() {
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
    let consensus = script_flags(&network, Height(PQREADY_HEIGHT + 5));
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
