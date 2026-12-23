//! The signature operation limit of a Ycash mempool transaction, which the transaction verifier
//! applies before the fee rules and the scripts (`ycash_standard::mempool_sig_op_limit`): the
//! boundary, the scripts that run on each side of it, and the reason given to a transaction
//! with a second fault.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use tower::{service_fn, ServiceExt};
use tracing::{span, Event, Metadata, Subscriber};
use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights, RegtestParameters},
        Network,
    },
    transaction::{self, LockTime, Transaction},
    transparent,
};

use crate::{
    error::TransactionError,
    transaction::{
        check::ycash_standard::{
            configure_relay_policy, mempool_sig_op_count, mempool_sig_op_limit,
            mempool_standard_checks,
        },
        Request, Verifier,
    },
};

/// The height PQREADY activates at, and the next block's height in every test here.
const PQREADY: u32 = 10;
const HEIGHT: Height = Height(20);

/// `OP_CHECKPQSIG` inputs at 20 policy signature operations each: 4,000, and one input more.
const INPUTS_AT_LIMIT: u32 = 200;

/// The signature operations of the record outputs of `bundle-records`: two P2PKH scripts.
#[cfg(feature = "yugen")]
const RECORD_SIGOPS: u32 = 2;

/// Counts the script checks the verifier starts: `script::Verifier` opens one span named
/// `script` for each input.
#[derive(Clone, Default)]
struct ScriptChecks(Arc<AtomicUsize>);

impl ScriptChecks {
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl Subscriber for ScriptChecks {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_span() && metadata.name() == "script"
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        self.0.fetch_add(1, Ordering::SeqCst);
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, _: &Event<'_>) {}
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

/// Regtest with PQREADY active: standardness is off there by default.
fn regtest() -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready: Some(PQREADY),
        ..Default::default()
    }))
}

/// A testnet with PQREADY active: standardness is always on.
fn standard_testnet() -> Network {
    testnet::Parameters::build()
        .with_activation_heights(ConfiguredActivationHeights {
            overwinter: Some(1),
            sapling: Some(1),
            pqready: Some(PQREADY),
            ..Default::default()
        })
        .expect("the heights are in order")
        .to_network()
        .expect("the network builds")
}

/// TX_PQPKH `0x20 <keyHash:32> OP_1 OP_CHECKPQSIG`.
fn pqpkh() -> Vec<u8> {
    let mut script = vec![0x20];
    script.extend([7; 32]);
    script.extend([0x51, 0xc2]);
    script
}

/// A standard output script without a signature operation: `OP_HASH160 <20 bytes> OP_EQUAL`.
fn p2sh() -> Vec<u8> {
    let mut script = vec![0xa9, 0x14];
    script.extend([9; 20]);
    script.push(0x87);
    script
}

fn output(value: i64, script: &[u8]) -> transparent::Output {
    transparent::Output {
        value: Amount::try_from(value).expect("test values are valid amounts"),
        lock_script: transparent::Script::new(script),
    }
}

/// A transaction with `inputs` inputs, each with `script_sig`, and one output; and the outputs it
/// spends, which are TX_PQPKH.
fn pq_spend(
    inputs: u32,
    script_sig: &[u8],
    to: transparent::Output,
) -> (Transaction, Vec<transparent::Output>) {
    let tx = Transaction::V4 {
        inputs: (0..inputs)
            .map(|index| transparent::Input::PrevOut {
                outpoint: transparent::OutPoint {
                    hash: transaction::Hash([3; 32]),
                    index,
                },
                unlock_script: transparent::Script::new(script_sig),
                sequence: u32::MAX,
            })
            .collect(),
        outputs: vec![to],
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    };
    let spent = (0..inputs).map(|_| output(100_000, &pqpkh())).collect();
    (tx, spent)
}

/// The mempool verifier's answer on regtest, and the number of script checks it started.
async fn verify(tx: Transaction) -> (Result<(), TransactionError>, usize) {
    let state = service_fn(|request| async move {
        Ok(match request {
            zakura_state::Request::UnspentBestChainUtxo(_) => {
                zakura_state::Response::UnspentBestChainUtxo(Some(transparent::Utxo::new(
                    output(100_000, &pqpkh()),
                    Height(1),
                    false,
                )))
            }
            zakura_state::Request::CheckBestChainTipNullifiersAndAnchors(_) => {
                zakura_state::Response::ValidBestChainTipNullifiersAndAnchors
            }
            request => unreachable!("unexpected state request: {request:?}"),
        })
    });
    let checks = ScriptChecks::default();
    let _guard = tracing::subscriber::set_default(checks.clone());
    let result = Verifier::new_for_tests(&regtest(), state)
        .oneshot(Request::Mempool {
            transaction: tx.into(),
            height: HEIGHT,
        })
        .await
        .map(|_| ());
    (result, checks.count())
}

fn non_standard(reason: &str) -> TransactionError {
    TransactionError::NonStandardTransaction {
        reason: reason.to_owned(),
    }
}

/// One input over the limit is refused with ycashd's reason and no script check starts; at the
/// limit the scripts run (and refuse the empty signatures).
#[tokio::test]
async fn the_sig_op_limit_is_checked_before_the_scripts() {
    let (tx, _) = pq_spend(INPUTS_AT_LIMIT + 1, &[], output(1_000_000, &p2sh()));
    let (result, script_checks) = verify(tx).await;
    assert_eq!(result, Err(non_standard("bad-txns-too-many-sigops")));
    assert_eq!(script_checks, 0);

    let (tx, _) = pq_spend(INPUTS_AT_LIMIT, &[], output(1_000_000, &p2sh()));
    let (result, script_checks) = verify(tx).await;
    let error = result.expect_err("the signatures are empty");
    assert!(
        matches!(error, TransactionError::Script(_)),
        "at the limit the scripts give the verdict: {error:?}"
    );
    assert!(script_checks > 0);
}

/// ycashd checks the limit before its fee rules: a transaction that also pays no fee is refused
/// for its signature operations, and one at the limit for its fee.
#[tokio::test]
async fn the_sig_op_limit_comes_before_the_fee_rules() {
    for (inputs, sigops) in [(INPUTS_AT_LIMIT + 1, true), (INPUTS_AT_LIMIT, false)] {
        let all = i64::from(inputs) * 100_000;
        let (tx, _) = pq_spend(inputs, &[], output(all, &p2sh()));
        let (result, script_checks) = verify(tx).await;
        let error = result.expect_err("no fee is paid");
        if sigops {
            assert_eq!(error, non_standard("bad-txns-too-many-sigops"));
        } else {
            assert!(matches!(error, TransactionError::Zip317(_)), "{error:?}");
        }
        assert_eq!(script_checks, 0);
    }
}

/// The count is ycashd's sum over the three kinds: an output's `OP_CHECKSIG`, a P2SH input's
/// redeem script and `OP_CHECKPQSIG`; and the limit is inclusive.
#[test]
fn the_sig_op_count_sums_every_kind() {
    let (tx, mut spent) = pq_spend(3, &[0x02, 0xac, 0xac], output(1_000, &[0xac; 5]));
    // The scriptSig pushes `OP_CHECKSIG OP_CHECKSIG`: the redeem script of the P2SH input only.
    spent[2] = output(100_000, &p2sh());
    assert_eq!(mempool_sig_op_count(&tx, &spent), 5 + 2 + 2 * 20);

    for (extra, ok) in [(0, true), (1, false)] {
        let (tx, spent) = pq_spend(199, &[], output(1_000, &vec![0xac; 20 + extra]));
        assert_eq!(mempool_sig_op_count(&tx, &spent), 4_000 + extra as u32);
        assert_eq!(
            mempool_sig_op_limit(&tx, &spent, &regtest(), HEIGHT).is_ok(),
            ok
        );
    }
}

/// Where standardness is required, ycashd refuses a transaction for its outputs, then for its
/// inputs, then for its signature operations.
#[test]
fn a_second_fault_keeps_its_place() {
    let network = standard_testnet();
    // The pushes of a TX_PQPKH scriptSig for SLH-DSA-SHA2-128s: `s` chunks of the signature and
    // its hash type, `s`, the public key and 1.
    let mut script_sig = Vec::new();
    for chunk in vec![1u8; 7_857].chunks(520) {
        script_sig.push(0x4d);
        script_sig.extend((chunk.len() as u16).to_le_bytes());
        script_sig.extend(chunk);
    }
    script_sig.extend([0x01, 16, 0x20]);
    script_sig.extend([2; 32]);
    script_sig.push(0x51);

    let over = INPUTS_AT_LIMIT + 1;
    let (tx, spent) = pq_spend(over, &script_sig, output(1_000_000, &p2sh()));
    assert_eq!(
        mempool_standard_checks(&tx, &spent, &network, HEIGHT),
        Ok(())
    );
    assert_eq!(
        mempool_sig_op_limit(&tx, &spent, &network, HEIGHT),
        Err(non_standard("bad-txns-too-many-sigops"))
    );

    // An output that is not standard, as well.
    let (tx, spent) = pq_spend(over, &script_sig, output(1_000_000, &[0x51]));
    assert_eq!(
        mempool_sig_op_limit(&tx, &spent, &network, HEIGHT),
        Err(non_standard("scriptpubkey"))
    );
    // Standardness is off on regtest: the limit is the first fault.
    assert_eq!(
        mempool_sig_op_limit(&tx, &spent, &regtest(), HEIGHT),
        Err(non_standard("bad-txns-too-many-sigops"))
    );

    // Inputs that are not standard, as well: the verifier's check before this one refuses them.
    let (tx, spent) = pq_spend(over, &[], output(1_000_000, &p2sh()));
    assert_eq!(
        mempool_standard_checks(&tx, &spent, &network, HEIGHT),
        Err(TransactionError::NonStandardInputs)
    );
}

/// A transaction of version 1 to 3 has no verifier: over the limit as well, it is refused for its
/// version, as one at the limit is.
#[tokio::test]
async fn an_old_version_comes_before_the_sig_op_limit() {
    for inputs in [INPUTS_AT_LIMIT, INPUTS_AT_LIMIT + 1] {
        let (tx, _) = pq_spend(inputs, &[], output(1_000_000, &p2sh()));
        let (inputs, outputs, lock_time) = (
            tx.inputs().to_vec(),
            tx.outputs().to_vec(),
            LockTime::unlocked(),
        );
        let old = [
            Transaction::V1 {
                inputs: inputs.clone(),
                outputs: outputs.clone(),
                lock_time,
            },
            Transaction::V2 {
                inputs: inputs.clone(),
                outputs: outputs.clone(),
                lock_time,
                joinsplit_data: None,
            },
            Transaction::V3 {
                inputs,
                outputs,
                lock_time,
                expiry_height: Height(0),
                joinsplit_data: None,
            },
        ];
        for tx in old {
            let version = tx.version();
            assert_eq!(
                verify(tx).await,
                (Err(TransactionError::WrongVersion), 0),
                "version {version}"
            );
        }
    }
}

/// An output is judged by the node's own data carrier limit: raised, an output within it is no
/// second fault; at the default it is, and is named first.
#[test]
fn the_configured_data_carrier_limit_decides_the_second_fault() {
    let network = standard_testnet();
    // `OP_RETURN` and a push of 100 bytes: 103 bytes, over the default of 83.
    let mut data = vec![0x6a, 0x4c, 100];
    data.extend([1; 100]);
    let (tx, spent) = pq_spend(INPUTS_AT_LIMIT + 1, &[], output(0, &data));

    configure_relay_policy(true, 83);
    assert_eq!(
        mempool_sig_op_limit(&tx, &spent, &network, HEIGHT),
        Err(non_standard("scriptpubkey"))
    );
    configure_relay_policy(true, 103);
    let raised = mempool_sig_op_limit(&tx, &spent, &network, HEIGHT);
    configure_relay_policy(true, 83);
    assert_eq!(raised, Err(non_standard("bad-txns-too-many-sigops")));
}

/// The outputs of a Yugen bundle's records count as the transaction's own do: `bundle-records` of
/// the shared vectors has two, and one more signature operation than the rest leaves room for is
/// refused.
#[cfg(feature = "yugen")]
#[test]
fn the_sig_op_count_holds_the_outputs_of_a_bundles_records() {
    use zakura_chain::serialization::ZcashDeserializeInto;

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/yugen/yv/transactions.json");
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("the vectors are there")).expect("JSON");
    let bundle = |name: &str| -> Transaction {
        let vectors = doc["transactions"].as_array().expect("transactions");
        let vector = vectors.iter().find(|v| v["name"] == name).expect(name);
        hex::decode(vector["encoding"].as_str().expect("hex"))
            .expect("hex")
            .zcash_deserialize_into()
            .expect("the vector parses")
    };
    // The bundle alone: its records' outputs only.
    assert_eq!(mempool_sig_op_count(&bundle("bundle-plain"), &[]), 0);
    assert_eq!(
        mempool_sig_op_count(&bundle("bundle-records"), &[]),
        RECORD_SIGOPS
    );

    // 199 `OP_CHECKPQSIG` inputs and outputs of its own for the rest.
    let rest = 20 - RECORD_SIGOPS as usize;
    for (own, ok) in [(rest, true), (rest + 1, false)] {
        let (spend, spent) = pq_spend(199, &[], output(1_000, &vec![0xac; own]));
        let mut tx = bundle("bundle-records");
        let Transaction::V4 {
            inputs, outputs, ..
        } = &mut tx
        else {
            panic!("a bundle is version 4");
        };
        *inputs = spend.inputs().to_vec();
        *outputs = spend.outputs().to_vec();
        assert_eq!(
            mempool_sig_op_limit(&tx, &spent, &regtest(), HEIGHT).is_ok(),
            ok
        );
        // Without the records there is room.
        assert_eq!(
            mempool_sig_op_limit(&spend, &spent, &regtest(), HEIGHT),
            Ok(())
        );
    }
}
