//! The verification of one post-quantum input of each form (ycash6 beta7 TR-10, its `doc/pqready.md`
//! "Measurements"): the spends ycash6's `bench_bitcoin` writes with `PQ_BENCH_EXPORT=<dir>`, one per
//! file of `benches/pq_forms/` ("<value> <spent script hex> <transaction hex>"). Each iteration builds
//! the transaction's precomputed data and checks the input, as ycash6's `PQOrdinary*1` does, and
//! asserts that it is valid.
//!
//! `cargo bench -p zakura-script --features ycash --bench pq_forms`

use std::{io::Cursor, path::Path, sync::Arc};

use criterion::{criterion_group, criterion_main, Criterion};
use zakura_chain::{
    amount::Amount,
    block::Height,
    parameters::{
        testnet::{self, ConfiguredActivationHeights},
        Network, NetworkUpgrade,
    },
    serialization::ZcashDeserialize,
    transaction::Transaction,
    transparent,
};
use zakura_script::{CachedFfiTransaction, ScriptContext};
use zcash_script::interpreter::Flags;

const HEIGHT: u32 = 10;
const FORMS: [&str; 4] = ["slhdsa", "falcon", "bonsai", "multisig2of3"];

/// A testnet with PQREADY at `HEIGHT`, Falcon following it.
fn network() -> Network {
    testnet::Parameters::build()
        .with_activation_heights(ConfiguredActivationHeights {
            before_overwinter: Some(1),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            pqready: Some(HEIGHT),
            ..Default::default()
        })
        .expect("a valid schedule")
        .clear_funding_streams()
        .to_network()
        .expect("a valid configured testnet")
}

fn read(form: &str) -> (Transaction, Vec<transparent::Output>) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("benches/pq_forms")
        .join(format!("{form}.txt"));
    let line = std::fs::read_to_string(&path).expect("the exported spend");
    let fields: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(fields.len(), 3, "{form}");
    let value: i64 = fields[0].parse().expect("a value");
    let coin = transparent::Output {
        value: Amount::try_from(value).expect("an amount"),
        lock_script: transparent::Script::new(&hex::decode(fields[1]).expect("hex")),
    };
    let raw = hex::decode(fields[2]).expect("hex");
    let tx = Transaction::zcash_deserialize(&mut Cursor::new(&raw)).expect("a transaction");
    assert_eq!(tx.inputs().len(), 1, "{form}");
    (tx, vec![coin])
}

fn bench(c: &mut Criterion) {
    let network = network();
    let mut context = ScriptContext::new(network.clone(), Height(HEIGHT), None);
    context.policy_flags |= Flags::PqBonsai;
    let mut group = c.benchmark_group("pq_forms");
    for form in FORMS {
        let (tx, spent) = read(form);
        let (tx, spent) = (Arc::new(tx), Arc::new(spent));
        let check = || {
            let cached = CachedFfiTransaction::new_on(
                &network,
                tx.clone(),
                spent.clone(),
                NetworkUpgrade::PqReady,
            )
            .expect("a v4 transaction");
            cached.is_valid_in(0, &context).expect("a valid input");
        };
        check();
        group.bench_function(form, |b| b.iter(check));
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
