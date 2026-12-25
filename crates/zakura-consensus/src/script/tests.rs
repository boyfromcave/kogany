//! Tests for the script verifier service.

use std::sync::Arc;

use tower::ServiceExt;
use zakura_chain::{
    block::{Block, Height},
    parameters::{Network, NetworkUpgrade},
    serialization::ZcashDeserialize,
    transparent,
};
use zakura_script::{CachedFfiTransaction, ScriptContext};

use super::{Request, Verifier};

/// Calling the script `Verifier` with an `input_index` past the end of the transaction's
/// inputs must return an error instead of panicking.
#[tokio::test]
async fn verifier_returns_error_for_out_of_range_input_index() {
    let _init_guard = zakura_test::init();

    // Use a v4 mainnet block whose second transaction has at least one transparent input.
    let block = Block::zcash_deserialize(&zakura_test::vectors::BLOCK_MAINNET_419199_BYTES[..])
        .expect("test vector is a valid block");
    let tx = block
        .transactions
        .iter()
        .find(|tx| {
            tx.inputs()
                .iter()
                .any(|i| matches!(i, transparent::Input::PrevOut { .. }))
        })
        .expect("block has a non-coinbase tx")
        .clone();

    // Build matching previous outputs (one per input). Their content does not matter
    // because the verifier should error on the out-of-range index before touching them.
    let previous_outputs: Vec<transparent::Output> = tx
        .inputs()
        .iter()
        .map(|_| transparent::Output {
            value: 0.try_into().expect("zero is a valid amount"),
            lock_script: transparent::Script::new(&[]),
        })
        .collect();

    let cached = Arc::new(
        CachedFfiTransaction::new(
            tx.clone(),
            Arc::new(previous_outputs),
            NetworkUpgrade::Sapling,
        )
        .expect("constructor accepts the test fixture"),
    );

    let out_of_range = tx.inputs().len();
    let result = Verifier
        .oneshot(Request {
            cached_ffi_transaction: cached,
            input_index: out_of_range,
            context: ScriptContext::new(Network::Mainnet, Height(419_199), None),
        })
        .await;

    let err = result.expect_err("out-of-range input_index must error, not panic");
    assert!(
        err.to_string().contains("missing input"),
        "unexpected error message: {err}",
    );
}

/// A cancelled caller cannot settle the decoded memory of its queued Rayon job.
#[tokio::test]
async fn cancelled_script_caller_keeps_block_charge_until_worker_finishes() {
    use std::task::{Context, Waker};

    use tower::Service;
    use zakura_node_services::block_memory::{Admission, DecodedBlockPool};

    let block = Block::zcash_deserialize(&zakura_test::vectors::BLOCK_MAINNET_419199_BYTES[..])
        .expect("the vector contains a block");
    let index = block
        .transactions
        .iter()
        .position(|transaction| {
            transaction
                .inputs()
                .iter()
                .any(|input| matches!(input, transparent::Input::PrevOut { .. }))
        })
        .expect("the block contains a transparent spend");
    let bytes = block.attributed_memory_size_bytes();
    let pool = DecodedBlockPool::for_pipeline(std::num::NonZeroU64::MAX, bytes);
    let owned = pool.try_admit(block, Admission::WithinLimit).unwrap();
    let transaction = owned.transaction(index).unwrap();
    let previous_outputs = transaction
        .inputs()
        .iter()
        .map(|_| transparent::Output {
            value: 0.try_into().unwrap(),
            lock_script: transparent::Script::new(&[]),
        })
        .collect();
    let cached = CachedFfiTransaction::new(
        transaction,
        Arc::new(previous_outputs),
        NetworkUpgrade::Sapling,
    )
    .expect("the fixture supports the selected upgrade");
    let cached = Arc::new(cached);
    let actual = Arc::downgrade(&cached);
    let mut future = Verifier.call(Request {
        cached_ffi_transaction: cached,
        input_index: 0,
        context: ScriptContext::new(Network::Mainnet, Height(419_199), None),
    });

    // The only worker polls the caller, so its queued verification cannot start yet.
    let workers = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    workers.install(|| {
        assert!(future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
        drop(owned);
        drop(future);
        assert!(
            actual.upgrade().is_some(),
            "the queued worker still retains the transaction"
        );
        assert_eq!(
            pool.reserved_bytes(),
            bytes,
            "queued script work must retain its decoded charge"
        );
    });

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let available = pool.capacity().notified();
            tokio::pin!(available);
            available.as_mut().enable();
            if pool.reserved_bytes() == 0 {
                break;
            }
            available.await;
        }
    })
    .await
    .expect("the Rayon job finishes and releases its payload");
    assert!(
        actual.upgrade().is_none(),
        "settlement must follow actual payload release"
    );
}

/// A panic in a script check ends the process: the Rayon pool that runs the check has no panic
/// handler, and nothing on the way catches the panic. The post-quantum verifiers rely on it
/// (`kogany-pq`, `bonsai::verify_with_context`): a caught panic would be the verdict "invalid".
///
/// The check panics in a child process, this test run again with `CHILD` set. The caller of
/// the check sees an error first, for an instant: the unwinding drops the channel before Rayon
/// aborts. So the child waits before it leaves in its own way.
#[test]
fn a_panic_in_a_script_check_ends_the_process() {
    const CHILD: &str = "KOGANY_A_SCRIPT_CHECK_PANICS";

    if std::env::var_os(CHILD).is_some() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a current-thread runtime needs no resources");
        let _ = runtime.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                crate::primitives::spawn_fifo_and_convert(|| -> Result<(), std::io::Error> {
                    panic!("a script check panics")
                }),
            )
            .await
        });
        std::thread::sleep(std::time::Duration::from_secs(10));
        // The process outlived the panic.
        std::process::exit(0);
    }

    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "script::tests::a_panic_in_a_script_check_ends_the_process",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&child.stderr);
    assert!(stderr.contains("a script check panics"), "{stderr}");
    assert!(!child.status.success(), "{:?}", child.status);
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        // 6 is SIGABRT.
        assert_eq!(child.status.signal(), Some(6), "{:?}", child.status);
    }
}
