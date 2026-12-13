//! kogany's own regtest tests (plan docs/plans/kogany/kogany-yellowback-plan.md W4-e; the
//! `kogany-regtest` nextest profile in `.config/nextest.toml`, the `kogany-regtest` leg of
//! `.github/workflows/kogany-tests.yml`).
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.
//!
//! Each test starts a `koganyd` (the `--features ycash` build) on a Ycash regtest (every Ycash
//! upgrade through Canopy at height 1, Vault at [`VAULT_HEIGHT`]) the way Zakura's acceptance
//! tests do (`common::launch`, `common::config`), mines through `generate` (kogany's regtest checks
//! the Equihash solution shape only, K-16), and drives it over JSON-RPC only:
//!
//! - [`kogany_regtest_vault_activation`]: the upgrade schedule across the activation height
//!   (`getblockchaininfo` `upgrades` / `consensus`, `vault_getinfo.branchid`).
//! - [`kogany_regtest_vault_spend_reorg_restart`]: a set, two members and a vault built from the
//!   pinned `testdata/yellowback/vault_vectors.json` keys, each transaction submitted with
//!   `sendrawtransaction` and mined; the vault's set-signed UNLOCK; `invalidateblock` /
//!   `reconsiderblock` of the block that carries the vault transaction; a restart with the tip,
//!   the blocks and the vault read state unchanged.
//!
//! The set state reaches scripts and the read RPCs with W4-d (the snapshot hook): until
//! `vault_getinfo` answers a `statehash`, `OP_CHECKSETSIG` has no set state and fails closed, so
//! the UNLOCK must be refused, and the state-hash checks are skipped with a message. Once it does,
//! the UNLOCK must be accepted and mined, and `statehash` must follow every block, undo and
//! restart. Each transparent input spends a P2SH(`OP_TRUE`) coinbase output, so no wallet and no
//! transparent signature is involved; the set and act signatures are secp256k1 recoverable
//! signatures by the vector keys (`kogany_vault::act::sign_recoverable`).

#![cfg(feature = "ycash")]
#![allow(clippy::print_stderr, clippy::unwrap_in_result)]

use std::{sync::Arc, time::Duration};

use eyre::{bail, eyre, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

use kogany_vault::{
    act::{
        act_msg, encode_act, encode_payload, public_key, set_sig_msg, sign_recoverable, Act,
        ActBody, SetCreateBody, SetJoinBody,
    },
    script::Builder,
    template::{
        bond_script_pubkey, build_intent, build_vault, hash160, intent_for, VaultParams,
        ROLE_UNLOCK, SEL_UNLOCK,
    },
    Hash32, OutPoint as VaultOutPoint, PqOwner, PubKeyBytes, Tag,
};
use zakura_chain::{
    amount::{Amount, NonNegative},
    block::{Block, Height},
    parameters::{testnet::ConfiguredActivationHeights, Network, NetworkKind, NetworkUpgrade},
    serialization::{ZcashDeserializeInto, ZcashSerialize},
    transaction::{self, LockTime, Transaction},
    transparent::{Address, Input, OutPoint, Output, Script},
};
use zakura_node_services::rpc_client::RpcRequestClient;
use zakura_rpc::server::OPENED_RPC_ENDPOINT_MSG;
use zakura_test::{args, command::TestChild};
use zakurad::config::ZakuradConfig;

mod common;

use common::{
    config::{read_listen_addr_from_logs, testdir},
    launch::{ZakuradTestDirExt, EXTENDED_LAUNCH_DELAY},
};

/// The Vault activation height of both tests: above coinbase maturity, so the first coinbases
/// are spendable when the upgrade activates.
const VAULT_HEIGHT: u32 = 105;

/// The Vault branch ID, `vault_getinfo.branchid` (ycash6 `NetworkUpgradeInfo[UPGRADE_VAULT]`).
const VAULT_BRANCH_ID_HEX: &str = "6d5b7a31";

/// The PQREADY branch ID (ycash6 `NetworkUpgradeInfo[UPGRADE_PQREADY]`, ASCII "PQR1").
const PQREADY_BRANCH_ID_HEX: &str = "50515231";

/// The fee every test transaction pays (ycash6's relay floor is 1,000 zatoshis at most).
const FEE: i64 = 10_000;

/// One YEC.
const COIN: i64 = 100_000_000;

/// The set's maturity: blocks between a JOIN and the member signing.
const MATURITY: u32 = 3;

/// `OP_TRUE`, the redeem script of every funding coin.
const OP_TRUE: u8 = 0x51;

// ---------------------------------------------------------------------------------------------
// The node

/// A running `koganyd` and its RPC client.
struct Node {
    child: TestChild<tempfile::TempDir>,
    client: RpcRequestClient,
}

/// The Ycash regtest with Vault at [`VAULT_HEIGHT`].
fn ycash_regtest() -> Network {
    Network::new_regtest(
        ConfiguredActivationHeights {
            overwinter: Some(1),
            sapling: Some(1),
            ycash: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            vault: Some(VAULT_HEIGHT),
            ..Default::default()
        }
        .into(),
    )
}

/// P2SH(`OP_TRUE`), the miner address.
fn miner() -> Address {
    Address::from_script_hash(NetworkKind::Regtest, hash160(&[OP_TRUE]))
}

/// `common::config::os_assigned_rpc_port_config` without its Zcash miner address (which does not
/// parse as a Ycash address): the P2P and RPC listeners on OS-assigned localhost ports, the legacy
/// P2P stack, cookie auth off.
fn node_config(net: &Network) -> Result<ZakuradConfig> {
    let mut config = ZakuradConfig {
        network: zakura_network::Config {
            network: net.clone(),
            listen_addr: "127.0.0.1:0".parse()?,
            p2p_stack: zakura_network::P2pStack::Legacy,
            ..zakura_network::Config::default()
        },
        ..ZakuradConfig::default()
    };
    config.rpc.listen_addr = Some("127.0.0.1:0".parse()?);
    config.rpc.parallel_cpu_threads = 1;
    config.rpc.enable_cookie_auth = false;
    config.mempool.debug_enable_at_height = Some(0);
    config.mining.miner_address = Some(miner().to_string().parse()?);
    config.state.ephemeral = false;
    // A Ycash build writes the non-finalized state at every block (F-S5-7), so a restart restores
    // all of it without `debug_skip_non_finalized_state_backup_task`.
    config.consensus.checkpoint_sync = false;
    Ok(config)
}

async fn spawn(dir: tempfile::TempDir) -> Result<Node> {
    let mut child = dir
        .spawn_child(args!["start"])?
        .with_timeout(EXTENDED_LAUNCH_DELAY);
    let rpc = read_listen_addr_from_logs(&mut child, OPENED_RPC_ENDPOINT_MSG)?;
    child.expect_stdout_line_matches("activating mempool")?;
    let client = RpcRequestClient::new_with_timeout(rpc, Duration::from_secs(120));
    Ok(Node { child, client })
}

impl Node {
    async fn start(net: &Network) -> Result<Node> {
        let mut config = node_config(net)?;
        spawn(testdir()?.with_config(&mut config)?).await
    }

    /// Stops the node through the `stop` RPC, then starts it again on the same state.
    async fn restart(self) -> Result<Node> {
        let mut child = self.child;
        // Drain the captured output while the node shuts down: the shutdown flushes the log to
        // stdout, and a Linux pipe that nobody reads fills (64 KiB) and blocks that write forever.
        let drains: Vec<_> = [child.stdout.take(), child.stderr.take()]
            .into_iter()
            .flatten()
            .map(|lines| std::thread::spawn(move || lines.for_each(drop)))
            .collect();
        let _ = self.client.text_from_call("stop", "[]").await;
        let output = child.wait_with_output_or_timeout(Duration::from_secs(120))?;
        for drain in drains {
            let _ = drain.join();
        }
        let mut output = output;
        let dir = output
            .dir
            .take()
            .ok_or_else(|| eyre!("the state directory is kept"))?;
        tokio::time::sleep(Duration::from_secs(2)).await;
        spawn(dir).await
    }

    fn kill(mut self) -> Result<()> {
        self.child.kill(true)?;
        Ok(())
    }

    /// `method(params)`: the result, or the JSON-RPC error object as `Err`.
    async fn call(&self, method: &str, params: &str) -> Result<std::result::Result<Value, Value>> {
        let text = self
            .client
            .text_from_call(method, params)
            .await
            .map_err(|e| eyre!("{method}: {e}"))?;
        let response: Value =
            serde_json::from_str(&text).map_err(|e| eyre!("{method}: not JSON ({e}): {text}"))?;
        match response.get("error") {
            Some(error) if !error.is_null() => Ok(Err(error.clone())),
            _ => Ok(Ok(response.get("result").cloned().unwrap_or(Value::Null))),
        }
    }

    async fn ok(&self, method: &str, params: &str) -> Result<Value> {
        self.call(method, params)
            .await?
            .map_err(|e| eyre!("{method}({params}) failed: {e}"))
    }

    async fn height(&self) -> Result<u32> {
        let h = self.ok("getblockcount", "[]").await?;
        Ok(u32::try_from(h.as_u64().ok_or_else(|| eyre!("a height"))?)?)
    }

    async fn best_hash(&self) -> Result<String> {
        str_of(&self.ok("getbestblockhash", "[]").await?)
    }

    async fn generate(&self, n: u32) -> Result<Vec<String>> {
        let hashes = self.ok("generate", &format!("[{n}]")).await?;
        hashes
            .as_array()
            .ok_or_else(|| eyre!("generate answers hashes"))?
            .iter()
            .map(str_of)
            .collect()
    }

    async fn block(&self, hash_or_height: &str) -> Result<Block> {
        let hex_block = self
            .ok("getblock", &format!(r#"["{hash_or_height}", 0]"#))
            .await?;
        Ok(hex::decode(str_of(&hex_block)?)?.zcash_deserialize_into()?)
    }

    /// `sendrawtransaction`: the txid, or the error message.
    async fn send(&self, tx: &Transaction) -> Result<std::result::Result<String, String>> {
        let data = hex::encode(tx.zcash_serialize_to_vec()?);
        Ok(
            match self
                .call("sendrawtransaction", &format!(r#"["{data}"]"#))
                .await?
            {
                Ok(txid) => Ok(str_of(&txid)?),
                Err(e) => Err(e
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()),
            },
        )
    }

    /// Sends `txs`, mines one block, and checks it carries every one of them.
    async fn mine_txs(&self, label: &str, txs: &[&Transaction]) -> Result<String> {
        for tx in txs {
            if let Err(message) = self.send(tx).await? {
                bail!(
                    "{label}: sendrawtransaction refused {}: {message}",
                    tx.hash()
                );
            }
        }
        let hash = self
            .generate(1)
            .await?
            .pop()
            .ok_or_else(|| eyre!("one hash"))?;
        let block = self.block(&hash).await?;
        for tx in txs {
            if !block.transactions.iter().any(|t| t.hash() == tx.hash()) {
                bail!("{label}: block {hash} does not carry {}", tx.hash());
            }
        }
        Ok(hash)
    }

    async fn vault_info(&self) -> Result<Value> {
        self.ok("vault_getinfo", "[]").await
    }
}

fn str_of(v: &Value) -> Result<String> {
    v.as_str()
        .map(str::to_owned)
        .ok_or_else(|| eyre!("a string: {v}"))
}

/// `vault_getinfo.statehash`, when kogany serves the set state (W4-d).
fn state_hash(info: &Value) -> Option<String> {
    info.get("statehash")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

// ---------------------------------------------------------------------------------------------
// The pinned vectors

fn vault_vectors() -> Result<Value> {
    let dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yellowback");
    let bytes = std::fs::read(dir.join("vault_vectors.json"))?;
    let pin = std::fs::read_to_string(dir.join("PIN"))?;
    let want = pin
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let sha = fields.next()?;
            (fields.next()? == "testdata/yellowback/vault_vectors.json").then(|| sha.to_owned())
        })
        .ok_or_else(|| eyre!("vault_vectors.json is pinned in PIN"))?;
    if hex::encode(Sha256::digest(&bytes)) != want {
        bail!("vault_vectors.json differs from its PIN");
    }
    Ok(serde_json::from_slice(&bytes)?)
}

/// The secret of the vector key labelled `label`.
fn vector_secret(vectors: &Value, label: &str) -> Result<[u8; 32]> {
    let key = vectors["keys"]
        .as_array()
        .ok_or_else(|| eyre!("keys"))?
        .iter()
        .find(|k| k["label"] == label)
        .ok_or_else(|| eyre!("no vector key {label}"))?;
    let secret: [u8; 32] = hex::decode(str_of(&key["secret"])?)?
        .try_into()
        .map_err(|_| eyre!("a 32-byte secret"))?;
    // The vector's pubkey is the secret's: the keys are the C++ lines' keys.
    let pubkey = public_key(&secret).ok_or_else(|| eyre!("a valid secret"))?;
    if hex::encode(pubkey.0) != str_of(&key["pubkey"])? {
        bail!("vector key {label}: the public key does not match the secret");
    }
    Ok(secret)
}

/// The vectors' SLH-DSA owner (scheme byte, then the 32-byte key hash).
fn vector_owner(vectors: &Value) -> Result<PqOwner> {
    let owner = &vectors["pqOwner"]["owner"];
    let hash = hex::decode(str_of(&owner["hash"])?)?;
    Ok(PqOwner {
        scheme: u8::try_from(owner["scheme"].as_u64().ok_or_else(|| eyre!("a scheme"))?)?,
        hash: Hash32::from_slice(&hash).ok_or_else(|| eyre!("a 32-byte owner hash"))?,
    })
}

// ---------------------------------------------------------------------------------------------
// Transactions

/// The funding coins: the miner's coinbase outputs at `heights`.
async fn coinbase_coin(node: &Node, height: u32) -> Result<(OutPoint, i64)> {
    let block = node.block(&height.to_string()).await?;
    let coinbase = block
        .transactions
        .first()
        .ok_or_else(|| eyre!("a coinbase"))?;
    let script = miner().script();
    let (index, output) = coinbase
        .outputs()
        .iter()
        .enumerate()
        .find(|(_, o)| o.lock_script == script)
        .ok_or_else(|| eyre!("the coinbase at {height} pays the miner"))?;
    Ok((
        OutPoint {
            hash: coinbase.hash(),
            index: u32::try_from(index)?,
        },
        i64::from(output.value()),
    ))
}

fn amount(zat: i64) -> Result<Amount<NonNegative>> {
    Ok(Amount::try_from(zat)?)
}

fn output(zat: i64, script: &[u8]) -> Result<Output> {
    Ok(Output::new(amount(zat)?, Script::new(script)))
}

/// An input spending a P2SH(`OP_TRUE`) coin.
fn op_true_input(outpoint: OutPoint) -> Input {
    Input::PrevOut {
        outpoint,
        unlock_script: Script::new(&[0x01, OP_TRUE]),
        sequence: u32::MAX,
    }
}

fn v4(inputs: Vec<Input>, outputs: Vec<Output>) -> Transaction {
    Transaction::V4 {
        inputs,
        outputs,
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    }
}

fn vault_outpoint(outpoint: &OutPoint) -> VaultOutPoint {
    VaultOutPoint {
        txid: Hash32(outpoint.hash.0),
        n: outpoint.index,
    }
}

/// An act transaction: `vin[0]` the coin, `outputs_before` (a JOIN's bond), the YV output with
/// one signature per secret over `actMsg(P, vin[0].prevout)`, then the change.
fn act_tx(
    coin: (OutPoint, i64),
    body: ActBody,
    signers: &[[u8; 32]],
    outputs_before: Vec<Output>,
) -> Result<Transaction> {
    let payload = encode_payload(&body);
    let msg = act_msg(&payload, &vault_outpoint(&coin.0));
    let sigs = signers
        .iter()
        .map(|s| sign_recoverable(s, &msg).ok_or_else(|| eyre!("a signature")))
        .collect::<Result<Vec<_>>>()?;
    let spent: i64 = outputs_before.iter().map(|o| i64::from(o.value())).sum();
    let mut outputs = outputs_before;
    outputs.push(output(0, &encode_act(&Act { body, sigs }))?);
    outputs.push(output(
        coin.1 - spent - FEE,
        miner().script().as_raw_bytes(),
    )?);
    Ok(v4(vec![op_true_input(coin.0)], outputs))
}

/// The UNLOCK of the vault at `vault` (value `value`, script `v_spk`): one intent paying the
/// whole value to `recipient`, the fee from `fee_coin`, `vin[0]` signed by `signers` for role 1.
fn unlock_tx(
    vault: OutPoint,
    value: i64,
    v_spk: &[u8],
    vp: &VaultParams,
    recipient: &[u8],
    fee_coin: (OutPoint, i64),
    signers: &[[u8; 32]],
) -> Result<Transaction> {
    let intent =
        build_intent(&intent_for(vp, v_spk, recipient)).ok_or_else(|| eyre!("a valid intent"))?;
    let inputs = vec![
        Input::PrevOut {
            outpoint: vault,
            unlock_script: Script::new(&[]),
            sequence: u32::MAX,
        },
        op_true_input(fee_coin.0),
    ];
    let outputs = vec![
        output(value, &intent)?,
        output(fee_coin.1 - FEE, miner().script().as_raw_bytes())?,
    ];
    let unsigned = v4(inputs, outputs);
    // The set signature signs SIGHASH_ALL | ANYONECANPAY over the V's script and value under the
    // Vault branch ID (ycash6 SetSigChecker::CheckSetSigs; vault_sighash.rs replays the vectors).
    let previous = vec![
        Output::new(amount(value)?, Script::new(v_spk)),
        Output::new(amount(fee_coin.1)?, miner().script()),
    ];
    let sighash: [u8; 32] = unsigned
        .sighasher(NetworkUpgrade::Vault, Arc::new(previous))?
        .sighash_v4_raw(0x81, Some((0, v_spk.to_vec())))
        .into();
    let msg = set_sig_msg(
        &vp.set_id,
        ROLE_UNLOCK,
        &vault_outpoint(&vault),
        &Hash32(sighash),
    );
    let mut script_sig = Builder::new();
    for secret in signers {
        let sig = sign_recoverable(secret, &msg).ok_or_else(|| eyre!("a set signature"))?;
        script_sig = script_sig.push(&sig.0);
    }
    let script_sig = script_sig.num(i64::from(SEL_UNLOCK)).into_bytes();
    let Transaction::V4 {
        mut inputs,
        outputs,
        lock_time,
        expiry_height,
        ..
    } = unsigned
    else {
        bail!("a v4 transaction");
    };
    if let Some(Input::PrevOut { unlock_script, .. }) = inputs.first_mut() {
        *unlock_script = Script::new(&script_sig);
    }
    Ok(Transaction::V4 {
        inputs,
        outputs,
        lock_time,
        expiry_height,
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    })
}

fn txid_of(tx: &Transaction) -> transaction::Hash {
    tx.hash()
}

// ---------------------------------------------------------------------------------------------
// The tests

/// The `upgrades` entry of `branch` in `getblockchaininfo`.
fn upgrade_status(info: &Value, branch: &str) -> Result<(u64, String)> {
    let u = &info["upgrades"][branch];
    Ok((
        u["activationheight"]
            .as_u64()
            .ok_or_else(|| eyre!("{branch}: an activation height: {info}"))?,
        str_of(&u["status"])?,
    ))
}

/// Vault activates at its configured height on a running koganyd.
#[tokio::test(flavor = "multi_thread")]
async fn kogany_regtest_vault_activation() -> Result<()> {
    let _init_guard = zakura_test::init();
    let net = ycash_regtest();
    let node = Node::start(&net).await?;

    node.generate(VAULT_HEIGHT - 2).await?;
    assert_eq!(node.height().await?, VAULT_HEIGHT - 2);
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(
        upgrade_status(&info, VAULT_BRANCH_ID_HEX)?,
        (u64::from(VAULT_HEIGHT), "pending".to_owned()),
        "Vault is scheduled, not active, two blocks below it"
    );
    // The config names only Vault. PQREADY is collapsed into it at the same height and is listed
    // as its own entry, directly before Vault's (ycashd lists `50515231` the same way: a Vault
    // height implies PQREADY at that height).
    assert_eq!(
        upgrade_status(&info, PQREADY_BRANCH_ID_HEX)?,
        (u64::from(VAULT_HEIGHT), "pending".to_owned()),
        "PQREADY is listed at Vault's height"
    );
    assert_eq!(info["upgrades"][PQREADY_BRANCH_ID_HEX]["name"], "PQReady");
    let listed: Vec<&str> = info["upgrades"]
        .as_object()
        .ok_or_else(|| eyre!("upgrades is an object"))?
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        listed,
        [
            "5ba81b19",
            "76b809bb",
            "374d694f",
            "8e471bd6",
            "66314da3",
            "19bd2d2f",
            PQREADY_BRANCH_ID_HEX,
            VAULT_BRANCH_ID_HEX
        ],
        "every scheduled upgrade, in activation order"
    );
    assert_eq!(
        info["consensus"]["chaintip"], "19bd2d2f",
        "Ycash Canopy rules the tip"
    );
    assert_eq!(info["consensus"]["nextblock"], "19bd2d2f");

    node.generate(1).await?;
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(info["consensus"]["chaintip"], "19bd2d2f");
    assert_eq!(
        info["consensus"]["nextblock"], VAULT_BRANCH_ID_HEX,
        "the next block is the activation block"
    );

    node.generate(1).await?;
    assert_eq!(node.height().await?, VAULT_HEIGHT);
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(
        upgrade_status(&info, VAULT_BRANCH_ID_HEX)?,
        (u64::from(VAULT_HEIGHT), "active".to_owned())
    );
    // Both entries turn active with the one block; the PQREADY id never rules a tip here.
    assert_eq!(
        upgrade_status(&info, PQREADY_BRANCH_ID_HEX)?,
        (u64::from(VAULT_HEIGHT), "active".to_owned())
    );
    assert_eq!(info["consensus"]["chaintip"], VAULT_BRANCH_ID_HEX);
    assert_eq!(info["consensus"]["nextblock"], VAULT_BRANCH_ID_HEX);
    for branch in [
        "5ba81b19", "76b809bb", "374d694f", "8e471bd6", "66314da3", "19bd2d2f",
    ] {
        assert_eq!(
            upgrade_status(&info, branch)?,
            (1, "active".to_owned()),
            "{branch} at 1"
        );
    }

    let vault = node.vault_info().await?;
    assert_eq!(vault["branchid"], VAULT_BRANCH_ID_HEX);
    assert_eq!(vault["height"], u64::from(VAULT_HEIGHT));
    if vault["activationheight"] != u64::from(VAULT_HEIGHT) {
        // W7-a's prototype answers the upgrade fields from a fixed table; the live parameters
        // arrive with the read RPCs' state (recorded for the coordinator).
        eprintln!(
            "PENDING (W7): vault_getinfo upgrade fields are not the live parameters: {vault}"
        );
    }

    // The activation block and every block after it are mined under the Vault rules: a block
    // past activation is accepted and the tip keeps advancing.
    node.generate(2).await?;
    assert_eq!(node.height().await?, VAULT_HEIGHT + 2);

    node.kill()
}

/// PQREADY at [`VAULT_HEIGHT`] and Vault one block later, on a running koganyd: the PQREADY
/// epoch is ONE block long. The node mines the activation block of each (the block template's
/// chain history commitment is over the previous epoch's tree, a one-leaf PQREADY tree for the
/// Vault activation block), validates them, lists both upgrades, undoes and redoes the two
/// activation blocks, and restarts on the same tip.
#[tokio::test(flavor = "multi_thread")]
async fn kogany_regtest_pqready_one_block_epoch_then_vault() -> Result<()> {
    let _init_guard = zakura_test::init();
    let (pqready, vault) = (VAULT_HEIGHT, VAULT_HEIGHT + 1);
    let net = Network::new_regtest(
        ConfiguredActivationHeights {
            overwinter: Some(1),
            sapling: Some(1),
            ycash: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            pqready: Some(pqready),
            vault: Some(vault),
            ..Default::default()
        }
        .into(),
    );
    let node = Node::start(&net).await?;

    node.generate(pqready - 2).await?;
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(
        upgrade_status(&info, PQREADY_BRANCH_ID_HEX)?,
        (u64::from(pqready), "pending".to_owned())
    );
    assert_eq!(info["upgrades"][PQREADY_BRANCH_ID_HEX]["name"], "PQReady");
    assert_eq!(
        upgrade_status(&info, VAULT_BRANCH_ID_HEX)?,
        (u64::from(vault), "pending".to_owned())
    );
    assert_eq!(info["consensus"]["chaintip"], "19bd2d2f");
    assert_eq!(info["consensus"]["nextblock"], "19bd2d2f");

    // The block below PQREADY: the next block is the PQREADY activation block.
    node.generate(1).await?;
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(info["consensus"]["chaintip"], "19bd2d2f");
    assert_eq!(info["consensus"]["nextblock"], PQREADY_BRANCH_ID_HEX);

    // The PQREADY activation block, the only block of its epoch.
    let pqready_block = node
        .generate(1)
        .await?
        .pop()
        .ok_or_else(|| eyre!("one hash"))?;
    assert_eq!(node.height().await?, pqready);
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(
        upgrade_status(&info, PQREADY_BRANCH_ID_HEX)?,
        (u64::from(pqready), "active".to_owned())
    );
    assert_eq!(
        upgrade_status(&info, VAULT_BRANCH_ID_HEX)?,
        (u64::from(vault), "pending".to_owned())
    );
    assert_eq!(info["consensus"]["chaintip"], PQREADY_BRANCH_ID_HEX);
    assert_eq!(info["consensus"]["nextblock"], VAULT_BRANCH_ID_HEX);

    // The Vault activation block: its commitment is the root of the one-leaf PQREADY tree.
    node.generate(1).await?;
    assert_eq!(node.height().await?, vault);
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(
        upgrade_status(&info, VAULT_BRANCH_ID_HEX)?,
        (u64::from(vault), "active".to_owned())
    );
    assert_eq!(info["consensus"]["chaintip"], VAULT_BRANCH_ID_HEX);
    assert_eq!(info["consensus"]["nextblock"], VAULT_BRANCH_ID_HEX);
    let vault_info = node.vault_info().await?;
    assert_eq!(vault_info["branchid"], VAULT_BRANCH_ID_HEX);

    // The Vault epoch keeps growing.
    node.generate(3).await?;
    assert_eq!(node.height().await?, vault + 3);
    let tip = node.best_hash().await?;

    // Undo both activation blocks and redo them: the same chain is validated again.
    let parent = node
        .block(&pqready_block)
        .await?
        .header
        .previous_block_hash
        .to_string();
    node.ok("invalidateblock", &format!(r#"["{pqready_block}"]"#))
        .await?;
    wait_for(&node, |h| h == parent).await?;
    assert_eq!(node.height().await?, pqready - 1);
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(info["consensus"]["nextblock"], PQREADY_BRANCH_ID_HEX);
    node.ok("reconsiderblock", &format!(r#"["{pqready_block}"]"#))
        .await?;
    wait_for(&node, |h| h == tip).await?;
    assert_eq!(node.height().await?, vault + 3);

    // A restart restores the tip, and the node mines on it.
    let node = node.restart().await?;
    assert_eq!(node.best_hash().await?, tip);
    node.generate(2).await?;
    assert_eq!(node.height().await?, vault + 5);
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(info["consensus"]["chaintip"], VAULT_BRANCH_ID_HEX);

    node.kill()
}

/// `testdata/pqready/pqready_spend_vectors.json`: TX_PQPKH spends signed by ycash6's test
/// framework (kogany verifies post-quantum signatures and makes none), funded from this rig's
/// first coinbase (`testdata/pqready/gen_pqready_spend_vectors.py`).
fn pqready_spend_vectors() -> Result<Value> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/pqready/pqready_spend_vectors.json");
    let vectors: Value = serde_json::from_slice(&std::fs::read(path)?)?;
    if vectors["format"] != "kogany-pqready-spend-vectors-1" {
        bail!("an unknown PQREADY spend vector format");
    }
    Ok(vectors)
}

/// `testdata/pqready/pqready_regtest_chain.json`: the first blocks of a chain this rig mined,
/// recorded once. `generate` puts random data in every coinbase, so no two runs mine the same
/// coinbase and a transaction signed ahead of time could never spend one; the test submits
/// these blocks instead of mining its own, which makes the funding coinbase a constant.
fn pqready_regtest_chain() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/pqready/pqready_regtest_chain.json")
}

/// The vector spend of `scheme` signed for `branch`.
fn vector_spend(vectors: &Value, scheme: u64, branch: &str) -> Result<Transaction> {
    let spend = vectors["spends"]
        .as_array()
        .ok_or_else(|| eyre!("spends"))?
        .iter()
        .find(|s| s["scheme"] == scheme && s["branch"] == branch)
        .ok_or_else(|| eyre!("no vector spend of scheme {scheme} signed for {branch}"))?;
    let tx: Transaction = hex::decode(str_of(&spend["tx"])?)?.zcash_deserialize_into()?;
    if tx.hash().to_string() != str_of(&spend["txid"])? {
        bail!("vector spend {scheme}/{branch}: the txid differs");
    }
    Ok(tx)
}

/// Signed post-quantum spends in a PQREADY-only epoch on a running koganyd: PQREADY at
/// [`VAULT_HEIGHT`], Vault ten blocks later, Falcon from PQREADY. A TX_PQPKH output of each
/// scheme (SLH-DSA, Falcon) is created in the PQREADY activation block and spent in the next
/// one, by a transaction ycash6's test framework signed over its ZIP-243 digest under branch ID
/// `50515231`: the mempool admits both and the node mines and validates them while the PQREADY
/// ID rules the tip. The same spend signed for Vault or for Canopy is refused there.
///
/// The blocks below PQREADY are the recorded ones ([`pqready_regtest_chain`]). To record them
/// again (a change to the regtest rules below PQREADY, or to the coinbase), run this test with
/// `KOGANY_PQREADY_RECORD=1`, then `testdata/pqready/gen_pqready_spend_vectors.py`.
#[tokio::test(flavor = "multi_thread")]
async fn kogany_regtest_pq_spends_in_the_pqready_epoch() -> Result<()> {
    let _init_guard = zakura_test::init();
    let (pqready, vault) = (VAULT_HEIGHT, VAULT_HEIGHT + 10);
    let net = Network::new_regtest(
        ConfiguredActivationHeights {
            overwinter: Some(1),
            sapling: Some(1),
            ycash: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            pqready: Some(pqready),
            vault: Some(vault),
            pq_falcon: Some(pqready),
            ..Default::default()
        }
        .into(),
    );
    let vectors = pqready_spend_vectors()?;
    let node = Node::start(&net).await?;

    if std::env::var_os("KOGANY_PQREADY_RECORD").is_some() {
        node.generate(pqready - 1).await?;
        let mut blocks = Vec::new();
        for height in 1..pqready {
            let hex_block = node.ok("getblock", &format!(r#"["{height}", 0]"#)).await?;
            blocks.push(str_of(&hex_block)?);
        }
        let (coin, value) = coinbase_coin(&node, 1).await?;
        let chain = serde_json::json!({
            "format": "kogany-pqready-regtest-chain-1",
            "comment": "Blocks 1 to 104 of a kogany_regtest chain (Ycash regtest, every upgrade to \
                        Canopy at 1), recorded by kogany_regtest_pq_spends_in_the_pqready_epoch \
                        with KOGANY_PQREADY_RECORD=1; do not edit. 'coinbase' is the miner's \
                        output of block 1, P2SH(OP_TRUE), txid in display order.",
            "coinbase": { "txid": coin.hash.to_string(), "vout": coin.index, "value": value },
            "blocks": blocks,
        });
        std::fs::write(
            pqready_regtest_chain(),
            serde_json::to_string_pretty(&chain)? + "\n",
        )?;
        node.kill()?;
        bail!("recorded the chain; now regenerate the spend vectors and run the test again");
    }

    // The recorded blocks up to the one below PQREADY: the first coinbase is mature and the next
    // block is PQREADY's.
    let chain: Value = serde_json::from_slice(&std::fs::read(pqready_regtest_chain())?)?;
    let blocks = chain["blocks"].as_array().ok_or_else(|| eyre!("blocks"))?;
    assert_eq!(blocks.len(), usize::try_from(pqready - 1)?);
    for (i, block) in blocks.iter().enumerate() {
        let result = node
            .ok("submitblock", &format!(r#"["{}"]"#, str_of(block)?))
            .await?;
        if !result.is_null() {
            bail!("the recorded block {} was not accepted: {result}", i + 1);
        }
    }
    assert_eq!(node.height().await?, pqready - 1);
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(info["consensus"]["chaintip"], "19bd2d2f");
    assert_eq!(info["consensus"]["nextblock"], PQREADY_BRANCH_ID_HEX);

    // The vectors spend the recorded chain's first coinbase.
    let (coin, value) = coinbase_coin(&node, 1).await?;
    for wanted in [&chain["coinbase"], &vectors["coinbase"]] {
        if (coin.hash.to_string(), u64::from(coin.index), value)
            != (
                str_of(&wanted["txid"])?,
                wanted["vout"].as_u64().unwrap_or(u64::MAX),
                wanted["value"].as_i64().unwrap_or(-1),
            )
        {
            bail!(
                "the PQREADY spend vectors fund from another coinbase than {}:{}:{value}: \
                 regenerate them with testdata/pqready/gen_pqready_spend_vectors.py",
                coin.hash,
                coin.index
            );
        }
    }

    // The funding transaction pays one TX_PQPKH output per scheme (standard from PQREADY, the
    // next block's height) and is mined in the PQREADY activation block.
    let funding: Transaction =
        hex::decode(str_of(&vectors["funding"]["tx"])?)?.zcash_deserialize_into()?;
    assert_eq!(
        funding.hash().to_string(),
        str_of(&vectors["funding"]["txid"])?
    );
    node.mine_txs("the TX_PQPKH funding", &[&funding]).await?;
    assert_eq!(node.height().await?, pqready);
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(info["consensus"]["chaintip"], PQREADY_BRANCH_ID_HEX);
    assert_eq!(info["consensus"]["nextblock"], PQREADY_BRANCH_ID_HEX);

    // The next block is in the PQREADY epoch: a signature for another epoch's branch ID fails,
    // with the reject texts ycash6's `pqready_then_vault.py` expects of ycashd at this point.
    for scheme in [1, 2] {
        for (branch, text) in [
            ("vault", "mandatory-script-verify-flag-failed"),
            (
                "canopy",
                "old-consensus-branch-id (Expected 50515231, found 19bd2d2f)",
            ),
        ] {
            let refused = node.send(&vector_spend(&vectors, scheme, branch)?).await?;
            let Err(message) = refused else {
                bail!("scheme {scheme} signed for {branch} was accepted in the PQREADY epoch");
            };
            assert!(
                message.contains(text),
                "scheme {scheme} signed for {branch}: {message}"
            );
        }
    }
    // Signed for PQREADY: admitted, mined and validated, both schemes.
    let slh = vector_spend(&vectors, 1, "pqready")?;
    let falcon = vector_spend(&vectors, 2, "pqready")?;
    let hash = node
        .mine_txs("the PQREADY-signed spends", &[&slh, &falcon])
        .await?;
    assert_eq!(node.height().await?, pqready + 1);
    assert_eq!(node.block(&hash).await?.transactions.len(), 3);
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(info["consensus"]["chaintip"], PQREADY_BRANCH_ID_HEX);
    assert_eq!(
        upgrade_status(&info, VAULT_BRANCH_ID_HEX)?,
        (u64::from(vault), "pending".to_owned())
    );
    // The chain carries on into the Vault epoch, and a restart restores it.
    node.generate(vault - pqready).await?;
    assert_eq!(node.height().await?, vault + 1);
    let tip = node.best_hash().await?;
    let node = node.restart().await?;
    assert_eq!(node.best_hash().await?, tip);
    let info = node.ok("getblockchaininfo", "[]").await?;
    assert_eq!(info["consensus"]["chaintip"], VAULT_BRANCH_ID_HEX);

    node.kill()
}

/// The vault lifecycle on a running koganyd: set, members, lock, set-signed UNLOCK, undo by
/// `invalidateblock`, redo by `reconsiderblock`, restart.
#[tokio::test(flavor = "multi_thread")]
async fn kogany_regtest_vault_spend_reorg_restart() -> Result<()> {
    let _init_guard = zakura_test::init();
    let net = ycash_regtest();
    let vectors = vault_vectors()?;
    let admit = vector_secret(&vectors, "admit")?;
    let members = [
        vector_secret(&vectors, "member-0")?,
        vector_secret(&vectors, "member-1")?,
    ];
    let owner = vector_owner(&vectors)?;

    let mut node = Node::start(&net).await?;
    node.generate(VAULT_HEIGHT).await?;
    assert_eq!(node.height().await?, VAULT_HEIGHT);
    let info0 = node.vault_info().await?;
    let served = state_hash(&info0).is_some();
    if !served {
        eprintln!(
            "PENDING (W4-d): vault_getinfo serves no statehash; the set state is not live, so the \
             UNLOCK must fail closed and the state-hash checks are skipped: {info0}"
        );
    }
    let mut hashes = vec![state_hash(&info0)];

    // SET_CREATE: no signatures; the set id is the act transaction's txid (internal order).
    let create = act_tx(
        coinbase_coin(&node, 1).await?,
        ActBody::Create(SetCreateBody {
            seats: 3,
            unlock_threshold: 2,
            cancel_threshold: 1,
            slash_threshold: 2,
            flags: 0,
            rate_limit_bps: 0,
            rate_window: 1000,
            liveness_window: 1000,
            bond_min: COIN,
            bond_lock_min: 20,
            maturity: MATURITY,
            admit_key: public_key(&admit).ok_or_else(|| eyre!("admit key"))?,
        }),
        &[],
        Vec::new(),
    )?;
    node.mine_txs("SET_CREATE", &[&create]).await?;
    let set_id = Hash32(txid_of(&create).0);
    hashes.push(state_hash(&node.vault_info().await?));

    // SET_JOIN of two members: the bond at vout 0, signed by the joiner and the admit key.
    let bond_locktime = node.height().await? + 1 + 20 + 30;
    let mut joins = Vec::new();
    for (i, member) in members.iter().enumerate() {
        let member_key: PubKeyBytes = public_key(member).ok_or_else(|| eyre!("member key"))?;
        let bond =
            bond_script_pubkey(bond_locktime, &member_key).ok_or_else(|| eyre!("a bond script"))?;
        joins.push(act_tx(
            coinbase_coin(&node, 2 + u32::try_from(i)?).await?,
            ActBody::Join(SetJoinBody {
                set_id,
                member_key,
                bond_locktime,
                bond_vout: 0,
            }),
            &[*member, admit],
            vec![output(COIN, &bond)?],
        )?);
    }
    node.mine_txs("SET_JOIN", &joins.iter().collect::<Vec<_>>())
        .await?;
    node.generate(MATURITY).await?;
    hashes.push(state_hash(&node.vault_info().await?));

    // The lock: the whole coin less the fee in one V.
    let (lock_coin, lock_coin_value) = coinbase_coin(&node, 4).await?;
    let vp = VaultParams {
        tag: Tag(*b"TEST"),
        set_id,
        cancel_set_id: set_id,
        delay: 5,
        owner_height: i64::from(node.height().await? + 500),
        app_height: 0,
        owner,
    };
    let v_spk = build_vault(&vp).ok_or_else(|| eyre!("a valid vault"))?;
    let vault_value = lock_coin_value - FEE;
    let lock = v4(
        vec![op_true_input(lock_coin)],
        vec![output(vault_value, &v_spk)?],
    );
    let lock_block = node.mine_txs("lock", &[&lock]).await?;
    let lock_height = node.height().await?;
    let after_lock = node.vault_info().await?;
    if served {
        assert_eq!(
            after_lock["vaults"], 1,
            "one vault after the lock: {after_lock}"
        );
        assert_ne!(Some(state_hash(&after_lock)), hashes.last().cloned());
    }
    hashes.push(state_hash(&after_lock));

    // The set-signed UNLOCK of the vault into one intent.
    let vault = OutPoint {
        hash: txid_of(&lock),
        index: 0,
    };
    let recipient = miner().script().as_raw_bytes().to_vec();
    let unlock = unlock_tx(
        vault,
        vault_value,
        &v_spk,
        &vp,
        &recipient,
        coinbase_coin(&node, 5).await?,
        &members,
    )?;
    let spend_block = match node.send(&unlock).await? {
        Ok(_) if served => {
            let hash = node
                .generate(1)
                .await?
                .pop()
                .ok_or_else(|| eyre!("a hash"))?;
            let block = node.block(&hash).await?;
            assert!(
                block.transactions.iter().any(|t| t.hash() == unlock.hash()),
                "the UNLOCK is mined"
            );
            let after = node.vault_info().await?;
            assert_eq!(after["vaults"], 0, "the vault is spent: {after}");
            assert_eq!(after["intents"], 1, "into one intent: {after}");
            hashes.push(state_hash(&after));
            Some(hash)
        }
        Ok(txid) => {
            return Err(eyre!(
                "the UNLOCK {txid} was accepted while kogany serves no set state: OP_CHECKSETSIG \
                 must fail closed before W4-d"
            ))
        }
        Err(message) if served => {
            return Err(eyre!(
                "the UNLOCK was refused with the set state live: {message}"
            ))
        }
        Err(message) => {
            assert!(
                message.contains("script"),
                "before W4-d the UNLOCK fails in script verification: {message}"
            );
            eprintln!("PENDING (W4-d): the UNLOCK fails closed without the set state: {message}");
            None
        }
    };

    // Undo: invalidate the block with the vault transaction (the UNLOCK's when it was mined,
    // else the lock's), and check the tip and the set state return to its parent's.
    let (undo_block, undo_height, before_undo) = match &spend_block {
        Some(hash) => (
            hash.clone(),
            lock_height + 1,
            hashes[hashes.len() - 2].clone(),
        ),
        None => (
            lock_block.clone(),
            lock_height,
            hashes[hashes.len() - 2].clone(),
        ),
    };
    let tip_before = node.best_hash().await?;
    let state_before = state_hash(&node.vault_info().await?);
    let parent = node.block(&undo_block).await?.header.previous_block_hash;
    let undone = match &spend_block {
        Some(_) => unlock.hash(),
        None => lock.hash(),
    }
    .to_string();
    node.ok("invalidateblock", &format!(r#"["{undo_block}"]"#))
        .await?;
    wait_for(&node, |h| h == parent.to_string()).await?;
    assert_eq!(node.height().await?, undo_height - 1);
    // F-S5-7: the disconnected block's transaction is back in the mempool (ycashd
    // `DisconnectTip`), and leaves it again when the block is reconnected.
    wait_for_mempool(&node, &undone, true).await?;
    if served {
        assert_eq!(
            state_hash(&node.vault_info().await?),
            before_undo,
            "invalidateblock restores the parent's set state"
        );
    }
    // Redo.
    node.ok("reconsiderblock", &format!(r#"["{undo_block}"]"#))
        .await?;
    wait_for(&node, |h| h == tip_before).await?;
    wait_for_mempool(&node, &undone, false).await?;
    assert_eq!(state_hash(&node.vault_info().await?), state_before);
    // S5 parity: ycashd's reconsiderblock of a known block it did not invalidate is a no-op, and
    // of an unknown hash -5 "Block not found".
    node.ok("reconsiderblock", &format!(r#"["{tip_before}"]"#))
        .await?;
    assert_eq!(node.best_hash().await?, tip_before);
    let unknown = node
        .call("reconsiderblock", &format!(r#"["{}"]"#, "11".repeat(32)))
        .await?
        .expect_err("an unknown block is refused");
    assert_eq!(unknown["code"], -5, "{unknown}");
    assert_eq!(unknown["message"], "Block not found", "{unknown}");

    // Two more blocks, then the restart: the same tip, blocks and set state.
    node.generate(2).await?;
    let tip = node.best_hash().await?;
    let height = node.height().await?;
    let info_before = node.vault_info().await?;
    let lock_block_data = node.block(&lock_block).await?;
    node = node.restart().await?;
    assert_eq!(node.best_hash().await?, tip, "the restart keeps the tip");
    assert_eq!(node.height().await?, height);
    assert_eq!(
        node.block(&lock_block).await?.hash(),
        lock_block_data.hash(),
        "the lock block is kept"
    );
    let info_after = node.vault_info().await?;
    assert_eq!(state_hash(&info_after), state_hash(&info_before));
    for key in [
        "dbtip",
        "sets",
        "vaults",
        "intents",
        "lockedvalue",
        "branchid",
    ] {
        assert_eq!(
            info_after.get(key),
            info_before.get(key),
            "vault_getinfo.{key}"
        );
    }
    // The node mines on after the restart.
    node.generate(1).await?;
    assert_eq!(node.height().await?, height + 1);

    node.kill()
}

/// Waits until `getrawmempool` holds `txid` (`present`) or does not.
async fn wait_for_mempool(node: &Node, txid: &str, present: bool) -> Result<()> {
    for _ in 0..300 {
        let pool = node.ok("getrawmempool", "[]").await?;
        let holds = pool
            .as_array()
            .is_some_and(|ids| ids.iter().any(|id| id.as_str() == Some(txid)));
        if holds == present {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Err(eyre!(
        "the mempool {} {txid}",
        if present { "never held" } else { "still holds" }
    ))
}

/// Waits until `getbestblockhash` satisfies `done`.
async fn wait_for(node: &Node, done: impl Fn(&str) -> bool) -> Result<()> {
    for _ in 0..300 {
        if done(&node.best_hash().await?) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Err(eyre!(
        "the tip did not reach the expected block: {}",
        node.best_hash().await?
    ))
}

// ---------------------------------------------------------------------------------------------
// The PQ coinbase steps (pqready plan PQ-D4, PQ-D5, PQ-D22)

/// PQREADY's height in the PQ coinbase tests.
const PQC_PQREADY: u32 = 8;
/// The PQ coinbase step 1 height: above coinbase maturity, so the first coinbases are mature.
const PQC_STEP1: u32 = 110;
/// The PQ coinbase step 2 height.
const PQC_STEP2: u32 = 116;

/// ycashd's reject reason of the forced-shielding rule (unchanged by the steps).
const UNSHIELDED_COINBASE_SPEND: &str = "bad-txns-coinbase-spend-has-transparent-outputs";

/// The Ycash regtest of the PQ coinbase tests: PQREADY at [`PQC_PQREADY`], the given step
/// heights, and the forced-shielding rule on (ycashd `-regtestshieldcoinbase`), without which
/// regtest lets any transaction spend a coinbase output and the steps change nothing on the
/// spend side.
fn pq_coinbase_regtest(step1: Option<u32>, step2: Option<u32>) -> Result<Network> {
    Ok(Network::new_configured_testnet(
        zakura_chain::parameters::testnet::Parameters::new_regtest(
            zakura_chain::parameters::testnet::RegtestParameters {
                activation_heights: ConfiguredActivationHeights {
                    overwinter: Some(1),
                    sapling: Some(1),
                    ycash: Some(1),
                    blossom: Some(1),
                    heartwood: Some(1),
                    canopy: Some(1),
                    pqready: Some(PQC_PQREADY),
                    pq_coinbase_step1: step1,
                    pq_coinbase_step2: step2,
                    ..Default::default()
                },
                shield_coinbase: true,
                ..Default::default()
            },
        )?,
    ))
}

/// A TX_PQPKH script of `scheme`: `0x20 <keyHash:32> OP_<scheme> OP_CHECKPQSIG`. Nobody holds
/// the key: the tests never sign for it.
fn pqpkh_script(scheme: u8) -> Vec<u8> {
    let mut script = vec![0x20];
    script.extend([0x40 + scheme; 32]);
    script.extend([0x50 + scheme, 0xc2]);
    script
}

/// The regtest address of [`pqpkh_script`]: `rqs…` (scheme 1) or `rqf…` (scheme 2).
fn pqpkh_address(scheme: u8) -> String {
    Address::PayToPqKeyHash {
        network_kind: NetworkKind::Regtest,
        scheme,
        key_hash: [0x40 + scheme; 32],
    }
    .to_string()
}

/// A node on `net` whose miner address is the post-quantum [`pqpkh_address`]`(1)`.
async fn start_pq_coinbase_node(net: &Network) -> Result<Node> {
    let mut config = node_config(net)?;
    config.mining.miner_address = Some(pqpkh_address(1).parse()?);
    spawn(testdir()?.with_config(&mut config)?).await
}

/// The next block of `node`'s own template, unsolved (regtest checks the solution's shape only).
async fn template_block(node: &Node, net: &Network) -> Result<(Block, Value)> {
    let template = node.ok("getblocktemplate", "[]").await?;
    let typed: zakura_rpc::client::BlockTemplateResponse =
        serde_json::from_value(template.clone())?;
    Ok((
        zakura_rpc::proposal_block_from_template(&typed, None, net)?,
        template,
    ))
}

/// `block` with `coinbase` in place of its coinbase, and the merkle root that goes with it.
fn with_coinbase(mut block: Block, coinbase: Transaction) -> Block {
    block.transactions[0] = Arc::new(coinbase);
    let root = block.transactions.iter().collect();
    Arc::make_mut(&mut block.header).merkle_root = root;
    block
}

/// `coinbase` with every output that carries value paying `script` instead.
fn repaid(coinbase: &Transaction, script: &[u8]) -> Transaction {
    let mut coinbase = coinbase.clone();
    if let Transaction::V4 { outputs, .. } = &mut coinbase {
        for output in outputs.iter_mut().filter(|o| i64::from(o.value()) != 0) {
            output.lock_script = Script::new(script);
        }
    }
    coinbase
}

/// `submitblock`: `None` when the block was accepted, else the reject reason.
async fn submit(node: &Node, block: &Block) -> Result<Option<String>> {
    let data = hex::encode(block.zcash_serialize_to_vec()?);
    let answer = node.ok("submitblock", &format!(r#"["{data}"]"#)).await?;
    Ok((!answer.is_null()).then(|| {
        answer
            .as_str()
            .map_or_else(|| answer.to_string(), str::to_owned)
    }))
}

/// Submits `block` to every node of `nodes` and checks each accepted it.
async fn accept_on(nodes: &[&Node], label: &str, block: &Block) -> Result<()> {
    for (i, node) in nodes.iter().enumerate() {
        if let Some(reason) = submit(node, block).await? {
            bail!("{label}: node {i} refused the block: {reason}");
        }
    }
    Ok(())
}

/// `getcoinbasetemplatefor(address, {previousblockhash, txids: []})` on `node`: the coinbase,
/// or the error message.
async fn coinbase_for(
    node: &Node,
    address: &str,
) -> Result<std::result::Result<(Transaction, Value), String>> {
    let tip = node.best_hash().await?;
    let params = format!(r#"["{address}", {{"previousblockhash": "{tip}", "txids": []}}]"#);
    Ok(match node.call("getcoinbasetemplatefor", &params).await? {
        Ok(answer) => {
            let tx = hex::decode(str_of(&answer["data"])?)?.zcash_deserialize_into()?;
            Ok((tx, answer))
        }
        Err(error) => Err(error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()),
    })
}

/// The first output of the coinbase at `height` on `node` that pays `script`.
async fn coinbase_output(node: &Node, height: u32, script: &[u8]) -> Result<(OutPoint, i64)> {
    let block = node.block(&height.to_string()).await?;
    let coinbase = block
        .transactions
        .first()
        .ok_or_else(|| eyre!("a coinbase"))?;
    let (index, output) = coinbase
        .outputs()
        .iter()
        .enumerate()
        .find(|(_, o)| o.lock_script.as_raw_bytes() == script)
        .ok_or_else(|| eyre!("the coinbase at {height} pays the script"))?;
    Ok((
        OutPoint {
            hash: coinbase.hash(),
            index: u32::try_from(index)?,
        },
        i64::from(output.value()),
    ))
}

/// A transaction that spends `coin` with the input script `unlock` and pays one transparent
/// output, P2SH(`OP_TRUE`): what the forced-shielding rule refuses of a coinbase coin.
fn spend_to_transparent(coin: (OutPoint, i64), unlock: &[u8]) -> Result<Transaction> {
    Ok(v4(
        vec![Input::PrevOut {
            outpoint: coin.0,
            unlock_script: Script::new(unlock),
            sequence: u32::MAX,
        }],
        vec![output(coin.1 - FEE, miner().script().as_raw_bytes())?],
    ))
}

/// The `pqcoinbase` object of a reply: the step, and the two heights (-1 for one not set).
fn pq_coinbase_field(reply: &Value) -> (u64, i64, i64) {
    let field = &reply["pqcoinbase"];
    (
        field["step"].as_u64().unwrap_or(u64::MAX),
        field["step1height"].as_i64().unwrap_or(i64::MIN),
        field["step2height"].as_i64().unwrap_or(i64::MIN),
    )
}

/// The two-step mining rule on running nodes (pqready plan PQ-D4, PQ-D5, PQ-D22, R-13, R-16).
///
/// Two nodes share one chain up to the block below step 2. The *enforcer* has both step
/// heights and a post-quantum miner address; the *builder* has step 1 only and a legacy miner
/// address, so it builds the blocks before step 1, never enforces step 2 and can still build
/// the coinbases step 2 refuses (`getcoinbasetemplatefor` for a legacy or Sapling address).
/// Both have the forced-shielding rule on.
///
/// - Before step 1: a legacy coinbase and a post-quantum coinbase (each scheme) are mined; a
///   mature coinbase coin of either kind is refused when spent to a transparent output.
/// - The grace period: the node's own coinbase pays its post-quantum address; a legacy, a
///   Sapling and a post-quantum coinbase block are accepted; the post-quantum coinbase coin is
///   past the forced-shielding rule (it now fails on its missing signature instead), the
///   legacy one is still refused.
/// - From step 2: a block whose coinbase pays value to a P2PKH, a P2SH or a P2PK script, or
///   that has a Sapling output, is refused with ycashd's reasons; a zero-value data output is
///   accepted; the builder accepts what the enforcer refuses; the legacy coinbase coin mined
///   before the height is spent to a transparent output and mined.
/// - A reorg to below the step 2 height (`invalidateblock` of the tip) puts the old rule back:
///   the legacy coinbase spend the mempool held for the step 2 block leaves the mempool, no
///   template carries it, and it is refused again until the block is reconsidered.
#[tokio::test(flavor = "multi_thread")]
async fn kogany_regtest_pq_coinbase_steps() -> Result<()> {
    let _init_guard = zakura_test::init();
    let net = pq_coinbase_regtest(Some(PQC_STEP1), Some(PQC_STEP2))?;
    let builder_net = pq_coinbase_regtest(Some(PQC_STEP1), None)?;
    assert_eq!(net.pq_coinbase_step2_height(), Some(Height(PQC_STEP2)));
    assert_eq!(builder_net.pq_coinbase_step2_height(), None);
    assert!(!net.should_allow_unshielded_coinbase_spends());

    let enforcer = start_pq_coinbase_node(&net).await?;
    let builder = Node::start(&builder_net).await?;
    let both = [&enforcer, &builder];
    let legacy_script = miner().script();
    let legacy_script = legacy_script.as_raw_bytes();

    // ---- Before step 1 ----
    // The enforcer's miner address is post-quantum: it is paid from the PQREADY upgrade and
    // not before (ycashd's refusal, the setting's name aside).
    let refused = enforcer
        .call("getblocktemplate", "[]")
        .await?
        .expect_err("a post-quantum miner address is not paid before PQREADY");
    assert_eq!(refused["code"], -1, "{refused}");
    assert_eq!(
        refused["message"].as_str().unwrap_or_default(),
        format!(
            "pq-coinbase-miner-address: the post-quantum mining.miner_address is paid from \
             height {PQC_PQREADY} (the PQREADY upgrade); the next block is 1"
        )
    );
    // Blocks 1 .. PQREADY: the builder's own coinbase, to its legacy address. It reports no
    // step 2 height.
    for _ in 0..PQC_PQREADY {
        let (block, template) = template_block(&builder, &builder_net).await?;
        assert_eq!(pq_coinbase_field(&template), (0, i64::from(PQC_STEP1), -1));
        accept_on(&both, "a legacy coinbase before step 1", &block).await?;
    }
    assert_eq!(enforcer.height().await?, PQC_PQREADY);
    coinbase_output(&enforcer, 1, legacy_script).await?;
    // From PQREADY the enforcer builds a template that pays its post-quantum address, before
    // step 1 too (the reward is then under the forced-shielding rule like any coinbase
    // output), and its `getcoinbasetemplatefor` reports both heights.
    let (block, template) = template_block(&enforcer, &net).await?;
    assert_eq!(
        pq_coinbase_field(&template),
        (0, i64::from(PQC_STEP1), i64::from(PQC_STEP2))
    );
    assert!(block.transactions[0]
        .outputs()
        .iter()
        .any(|o| o.lock_script.as_raw_bytes() == pqpkh_script(1)));
    let (_, answer) = coinbase_for(&enforcer, &miner().to_string())
        .await?
        .map_err(|e| eyre!("a p2sh payout before step 1: {e}"))?;
    assert_eq!(
        pq_coinbase_field(&answer),
        (0, i64::from(PQC_STEP1), i64::from(PQC_STEP2))
    );

    // Blocks PQREADY+1 and +2: a post-quantum coinbase of each scheme, valid from PQREADY on.
    for scheme in [1u8, 2] {
        let (block, _) = template_block(&builder, &builder_net).await?;
        let coinbase = repaid(&block.transactions[0], &pqpkh_script(scheme));
        let block = with_coinbase(block, coinbase);
        accept_on(&both, "a post-quantum coinbase before step 1", &block).await?;
    }
    let pq_coins = [
        coinbase_output(&enforcer, PQC_PQREADY + 1, &pqpkh_script(1)).await?,
        coinbase_output(&enforcer, PQC_PQREADY + 2, &pqpkh_script(2)).await?,
    ];
    let legacy_coin = coinbase_output(&enforcer, 1, legacy_script).await?;

    // Up to two blocks below step 1: the next block is the last one before step 1.
    while enforcer.height().await? < PQC_STEP1 - 2 {
        let (block, _) = template_block(&builder, &builder_net).await?;
        accept_on(&both, "a legacy coinbase before step 1", &block).await?;
    }
    // Every coin is mature, and every one of them is still under the forced-shielding rule.
    let legacy_spend = spend_to_transparent(legacy_coin, &[0x01, OP_TRUE])?;
    let pq_spends = [
        spend_to_transparent(pq_coins[0], &[])?,
        spend_to_transparent(pq_coins[1], &[])?,
    ];
    for tx in pq_spends.iter().chain([&legacy_spend]) {
        let refused = enforcer.send(tx).await?.expect_err("refused before step 1");
        assert!(refused.contains(UNSHIELDED_COINBASE_SPEND), "{refused}");
    }

    // ---- The grace period ----
    let (block, _) = template_block(&builder, &builder_net).await?;
    accept_on(&both, "the last block before step 1", &block).await?;
    assert_eq!(enforcer.height().await?, PQC_STEP1 - 1);
    // The next block is step 1's. The post-quantum coinbase coins are exempt: the transaction
    // gets past the forced-shielding rule and fails on its missing signature. The legacy coin
    // is refused as before.
    for tx in &pq_spends {
        let refused = enforcer.send(tx).await?.expect_err("the spend is unsigned");
        assert!(!refused.contains(UNSHIELDED_COINBASE_SPEND), "{refused}");
        assert!(refused.contains("script"), "{refused}");
    }
    let refused = enforcer
        .send(&legacy_spend)
        .await?
        .expect_err("refused in the grace period");
    assert!(refused.contains(UNSHIELDED_COINBASE_SPEND), "{refused}");

    // The node's own coinbase now pays its post-quantum address, and the template says step 1.
    let (block, template) = template_block(&enforcer, &net).await?;
    assert_eq!(
        pq_coinbase_field(&template),
        (1, i64::from(PQC_STEP1), i64::from(PQC_STEP2))
    );
    assert!(block.transactions[0]
        .outputs()
        .iter()
        .any(|o| o.lock_script.as_raw_bytes() == pqpkh_script(1)));
    assert!(!block.transactions[0]
        .outputs()
        .iter()
        .any(|o| o.lock_script.as_raw_bytes() == legacy_script));
    accept_on(&both, "the node's post-quantum coinbase at step 1", &block).await?;
    assert_eq!(enforcer.height().await?, PQC_STEP1);

    // A legacy coinbase stays valid in the grace period, through `getcoinbasetemplatefor` too.
    let (block, _) = template_block(&enforcer, &net).await?;
    let (coinbase, answer) = coinbase_for(&enforcer, &miner().to_string())
        .await?
        .map_err(|e| eyre!("a p2sh payout in the grace period: {e}"))?;
    assert_eq!(answer["addresstype"], "p2sh");
    assert_eq!(pq_coinbase_field(&answer).0, 1);
    accept_on(
        &both,
        "a legacy coinbase in the grace period",
        &with_coinbase(block, coinbase),
    )
    .await?;

    // So does a Sapling coinbase (it needs the node's Sapling output parameters).
    let sapling_address = zakura_rpc::config::mining::default_miner_address(
        NetworkKind::Regtest,
        &zakura_rpc::config::mining::MinerAddressType::Sapling,
    );
    let (block, _) = template_block(&enforcer, &net).await?;
    let sapling_loaded = match coinbase_for(&enforcer, sapling_address).await? {
        Ok((coinbase, answer)) => {
            assert_eq!(answer["addresstype"], "sapling");
            assert!(coinbase.sapling_outputs().count() == 1);
            accept_on(
                &both,
                "a Sapling coinbase in the grace period",
                &with_coinbase(block, coinbase),
            )
            .await?;
            true
        }
        Err(message) if message.contains("Sapling output parameters are not loaded") => {
            if std::env::var("KOGANY_REQUIRE_SAPLING_PARAMS").as_deref() == Ok("1") {
                bail!("KOGANY_REQUIRE_SAPLING_PARAMS=1 and no Sapling output parameters");
            }
            eprintln!("no Sapling output parameters: the Sapling coinbase legs are skipped");
            false
        }
        Err(message) => return Err(eyre!("a Sapling payout in the grace period: {message}")),
    };

    // Up to the block below step 2, with the node's own (post-quantum) coinbases.
    while enforcer.height().await? < PQC_STEP2 - 2 {
        let (block, _) = template_block(&enforcer, &net).await?;
        accept_on(&both, "a grace-period block", &block).await?;
    }
    // The next block is the last of the grace period: the legacy coin is still refused.
    let refused = enforcer
        .send(&legacy_spend)
        .await?
        .expect_err("refused below step 2");
    assert!(refused.contains(UNSHIELDED_COINBASE_SPEND), "{refused}");
    let (block, _) = template_block(&enforcer, &net).await?;
    accept_on(&both, "the last block of the grace period", &block).await?;
    assert_eq!(enforcer.height().await?, PQC_STEP2 - 1);
    assert_eq!(builder.best_hash().await?, enforcer.best_hash().await?);

    // ---- Step 2 ----
    // The enforcer's template: step 2, and its own coinbase is valid.
    let (own_block, template) = template_block(&enforcer, &net).await?;
    assert_eq!(
        pq_coinbase_field(&template),
        (2, i64::from(PQC_STEP1), i64::from(PQC_STEP2))
    );
    let own_coinbase = own_block.transactions[0].as_ref().clone();

    // `getcoinbasetemplatefor` on the enforcer: a post-quantum payout of the active scheme;
    // FN-DSA-512 is not active on this network (regtest has no Falcon height), and every other
    // kind is refused with the step 2 height in the text.
    let (_, answer) = coinbase_for(&enforcer, &pqpkh_address(1))
        .await?
        .map_err(|e| eyre!("a pq payout at step 2: {e}"))?;
    assert_eq!(answer["addresstype"], "pq");
    assert_eq!(pq_coinbase_field(&answer).0, 2);
    let refused = coinbase_for(&enforcer, &pqpkh_address(2))
        .await?
        .expect_err("an inactive scheme");
    assert_eq!(
        refused,
        format!(
            "Address type cannot receive a coinbase at height {PQC_STEP2}: pq (the address's \
             signature scheme is not active at that height)"
        )
    );
    let p2pkh_address = Address::from_pub_key_hash(NetworkKind::Regtest, [0x33; 20]);
    for (address, kind) in [
        (miner().to_string(), "p2sh"),
        (p2pkh_address.to_string(), "p2pkh"),
        (sapling_address.to_owned(), "sapling"),
    ] {
        let refused = coinbase_for(&enforcer, &address)
            .await?
            .expect_err("refused at step 2");
        assert!(
            refused.contains(&format!(
                "Address type cannot receive a coinbase at height {PQC_STEP2}: {kind}"
            )) && refused.contains(&format!(
                "(a coinbase pays post-quantum addresses only from height {PQC_STEP2})"
            )),
            "{kind}: {refused}"
        );
    }

    // Blocks at the step 2 height whose coinbase pays value to a legacy script: refused by the
    // enforcer with ycashd's reason, whichever legacy script it is.
    let mut p2pk = vec![33, 0x02];
    p2pk.extend([0x44; 32]);
    p2pk.push(0xac);
    let mut refused_blocks = Vec::new();
    for (kind, script) in [
        ("p2sh", legacy_script.to_vec()),
        ("p2pkh", p2pkh_address.script().as_raw_bytes().to_vec()),
        ("p2pk", p2pk),
        ("an unregistered scheme", pqpkh_script(3)),
    ] {
        let block = with_coinbase(own_block.clone(), repaid(&own_coinbase, &script));
        assert_eq!(
            submit(&enforcer, &block).await?.as_deref(),
            Some("bad-cb-pq-only-output-not-pq"),
            "{kind}"
        );
        refused_blocks.push(block);
    }
    // The builder's `getcoinbasetemplatefor` still builds legacy and Sapling coinbases for this
    // height (it has no step 2): the enforcer refuses each of those blocks too.
    let (builder_block, _) = template_block(&builder, &builder_net).await?;
    for address in [miner().to_string(), p2pkh_address.to_string()] {
        let (coinbase, _) = coinbase_for(&builder, &address)
            .await?
            .map_err(|e| eyre!("the builder has no step 2: {e}"))?;
        let block = with_coinbase(builder_block.clone(), coinbase);
        assert_eq!(
            submit(&enforcer, &block).await?.as_deref(),
            Some("bad-cb-pq-only-output-not-pq")
        );
    }
    if sapling_loaded {
        let (coinbase, _) = coinbase_for(&builder, sapling_address)
            .await?
            .map_err(|e| eyre!("the builder has no step 2: {e}"))?;
        let block = with_coinbase(builder_block.clone(), coinbase);
        assert_eq!(
            submit(&enforcer, &block).await?.as_deref(),
            Some("bad-cb-pq-only-shielded-output")
        );
    }
    assert_eq!(
        enforcer.height().await?,
        PQC_STEP2 - 1,
        "nothing was accepted"
    );

    // A network with no step 2 height never enforces it: the builder accepts a legacy coinbase
    // at the same height.
    let legacy_block = refused_blocks.swap_remove(0);
    assert_eq!(submit(&builder, &legacy_block).await?, None);
    assert_eq!(builder.height().await?, PQC_STEP2);

    // From step 2 the forced-shielding rule binds no coinbase coin: the legacy coin mined at
    // height 1 is spent to a transparent output. It is mined in the step 2 block, whose
    // coinbase pays the node's post-quantum address and carries a zero-value data output.
    if let Err(message) = enforcer.send(&legacy_spend).await? {
        bail!("the legacy coinbase coin is released from step 2: {message}");
    }
    let legacy_spend_id = legacy_spend.hash().to_string();
    wait_for_mempool(&enforcer, &legacy_spend_id, true).await?;

    // A reorg to below the step 2 height puts the old rule back (ycashd
    // `CTxMemPool::removeForReorg`): with the tip one block lower the next block is the last
    // of the grace period, where the legacy coin must be shielded. The mempool is reset and
    // verified again at the new tip, so the spend leaves it, no template carries it, and it is
    // refused again.
    let grace_tip = enforcer.best_hash().await?;
    enforcer
        .ok("invalidateblock", &format!(r#"["{grace_tip}"]"#))
        .await?;
    assert_eq!(enforcer.height().await?, PQC_STEP2 - 2);
    wait_for_mempool(&enforcer, &legacy_spend_id, false).await?;
    let (block, template) = template_block(&enforcer, &net).await?;
    assert_eq!(pq_coinbase_field(&template).0, 1);
    assert_eq!(block.transactions.len(), 1, "the coinbase alone");
    let refused = enforcer
        .send(&legacy_spend)
        .await?
        .expect_err("refused again below step 2");
    assert!(refused.contains(UNSHIELDED_COINBASE_SPEND), "{refused}");
    wait_for_mempool(&enforcer, &legacy_spend_id, false).await?;
    // Back above: the block returns, and the spend is accepted again.
    enforcer
        .ok("reconsiderblock", &format!(r#"["{grace_tip}"]"#))
        .await?;
    assert_eq!(enforcer.best_hash().await?, grace_tip);
    let raw_mempool = enforcer.ok("getrawmempool", "[]").await?.to_string();
    if !raw_mempool.contains(&legacy_spend_id) {
        if let Err(message) = enforcer.send(&legacy_spend).await? {
            bail!("the legacy coinbase coin is released again from step 2: {message}");
        }
    }
    wait_for_mempool(&enforcer, &legacy_spend_id, true).await?;
    let (block, _) = template_block(&enforcer, &net).await?;
    assert!(block
        .transactions
        .iter()
        .any(|tx| tx.hash() == legacy_spend.hash()));
    let mut coinbase = block.transactions[0].as_ref().clone();
    if let Transaction::V4 { outputs, .. } = &mut coinbase {
        // OP_RETURN <4 bytes>, and a zero-value output to a legacy script.
        outputs.push(output(0, &[0x6a, 0x04, 1, 2, 3, 4])?);
        outputs.push(output(0, legacy_script)?);
    }
    let block = with_coinbase(block, coinbase);
    assert_eq!(submit(&enforcer, &block).await?, None);
    assert_eq!(enforcer.height().await?, PQC_STEP2);
    let mined = enforcer.block(&PQC_STEP2.to_string()).await?;
    assert!(mined
        .transactions
        .iter()
        .any(|tx| tx.hash() == legacy_spend.hash()));

    // The chain carries on under step 2 with the node's own templates, and a restart keeps it.
    enforcer.generate(2).await?;
    assert_eq!(enforcer.height().await?, PQC_STEP2 + 2);
    let tip = enforcer.best_hash().await?;
    let enforcer = enforcer.restart().await?;
    assert_eq!(enforcer.best_hash().await?, tip);
    let (_, template) = template_block(&enforcer, &net).await?;
    assert_eq!(pq_coinbase_field(&template).0, 2);

    builder.kill()?;
    enforcer.kill()
}

/// `block` with `txs` after its coinbase, and the merkle root that goes with them. The coinbase
/// is left as it is: it claims less than the block's fees.
fn with_transactions(mut block: Block, txs: &[&Transaction]) -> Block {
    block
        .transactions
        .extend(txs.iter().map(|tx| Arc::new((*tx).clone())));
    let root = block.transactions.iter().collect();
    Arc::make_mut(&mut block.header).merkle_root = root;
    block
}

/// `coinbase` with its first value output split in two: `first` gets half, `second` the rest.
fn split(coinbase: &Transaction, first: &[u8], second: &[u8]) -> Result<Transaction> {
    let mut coinbase = coinbase.clone();
    if let Transaction::V4 { outputs, .. } = &mut coinbase {
        let value = i64::from(outputs[0].value());
        outputs[0] = output(value / 2, first)?;
        outputs.insert(1, output(value - value / 2, second)?);
    }
    Ok(coinbase)
}

/// The PQ coinbase rule through blocks (reviews A, S-5 and both reviews' uncovered cases): what
/// `kogany_regtest_pq_coinbase_steps` shows through the mempool and for whole coinbases, shown
/// here for blocks the node did not build and for single outputs. One node, forced shielding
/// on, PQREADY at 8, step 1 at 110, step 2 at 116, no Falcon height (regtest's default).
///
/// - A coinbase with a post-quantum and a legacy value output (a *mixed-output* coinbase) is
///   judged per output on the spend side: in the grace period its legacy output is refused in
///   a block when spent to a transparent output, its post-quantum output is past the rule, and
///   a transaction that spends both is refused for the legacy one.
/// - The spend rule through a block: a block that carries a legacy coinbase spend with a
///   transparent output is refused before step 1 and in the grace period
///   (`bad-txns-coinbase-spend-has-transparent-outputs`) and accepted from step 2.
/// - A reorg across step 1 (`invalidateblock` of the tip): the exemption of a post-quantum
///   coinbase output follows the next block's height both ways.
/// - An inactive scheme: a coinbase paying value to an FN-DSA-512 script is accepted below
///   step 1 and refused from it (`bad-cb-pq-scheme-inactive`), in the grace period and under
///   step 2; a zero-value output to it is accepted.
/// - Two rules broken at once: a step 2 coinbase with a legacy value output and an FN-DSA-512
///   one names the inactive scheme, whatever the order (ycashd's order).
/// - Changed heights: restarted with another step 2 height the node refuses to start and
///   names both heights; with the old heights it starts on its tip.
#[tokio::test(flavor = "multi_thread")]
async fn kogany_regtest_pq_coinbase_blocks() -> Result<()> {
    const SCHEME_INACTIVE: &str = "bad-cb-pq-scheme-inactive";
    let _init_guard = zakura_test::init();
    let net = pq_coinbase_regtest(Some(PQC_STEP1), Some(PQC_STEP2))?;
    assert_eq!(net.pq_falcon_height(), None);
    let node = start_pq_coinbase_node(&net).await?;
    let legacy_script = miner().script();
    let legacy_script = legacy_script.as_raw_bytes();
    let (slh, falcon) = (pqpkh_script(1), pqpkh_script(2));

    // Blocks 1 .. PQREADY-1 come from a node with a legacy miner address (the post-quantum one
    // is paid from PQREADY).
    let builder = Node::start(&net).await?;
    for _ in 1..PQC_PQREADY {
        let (block, _) = template_block(&builder, &net).await?;
        accept_on(
            &[&node, &builder],
            "a legacy coinbase before PQREADY",
            &block,
        )
        .await?;
    }
    builder.kill()?;
    let legacy_coin = coinbase_output(&node, 1, legacy_script).await?;

    // Block PQREADY: a mixed-output coinbase, half to a post-quantum script and half to the
    // legacy one. Block PQREADY+1: an FN-DSA-512 coinbase; below step 1 it is not examined.
    let (block, _) = template_block(&node, &net).await?;
    let mixed = split(&block.transactions[0], &slh, legacy_script)?;
    assert_eq!(submit(&node, &with_coinbase(block, mixed)).await?, None);
    let mixed_pq = coinbase_output(&node, PQC_PQREADY, &slh).await?;
    let mixed_legacy = coinbase_output(&node, PQC_PQREADY, legacy_script).await?;
    assert_eq!(mixed_pq.0.hash, mixed_legacy.0.hash);
    let (block, _) = template_block(&node, &net).await?;
    let coinbase = repaid(&block.transactions[0], &falcon);
    assert_eq!(submit(&node, &with_coinbase(block, coinbase)).await?, None);

    node.generate(PQC_STEP1 - 2 - node.height().await?).await?;
    assert_eq!(node.height().await?, PQC_STEP1 - 2);

    let unlock_true: &[u8] = &[0x01, OP_TRUE];
    let legacy_spend = spend_to_transparent(legacy_coin, unlock_true)?;
    let mixed_legacy_spend = spend_to_transparent(mixed_legacy, unlock_true)?;
    let mixed_pq_spend = spend_to_transparent(mixed_pq, &[])?;
    // Both outputs of the mixed-output coinbase in one transaction, to a transparent output.
    let mixed_both = v4(
        vec![
            Input::PrevOut {
                outpoint: mixed_pq.0,
                unlock_script: Script::new(&[]),
                sequence: u32::MAX,
            },
            Input::PrevOut {
                outpoint: mixed_legacy.0,
                unlock_script: Script::new(unlock_true),
                sequence: u32::MAX,
            },
        ],
        vec![output(
            mixed_pq.1 + mixed_legacy.1 - FEE,
            miner().script().as_raw_bytes(),
        )?],
    );
    let refused_unshielded = |answer: std::result::Result<String, String>, what: &str| {
        let refused = answer.expect_err(what);
        assert!(
            refused.contains(UNSHIELDED_COINBASE_SPEND),
            "{what}: {refused}"
        );
    };
    let past_the_rule = |answer: std::result::Result<String, String>, what: &str| {
        let refused = answer.expect_err(what);
        assert!(
            !refused.contains(UNSHIELDED_COINBASE_SPEND),
            "{what}: {refused}"
        );
        assert!(refused.contains("script"), "{what}: {refused}");
    };

    // ---- Before step 1: the next block is PQC_STEP1 - 1 ----
    // Through a block: every coinbase spend with a transparent output is refused.
    let (block, _) = template_block(&node, &net).await?;
    for spend in [&legacy_spend, &mixed_legacy_spend] {
        assert_eq!(
            submit(&node, &with_transactions(block.clone(), &[spend]))
                .await?
                .as_deref(),
            Some(UNSHIELDED_COINBASE_SPEND),
            "a block before step 1"
        );
    }
    refused_unshielded(node.send(&mixed_pq_spend).await?, "before step 1");
    // The block itself: an FN-DSA-512 coinbase, valid below step 1.
    let coinbase = repaid(&block.transactions[0], &falcon);
    assert_eq!(submit(&node, &with_coinbase(block, coinbase)).await?, None);
    assert_eq!(node.height().await?, PQC_STEP1 - 1);

    // ---- A reorg across step 1 ----
    // The next block is step 1's: the post-quantum output of the mixed-output coinbase is past
    // the forced-shielding rule (and fails on its missing signature), its legacy output is
    // not, and the transaction that spends both is refused for the legacy one.
    past_the_rule(
        node.send(&mixed_pq_spend).await?,
        "the next block is step 1",
    );
    refused_unshielded(node.send(&mixed_legacy_spend).await?, "per output");
    refused_unshielded(node.send(&mixed_both).await?, "mixed inputs");
    // One block back the next block is below step 1 again: no exemption.
    let below_step1 = node.best_hash().await?;
    node.ok("invalidateblock", &format!(r#"["{below_step1}"]"#))
        .await?;
    assert_eq!(node.height().await?, PQC_STEP1 - 2);
    refused_unshielded(node.send(&mixed_pq_spend).await?, "below step 1 again");
    node.ok("reconsiderblock", &format!(r#"["{below_step1}"]"#))
        .await?;
    assert_eq!(node.best_hash().await?, below_step1);
    past_the_rule(node.send(&mixed_pq_spend).await?, "at step 1 again");

    // ---- Step 1, the grace period ----
    // A coinbase paying value to a scheme that is not active is refused from the step 1 block
    // on; a zero-value output to it is not examined.
    let (block, template) = template_block(&node, &net).await?;
    assert_eq!(pq_coinbase_field(&template).0, 1);
    let own_coinbase = block.transactions[0].as_ref().clone();
    for (what, coinbase) in [
        ("all of it", repaid(&own_coinbase, &falcon)),
        ("half of it", split(&own_coinbase, &slh, &falcon)?),
        (
            "beside a legacy output",
            split(&own_coinbase, legacy_script, &falcon)?,
        ),
    ] {
        assert_eq!(
            submit(&node, &with_coinbase(block.clone(), coinbase))
                .await?
                .as_deref(),
            Some(SCHEME_INACTIVE),
            "step 1, {what}"
        );
    }
    let mut coinbase = own_coinbase.clone();
    if let Transaction::V4 { outputs, .. } = &mut coinbase {
        outputs.push(output(0, &falcon)?);
    }
    assert_eq!(submit(&node, &with_coinbase(block, coinbase)).await?, None);
    assert_eq!(node.height().await?, PQC_STEP1);

    // Through a block in the grace period: a legacy coinbase output spent to a transparent
    // output is refused, the legacy output of the mixed-output coinbase included.
    let (block, _) = template_block(&node, &net).await?;
    for spend in [&legacy_spend, &mixed_legacy_spend] {
        assert_eq!(
            submit(&node, &with_transactions(block.clone(), &[spend]))
                .await?
                .as_deref(),
            Some(UNSHIELDED_COINBASE_SPEND),
            "a block in the grace period"
        );
    }
    refused_unshielded(
        node.send(&mixed_both).await?,
        "mixed inputs in the grace period",
    );
    assert_eq!(node.height().await?, PQC_STEP1, "nothing was accepted");

    node.generate(PQC_STEP2 - 1 - PQC_STEP1).await?;
    assert_eq!(node.height().await?, PQC_STEP2 - 1);

    // ---- Step 2 ----
    let (block, template) = template_block(&node, &net).await?;
    assert_eq!(pq_coinbase_field(&template).0, 2);
    let own_coinbase = block.transactions[0].as_ref().clone();
    // Two rules broken at once: the inactive scheme is named, whatever the order of the two
    // outputs; a legacy output alone names the step 2 rule.
    for (what, coinbase, reason) in [
        (
            "legacy then FN-DSA-512",
            split(&own_coinbase, legacy_script, &falcon)?,
            SCHEME_INACTIVE,
        ),
        (
            "FN-DSA-512 then legacy",
            split(&own_coinbase, &falcon, legacy_script)?,
            SCHEME_INACTIVE,
        ),
        (
            "FN-DSA-512 alone",
            repaid(&own_coinbase, &falcon),
            SCHEME_INACTIVE,
        ),
        (
            "legacy beside the active scheme",
            split(&own_coinbase, &slh, legacy_script)?,
            "bad-cb-pq-only-output-not-pq",
        ),
    ] {
        assert_eq!(
            submit(&node, &with_coinbase(block.clone(), coinbase))
                .await?
                .as_deref(),
            Some(reason),
            "step 2, {what}"
        );
    }
    // Through a block from step 2: both legacy coinbase outputs are spent to transparent
    // outputs, in a block the node did not build.
    let block = with_transactions(block, &[&legacy_spend, &mixed_legacy_spend]);
    assert_eq!(submit(&node, &block).await?, None);
    assert_eq!(node.height().await?, PQC_STEP2);
    assert_eq!(
        node.block(&PQC_STEP2.to_string()).await?.transactions.len(),
        3
    );
    node.generate(1).await?;
    let tip = node.best_hash().await?;

    // ---- Changed heights ----
    // The chain was validated with step 2 at PQC_STEP2. Restarted with another step 2 height
    // at or below its tip, the node refuses to start; with the old one it starts on its tip.
    let mut child = node.child;
    let drains: Vec<_> = [child.stdout.take(), child.stderr.take()]
        .into_iter()
        .flatten()
        .map(|lines| std::thread::spawn(move || lines.for_each(drop)))
        .collect();
    let _ = node.client.text_from_call("stop", "[]").await;
    let mut stopped = child.wait_with_output_or_timeout(Duration::from_secs(120))?;
    for drain in drains {
        let _ = drain.join();
    }
    let dir = stopped
        .dir
        .take()
        .ok_or_else(|| eyre!("the state directory is kept"))?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let config_path = dir.path().join("zakura.toml");
    let toml = std::fs::read_to_string(&config_path)?;
    let (old, new) = (
        format!("pq_coinbase_step2_height = {PQC_STEP2}"),
        format!("pq_coinbase_step2_height = {}", PQC_STEP2 - 2),
    );
    if !toml.contains(&old) {
        bail!("the written config names the step 2 height: {toml}");
    }
    std::fs::write(&config_path, toml.replace(&old, &new))?;
    let mut output = dir
        .spawn_child(args!["start"])?
        .wait_with_output_or_timeout(Duration::from_secs(60))?;
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&output.output.stdout),
        String::from_utf8_lossy(&output.output.stderr)
    );
    assert!(!output.output.status.success(), "the node started");
    assert!(
        all.contains(&format!(
            "The heights of the post-quantum coinbase rule have changed (step 1: {PQC_STEP1}, \
             was {PQC_STEP1}; step 2: {}, was {PQC_STEP2}; Falcon: ",
            PQC_STEP2 - 2,
        )) && all.contains(&format!(
            "and this node's chain (height {}) has blocks validated under the old ones. You \
             need to rebuild the state database",
            PQC_STEP2 + 1
        )),
        "{all}"
    );
    let dir = output
        .dir
        .take()
        .ok_or_else(|| eyre!("the state directory is kept"))?;
    std::fs::write(&config_path, toml)?;
    let node = spawn(dir).await?;
    assert_eq!(node.best_hash().await?, tip);
    node.kill()
}

/// From step 2 a node whose miner address is not post-quantum builds no template, says why
/// with ycashd's text (the setting's name aside), and refuses to start there; a node with a
/// post-quantum miner address builds none before PQREADY, and one with an FN-DSA-512 address
/// does not start on a network with no Falcon height.
#[tokio::test(flavor = "multi_thread")]
async fn kogany_regtest_pq_coinbase_miner_address() -> Result<()> {
    let _init_guard = zakura_test::init();
    // Step 1 at PQREADY (regtest's default), step 2 two blocks later.
    let net = pq_coinbase_regtest(None, Some(PQC_PQREADY + 2))?;
    assert_eq!(net.pq_coinbase_step1_height(), Some(Height(PQC_PQREADY)));

    // A legacy miner address.
    let legacy = Node::start(&net).await?;
    legacy.generate(PQC_PQREADY + 1).await?;
    let refused = legacy
        .call("getblocktemplate", "[]")
        .await?
        .expect_err("no template at step 2 without a post-quantum miner address");
    assert_eq!(refused["code"], -1, "{refused}");
    assert_eq!(
        refused["message"].as_str().unwrap_or_default(),
        format!(
            "pq-coinbase-miner-address: from height {} a coinbase pays post-quantum addresses \
             only (the post-quantum-only coinbase height, step 2), and mining.miner_address is \
             not a post-quantum address. Put miner_address = \"<post-quantum address>\" in the \
             [mining] section of the configuration file and restart the node",
            PQC_PQREADY + 2
        )
    );
    assert!(legacy.call("generate", "[1]").await?.is_err());
    assert_eq!(legacy.height().await?, PQC_PQREADY + 1);
    // The next block is under step 2: the node does not start again with this address.
    let mut child = legacy.child;
    let drains: Vec<_> = [child.stdout.take(), child.stderr.take()]
        .into_iter()
        .flatten()
        .map(|lines| std::thread::spawn(move || lines.for_each(drop)))
        .collect();
    let _ = legacy.client.text_from_call("stop", "[]").await;
    let mut stopped = child.wait_with_output_or_timeout(Duration::from_secs(120))?;
    for drain in drains {
        let _ = drain.join();
    }
    let dir = stopped
        .dir
        .take()
        .ok_or_else(|| eyre!("the state directory is kept"))?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let output = dir
        .spawn_child(args!["start"])?
        .wait_with_output_or_timeout(Duration::from_secs(60))?;
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&output.output.stdout),
        String::from_utf8_lossy(&output.output.stderr)
    );
    assert!(!output.output.status.success(), "the node started");
    assert!(
        all.contains(&format!(
            "(from height {} a coinbase pays post-quantum addresses only; set a post-quantum \
             address)",
            PQC_PQREADY + 2
        )),
        "{all}"
    );

    // A post-quantum miner address: it is paid from the PQREADY upgrade and not before.
    let mut config = node_config(&net)?;
    config.mining.miner_address = Some(pqpkh_address(1).parse()?);
    let pq = spawn(testdir()?.with_config(&mut config)?).await?;
    let refused = pq
        .call("getblocktemplate", "[]")
        .await?
        .expect_err("a post-quantum miner address is not paid before PQREADY");
    assert_eq!(
        refused["message"].as_str().unwrap_or_default(),
        format!(
            "pq-coinbase-miner-address: the post-quantum mining.miner_address is paid from \
             height {PQC_PQREADY} (the PQREADY upgrade); the next block is 1"
        ),
        "{refused}"
    );
    pq.kill()?;

    // An FN-DSA-512 miner address on a network with no Falcon height (regtest's default): its
    // reward could never be spent, and the node does not start.
    let mut config = node_config(&net)?;
    config.mining.miner_address = Some(pqpkh_address(2).parse()?);
    let output = testdir()?
        .with_config(&mut config)?
        .spawn_child(args!["start"])?
        .wait_with_output_or_timeout(Duration::from_secs(60))?;
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&output.output.stdout),
        String::from_utf8_lossy(&output.output.stderr)
    );
    assert!(!output.output.status.success(), "the node started");
    assert!(
        all.contains(
            "(an FN-DSA-512 address: this network has no height for that signature scheme, so \
             the reward could never be spent; use an SLH-DSA-SHA2-128s address)"
        ),
        "{all}"
    );
    Ok(())
}

/// A refused step schedule keeps the node from starting, with ycashd's refusal in its output:
/// step 1 below PQREADY, step 2 not above step 1, step 2 below the end of the development-fund
/// mandate (5 on regtest).
#[tokio::test(flavor = "multi_thread")]
async fn kogany_regtest_pq_coinbase_schedule_refusals() -> Result<()> {
    let _init_guard = zakura_test::init();
    let net = pq_coinbase_regtest(None, None)?;
    let marker = "PQReady = 8\n";

    for (schedule, text) in [
        (
            "PQReady = 8\npq_coinbase_step1_height = 7\n",
            "The post-quantum coinbase height (step 1) requires PQREADY active at or below it",
        ),
        (
            "PQReady = 8\npq_coinbase_step2_height = 8\n",
            "The post-quantum-only coinbase height (step 2) must be above the post-quantum \
             coinbase height (step 1)",
        ),
        (
            "PQReady = 8\npq_coinbase_step1_height = 20\npq_coinbase_step2_height = 20\n",
            "The post-quantum-only coinbase height (step 2) must be above the post-quantum \
             coinbase height (step 1)",
        ),
        (
            "PQReady = 2\npq_coinbase_step2_height = 4\n",
            "The post-quantum-only coinbase height (step 2) must not be below the end of the \
             development-fund mandate",
        ),
    ] {
        let mut config = node_config(&net)?;
        let dir = testdir()?.with_config(&mut config)?;
        let path = dir.path().join("zakura.toml");
        let toml = std::fs::read_to_string(&path)?;
        if !toml.contains(marker) {
            bail!("the written config names PQReady: {toml}");
        }
        std::fs::write(&path, toml.replace(marker, schedule))?;
        let child = dir.spawn_child(args!["start"])?;
        let output = child.wait_with_output_or_timeout(Duration::from_secs(60))?;
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&output.output.stdout),
            String::from_utf8_lossy(&output.output.stderr)
        );
        assert!(
            !output.output.status.success(),
            "{schedule}: the node started"
        );
        assert!(all.contains(text), "{schedule}: {all}");
    }
    Ok(())
}
