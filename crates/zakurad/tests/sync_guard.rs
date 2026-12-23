//! Guards for decisions an upstream sync must not change (`qa/UPSTREAM_DECISIONS.md`), on the
//! built programs and the manifests.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

#![cfg(feature = "ycash")]
#![allow(clippy::unwrap_in_result)]

use std::{collections::BTreeSet, path::Path, time::Duration};

use eyre::{ensure, eyre, Result};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use zakura_chain::{block::Height, parameters::Network, serialization::sha256d};
use zakura_node_services::rpc_client::RpcRequestClient;
use zakura_rpc::server::OPENED_RPC_ENDPOINT_MSG;
use zakura_state::{PruningConfig, StorageMode};
use zakura_test::{args, command::TestChild};
use zakurad::{components::sync::end_of_support, config::ZakuradConfig};

mod common;
#[path = "end_of_support/log_capture.rs"]
mod log_capture;

use common::{
    config::{default_test_config, read_listen_addr_from_logs, testdir},
    launch::{ZakuradTestDirExt, EXTENDED_LAUNCH_DELAY},
};

/// A running koganyd with an RPC and a P2P listener on local ports.
struct Node {
    child: TestChild<tempfile::TempDir>,
    p2p: std::net::SocketAddr,
    rpc: std::net::SocketAddr,
}

fn start(mut config: ZakuradConfig) -> Result<Node> {
    config.rpc.listen_addr = Some("127.0.0.1:0".parse()?);
    config.rpc.enable_cookie_auth = false;
    let mut child = testdir()?
        .with_exact_config(&config)?
        .spawn_child(args!["start"])?
        .with_timeout(EXTENDED_LAUNCH_DELAY);
    // The order the node opens them in.
    let p2p = read_listen_addr_from_logs(&mut child, "Opened Zcash protocol endpoint at ")?;
    let rpc = read_listen_addr_from_logs(&mut child, OPENED_RPC_ENDPOINT_MSG)?;
    Ok(Node { child, p2p, rpc })
}

/// A peer's side of the legacy P2P protocol.
struct Peer {
    stream: TcpStream,
    magic: [u8; 4],
}

impl Peer {
    async fn send(&mut self, command: &str, body: &[u8]) -> Result<()> {
        let mut message = self.magic.to_vec();
        message.extend(command.bytes().chain(std::iter::repeat(0)).take(12));
        message.extend(u32::try_from(body.len())?.to_le_bytes());
        message.extend(sha256d::Checksum::from(body).0);
        message.extend(body);
        Ok(self.stream.write_all(&message).await?)
    }

    /// The body of the next `command` message; other messages are skipped.
    async fn receive(&mut self, command: &str) -> Result<Vec<u8>> {
        let messages = async {
            loop {
                let mut header = [0; 24];
                self.stream.read_exact(&mut header).await?;
                ensure!(header[..4] == self.magic, "the network magic");
                let length = u32::from_le_bytes(header[16..20].try_into()?);
                let mut body = vec![0; usize::try_from(length)?];
                self.stream.read_exact(&mut body).await?;
                if header[4..16].split(|b| *b == 0).next() == Some(command.as_bytes()) {
                    return Ok(body);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(20), messages)
            .await
            .map_err(|_| eyre!("no {command} message"))?
    }

    /// Connects, and returns the node's version message.
    async fn connect(network: &Network, node: std::net::SocketAddr) -> Result<(Peer, Vec<u8>)> {
        let mut peer = Peer {
            stream: TcpStream::connect(node).await?,
            magic: network.magic().0,
        };
        let mut version = Vec::new();
        version.extend(270_200u32.to_le_bytes());
        version.extend(1u64.to_le_bytes());
        version.extend(chrono::Utc::now().timestamp().to_le_bytes());
        for _ in 0..2 {
            version.extend(1u64.to_le_bytes());
            version.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1, 0, 1]);
        }
        version.extend([7; 8]);
        version.push(9);
        version.extend(b"/peer:1/x");
        version.extend(0u32.to_le_bytes());
        version.push(1);
        peer.send("version", &version).await?;
        let theirs = peer.receive("version").await?;
        peer.send("verack", &[]).await?;
        peer.receive("verack").await?;
        Ok((peer, theirs))
    }
}

/// koganyd has no last supported height on any network: it neither halts nor warns.
#[test]
fn sync_guard_koganyd_has_no_end_of_support() {
    let (logs, dispatch) = log_capture::capture_logs();
    let _log_guard = tracing::dispatcher::set_default(&dispatch);
    for network in [
        Network::Mainnet,
        Network::new_default_testnet(),
        Network::new_regtest(Default::default()),
    ] {
        assert_eq!(end_of_support::end_of_support_height(&network), None);
        for height in [Height(0), Height(3_100_000), Height::MAX] {
            assert_eq!(end_of_support::remaining_blocks(height, &network), None);
            end_of_support::check(height, &network);
        }
    }
    assert!(logs.contains("koganyd has no end-of-support height"));
    assert!(!logs.contains("zakura-core/zakura"));
    assert!(!logs.contains(end_of_support::EOS_WARN_MESSAGE_HEADER));
}

/// On Mainnet: `getdeprecationinfo` reports no end of service, and the version message is
/// ycashd's: `NODE_NETWORK` alone from an archive node, no service from a pruned one.
#[tokio::test(flavor = "multi_thread")]
async fn sync_guard_a_mainnet_node_advertises_only_what_it_serves() -> Result<()> {
    let _init_guard = zakura_test::init();
    let network = Network::Mainnet;
    for (storage_mode, services) in [
        (StorageMode::Archive, 1u64),
        (StorageMode::Pruned(PruningConfig::default()), 0),
    ] {
        let mut config = default_test_config(&network);
        config.state.storage_mode = storage_mode;
        let mut node = start(config)?;

        let info = RpcRequestClient::new(node.rpc)
            .text_from_call("getdeprecationinfo", "[]")
            .await
            .map_err(|error| eyre!(error))?;
        let info: serde_json::Value = serde_json::from_str(&info)?;
        assert_eq!(info["result"], serde_json::json!({}));

        let (_peer, version) = Peer::connect(&network, node.p2p).await?;
        // version, services, time, two addresses, nonce, user agent, height, relay
        assert_eq!(version[..4], 270_200u32.to_le_bytes());
        assert_eq!(version[4..12], services.to_le_bytes());
        assert_eq!(version[20..28], 1u64.to_le_bytes(), "the peer's address");
        assert_eq!(version[46..54], services.to_le_bytes(), "its own address");
        let agent = &version[81..81 + usize::from(version[80])];
        assert!(agent.starts_with(b"/koganyd:"), "{agent:?}");
        assert_eq!(version.len(), 81 + agent.len() + 5);

        node.child.kill(false)?;
        node.child
            .wait_with_output()?
            .assert_failure()?
            .assert_was_killed()?;
    }
    Ok(())
}

#[cfg(feature = "yugen")]
#[allow(dead_code)]
#[path = "../../zakura-rpc/src/methods/tests/sync_guard/yugen_chain.rs"]
mod yugen_chain;

/// A peer that asks for a finalized Yugen block gets the bytes ycashd sends: the block, then its
/// proof sidecar.
#[cfg(feature = "yugen")]
#[tokio::test(flavor = "multi_thread")]
async fn sync_guard_yugen_a_peer_gets_a_finalized_block_with_its_sidecar() -> Result<()> {
    use tower::{Service, ServiceExt};

    let _init_guard = zakura_test::init();
    let network = yugen_chain::network();
    let (blocks, expected) = yugen_chain::chain_with_a_sidecar_at_the_tip();
    let tip = blocks.last().expect("a block").clone();
    let cache = tempfile::tempdir()?;
    let mut config = default_test_config(&network);
    config.state = zakura_state::Config {
        cache_dir: cache.path().to_path_buf(),
        ..Default::default()
    };
    // In a runtime of its own: shutting it down releases the database's lock.
    let (state_config, height) = (config.state.clone(), tip.coinbase_height());
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new()?.block_on(async {
            let zakura_state::InitializedState {
                mut state,
                read_state,
                ..
            } = zakura_state::init(state_config, &yugen_chain::network(), Height::MAX, 0).await?;
            for block in blocks {
                let request = zakura_state::Request::CommitCheckpointVerifiedBlock(block.into());
                state
                    .ready()
                    .await
                    .map_err(|error| eyre!(error))?
                    .call(request)
                    .await
                    .map_err(|error| eyre!(error))?;
            }
            assert_eq!(read_state.db().finalized_tip_height(), height);
            Ok::<_, eyre::Report>(())
        })
    })
    .join()
    .expect("the state is written")?;

    let mut node = start(config)?;
    let (mut peer, version) = Peer::connect(&network, node.p2p).await?;
    assert_eq!(
        version[version.len() - 5..version.len() - 1],
        tip.coinbase_height().expect("a height").0.to_le_bytes(),
        "the node opened the state"
    );
    let mut request = vec![1];
    request.extend(2u32.to_le_bytes());
    request.extend(tip.hash().0);
    peer.send("getdata", &request).await?;
    assert_eq!(
        hex::encode(peer.receive("block").await?),
        hex::encode(expected)
    );
    node.child.kill(false)?;
    Ok(())
}

/// The state tools the snapshot builds and the images use are built with the node.
#[test]
fn sync_guard_the_state_tools_are_built() {
    for program in [
        env!("CARGO_BIN_EXE_zakura-prune-state"),
        env!("CARGO_BIN_EXE_zakura-rollback-state"),
    ] {
        assert!(Path::new(program).exists(), "{program}");
    }
    let dockerfile = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docker/Dockerfile"
    ));
    for program in ["zakura-prune-state", "zakura-rollback-state"] {
        assert!(dockerfile.contains(&format!("/usr/local/bin/{program}")));
    }
}

/// Every patched crate comes from the common fork, and all from one exact revision, in the
/// manifest and in the lock file.
#[test]
fn sync_guard_the_common_fork_has_one_revision() {
    const FORK: &str = "https://github.com/boyfromcave/zakura-common-ycash";
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |file: &str| std::fs::read_to_string(root.join(file)).expect("the file exists");

    let manifest: toml::Value = toml::from_str(&read("Cargo.toml")).expect("TOML");
    let patches = manifest["patch"]["crates-io"].as_table().expect("a table");
    let mut revisions = BTreeSet::new();
    for (name, patch) in patches {
        if patch.get("git").and_then(toml::Value::as_str) == Some(FORK) {
            let revision = patch["rev"].as_str().expect("an exact revision");
            assert_eq!(revision.len(), 40, "{name}");
            revisions.insert(revision.to_owned());
        } else {
            assert!(!name.starts_with("zakura-"), "{name} is not from the fork");
        }
    }
    assert_eq!(revisions.len(), 1, "{revisions:?}");

    let revision = revisions.first().expect("one revision");
    let locked: BTreeSet<_> = read("Cargo.lock")
        .lines()
        .filter(|line| line.contains(FORK))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        locked,
        BTreeSet::from([format!("source = \"git+{FORK}?rev={revision}#{revision}\"")])
    );
}
