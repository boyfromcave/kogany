//! Guards for decisions an upstream sync must not change (`qa/UPSTREAM_DECISIONS.md`), in the
//! peer protocol. `crates/zakurad/tests/sync_guard.rs` checks the advertised services.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::{
    io,
    sync::{Arc, Mutex},
};

use bytes::BytesMut;
use chrono::{TimeZone, Utc};
use tokio_util::codec::{Decoder, Encoder};
use zakura_chain::{
    amount::Amount,
    block::{Block, Height, YugenProofEntry, YugenSidecar},
    parameters::Network,
    serialization::{sha256d, ZcashDeserializeInto, ZcashSerialize},
    transaction::{self, LockTime, Transaction},
    transparent,
};

use crate::{
    constants::MAX_PEER_MISBEHAVIOR_SCORE,
    meta_addr::{MetaAddr, MetaAddrChange},
    peer_registry::PeerRegistry,
    protocol::{
        external::{types::Nonce, AddrInVersion, Codec, Message, Version, VersionMessage},
        types::PeerServices,
    },
    AddressBook, ConnectedPeer, PeerSocketAddr,
};

fn frame(command: &[u8; 12], body: &[u8]) -> BytesMut {
    let mut bytes = BytesMut::new();
    bytes.extend_from_slice(&Network::Mainnet.magic().0);
    bytes.extend_from_slice(command);
    bytes.extend_from_slice(&u32::try_from(body.len()).expect("small").to_le_bytes());
    bytes.extend_from_slice(&sha256d::Checksum::from(body).0);
    bytes.extend_from_slice(body);
    bytes
}

fn codec() -> Codec {
    let mut codec = Codec::builder().for_network(&Network::Mainnet).finish();
    codec.reconfigure_full_body_len();
    codec
}

/// The version message has ycashd's fields in ycashd's order and nothing after them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_guard_the_version_message_bytes() {
    let archive = PeerServices::NODE_NETWORK;
    assert_eq!(archive.bits(), 1);
    for (services, bits) in [(archive, 1u64), (PeerServices::empty(), 0)] {
        let message = Message::Version(VersionMessage {
            version: Version(270_200),
            services,
            timestamp: Utc
                .timestamp_opt(1_800_000_000, 0)
                .single()
                .expect("a time"),
            address_recv: AddrInVersion::new(
                "1.2.3.4:8833"
                    .parse::<std::net::SocketAddr>()
                    .expect("parses"),
                archive,
            ),
            address_from: AddrInVersion::new(
                "5.6.7.8:8833"
                    .parse::<std::net::SocketAddr>()
                    .expect("parses"),
                services,
            ),
            nonce: Nonce(0x0102_0304_0506_0708),
            user_agent: "/koganyd:1.9.0/".into(),
            start_height: Height(3_100_000),
            relay: true,
        });
        let mut body = Vec::new();
        body.extend(270_200u32.to_le_bytes());
        body.extend(bits.to_le_bytes());
        body.extend(1_800_000_000i64.to_le_bytes());
        for (bits, ip) in [(1u64, [1, 2, 3, 4]), (bits, [5, 6, 7, 8])] {
            body.extend(bits.to_le_bytes());
            body.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
            body.extend(ip);
            body.extend(8833u16.to_be_bytes());
        }
        body.extend(0x0102_0304_0506_0708u64.to_le_bytes());
        body.push(15);
        body.extend(b"/koganyd:1.9.0/");
        body.extend(3_100_000u32.to_le_bytes());
        body.push(1);

        let mut bytes = BytesMut::new();
        codec().encode(message, &mut bytes).expect("encodes");
        assert_eq!(
            hex::encode(&bytes),
            hex::encode(frame(b"version\0\0\0\0\0", &body))
        );
    }
}

/// A block whose own encoding, without a sidecar, is `size` bytes.
fn block_of_size(size: usize) -> Block {
    let mut block: Block = zakura_test::vectors::BLOCK_MAINNET_419201_BYTES
        .zcash_deserialize_into()
        .expect("the vector parses");
    block.transactions.truncate(1);
    let padding = |bytes: usize| {
        Arc::new(Transaction::V1 {
            inputs: vec![],
            outputs: vec![transparent::Output {
                value: Amount::zero(),
                lock_script: transparent::Script::new(&vec![0x6a; bytes]),
            }],
            lock_time: LockTime::unlocked(),
        })
    };
    // Both lengths have a five-byte CompactSize.
    block.transactions.push(padding(1_000_000));
    let rest = size - block.serialized_size_without_sidecar();
    block.transactions[1] = padding(1_000_000 + rest);
    assert_eq!(block.serialized_size_without_sidecar(), size);
    block
}

/// The 2,000,000-byte limit is for the block alone: its sidecar, up to the 4,000,000-byte block
/// weight, comes on top, and one block byte more is refused with or without a sidecar.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_guard_the_block_limit_leaves_out_the_sidecar() {
    let sidecar = || YugenSidecar {
        entries: vec![YugenProofEntry {
            txid: transaction::Hash([7; 32]),
            proofs: vec![vec![1; 1_000_000], vec![2; 1_000_000]],
        }],
    };
    for (size, yugen_proofs, accepted) in [
        (2_000_000, YugenSidecar::default(), true),
        (2_000_000, sidecar(), true),
        (2_000_001, YugenSidecar::default(), false),
        (2_000_001, sidecar(), false),
    ] {
        let mut block = block_of_size(size);
        block.yugen_proofs = yugen_proofs;
        let body = block.zcash_serialize_to_vec().expect("serializes");
        let decoded = codec().decode(&mut frame(b"block\0\0\0\0\0\0\0", &body));
        if accepted {
            let Ok(Some(Message::Block(decoded))) = decoded else {
                panic!("a block of {size} bytes is accepted: {decoded:?}");
            };
            assert_eq!(*decoded, block);
        } else {
            assert!(decoded.is_err(), "a block of {size} bytes is refused");
        }
    }
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    #[allow(clippy::unwrap_in_result)]
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .expect("no writer panics")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reports `score` against an open connection from `peer`. Returns the book, the number of
/// connections left and the log.
fn report(peer: PeerSocketAddr, score: u32) -> (AddressBook, usize, String) {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.clone())
        .finish();
    let registry = PeerRegistry::default();
    let mut book = AddressBook::new(
        "127.0.0.1:0".parse().expect("parses"),
        &Network::Mainnet,
        2,
        tracing::Span::none(),
    )
    .with_peer_registry(registry.clone());

    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let connections = runtime.block_on(async {
        let (guard, updater) = registry.register_legacy(ConnectedPeer {
            addr: peer,
            user_agent: "/peer/".into(),
            version: Version(270_013),
            start_height: Height(0),
            is_inbound: false,
            rtt: None,
            ping_sent_at: None,
        });
        let task = tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await
        });
        updater.attach_connection_task(task.abort_handle());
        tracing::subscriber::with_default(subscriber, || {
            let changes: [MetaAddrChange; 2] = [
                MetaAddr::new_initial_peer(peer),
                MetaAddr::new_responded(peer, None),
            ];
            for change in changes {
                book.update(change);
            }
            book.misbehavior_reporter().report(peer, score);
            // The book drops banned addresses on its next update.
            book.update(MetaAddr::new_initial_peer(peer));
        });
        // An aborted task drops its registry guard when it is next polled.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        registry.connected_peers().len()
    });
    let log = String::from_utf8(log.0.lock().expect("no writer panics").clone()).expect("UTF-8");
    (book, connections, log)
}

/// At the ban threshold a local peer is disconnected and not banned, and any other peer is
/// banned; the shared regtest scripts read ycashd's two lines from the log.
#[test]
fn sync_guard_a_local_peer_is_disconnected_and_not_banned() {
    let local: PeerSocketAddr = "127.0.0.1:8833".parse().expect("parses");
    let (book, connections, log) = report(local, MAX_PEER_MISBEHAVIOR_SCORE);
    assert_eq!(MAX_PEER_MISBEHAVIOR_SCORE, 100);
    assert!(!book.bans().contains(local.ip()));
    assert_eq!(connections, 0, "the connection is closed");
    assert!(
        log.contains("Misbehaving: v4redacted:8833 (0 -> 100) BAN THRESHOLD EXCEEDED\n"),
        "{log}"
    );
    assert!(
        log.contains("Warning: not banning local peer v4redacted:8833!\n"),
        "{log}"
    );

    let (book, connections, log) = report(local, MAX_PEER_MISBEHAVIOR_SCORE - 1);
    assert!(!book.bans().contains(local.ip()));
    assert_eq!(connections, 1);
    assert!(!log.contains("BAN THRESHOLD"), "{log}");

    let public: PeerSocketAddr = "1.2.3.4:8833".parse().expect("parses");
    let (book, _, log) = report(public, MAX_PEER_MISBEHAVIOR_SCORE);
    assert!(book.bans().contains(public.ip()));
    assert!(log.contains("(0 -> 100) BAN THRESHOLD EXCEEDED\n"), "{log}");
    assert!(!log.contains("not banning"), "{log}");
}

/// Padded warm-up pings (`network.tcp_warmup`) cannot be turned on.
#[test]
fn sync_guard_padded_pings_cannot_be_configured() {
    toml::from_str::<crate::Config>("[tcp_warmup]\nenabled = true\n")
        .expect_err("a ycash configuration refuses the warm-up");
}
