//! kogany (Yugen M5, package Y4): a `block` message carries the block's Yugen proof sidecar
//! after its transactions, in ycashd's wire form (ycash6 `CBlock` from a `CDataStream`), up to
//! ycashd's 4 MiB + 256 KiB message limit. The blocks are ycash6's shared vectors
//! (`testdata/yugen/yv/blocks.json`, pinned in `yv/PIN`).

use std::sync::Arc;

use bytes::BytesMut;
use tokio_util::codec::{Decoder, Encoder};
use zakura_chain::{
    block::{YugenProofEntry, YugenSidecar},
    serialization::{ZcashSerialize, MAX_YCASH_PROTOCOL_MESSAGE_LEN},
};

use super::*;

fn vector_blocks() -> Vec<(String, Vec<u8>)> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/yugen/yv/blocks.json");
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("read blocks.json")).expect("JSON");
    doc["blocks"]
        .as_array()
        .expect("blocks")
        .iter()
        .map(|b| {
            (
                b["name"].as_str().expect("name").to_owned(),
                hex::decode(b["network_encoding"].as_str().expect("hex")).expect("hex"),
            )
        })
        .collect()
}

/// Frames `body` as a regtest `block` message.
fn frame(body: &[u8]) -> BytesMut {
    let network = Network::new_regtest(Default::default());
    let mut bytes = BytesMut::new();
    bytes.extend_from_slice(&network.magic().0);
    bytes.extend_from_slice(b"block\0\0\0\0\0\0\0");
    bytes.extend_from_slice(&u32::try_from(body.len()).expect("small").to_le_bytes());
    bytes.extend_from_slice(&sha256d::Checksum::from(body).0);
    bytes.extend_from_slice(body);
    bytes
}

fn full_codec() -> Codec {
    let mut codec = Codec::builder()
        .for_network(&Network::new_regtest(Default::default()))
        .finish();
    codec.reconfigure_full_body_len();
    codec
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_messages_read_and_write_the_sidecar_as_ycashd() {
    let _init_guard = zakura_test::init();
    for (name, body) in vector_blocks() {
        let mut codec = full_codec();
        let mut bytes = frame(&body);
        let Some(Message::Block(block)) = codec.decode(&mut bytes).expect("decodes") else {
            panic!("{name}: a block message");
        };
        let sidecar_entries = block.yugen_proofs().entries.len();
        match name.as_str() {
            "block-leaves-and-bundles" => assert_eq!(sidecar_entries, 2),
            _ => assert_eq!(sidecar_entries, 0, "{name}"),
        }
        // Written back: the network form, except that ignored trailing bytes are not written.
        let mut out = BytesMut::new();
        codec
            .encode(Message::Block(block.clone()), &mut out)
            .expect("encodes");
        let written = &out[24..];
        if name == "block-trailing-bytes-ignored" {
            assert_eq!(written.len() + 2, body.len());
        } else {
            assert_eq!(written, body.as_slice(), "{name}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_w3_sized_block_message_fits_the_ycash_limit() {
    let _init_guard = zakura_test::init();
    let (_, body) = vector_blocks().remove(2);
    let mut codec = full_codec();
    let block = Block::zcash_deserialize_with_sidecar(&mut body.as_slice()).expect("decodes");
    // A sidecar that takes the message past upstream's 2 MiB, inside ycashd's 4.25 MiB.
    let mut big = block.clone();
    big.yugen_proofs = YugenSidecar {
        entries: vec![YugenProofEntry {
            txid: block.transactions[1].hash(),
            proofs: vec![vec![7u8; 3_000_000]],
        }],
    };
    let size = big.zcash_serialized_size();
    assert!(size > 2 * 1024 * 1024 && size < MAX_YCASH_PROTOCOL_MESSAGE_LEN);
    let mut out = BytesMut::new();
    codec
        .encode(Message::Block(Arc::new(big.clone()).into()), &mut out)
        .expect("a W3-sized block encodes");
    let Some(Message::Block(back)) = codec.decode(&mut out).expect("decodes") else {
        panic!("a block message");
    };
    assert_eq!(*back, big);
    assert_eq!(back.hash(), block.hash(), "the sidecar is not in the hash");
}

/// Frames `body` as a regtest `tx` message.
#[cfg(feature = "yugen")]
fn frame_tx(body: &[u8]) -> BytesMut {
    let network = Network::new_regtest(Default::default());
    let mut bytes = BytesMut::new();
    bytes.extend_from_slice(&network.magic().0);
    bytes.extend_from_slice(b"tx\0\0\0\0\0\0\0\0\0\0");
    bytes.extend_from_slice(&u32::try_from(body.len()).expect("small").to_le_bytes());
    bytes.extend_from_slice(&sha256d::Checksum::from(body).0);
    bytes.extend_from_slice(body);
    bytes
}

/// ycash6 doc/yugen-node.md N-D19: a `tx` message of a Yugen bundle carries its two root proofs
/// after the transaction (`CompactSize(2)`, then each proof CompactSize-prefixed), written and read
/// as ycashd writes and reads them; a leaf's or the bytes' absence leave the transaction alone,
/// and bytes that do not read as two proofs are ignored.
#[cfg(feature = "yugen")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tx_messages_carry_a_bundles_proofs_as_ycashd() {
    use zakura_chain::{block::yugen::write_relay_proofs, transaction::UnminedTx};
    let _init_guard = zakura_test::init();
    let (_, body) = vector_blocks()
        .into_iter()
        .find(|(name, _)| name == "block-leaves-and-bundles")
        .expect("the vector with bundles");
    let mut codec = full_codec();
    let block = Block::zcash_deserialize_with_sidecar(&mut body.as_slice()).expect("decodes");
    let bundle = block
        .transactions
        .iter()
        .find(|tx| tx.yugen().is_some_and(|f| f.is_bundle()))
        .expect("a bundle")
        .clone();
    let tx_bytes = bundle.zcash_serialize_to_vec().expect("serializes");
    let proofs = vec![vec![7u8; 1500], vec![9u8; 900_000]];
    let mut with = tx_bytes.clone();
    write_relay_proofs(&proofs, &mut with).expect("writes");

    // Read: the proofs come with the transaction.
    let Some(Message::Tx(read)) = codec.decode(&mut frame_tx(&with)).expect("decodes") else {
        panic!("a tx message");
    };
    assert_eq!(read.transaction().as_ref(), bundle.as_ref());
    assert_eq!(
        read.yugen_bundle_proofs().map(|p| p.as_ref().clone()),
        Some(proofs.clone())
    );

    // Written: byte for byte what ycashd's PushYugenTx writes.
    let mut out = BytesMut::new();
    codec.encode(Message::Tx(read), &mut out).expect("encodes");
    assert_eq!(&out[24..], with.as_slice());

    // No trailing bytes: the transaction alone, written alone.
    let Some(Message::Tx(alone)) = codec.decode(&mut frame_tx(&tx_bytes)).expect("decodes") else {
        panic!("a tx message");
    };
    assert!(alone.yugen_bundle_proofs().is_none());
    let mut out = BytesMut::new();
    codec.encode(Message::Tx(alone), &mut out).expect("encodes");
    assert_eq!(&out[24..], tx_bytes.as_slice());

    // A leaf never writes proofs it was given.
    if let Some(leaf) = block
        .transactions
        .iter()
        .find(|tx| tx.yugen().is_some_and(|f| !f.is_bundle()))
    {
        let leaf_bytes = leaf.zcash_serialize_to_vec().expect("serializes");
        let tx =
            UnminedTx::from(leaf.clone()).with_yugen_bundle_proofs(Some(Arc::new(proofs.clone())));
        let mut out = BytesMut::new();
        codec.encode(Message::Tx(tx), &mut out).expect("encodes");
        assert_eq!(&out[24..], leaf_bytes.as_slice());
    }

    // One proof only: ignored, the transaction alone (as ycashd).
    let mut bad = tx_bytes.clone();
    write_relay_proofs(&proofs[..1], &mut bad).expect("writes");
    let Some(Message::Tx(ignored)) = codec.decode(&mut frame_tx(&bad)).expect("decodes") else {
        panic!("a tx message");
    };
    assert!(ignored.yugen_bundle_proofs().is_none());
}

/// Two bodies of one block hash and one length, with different sidecars, each get their own
/// checksum from codecs that share remembered checksums.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sidecar_is_never_sent_with_another_bodys_checksum() {
    let _init_guard = zakura_test::init();
    let (_, body) = vector_blocks().remove(2);
    let mut block = Block::zcash_deserialize_with_sidecar(&mut body.as_slice()).expect("decodes");
    // Inline proofs alone keep a block from the shared checksum (the test below).
    block
        .transactions
        .retain(|tx| !tx.yugen().is_some_and(|yugen| yugen.has_inline_proofs()));
    let mut codec = full_codec();
    for fill in [1, 2] {
        let mut block = block.clone();
        block.yugen_proofs = YugenSidecar {
            entries: vec![YugenProofEntry {
                txid: block.transactions[0].hash(),
                proofs: vec![vec![fill; MIN_SHARED_CHECKSUM_BODY_LEN]],
            }],
        };
        let mut out = BytesMut::new();
        codec
            .encode(Message::Block(Arc::new(block).into()), &mut out)
            .expect("encodes");
        assert_eq!(out[20..24], sha256d::Checksum::from(&out[24..]).0);
    }
}

/// A `block` message with one flipped byte is refused by its checksum, in the sidecar too, which
/// the block hash does not cover, and also after a send remembered the block's checksum.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_corrupted_block_message_with_a_sidecar_is_refused() {
    let _init_guard = zakura_test::init();
    let (_, body) = vector_blocks().remove(2);
    let mut block = Block::zcash_deserialize_with_sidecar(&mut body.as_slice()).expect("decodes");
    block.transactions = vec![Arc::new(
        Transaction::zcash_deserialize(
            padded_transaction(MIN_SHARED_CHECKSUM_BODY_LEN + 100_000).as_slice(),
        )
        .expect("decodes"),
    )];
    block.yugen_proofs = YugenSidecar::default();
    let mut codec = full_codec();
    codec
        .encode(
            Message::Block(Arc::new(block.clone()).into()),
            &mut BytesMut::new(),
        )
        .expect("encodes, and its checksum is remembered");

    let without = block.zcash_serialized_size();
    block.yugen_proofs = YugenSidecar {
        entries: vec![YugenProofEntry {
            txid: block.transactions[0].hash(),
            proofs: vec![vec![7; 1_000]],
        }],
    };
    let mut sent = BytesMut::new();
    codec
        .encode(Message::Block(Arc::new(block.clone()).into()), &mut sent)
        .expect("encodes");
    let Some(Message::Block(received)) = codec.decode(&mut sent.clone()).expect("decodes") else {
        panic!("a block message");
    };
    assert_eq!(*received, block);

    let last = sent.len() - 1;
    for flipped in [24, 24 + without - 5, 24 + without + 40, last] {
        let mut corrupted = sent.clone();
        corrupted[flipped] ^= 1;
        let mut receiver = full_codec();
        receiver.builder.block_checksums = codec.builder.block_checksums.clone();
        assert!(
            matches!(
                receiver.decode(&mut corrupted),
                Err(Error::Parse(
                    "supplied message checksum does not match computed checksum"
                ))
            ),
            "byte {flipped}"
        );
    }
}

/// A version 1 transaction of exactly `size` bytes: its output script is padded.
fn padded_transaction(size: usize) -> Vec<u8> {
    let script_len = size - 64;
    let mut tx = vec![1, 0, 0, 0, 1];
    tx.extend([3; 36]);
    tx.push(0);
    tx.extend([0xff; 4]);
    tx.push(1);
    tx.extend([0; 8]);
    tx.push(0xfe);
    tx.extend(u32::try_from(script_len).expect("small").to_le_bytes());
    tx.resize(tx.len() + script_len, 0x51);
    tx.extend([0; 4]);
    assert_eq!(tx.len(), size);
    tx
}

/// The 2,000,000-byte limit is for the block alone: a block at the limit is read with and without
/// a sidecar after it, and one byte more is refused in both cases.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_block_limit_holds_on_both_sides() {
    let _init_guard = zakura_test::init();
    let max = usize::try_from(zakura_chain::block::MAX_BLOCK_BYTES).expect("small");
    let (_, vector) = vector_blocks().remove(2);
    let vector = Block::zcash_deserialize_with_sidecar(&mut vector.as_slice()).expect("decodes");
    let header = vector.header.zcash_serialize_to_vec().expect("serializes");

    for (size, accepted) in [(max, true), (max + 1, false)] {
        let mut alone = header.clone();
        alone.push(1);
        alone.extend(padded_transaction(size - alone.len()));
        assert_eq!(alone.len(), size);

        let sidecar = YugenSidecar {
            entries: vec![YugenProofEntry {
                txid: vector.transactions[0].hash(),
                proofs: vec![vec![7; 2_000_000]],
            }],
        };
        for sidecar in [YugenSidecar::default(), sidecar] {
            let mut body = alone.clone();
            if !sidecar.is_empty() {
                sidecar.zcash_serialize(&mut body).expect("serializes");
            }
            match full_codec().decode(&mut frame(&body)) {
                Ok(Some(Message::Block(block))) => {
                    assert!(accepted, "a block of {size} bytes");
                    assert_eq!(block.yugen_proofs(), &sidecar);
                }
                Ok(other) => panic!("not a block: {other:?}"),
                Err(error) => assert!(!accepted, "a block of {size} bytes: {error}"),
            }
        }
    }
}

/// The same for a `tx` message: the limit is for the transaction alone, and bytes that are not a
/// bundle's proofs are ignored after it.
#[cfg(feature = "yugen")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_transaction_limit_holds_on_both_sides() {
    use zakura_chain::block::yugen::write_relay_proofs;
    let _init_guard = zakura_test::init();
    let max = usize::try_from(zakura_chain::block::MAX_BLOCK_BYTES).expect("small");
    let proofs = vec![vec![7; 1_000_000], vec![9; 1_100_000]];

    for (size, accepted) in [(max, true), (max + 1, false)] {
        for with_proofs in [false, true] {
            let mut body = padded_transaction(size);
            if with_proofs {
                write_relay_proofs(&proofs, &mut body).expect("writes");
            }
            let read = full_codec().decode(&mut frame_tx(&body));
            assert_eq!(
                read.is_ok(),
                accepted,
                "{size} bytes, proofs: {with_proofs}"
            );
            if let Ok(Some(Message::Tx(tx))) = read {
                assert!(tx.yugen_bundle_proofs().is_none(), "not a bundle");
            }
        }
    }

    // A bundle's proofs may be longer than the limit.
    let (_, block) = vector_blocks()
        .into_iter()
        .find(|(name, _)| name == "block-leaves-and-bundles")
        .expect("the vector with bundles");
    let block = Block::zcash_deserialize_with_sidecar(&mut block.as_slice()).expect("decodes");
    let bundle = block
        .transactions
        .iter()
        .find(|tx| tx.yugen().is_some_and(|f| f.is_bundle()))
        .expect("a bundle");
    let mut body = bundle.zcash_serialize_to_vec().expect("serializes");
    write_relay_proofs(&proofs, &mut body).expect("writes");
    assert!(body.len() > max);
    let Some(Message::Tx(tx)) = full_codec().decode(&mut frame_tx(&body)).expect("decodes") else {
        panic!("a tx message");
    };
    assert_eq!(tx.yugen_bundle_proofs().map(|p| p.as_ref()), Some(&proofs));
}

/// The same for a leaf's inline proofs, which the txid and so the block hash leave out.
#[cfg(feature = "yugen")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inline_proofs_are_never_sent_with_another_bodys_checksum() {
    let _init_guard = zakura_test::init();
    let (_, body) = vector_blocks()
        .into_iter()
        .find(|(name, _)| name == "block-leaves-and-bundles")
        .expect("the vector with leaves");
    let mut block = Block::zcash_deserialize_with_sidecar(&mut body.as_slice()).expect("decodes");
    block.yugen_proofs = YugenSidecar::default();
    let leaf = block
        .transactions
        .iter()
        .position(|tx| tx.yugen().is_some_and(|yugen| yugen.has_inline_proofs()))
        .expect("a leaf");

    let mut codec = full_codec();
    let mut sent = Vec::new();
    for fill in [1, 2] {
        let mut block = block.clone();
        let mut transaction = block.transactions[leaf].as_ref().clone();
        let Transaction::V4 {
            yugen: Some(yugen), ..
        } = &mut transaction
        else {
            panic!("a Yugen transaction");
        };
        yugen.proof_b = vec![fill; MIN_SHARED_CHECKSUM_BODY_LEN];
        block.transactions[leaf] = Arc::new(transaction);
        let hash = block.hash();
        let root: zakura_chain::block::merkle::Root = block.transactions.iter().collect();
        let mut out = BytesMut::new();
        codec
            .encode(Message::Block(Arc::new(block).into()), &mut out)
            .expect("encodes");
        assert_eq!(out[20..24], sha256d::Checksum::from(&out[24..]).0);
        full_codec()
            .decode(&mut out.clone())
            .expect("a peer accepts the checksum");
        sent.push((hash, root, out));
    }
    assert_eq!(sent[0].0, sent[1].0, "one block hash");
    assert_eq!(sent[0].1, sent[1].1, "one Merkle root");
    assert_eq!(sent[0].2.len(), sent[1].2.len());
    assert_ne!(sent[0].2, sent[1].2);
}
