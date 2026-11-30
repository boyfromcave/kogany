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
        let sidecar_entries = block.yugen_proofs.entries.len();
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
    let Some(Message::Block(block)) = codec.decode(&mut frame(&body)).expect("decodes") else {
        panic!("a block message");
    };
    // A sidecar that takes the message past upstream's 2 MiB, inside ycashd's 4.25 MiB.
    let mut big = (*block).clone();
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
        .encode(Message::Block(Arc::new(big.clone())), &mut out)
        .expect("a W3-sized block encodes");
    let Some(Message::Block(back)) = codec.decode(&mut out).expect("decodes") else {
        panic!("a block message");
    };
    assert_eq!(*back, big);
    assert_eq!(back.hash(), block.hash(), "the sidecar is not in the hash");
}
