//! kogany Yugen M5, packages Y3 and Y4: ycash6's shared vectors (`testdata/yugen/yv`, package
//! YV, pinned by SHA-256 in `yv/PIN`) replay through zakura-chain byte for byte.
//!
//! - `transactions.json`: every Yugen transaction round-trips; its txid (proofs excluded,
//!   N-D7), its auth digest (none: the pre-NU5 `[0xff; 32]`), `hash_yugen`, and the ZIP-243 +
//!   `hashYugen` sighash of every input and hash type under branch `0x59474e30` equal ycashd's.
//! - `blocks.json`: every block reads in its network form with its proof sidecar, writes back
//!   byte for byte, and gives ycashd's hash, merkle root, txids, sidecar, disk form and the W2 and
//!   W3 measures; a block without its sidecar has the same hash; trailing bytes that do not read
//!   as a sidecar are ignored.
//!
//! kogany never generates a vector (plan §0.2 rule 4).

#![cfg(feature = "ycash")]

use std::{path::PathBuf, sync::Arc};

use serde_json::Value;
use sha2::{Digest, Sha256};

use zakura_chain::{
    amount::{Amount, NonNegative},
    block::{self, Block},
    parameters::NetworkUpgrade,
    serialization::{ZcashDeserializeInto, ZcashSerialize},
    transaction::{HashType, Transaction, YUGEN_VERSION_GROUP_ID},
    transparent,
};

/// Loads `testdata/yugen/yv/<name>` after checking its SHA-256 against `yv/PIN`.
fn load_pinned(name: &str) -> Value {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yugen/yv");
    let bytes = std::fs::read(dir.join(name)).expect("the pinned vector file is present");
    let pin = std::fs::read_to_string(dir.join("PIN")).expect("PIN is present");
    let want = pin
        .lines()
        .filter(|line| !line.starts_with('#'))
        .find(|line| {
            line.split_whitespace()
                .nth(1)
                .is_some_and(|p| p.ends_with(name))
        })
        .and_then(|line| line.split_whitespace().next())
        .expect("the file is pinned");
    assert_eq!(
        hex::encode(Sha256::digest(&bytes)),
        want,
        "{name} matches its pin"
    );
    serde_json::from_slice(&bytes).expect("the vector file is JSON")
}

fn hex_bytes(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(
        v[key]
            .as_str()
            .unwrap_or_else(|| panic!("{key} is a string")),
    )
    .unwrap_or_else(|e| panic!("{key} is hex: {e}"))
}

fn hash_type(raw: u64) -> HashType {
    HashType::from_bits(u32::try_from(raw).expect("a u32 hash type")).expect("a known hash type")
}

#[test]
fn yugen_transactions_replay_byte_for_byte() {
    let doc = load_pinned("transactions.json");
    assert_eq!(doc["format"], "yugen-vectors/transactions/1");
    let txs = doc["transactions"].as_array().expect("transactions");
    assert_eq!(txs.len(), 6);
    for v in txs {
        let name = v["name"].as_str().expect("name");
        let encoding = hex_bytes(v, "encoding");
        let tx: Transaction = encoding
            .zcash_deserialize_into()
            .unwrap_or_else(|e| panic!("{name} parses: {e}"));

        // Round trip, the Yugen group, the field.
        assert_eq!(
            tx.zcash_serialize_to_vec().expect("vec"),
            encoding,
            "{name} round-trips"
        );
        assert_eq!(
            encoding.len(),
            usize::try_from(v["size"].as_u64().expect("size")).unwrap()
        );
        assert!(tx.is_yugen(), "{name}");
        assert_eq!(tx.version_group_id(), Some(YUGEN_VERSION_GROUP_ID));
        let yugen = tx.yugen().expect("the Yugen field");
        assert_eq!(tx.is_yugen_bundle(), v["kind"] == "bundle", "{name} kind");
        assert_eq!(
            yugen.proof_a.len() as u64,
            v["proof_a_len"].as_u64().unwrap()
        );
        assert_eq!(
            yugen.proof_b.len() as u64,
            v["proof_b_len"].as_u64().unwrap()
        );

        // txid (proofs excluded) and auth digest (none: [0xff; 32]).
        assert_eq!(
            tx.hash().to_string(),
            v["txid"].as_str().unwrap(),
            "{name} txid"
        );
        assert_eq!(
            tx.auth_digest(),
            None,
            "{name}: a v4 transaction has no ZIP-244 auth digest"
        );
        assert_eq!(v["auth_digest"], "ff".repeat(32));
        let mut stripped = tx.clone();
        if let Transaction::V4 {
            yugen: Some(field), ..
        } = &mut stripped
        {
            field.proof_a.clear();
            field.proof_b.clear();
        }
        assert_eq!(
            stripped.hash(),
            tx.hash(),
            "{name}: the txid excludes the proofs"
        );

        // hash_yugen = BLAKE2b-256("ZcashYugenTxHash", transfer).
        let hash_yugen = blake2b_simd::Params::new()
            .hash_length(32)
            .personal(b"ZcashYugenTxHash")
            .hash(&yugen.transfer);
        assert_eq!(
            hex::encode(hash_yugen.as_bytes()),
            v["hash_yugen"].as_str().unwrap()
        );

        // Sighashes under the Yugen branch.
        assert_eq!(v["branch_id"].as_u64(), Some(0x5947_4e30));
        let spent = v["spent_outputs"].as_array().expect("spent_outputs");
        let previous_outputs: Vec<transparent::Output> = spent
            .iter()
            .map(|o| transparent::Output {
                value: Amount::<NonNegative>::try_from(o["amount"].as_i64().unwrap()).unwrap(),
                lock_script: transparent::Script::new(&hex_bytes(o, "script")),
            })
            .collect();
        let previous_outputs = Arc::new(previous_outputs);
        for s in v["sighashes"].as_array().expect("sighashes") {
            let ht = hash_type(s["hash_type"].as_u64().unwrap());
            let input = match &s["input"] {
                Value::String(x) if x == "not_an_input" => None,
                n => {
                    let i = usize::try_from(n.as_u64().expect("input index")).unwrap();
                    let script = previous_outputs[i].lock_script.as_raw_bytes().to_vec();
                    Some((i, script))
                }
            };
            let got: [u8; 32] = tx
                .sighash(NetworkUpgrade::Yugen, ht, previous_outputs.clone(), input)
                .expect("the Yugen branch converts")
                .into();
            assert_eq!(
                hex::encode(got),
                s["sighash"].as_str().unwrap(),
                "{name} {s}"
            );
        }
    }
}

#[test]
fn yugen_blocks_replay_byte_for_byte() {
    let doc = load_pinned("blocks.json");
    assert_eq!(doc["format"], "yugen-vectors/blocks/1");
    assert_eq!(
        doc["block_bytes_max_w2"].as_u64(),
        Some(block::MAX_BLOCK_BYTES)
    );
    let blocks = doc["blocks"].as_array().expect("blocks");
    assert_eq!(blocks.len(), 4);
    for v in blocks {
        let name = v["name"].as_str().expect("name");
        let network = hex_bytes(v, "network_encoding");
        let disk = hex_bytes(v, "disk_encoding");
        assert_eq!(network.len() as u64, v["network_size"].as_u64().unwrap());

        let mut rest = network.as_slice();
        let block = Block::zcash_deserialize_with_sidecar(&mut rest)
            .unwrap_or_else(|e| panic!("{name} parses: {e}"));
        assert_eq!(
            block.hash().to_string(),
            v["hash"].as_str().unwrap(),
            "{name} hash"
        );
        let mut display = block.header.merkle_root.0;
        display.reverse();
        assert_eq!(hex::encode(display), v["merkle_root"].as_str().unwrap());
        let root: block::merkle::Root = block.transactions.iter().map(|tx| tx.hash()).collect();
        assert_eq!(root, block.header.merkle_root, "{name} merkle root");
        let txids: Vec<String> = block
            .transactions
            .iter()
            .map(|t| t.hash().to_string())
            .collect();
        let want: Vec<String> = v["txids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(txids, want, "{name} txids");

        // The sidecar.
        let sidecar = v["sidecar"].as_array().unwrap();
        assert_eq!(
            block.yugen_proofs.entries.len(),
            sidecar.len(),
            "{name} sidecar"
        );
        for (entry, want) in block.yugen_proofs.entries.iter().zip(sidecar) {
            assert_eq!(entry.txid.to_string(), want["txid"].as_str().unwrap());
            let lens: Vec<u64> = entry.proofs.iter().map(|p| p.len() as u64).collect();
            let want: Vec<u64> = want["proof_lens"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| l.as_u64().unwrap())
                .collect();
            assert_eq!(lens, want);
        }
        assert_eq!(
            block.yugen_proofs.proof_bytes(),
            v["sidecar_proof_bytes"].as_u64().unwrap()
        );

        // Disk form, network form, the measures.
        let mut without = Vec::new();
        block.zcash_serialize_without_sidecar(&mut without).unwrap();
        assert_eq!(without, disk, "{name} disk form");
        assert_eq!(block.serialized_size_without_sidecar(), disk.len());
        assert_eq!(disk.len() as u64, v["w2_block_bytes"].as_u64().unwrap());
        let written = block.zcash_serialize_to_vec().unwrap();
        if name == "block-trailing-bytes-ignored" {
            assert!(block.yugen_proofs.is_empty());
            assert_eq!(
                written, disk,
                "trailing bytes are not a sidecar and are not written"
            );
            assert_ne!(network.len(), disk.len());
        } else {
            assert_eq!(written, network, "{name} network form round-trips");
            assert!(rest.is_empty(), "{name}: every byte read");
        }
        assert_eq!(
            (disk.len() as u64).saturating_add(block.yugen_proofs.proof_bytes()),
            v["w3_weight"].as_u64().unwrap(),
            "{name} W3"
        );

        // The disk form reads as the same block without a sidecar (same hash, same txids).
        let from_disk: Block = disk
            .as_slice()
            .zcash_deserialize_into()
            .expect("disk form parses");
        assert!(from_disk.yugen_proofs.is_empty());
        assert_eq!(from_disk.hash(), block.hash());
        assert_eq!(from_disk.transactions, block.transactions);
    }
    // The stripped block has the full block's hash.
    assert_eq!(blocks[0]["hash"], blocks[1]["hash"]);
}
