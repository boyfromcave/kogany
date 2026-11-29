//! kogany (Yugen M5, package Y4): the block weight bound W3 (spec §16.2).
//!
//! Four-part check (AGENTS.md rule 4): ycashd bounds a Yugen block's bytes without the sidecar
//! by the stock `MAX_BLOCK_SIZE` (W2, `CheckBlock` with `SER_DISK`) and the block plus its
//! sidecar proofs by `BLOCK_WEIGHT_MAX` (W3, `yugen::ConnectBlock`, `bad-yugen-block-weight`,
//! `BodyCorruption::Possible`; ycash6 `src/main.cpp:6209`, `src/yugen/state.cpp:1005` at
//! `upgrade/yugen` `2e17f797b`). Zakura's block decoder already bounds the header and
//! transactions by `MAX_BLOCK_BYTES` (W2) and reads the sidecar separately, but knows no
//! weight. So the adaptation is W3 in semantic block verification from Yugen's activation, as
//! a proof-dependent refusal (M5-D7: the proofs are outside every hash, the body is fetched
//! again, nothing is scored). W5 comes with the bundle rules (Y8). Rung: no new rule.

use zakura_chain::{block::Block, parameters::Network};

use crate::error::{BlockError, TransactionError};

/// W3 for a block at `height`: nothing before Yugen; from Yugen, the block's bytes without its
/// sidecar plus every sidecar proof's bytes are at most `BLOCK_WEIGHT_MAX`.
pub fn check_weight(
    network: &Network,
    height: zakura_chain::block::Height,
    block: &Block,
) -> Result<(), BlockError> {
    if !network.is_yugen_active(height) {
        return Ok(());
    }
    let bytes = u64::try_from(block.serialized_size_without_sidecar()).unwrap_or(u64::MAX);
    let weight = kogany_yugen::weight::w3_weight(bytes, block.yugen_proofs.proof_bytes());
    kogany_yugen::weight::check_w3(weight).map_err(|reject| {
        // A block-level Yugen refusal travels as a transaction-class Yugen refusal, which
        // carries the corruption-possible classification (M5-D7).
        BlockError::Transaction(TransactionError::YugenRejected {
            reason: reject.reason,
            score: reject.misbehavior_score(),
            corruption_possible: !reject.is_verdict(),
        })
    })
}

#[cfg(test)]
mod tests {
    use zakura_chain::{
        block::{Height, YugenProofEntry, YugenSidecar},
        parameters::testnet::{ConfiguredActivationHeights, RegtestParameters},
    };
    use zakura_header_chain::{BodyCommitmentKind, BodyVerificationClass};

    use super::*;

    fn network() -> Network {
        Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
            vault: Some(16),
            yugen: Some(32),
            ..Default::default()
        }))
    }

    /// ycash6's shared vector block with leaves, bundles and a sidecar.
    fn vector_block() -> Block {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/blocks.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        let bytes =
            hex::decode(doc["blocks"][0]["network_encoding"].as_str().expect("hex")).expect("hex");
        Block::zcash_deserialize_with_sidecar(&mut bytes.as_slice()).expect("parses")
    }

    #[test]
    fn w3_bounds_the_block_with_its_sidecar_from_yugen_on() {
        let network = network();
        let block = vector_block();
        assert!(check_weight(&network, Height(40), &block).is_ok());

        // 4,000,000 proof bytes beyond the block: over W3 by the sidecar, never a verdict.
        let mut heavy = block.clone();
        heavy.yugen_proofs = YugenSidecar {
            entries: vec![YugenProofEntry {
                txid: block.transactions[1].hash(),
                proofs: vec![vec![0u8; 4_000_000]],
            }],
        };
        let error = check_weight(&network, Height(40), &heavy).expect_err("over W3");
        let BlockError::Transaction(error) = error else {
            panic!("a Yugen refusal")
        };
        assert_eq!(
            error.body_verification_class(),
            BodyVerificationClass::PayloadMismatch(BodyCommitmentKind::Other("yugen_proofs"))
        );
        assert_eq!(error.mempool_misbehavior_score(), 0);

        // Before Yugen nothing reads the sidecar.
        assert!(check_weight(&network, Height(31), &heavy).is_ok());
    }
}
