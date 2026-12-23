//! A regtest chain for the `sync_guard` tests that finalize Yugen blocks: a coinbase in every
//! block, Yugen from height 16, and correct parents, merkle roots and chain history roots. The
//! tests of three crates include this file (zakura-rpc, zakura-state, kogany).
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::sync::Arc;

use zakura_chain::{
    block::{genesis::regtest_genesis_block, Block, Height, YugenSidecar},
    history_tree::HistoryTree,
    parameters::{
        testnet::{ConfiguredActivationHeights, RegtestParameters},
        Network,
    },
    sapling,
    serialization::ZcashSerialize,
    transaction::Transaction,
    transparent,
};

/// The Yugen activation height (on the anchor grid of 16 blocks).
pub const ACTIVATION: u32 = 16;

pub fn network() -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        vault: Some(ACTIVATION),
        yugen: Some(ACTIVATION),
        ..Default::default()
    }))
}

/// The block vectors ycash6 wrote (`testdata/yugen/yv/blocks.json`): the block named `name`, with
/// its sidecar, and its network encoding.
pub fn ycashd_block(name: &str) -> (Block, Vec<u8>) {
    let doc: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/yugen/yv/blocks.json"
    )))
    .expect("the vectors are JSON");
    let vector = doc["blocks"]
        .as_array()
        .expect("blocks")
        .iter()
        .find(|block| block["name"] == name)
        .expect("the vector exists");
    let encoding =
        hex::decode(vector["network_encoding"].as_str().expect("a string")).expect("hex");
    let block = Block::zcash_deserialize_with_sidecar(&mut &encoding[..]).expect("a block");
    (block, encoding)
}

/// The chain so far, genesis first.
#[derive(Clone)]
pub struct Chain {
    pub blocks: Vec<Arc<Block>>,
    network: Network,
    /// The chain history tree after the tip.
    pub history: HistoryTree,
    /// Gives every block its header and its coinbase.
    pub template: Block,
}

impl Chain {
    pub fn new() -> Self {
        Chain {
            blocks: vec![regtest_genesis_block()],
            network: network(),
            history: HistoryTree::default(),
            template: ycashd_block("block-leaves-and-bundles").0,
        }
    }

    /// Appends coinbase-only blocks up to `height`.
    pub fn extend_to(&mut self, height: u32) {
        while self.blocks.len() <= height as usize {
            self.push(vec![], YugenSidecar::default());
        }
    }

    /// Appends a block of a coinbase and `transactions`. No transaction may create a Sapling
    /// output unless the block is the last one.
    pub fn push(
        &mut self,
        transactions: Vec<Arc<Transaction>>,
        yugen_proofs: YugenSidecar,
    ) -> Arc<Block> {
        let height = Height(self.blocks.len() as u32);
        let mut coinbase = (*self.template.transactions[0]).clone();
        match &mut coinbase {
            Transaction::V1 { inputs, .. } | Transaction::V4 { inputs, .. } => match &mut inputs[0]
            {
                transparent::Input::Coinbase { height: h, .. } => *h = height,
                input => panic!("the template's first transaction is a coinbase: {input:?}"),
            },
            tx => panic!("a coinbase of version 1 or 4: {tx:?}"),
        }
        let mut block = Block {
            header: self.template.header.clone(),
            transactions: std::iter::once(Arc::new(coinbase))
                .chain(transactions)
                .collect(),
            yugen_proofs,
        };
        let merkle_root = block.transactions.iter().collect();
        let header = Arc::make_mut(&mut block.header);
        header.previous_block_hash = self.blocks.last().expect("genesis").hash();
        header.merkle_root = merkle_root;
        // Zero at Heartwood's activation, then the parent's chain history root.
        header.commitment_bytes = self.history.hash().map_or([0; 32], <[u8; 32]>::from).into();

        let block = Arc::new(block);
        self.history
            .push(
                &self.network,
                &block,
                &sapling::tree::NoteCommitmentTree::default().root(),
                &Default::default(),
                &Default::default(),
            )
            .expect("the block extends the history tree");
        self.blocks.push(block.clone());
        block
    }
}

/// The chain whose tip, one block above the activation, has the bundles and the proof sidecar of
/// ycash6's `block-leaves-and-bundles`, without its transparent spends; and the tip as ycashd sends
/// it: the block, then the vector's sidecar bytes.
pub fn chain_with_a_sidecar_at_the_tip() -> (Vec<Arc<Block>>, Vec<u8>) {
    let (vector, encoding) = ycashd_block("block-leaves-and-bundles");
    assert_eq!(vector.yugen_proofs.entries.len(), 2);
    let (_, without_sidecar) = ycashd_block("block-sidecar-stripped");
    let sidecar = encoding
        .strip_prefix(&without_sidecar[..])
        .expect("the sidecar follows the block");

    let mut chain = Chain::new();
    chain.extend_to(ACTIVATION);
    let tip = chain.push(
        vector.transactions[1..]
            .iter()
            .filter(|tx| tx.inputs().is_empty())
            .cloned()
            .collect(),
        vector.yugen_proofs.clone(),
    );
    for entry in &vector.yugen_proofs.entries {
        assert!(tip.transactions.iter().any(|tx| tx.hash() == entry.txid));
    }
    let mut expected = Vec::new();
    tip.header
        .zcash_serialize(&mut expected)
        .expect("serializes");
    expected.push(tip.transactions.len().try_into().expect("a short count"));
    for tx in &tip.transactions {
        tx.zcash_serialize(&mut expected).expect("serializes");
    }
    expected.extend_from_slice(sidecar);
    (chain.blocks, expected)
}
