//! kogany's Vault heights, in the shape of ycash6's `qa/yellowback-vault-params.py extract`
//! (audit leg (d), kogany plan W2-d).
//!
//! ```sh
//! cargo run -p zakura-chain --features ycash --example kogany_vault_params > kogany.json
//! python3 qa/kogany_vault_params.py compare kogany.json ycash6.json
//! ```
//!
//! Prints the keys kogany defines: `main`, `regtest`, `test.fast`, `test.slow` and `test.legacy`,
//! each with `vault_activation_height` (a height, or `"NO_ACTIVATION_HEIGHT"` as ycashd spells
//! `Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT`), `pqready_activation_height` (the height
//! the PQREADY rules start at: Vault's where the network names no PQREADY height of its own, as
//! ycash6 compiles it), `pqready_branch_id` (eight hex digits, as ycash6 prints
//! `vault_branch_id`; testnet-yb-slow has its own), `pq_coinbase_step1_height` and
//! `pq_coinbase_step2_height` (the PQ coinbase rule's two heights, ycash6 `nPQCoinbaseHeight` and
//! `nPQCoinbaseOnlyHeight`), `sapling_no_deposit_height` (the Sapling no-deposit height W,
//! ycash6 `nSaplingNoDepositHeight`), `pq_bonsai_height`, `pq_features_use_height` (0: none) and
//! `pq_features_protocol_version` (the post-quantum features of beta7) and `ydf_mandate_end_height`
//! (`nYdfMandateEndHeight`, the first height without a mandatory development-fund output; the
//! fast profile's is the release-candidate cut gate of beta3 item 5). The protocol version, Falcon
//! height, set maturity, the other branch ids, shadow split and YED columns are other chunks'
//! (W1-Y5, W3, W4, W5). Only a `ycash` build has Ycash networks, so a Zcash build exits 2.

// An extractor's output is its purpose.
#![allow(clippy::print_stdout, clippy::print_stderr)]

#[cfg(feature = "ycash")]
fn main() {
    use serde_json::{json, Map, Value};
    use zakura_chain::{
        block::Height,
        parameters::{ycash::ydf::ydf_mandate_end_height, Network, NetworkUpgrade},
    };

    fn height(height: Option<Height>) -> Value {
        height.map_or_else(|| json!("NO_ACTIVATION_HEIGHT"), |height| json!(height.0))
    }
    fn entry(network: &Network) -> Value {
        let mut fields = Map::new();
        fields.insert(
            "vault_activation_height".to_owned(),
            height(network.vault_activation_height()),
        );
        fields.insert(
            "pqready_activation_height".to_owned(),
            height(network.pqready_activation_height()),
        );
        let pqready_branch_id = NetworkUpgrade::PqReady
            .branch_id_on(network)
            .expect("PQREADY has a branch id");
        fields.insert(
            "pqready_branch_id".to_owned(),
            json!(format!("{:08x}", u32::from(pqready_branch_id))),
        );
        // The PQ coinbase rule's two heights (ycash6 `nPQCoinbaseHeight`,
        // `nPQCoinbaseOnlyHeight`): only the fast testnet has them.
        fields.insert(
            "pq_coinbase_step1_height".to_owned(),
            height(network.pq_coinbase_step1_height()),
        );
        fields.insert(
            "pq_coinbase_step2_height".to_owned(),
            height(network.pq_coinbase_step2_height()),
        );
        // The PQ coinbase peer minimum (pqready plan RC-3; ycash6 `nPQCoinbaseProtocolVersion`):
        // the version and the height (step 1) it applies from; 0 and no height where there is none.
        let peer_min = zakura_chain::parameters::ycash::pq_coinbase_peer_min_version(network);
        fields.insert(
            "pq_peer_min_protocol_version".to_owned(),
            json!(peer_min.map_or(0, |(version, _)| version)),
        );
        fields.insert(
            "pq_peer_min_protocol_version_height".to_owned(),
            height(peer_min.map(|(_, from)| from)),
        );
        // The Sapling no-deposit height W (ycash6 `nSaplingNoDepositHeight`): only the fast
        // testnet has one.
        fields.insert(
            "sapling_no_deposit_height".to_owned(),
            height(network.sapling_no_deposit_height()),
        );
        // The post-quantum features (ycash6 `pqBonsaiHeight`, `nPQFeaturesUseHeight`,
        // `nPQFeaturesProtocolVersion`).
        fields.insert(
            "pq_bonsai_height".to_owned(),
            height(network.pq_bonsai_height()),
        );
        fields.insert(
            "pq_features_use_height".to_owned(),
            json!(network.pq_features_use_height().map_or(0, |h| h.0)),
        );
        fields.insert(
            "pq_features_protocol_version".to_owned(),
            json!(network.pq_features_protocol_version()),
        );
        fields.insert(
            "ydf_mandate_end_height".to_owned(),
            json!(ydf_mandate_end_height(network).0),
        );
        Value::Object(fields)
    }

    // Keys in sorted order, as `json.dumps(sort_keys=True)` prints them, whatever map type
    // serde_json is built with.
    let mut test = Map::new();
    test.insert("fast".to_owned(), entry(&Network::new_default_testnet()));
    test.insert(
        "legacy".to_owned(),
        entry(&Network::new_ycash_testnet_legacy()),
    );
    test.insert("slow".to_owned(), entry(&Network::new_ycash_testnet_slow()));
    let mut doc = Map::new();
    doc.insert("main".to_owned(), entry(&Network::Mainnet));
    doc.insert(
        "regtest".to_owned(),
        entry(&Network::new_regtest(Default::default())),
    );
    doc.insert("test".to_owned(), Value::Object(test));

    println!(
        "{}",
        serde_json::to_string_pretty(&Value::Object(doc)).expect("a JSON value serializes")
    );
}

#[cfg(not(feature = "ycash"))]
fn main() {
    eprintln!(
        "kogany_vault_params: build with `--features ycash`: a Zcash build has no Ycash networks"
    );
    std::process::exit(2);
}
