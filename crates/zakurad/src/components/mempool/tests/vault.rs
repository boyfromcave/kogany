//! kogany W2-c: ycashd's previous-epoch walk-back at the Vault activation, mapped to the
//! mempool's upgrade grace period.
//!
//! ycashd retries a failed signature under `PrevEpochBranchId(Vault)`, the highest upgrade below
//! Vault with a height (NU5..NU6.2 are never scheduled with Vault), and diagnoses
//! `old-consensus-branch-id` at DoS 10 in the mempool (`ycash6 src/consensus/upgrades.cpp:144-162`,
//! `src/main.cpp:1429-1468`). Zakura re-runs nothing: for `UPGRADE_GRACE_PERIOD_BLOCKS` blocks
//! after an activation, a transaction for the previous upgrade (the one current at H_V − 1) is
//! rejected without a peer cooldown (`upgrade_grace_period`, `transaction_cooldown_peer`). With
//! Vault after Canopy (K-1), that previous upgrade is Canopy on every Ycash network, which is
//! ycashd's walk-back answer. Both nodes reject the transaction (verdict class: reject); the
//! peer handling differs by design (mapping M24-8).

use zakura_chain::{
    block,
    parameters::{testnet::ConfiguredActivationHeights, Network, NetworkUpgrade},
};
use zakura_consensus::error::TransactionError;

use crate::components::mempool::{
    downloads::TransactionDownloadVerifyError, transaction_cooldown_peer, upgrade_grace_period,
};

/// H_V on the test network: far enough above Canopy (height 1) that Canopy's own grace is over.
const VAULT: u32 = 100;

#[test]
fn the_vault_grace_period_names_canopy_as_ycashd_s_previous_epoch() {
    let network = Network::new_regtest(
        ConfiguredActivationHeights {
            vault: Some(VAULT),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            ..Default::default()
        }
        .into(),
    );
    for (height, previous_upgrade) in [
        (VAULT - 1, None),
        (VAULT, Some(NetworkUpgrade::Canopy)),
        (VAULT + 39, Some(NetworkUpgrade::Canopy)),
        (VAULT + 40, None),
    ] {
        assert_eq!(
            upgrade_grace_period(&network, block::Height(height)),
            previous_upgrade,
            "height {height}"
        );
    }

    // A v4 spend signed for Canopy fails its script under Vault's branch ID. Inside the grace
    // period the relaying peer starts no cooldown; after it, it does.
    let peer = zakura_network::PeerSocketAddr::from(([203, 0, 113, 7], 8833));
    let failure = TransactionDownloadVerifyError::Invalid {
        error: TransactionError::SaplingVerificationFailed,
        advertiser_addr: Some(peer),
        tip_height: Some(block::Height(VAULT)),
        transaction_version: 4,
        transaction_network_upgrade: None,
        retried_after_tip_reset: false,
    };
    let tip = Some(block::Height(VAULT));
    assert_eq!(
        transaction_cooldown_peer(
            &failure,
            tip,
            NetworkUpgrade::Vault,
            upgrade_grace_period(&network, block::Height(VAULT)),
        ),
        None
    );
    assert_eq!(
        transaction_cooldown_peer(&failure, tip, NetworkUpgrade::Vault, None),
        Some(peer)
    );
}

/// PQREADY below Vault: each activation has its own grace period, naming the epoch before it.
/// With Vault one block after PQREADY, the PQREADY grace period is one block long and Vault's
/// names PQREADY; at one height there is one grace period, naming Canopy.
#[test]
fn the_grace_periods_across_pqready_and_vault() {
    let regtest = |pqready: Option<u32>, vault: u32| {
        Network::new_regtest(
            ConfiguredActivationHeights {
                pqready,
                vault: Some(vault),
                overwinter: Some(1),
                sapling: Some(1),
                blossom: Some(1),
                heartwood: Some(1),
                canopy: Some(1),
                ..Default::default()
            }
            .into(),
        )
    };
    let grace =
        |network: &Network, height: u32| upgrade_grace_period(network, block::Height(height));

    let one_block = regtest(Some(VAULT), VAULT + 1);
    assert_eq!(grace(&one_block, VAULT - 1), None);
    assert_eq!(grace(&one_block, VAULT), Some(NetworkUpgrade::Canopy));
    assert_eq!(grace(&one_block, VAULT + 1), Some(NetworkUpgrade::PqReady));
    assert_eq!(grace(&one_block, VAULT + 40), Some(NetworkUpgrade::PqReady));
    assert_eq!(grace(&one_block, VAULT + 41), None);

    let ten_blocks = regtest(Some(VAULT), VAULT + 10);
    assert_eq!(grace(&ten_blocks, VAULT), Some(NetworkUpgrade::Canopy));
    assert_eq!(grace(&ten_blocks, VAULT + 9), Some(NetworkUpgrade::Canopy));
    assert_eq!(
        grace(&ten_blocks, VAULT + 10),
        Some(NetworkUpgrade::PqReady)
    );
    assert_eq!(
        grace(&ten_blocks, VAULT + 49),
        Some(NetworkUpgrade::PqReady)
    );
    assert_eq!(grace(&ten_blocks, VAULT + 50), None);

    for same in [regtest(Some(VAULT), VAULT), regtest(None, VAULT)] {
        assert_eq!(grace(&same, VAULT), Some(NetworkUpgrade::Canopy));
        assert_eq!(grace(&same, VAULT + 39), Some(NetworkUpgrade::Canopy));
        assert_eq!(grace(&same, VAULT + 40), None);
    }
}
