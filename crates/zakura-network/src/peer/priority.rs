//! Validating peer listener and outbound connection addresses.

use std::net::SocketAddr;

use zakura_chain::parameters::Network;

use crate::PeerSocketAddr;

/// A validated peer address, retained as the return type of the published preference API.
///
/// All valid addresses compare equally: listening ports do not determine preference.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct PeerPreference {
    private: (),
}

impl PeerPreference {
    /// Validate `peer_addr` and return the same preference for every valid address.
    ///
    /// Returns an error when the address is invalid for outbound connections.
    pub fn new(
        peer_addr: impl Into<PeerSocketAddr>,
        network: impl Into<Option<Network>>,
    ) -> Result<PeerPreference, &'static str> {
        address_is_valid_for_outbound_connections(peer_addr.into(), network)?;
        Ok(PeerPreference { private: () })
    }
}

/// Is the [`PeerSocketAddr`] we have for this peer valid for outbound
/// connections?
///
/// Since the addresses in the address book are unique, this check can be
/// used to permanently reject entire [`MetaAddr`]s.
///
/// [`MetaAddr`]: crate::meta_addr::MetaAddr
pub fn address_is_valid_for_outbound_connections(
    peer_addr: PeerSocketAddr,
    network: impl Into<Option<Network>>,
) -> Result<(), &'static str> {
    // TODO: make private IP addresses an error unless a debug config is set (#3117)

    if peer_addr.ip().is_unspecified() {
        return Err("invalid peer IP address: unspecified addresses can not be used for outbound connections");
    }

    // 0 is an invalid outbound port.
    if peer_addr.port() == 0 {
        return Err(
            "invalid peer port: unspecified ports can not be used for outbound connections",
        );
    }

    // kogany: the port rule exists to keep gossiped Zcash (and other-network) addresses out of
    // the outbound slots. A loopback or private address can only come from the operator: the
    // configured initial peers, `addnode`, or the disk cache those filled, because a gossiped
    // one never enters the address book (`crate::ycash::is_routable`, F-S5-6). So it is dialled
    // on any port, as ycashd dials an `-addnode`/`-connect` peer on any port: a ycashd on the
    // same host on a non-default port can be a peer. A Zcash node there is still refused at the
    // handshake by its protocol version (`crate::ycash::MIN_PEER_PROTO_VERSION`).
    #[cfg(feature = "ycash")]
    if !crate::ycash::is_routable(peer_addr.ip()) {
        return Ok(());
    }

    address_is_valid_for_inbound_listeners(*peer_addr, network)
}

/// Is the supplied [`SocketAddr`] valid for inbound listeners on `network`?
///
/// This is used to check Zebra's configured Zcash listener port.
pub fn address_is_valid_for_inbound_listeners(
    listener_addr: SocketAddr,
    network: impl Into<Option<Network>>,
) -> Result<(), &'static str> {
    // TODO: make private IP addresses an error unless a debug config is set (#3117)

    let network = network.into();

    // A port does not identify the network; message framing checks network magic.
    if network
        .as_ref()
        .is_some_and(|network| listener_addr.port() == network.default_port())
    {
        return Ok(());
    }

    // kogany: another Ycash network's port, and Zcash's, which shares Ycash's mainnet and
    // regtest magics (`crate::ycash::zcash_port_refusal`).
    #[cfg(feature = "ycash")]
    if network.is_some() && crate::ycash::P2P_PORTS.contains(&listener_addr.port()) {
        return Err("invalid peer port: port is for another Ycash network");
    }

    #[cfg(feature = "ycash")]
    if let Some(refusal) = crate::ycash::zcash_port_refusal(listener_addr.port()) {
        return Err(refusal);
    }

    // Ignore ports used by potentially compatible nodes: other coins and unsupported Zcash regtest.
    // kogany: 18344 is Ycash regtest's port, accepted above on Regtest.
    #[cfg(not(feature = "ycash"))]
    if listener_addr.port() == 18344 {
        return Err(
            "invalid peer port: port is for Regtest, but Zakura does not support that network",
        );
    }

    if [8033, 18033, 16125, 26125].contains(&listener_addr.port()) {
        // These coins use the same network magic numbers as Zcash, so we have to reject them by port:
        // - ZClassic: 8033/18033
        //   https://github.com/ZclassicCommunity/zclassic/blob/504362bbf72400f51acdba519e12707da44138c2/src/chainparams.cpp#L130
        // - Flux/ZelCash: 16125/26125
        return Err("invalid peer port: port is for a non-Zcash coin");
    }

    Ok(())
}

// kogany: a Ycash node refuses Zcash's ports and dials a local peer on any port
// (`ycash::tests`).
#[cfg(all(test, not(feature = "ycash")))]
mod tests {
    use super::*;

    /// Network identity is checked by the protocol, not inferred from the default port.
    #[test]
    fn peer_cache_accepts_default_and_custom_ports_on_either_network() {
        for network in [Network::Mainnet, Network::new_default_testnet()] {
            for port in [8233, 18233, 9000] {
                let addr = SocketAddr::from(([127, 0, 0, 1], port));
                assert!(
                    address_is_valid_for_outbound_connections(addr.into(), network.clone()).is_ok()
                );
                assert!(address_is_valid_for_inbound_listeners(addr, network.clone()).is_ok());
            }
            for addr in ["0.0.0.0:8233", "127.0.0.1:0", "127.0.0.1:8033"] {
                assert!(address_is_valid_for_outbound_connections(
                    addr.parse().unwrap(),
                    network.clone()
                )
                .is_err());
            }
        }
    }
}
