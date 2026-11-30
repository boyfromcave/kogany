//! Types used in `getblockchaininfo` RPC method.

use derive_new::new;
use getset::{CopyGetters, Getters};
use zakura_chain::{
    amount::{Amount, NegativeAllowed, NonNegative},
    value_balance::ValueBalance,
};

use zec::Zec;

use super::*;

/// A value pool's balance in Zec and Zatoshis
#[derive(
    Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize, Getters, CopyGetters, new,
)]
#[serde(rename_all = "camelCase")]
pub struct GetBlockchainInfoBalance {
    /// Name of the pool
    #[serde(skip_serializing_if = "String::is_empty", default)]
    #[getset(get = "pub")]
    id: String,
    /// Total amount in the pool, in ZEC
    #[getset(get_copy = "pub")]
    chain_value: Zec<NonNegative>,
    /// Total amount in the pool, in zatoshis
    #[getset(get_copy = "pub")]
    chain_value_zat: Amount<NonNegative>,
    /// Whether the value pool balance is being monitored.
    #[getset(get_copy = "pub")]
    monitored: bool,
    /// Change to the amount in the pool produced by this block, in ZEC
    #[serde(skip_serializing_if = "Option::is_none", default)]
    #[getset(get_copy = "pub")]
    value_delta: Option<Zec<NegativeAllowed>>,
    /// Change to the amount in the pool produced by this block, in zatoshis
    #[serde(skip_serializing_if = "Option::is_none", default)]
    #[getset(get_copy = "pub")]
    value_delta_zat: Option<Amount>,
}

impl GetBlockchainInfoBalance {
    /// Returns zero-value transparent, Sprout, Sapling, Orchard, Lockbox, and
    /// Ironwood value pools.
    pub fn zero_pools() -> [Self; 6] {
        Self::value_pools(Default::default(), None)
    }

    /// Creates a new [`GetBlockchainInfoBalance`] from a pool name and its value balance
    /// and optionally with a delta value.
    pub(crate) fn new_internal(
        id: impl ToString,
        amount: Amount<NonNegative>,
        delta_amount: Option<Amount<NegativeAllowed>>,
    ) -> Self {
        Self {
            id: id.to_string(),
            chain_value: Zec::from(amount),
            chain_value_zat: amount,
            // Ycash (Y13, KY-21): ycashd's `monitored` says whether the value is known
            // (`ValuePoolDesc`, ycash6 `src/rpc/blockchain.cpp:107`); kogany knows every pool's
            // value of every block it writes, so it is true, a zero balance included.
            #[cfg(feature = "ycash")]
            monitored: true,
            #[cfg(not(feature = "ycash"))]
            monitored: amount.zatoshis() != 0,
            value_delta: delta_amount.map(Zec::from),
            value_delta_zat: delta_amount,
        }
    }

    /// Creates a [`GetBlockchainInfoBalance`] for the transparent pool.
    pub fn transparent(
        amount: Amount<NonNegative>,
        delta: Option<Amount<NegativeAllowed>>,
    ) -> Self {
        Self::new_internal("transparent", amount, delta)
    }

    /// Creates a [`GetBlockchainInfoBalance`] for the Sprout pool.
    pub fn sprout(amount: Amount<NonNegative>, delta: Option<Amount<NegativeAllowed>>) -> Self {
        Self::new_internal("sprout", amount, delta)
    }

    /// Creates a [`GetBlockchainInfoBalance`] for the Sapling pool.
    pub fn sapling(amount: Amount<NonNegative>, delta: Option<Amount<NegativeAllowed>>) -> Self {
        Self::new_internal("sapling", amount, delta)
    }

    /// Creates a [`GetBlockchainInfoBalance`] for the Orchard pool.
    pub fn orchard(amount: Amount<NonNegative>, delta: Option<Amount<NegativeAllowed>>) -> Self {
        Self::new_internal("orchard", amount, delta)
    }

    /// Creates a [`GetBlockchainInfoBalance`] for the Ironwood pool.
    pub fn ironwood(amount: Amount<NonNegative>, delta: Option<Amount<NegativeAllowed>>) -> Self {
        Self::new_internal("ironwood", amount, delta)
    }

    /// Creates a [`GetBlockchainInfoBalance`] for the Lockbox pool.
    pub fn deferred(amount: Amount<NonNegative>, delta: Option<Amount<NegativeAllowed>>) -> Self {
        Self::new_internal("lockbox", amount, delta)
    }

    /// Converts a [`ValueBalance`] to transparent, Sprout, Sapling, Orchard,
    /// Lockbox, and Ironwood value pool entries, keeping the pre-Ironwood pool
    /// indexes stable.
    pub fn value_pools(
        value_balance: ValueBalance<NonNegative>,
        delta_balance: Option<ValueBalance<NegativeAllowed>>,
    ) -> [Self; 6] {
        [
            Self::transparent(
                value_balance.transparent_amount(),
                delta_balance.map(|b| b.transparent_amount()),
            ),
            Self::sprout(
                value_balance.sprout_amount(),
                delta_balance.map(|b| b.sprout_amount()),
            ),
            Self::sapling(
                value_balance.sapling_amount(),
                delta_balance.map(|b| b.sapling_amount()),
            ),
            Self::orchard(
                value_balance.orchard_amount(),
                delta_balance.map(|b| b.orchard_amount()),
            ),
            Self::deferred(
                value_balance.deferred_amount(),
                delta_balance.map(|b| b.deferred_amount()),
            ),
            Self::ironwood(
                value_balance.ironwood_amount(),
                delta_balance.map(|b| b.ironwood_amount()),
            ),
        ]
    }

    /// Converts a [`ValueBalance`] to a [`GetBlockchainInfoBalance`] representing the total chain supply.
    pub fn chain_supply(value_balance: ValueBalance<NonNegative>) -> Self {
        Self::value_pools(value_balance, None)
            .into_iter()
            .reduce(|a, b| {
                GetBlockchainInfoBalance::new_internal(
                    "",
                    (a.chain_value_zat + b.chain_value_zat)
                        .expect("sum of value balances should not overflow"),
                    None,
                )
            })
            .expect("at least one pool")
    }

    /// kogany (Yugen M5, KY-38; ycash6 `44043d669`): ycash6's `chainSupply`, the chain total
    /// supply `S = T + Sprout + Sapling + Orchard + B` (`nChainTotalSupply`; ZIP 209 with the
    /// Yugen pool), with the block's change `ΔS` (`nChainSupplyDelta`) when `delta` is given
    /// (`getblock`). kogany's chain value pools move by coins alone (a Yugen transfer's
    /// transparent inputs and outputs, a bundle's applied deposits and record outputs), so the
    /// Yugen pool balance `B` is the one term they lack; the canary reserve `Rc` is outside `S`
    /// on both lines, and so are a skipped bundled transfer's fee (it pays nothing) and the
    /// withheld fees (they leave the supply as an unclaimed coinbase amount does).
    ///
    /// `yugen` is the block's `yugen` entry of `valuePools`, `yugen_active` whether Yugen is
    /// active at the block. Below the activation `B` is 0. Where Yugen is active and `B` is not
    /// known here (the block's record not on the best chain), the stock pools' sum is written
    /// with `monitored` false and no delta, never as `S`.
    pub fn ycash_chain_supply(
        value_balance: ValueBalance<NonNegative>,
        delta: Option<ValueBalance<NegativeAllowed>>,
        yugen: Option<&YugenValuePool>,
        yugen_active: bool,
    ) -> Self {
        let stock = Self::chain_supply(value_balance);
        let (balance, balance_delta) = match yugen {
            Some(pool) if pool.monitored() => (
                pool.chain_value_zat().map(|b| b.zatoshis()),
                pool.value_delta_zat().map(|d| d.zatoshis()),
            ),
            _ if !yugen_active => (Some(0), Some(0)),
            _ => (None, None),
        };
        let unknown = || Self {
            monitored: false,
            ..stock.clone()
        };
        let Some(amount) = balance
            .and_then(|b| stock.chain_value_zat.zatoshis().checked_add(b))
            .and_then(|s| Amount::<NonNegative>::try_from(s).ok())
        else {
            return unknown();
        };
        let delta = delta.and_then(|d| {
            [
                d.transparent_amount(),
                d.sprout_amount(),
                d.sapling_amount(),
                d.orchard_amount(),
                d.deferred_amount(),
                d.ironwood_amount(),
            ]
            .into_iter()
            .try_fold(balance_delta?, |sum, a| sum.checked_add(a.zatoshis()))
            .and_then(|s| Amount::<NegativeAllowed>::try_from(s).ok())
        });
        Self::new_internal("", amount, delta)
    }
}

/// kogany (Yugen M5, Y11): ycash6's `yugen` entry of `valuePools` (`PushYugenPool`,
/// `src/rpc/blockchain.cpp`), the Yugen pool balance `B` after the block.
///
/// ycash6 writes it only where Yugen has an activation height, and leaves out the value (and
/// sets `monitored` to `false`) for a block below the activation or not on the best chain. Its
/// fields are in ycash6's order: `id`, `monitored`, then the value and the delta.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct YugenValuePool {
    /// Always `yugen`.
    id: String,
    /// Whether the value is known (ycash6 sets it from the value's presence).
    monitored: bool,
    /// `B` after the block, in YEC.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    chain_value: Option<Zec<NonNegative>>,
    /// `B` after the block, in zatoshis.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    chain_value_zat: Option<Amount<NonNegative>>,
    /// `B` after less `B` before, in YEC (`getblock` only).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    value_delta: Option<Zec<NegativeAllowed>>,
    /// `B` after less `B` before, in zatoshis (`getblock` only).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    value_delta_zat: Option<Amount>,
}

impl YugenValuePool {
    /// The pool's id in `valuePools`.
    pub const ID: &'static str = "yugen";

    /// The entry for a block whose balance is not known here (below the activation, or not on
    /// the best chain).
    pub fn unknown() -> Self {
        Self {
            id: Self::ID.to_owned(),
            monitored: false,
            chain_value: None,
            chain_value_zat: None,
            value_delta: None,
            value_delta_zat: None,
        }
    }

    /// The entry from the block's balances before and after, with the delta if `with_delta`
    /// (ycash6 writes it in `getblock`, not in `getblockchaininfo`). Out-of-range balances,
    /// which the consensus rules exclude, give [`YugenValuePool::unknown`].
    pub fn from_balances(before: i64, after: i64, with_delta: bool) -> Self {
        let Ok(value) = Amount::<NonNegative>::try_from(after) else {
            return Self::unknown();
        };
        let delta = if with_delta {
            match after
                .checked_sub(before)
                .and_then(|d| Amount::<NegativeAllowed>::try_from(d).ok())
            {
                Some(d) => Some(d),
                None => return Self::unknown(),
            }
        } else {
            None
        };
        Self {
            id: Self::ID.to_owned(),
            monitored: true,
            chain_value: Some(Zec::from(value)),
            chain_value_zat: Some(value),
            value_delta: delta.map(Zec::from),
            value_delta_zat: delta,
        }
    }

    /// Whether the value is known.
    pub fn monitored(&self) -> bool {
        self.monitored
    }

    /// `B` after the block, in zatoshis, if known.
    pub fn chain_value_zat(&self) -> Option<Amount<NonNegative>> {
        self.chain_value_zat
    }

    /// The block's change to `B`, in zatoshis, if written.
    pub fn value_delta_zat(&self) -> Option<Amount> {
        self.value_delta_zat
    }
}

#[cfg(all(test, feature = "ycash"))]
mod tests {
    use super::*;

    /// kogany (Y13, KY-21): every pool kogany writes is monitored, a zero balance included, as
    /// ycashd's `ValuePoolDesc` reports a known value.
    #[test]
    fn a_zero_pool_is_monitored_as_on_ycashd() {
        for pool in GetBlockchainInfoBalance::zero_pools() {
            assert!(pool.monitored(), "{}", pool.id());
        }
        let json = serde_json::to_value(GetBlockchainInfoBalance::sprout(Amount::zero(), None))
            .expect("a balance serializes");
        assert_eq!(json["monitored"], serde_json::json!(true));
    }

    fn transparent(zat: i64) -> ValueBalance<NonNegative> {
        ValueBalance::from_transparent_amount(Amount::try_from(zat).unwrap())
    }

    fn transparent_delta(zat: i64) -> ValueBalance<NegativeAllowed> {
        ValueBalance::from_transparent_amount(Amount::try_from(zat).unwrap())
    }

    /// kogany (Yugen M5, KY-38; ycash6 `44043d669`): `chainSupply` is the stock pools plus the
    /// Yugen pool `B`, and in `getblock` its delta is theirs plus `B`'s; below the activation
    /// `B` is 0; above it an unknown `B` is not written as `S` (`monitored` false, no delta).
    #[test]
    fn the_chain_supply_counts_the_yugen_pool() {
        let pools = transparent(1_000_000);
        let delta = transparent_delta(-150_000_000);
        // A deposit block: `B` from 0 to 149,744,400 (the deposit less its fee).
        let b = YugenValuePool::from_balances(0, 149_744_400, true);
        let s = GetBlockchainInfoBalance::ycash_chain_supply(pools, Some(delta), Some(&b), true);
        assert!(s.monitored());
        assert_eq!(s.chain_value_zat().zatoshis(), 1_000_000 + 149_744_400);
        assert_eq!(
            s.value_delta_zat().map(|d| d.zatoshis()),
            Some(-150_000_000 + 149_744_400)
        );
        // `getblockchaininfo`: no delta.
        let tip = YugenValuePool::from_balances(0, 149_744_400, false);
        let s = GetBlockchainInfoBalance::ycash_chain_supply(pools, None, Some(&tip), true);
        assert_eq!(s.chain_value_zat().zatoshis(), 1_000_000 + 149_744_400);
        assert_eq!(s.value_delta_zat(), None);
        let json = serde_json::to_value(&s).unwrap();
        assert!(json.get("id").is_none() && json.get("valueDelta").is_none());
        // Below the activation (ycash6 writes the `yugen` entry unmonitored): `B` = 0.
        let below = YugenValuePool::unknown();
        let s =
            GetBlockchainInfoBalance::ycash_chain_supply(pools, Some(delta), Some(&below), false);
        assert!(s.monitored());
        assert_eq!(s.chain_value_zat().zatoshis(), 1_000_000);
        assert_eq!(
            s.value_delta_zat().map(|d| d.zatoshis()),
            Some(-150_000_000)
        );
        // No Yugen height (or a build without Yugen): the stock sum.
        let s = GetBlockchainInfoBalance::ycash_chain_supply(pools, Some(delta), None, false);
        assert_eq!(
            s,
            GetBlockchainInfoBalance::new_internal(
                "",
                pools.transparent_amount(),
                Some(delta.transparent_amount())
            )
        );
        // Active and unknown: the stock sum, unmonitored, no delta.
        let s =
            GetBlockchainInfoBalance::ycash_chain_supply(pools, Some(delta), Some(&below), true);
        assert!(!s.monitored());
        assert_eq!(s.chain_value_zat().zatoshis(), 1_000_000);
        assert_eq!(s.value_delta_zat(), None);
    }
}
