//! Mining config

use std::{collections::HashMap, ops::Deref, sync::LazyLock};

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use zakura_chain::parameters::NetworkKind;
use zcash_address::ZcashAddress;
use zcash_transparent::coinbase::{MAX_COINBASE_HEIGHT_LEN, MAX_COINBASE_SCRIPT_LEN};

/// The maximum length of the optional, arbitrary data in the script sig field of
/// a coinbase tx.
pub(crate) const MAX_MINER_DATA_LEN: usize = MAX_COINBASE_SCRIPT_LEN - MAX_COINBASE_HEIGHT_LEN;

/// The marker Zakura prepends to the coinbase input of every block it builds.
///
/// The sakura flower emoji (`U+1F338`), 4 UTF-8 bytes.
pub(crate) const ZAKURA_COINBASE_MARKER: &str = "🌸";

/// Separates [`ZAKURA_COINBASE_MARKER`] from `extra_coinbase_data`.
///
/// Present only when that is set.
pub(crate) const ZAKURA_COINBASE_SEPARATOR: &str = ": ";

/// The maximum length of the user-configurable `extra_coinbase_data`.
///
/// The coinbase data is the marker, separator, and user data in a single push,
/// so the user portion is [`MAX_MINER_DATA_LEN`] minus the marker, separator,
/// and the 2-byte `OP_PUSHDATA1` opcode (for pushes over 75 bytes).
pub(crate) const MAX_USER_COINBASE_DATA_LEN: usize =
    MAX_MINER_DATA_LEN - ZAKURA_COINBASE_MARKER.len() - ZAKURA_COINBASE_SEPARATOR.len() - 2;

/// The value of `mining.miner_address`: an address `ZcashAddress` parses.
///
/// Ycash: the node's one miner address, as ycashd's `-mineraddress` is. It may also be a
/// plain-YEC post-quantum address, which is no `ZcashAddress` (ycashd D-Q-20: no
/// `PaymentAddress` either) and is kept as written. Its network is checked where the network
/// is known ([`crate::methods::types::get_block_template::MinerParams::new`], and at startup).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MinerAddressSetting {
    /// A transparent, Sapling or unified address.
    Address(ZcashAddress),
    /// Ycash: a plain-YEC post-quantum address (TX_PQPKH), of any Ycash network.
    #[cfg(feature = "ycash")]
    Pq(String),
}

impl MinerAddressSetting {
    /// The address, when the setting is one `ZcashAddress` parses.
    pub fn address(&self) -> Option<&ZcashAddress> {
        match self {
            Self::Address(address) => Some(address),
            #[cfg(feature = "ycash")]
            Self::Pq(_) => None,
        }
    }

    /// Ycash: the post-quantum address, as written, when the setting is one.
    #[cfg(feature = "ycash")]
    pub fn pq(&self) -> Option<&str> {
        match self {
            Self::Pq(encoded) => Some(encoded),
            Self::Address(_) => None,
        }
    }
}

impl From<ZcashAddress> for MinerAddressSetting {
    fn from(address: ZcashAddress) -> Self {
        Self::Address(address)
    }
}

impl std::str::FromStr for MinerAddressSetting {
    type Err = zcash_address::ParseError;

    fn from_str(encoded: &str) -> Result<Self, Self::Err> {
        match encoded.parse::<ZcashAddress>() {
            Ok(address) => Ok(Self::Address(address)),
            #[cfg(feature = "ycash")]
            Err(error) => match encoded.parse::<zakura_chain::transparent::Address>() {
                // A multisig address is kept as text too, so that the start refuses it by name
                // (ycashd: "a multisig address cannot receive a coinbase").
                Ok(
                    zakura_chain::transparent::Address::PayToPqKeyHash { .. }
                    | zakura_chain::transparent::Address::PayToPqMultisig { .. },
                ) => Ok(Self::Pq(encoded.to_owned())),
                _ => Err(error),
            },
            #[cfg(not(feature = "ycash"))]
            Err(error) => Err(error),
        }
    }
}

impl std::fmt::Display for MinerAddressSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address(address) => address.fmt(f),
            #[cfg(feature = "ycash")]
            Self::Pq(encoded) => f.write_str(encoded),
        }
    }
}

/// Mining configuration section.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Address for receiving miner subsidy and tx fees.
    ///
    /// Used in coinbase tx constructed in `getblocktemplate` RPC. Sapling-only
    /// addresses are unsupported. Unified addresses use their Orchard receiver
    /// for Ironwood rewards after NU6.3, or their transparent receiver otherwise.
    ///
    /// Ycash: the one miner address, as ycashd's `-mineraddress`. It may also be a plain-YEC
    /// post-quantum address of this network (`sqf…`/`sqs…`, `tqf…`/`tqs…` or `rqf…`/`rqs…`), on a
    /// network that has a PQ coinbase step 1 height (pqready plan PQ-D4, PQ-D5). A template
    /// pays a post-quantum address from step 1 and not before; from step 2 a coinbase pays
    /// post-quantum addresses only, so a template is built only for one, and `getblocktemplate`
    /// answers `pq-coinbase-miner-address: ...` otherwise.
    #[serde(with = "miner_address")]
    pub miner_address: Option<MinerAddressSetting>,

    /// Optional tag that Zakura appends to the coinbase input of every block it
    /// builds, after the Zakura `🌸` marker and a `: ` separator.
    ///
    /// Limited to `MAX_USER_COINBASE_DATA_LEN` bytes.
    pub extra_coinbase_data: Option<ExtraCoinbaseData>,

    /// Optional shielded memo that Zakura will include in the output of a shielded coinbase
    /// transaction. Limited to 512 bytes.
    ///
    /// Applies only if [`Self::miner_address`] contains a shielded component.
    pub miner_memo: Option<String>,

    /// Mine blocks using Zakura's internal miner, without an external mining pool or equihash solver.
    ///
    /// Requires a `zakurad` built with the experimental `internal-miner` feature, which solves
    /// Equihash with one low-priority thread. Miners that share a `miner_address` should set
    /// distinct `extra_coinbase_data`, so they do not search identical work.
    ///
    /// The internal miner is off by default.
    #[serde(default)]
    pub internal_miner: bool,

    /// Advertise prepared mined block hashes after expected-work validation and state admission,
    /// but before contextual commit completes.
    pub optimistic_block_inventory: bool,

    /// Ycash: whether a transparent P2PKH [`Self::miner_address`] is also the node's Ycash
    /// Yellowback (YED) payout key, the key the coinbase tag names for pool fees (ycashd
    /// MINER-2's default, `-yellowbackpayoutdefault`, default on).
    ///
    /// With `false` the miner address names no payout key: the node emits no tag and
    /// `yed_setquote` refuses `no-payout-address`, as a ycashd that mines to its wallet, or that
    /// runs with `-yellowbackpayoutdefault=0` (kogany finding F-S5-9).
    #[cfg(feature = "ycash")]
    #[serde(skip_serializing_if = "is_true")]
    pub yellowback_payout_default: bool,

    /// Ycash: the node's YED payout address, ycashd's `-yellowbackpayoutaddress`: a transparent
    /// P2PKH address (the coinbase tag is v1) or a plain-YEC post-quantum address,
    /// `sqf…`/`sqs…`, `tqf…`/`tqs…` or `rqf…`/`rqs…` (tag v2, beta4 D-T3). When set it is the key
    /// the coinbase tag names, whatever address the coinbase pays (a stratum pool paying each
    /// miner's username keeps its own payout key); unset, the payout key follows
    /// [`Self::miner_address`] and [`Self::yellowback_payout_default`] (ycashd MINER-2,
    /// `src/init.cpp`). The node refuses to start with any other kind of address, or one of
    /// another network.
    #[cfg(feature = "ycash")]
    #[serde(
        with = "yellowback_payout_address",
        skip_serializing_if = "Option::is_none"
    )]
    pub yellowback_payout_address: Option<String>,

    /// Ycash: the most unpaid ZIP-317 actions a block template carries, ycashd's
    /// `-blockunpaidactionlimit`. `None` (the default) is no limit, ycashd's
    /// `DEFAULT_BLOCK_UNPAID_ACTION_LIMIT` = `SIZE_MAX` (`ycash6 src/zip317.h:42`); `0` leaves out
    /// every transaction that pays less than the conventional fee (Zakura's own rule).
    #[cfg(feature = "ycash")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_unpaid_action_limit: Option<u32>,

    /// Ycash: the share of the block subsidy, in percent, that a block this node builds donates
    /// to the Ycash Development Fund (YDF) after the fund's mandate ends, ycashd's `-ydf=<n>`
    /// (`ycash6 src/init.cpp`, `src/miner.cpp`). The default is 0: the miner is paid the whole
    /// subsidy and every fee; a miner who donates sets `ydf = 5`. Before the mandate ends the
    /// 5 % output is a consensus rule and is built whatever this says.
    ///
    /// A value outside 0..=100 is reset to the default and logged, as ycashd does
    /// ([`Self::ydf_percentage`]).
    #[cfg(feature = "ycash")]
    #[serde(skip_serializing_if = "is_default_ydf")]
    pub ydf: i64,

    /// Ycash: the path of the Sapling output parameters, the `sapling-output.params` file ycashd
    /// uses (3,592,860 bytes; `fetch-params`, or the project's `zcash-params-v1` release). A
    /// node needs it only to build a coinbase that pays a Sapling address:
    /// `getcoinbasetemplatefor` for a Sapling miner, or `getblocktemplate` with a Sapling
    /// [`Self::miner_address`].
    ///
    /// Unset (the default), the node looks in ycashd's parameter directory
    /// ([`Self::sapling_output_params_path`]). The file is read once, at start, and its SHA-256
    /// is checked. If it is absent or fails the check the node logs it and runs on: a Sapling
    /// coinbase is then refused with "Sapling output parameters are not loaded", and transparent
    /// and post-quantum coinbases are unaffected.
    #[cfg(feature = "ycash")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sapling_output_params: Option<std::path::PathBuf>,
}

/// The default of [`Config::ydf`]: no donation after the mandate ends
/// (`DEFAULT_YDF_FEE_PERCENTAGE`, `ycash6 src/consensus/consensus.h`).
#[cfg(feature = "ycash")]
pub const DEFAULT_YDF_FEE_PERCENTAGE: u64 = 0;

#[cfg(feature = "ycash")]
fn is_default_ydf(value: &i64) -> bool {
    u64::try_from(*value) == Ok(DEFAULT_YDF_FEE_PERCENTAGE)
}

#[cfg(feature = "ycash")]
fn is_true(value: &bool) -> bool {
    *value
}

/// `yellowback_payout_address`: the address text, kept as written (a post-quantum address is no
/// `ZcashAddress`); refused unless it parses as a Ycash address. The network and the kind
/// (P2PKH or post-quantum) are checked at start, where the network is known.
#[cfg(feature = "ycash")]
mod yellowback_payout_address {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zcash_address::ZcashAddress;

    pub(super) fn serialize<S>(address: &Option<String>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        address.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<String>::deserialize(deserializer)?
            .map(|encoded| {
                let parses = encoded.parse::<ZcashAddress>().is_ok()
                    || encoded
                        .parse::<zakura_chain::transparent::Address>()
                        .is_ok();
                if parses {
                    Ok(encoded)
                } else {
                    Err(serde::de::Error::custom(format!(
                        "Invalid address for mining.yellowback_payout_address: Unable to parse \
                         '{encoded}' as a Ycash address."
                    )))
                }
            })
            .transpose()
    }
}

mod miner_address {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S>(
        address: &Option<super::MinerAddressSetting>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        address
            .as_ref()
            .map(ToString::to_string)
            .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<Option<super::MinerAddressSetting>, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[cfg(not(feature = "ycash"))]
        return Option::<String>::deserialize(deserializer)?
            .map(|encoded| encoded.parse())
            .transpose()
            .map_err(serde::de::Error::custom);

        // Ycash (W7-c): ycashd's refusal of an address it cannot parse, such as a Zcash `t1…` or
        // `tm…` one (`ycash6 src/init.cpp:1680-1683`, `-mineraddress`).
        #[cfg(feature = "ycash")]
        Option::<String>::deserialize(deserializer)?
            .map(|encoded| {
                encoded.parse().map_err(|_| {
                    serde::de::Error::custom(format!(
                        "Invalid address for mining.miner_address: Unable to parse '{encoded}' as a Ycash address."
                    ))
                })
            })
            .transpose()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            miner_address: None,
            extra_coinbase_data: None,
            miner_memo: None,
            internal_miner: false,
            optimistic_block_inventory: true,
            #[cfg(feature = "ycash")]
            yellowback_payout_default: true,
            #[cfg(feature = "ycash")]
            yellowback_payout_address: None,
            #[cfg(feature = "ycash")]
            block_unpaid_action_limit: None,
            #[cfg(feature = "ycash")]
            ydf: 0,
            #[cfg(feature = "ycash")]
            sapling_output_params: None,
        }
    }
}

impl Config {
    /// Ycash: the post-mandate YDF share in percent that this node's coinbases and
    /// `getblocksubsidy` use: [`Self::ydf`], or the default when it is outside 0..=100, as
    /// ycashd resets an invalid `-ydf` at startup (`ycash6 src/init.cpp`, "invalid -ydf setting
    /// detected, forced to default").
    #[cfg(feature = "ycash")]
    pub fn ydf_percentage(&self) -> u64 {
        match u64::try_from(self.ydf) {
            Ok(percentage) if percentage <= 100 => percentage,
            _ => DEFAULT_YDF_FEE_PERCENTAGE,
        }
    }

    /// Ycash: where this node reads the Sapling output parameters from:
    /// [`Self::sapling_output_params`], or `sapling-output.params` in ycashd's parameter
    /// directory (`~/.zcash-params`; `~/Library/Application Support/ZcashParams` on macOS;
    /// `%APPDATA%\ZcashParams` on Windows). `None` when neither is known.
    #[cfg(feature = "ycash")]
    pub fn sapling_output_params_path(&self) -> Option<std::path::PathBuf> {
        use crate::methods::types::transaction::sapling_coinbase::{
            default_params_dir, SAPLING_OUTPUT_PARAMS_FILE,
        };
        self.sapling_output_params
            .clone()
            .or_else(|| default_params_dir().map(|dir| dir.join(SAPLING_OUTPUT_PARAMS_FILE)))
    }

    /// Is the internal miner enabled using at least one thread?
    #[cfg(feature = "internal-miner")]
    pub fn is_internal_miner_enabled(&self) -> bool {
        // TODO: Changed to return always false so internal miner is never started. Part of https://github.com/ZcashFoundation/zebra/issues/8180
        // Find the removed code at https://github.com/ZcashFoundation/zebra/blob/v1.5.1/zakura-rpc/src/config/mining.rs#L83
        // Restore the code when conditions are met. https://github.com/ZcashFoundation/zebra/issues/8183
        self.internal_miner
    }
}

/// Operator-configured data appended to the coinbase input of every block Zakura
/// builds, after Zakura's `🌸` marker and `: ` separator.
///
/// Validated on construction to fit within the coinbase data budget, so an
/// oversized value can't be represented, and an oversized
/// `mining.extra_coinbase_data` in the config makes Zakura fail to start.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtraCoinbaseData(String);

impl Deref for ExtraCoinbaseData {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// The error returned when [`ExtraCoinbaseData`] is constructed from too many
/// bytes, or (Ycash) from text that holds a Yellowback tag pattern.
#[derive(Clone, Debug, thiserror::Error)]
pub enum ExtraCoinbaseDataError {
    /// More than [`MAX_USER_COINBASE_DATA_LEN`] bytes.
    #[error("extra_coinbase_data is {0} bytes, but the maximum is {MAX_USER_COINBASE_DATA_LEN}")]
    TooLong(usize),
    /// Ycash (beta4 P1): the text holds `$YED!` or `1YED!`, a Yellowback coinbase tag pattern.
    #[cfg(feature = "ycash")]
    #[error(
        "extra_coinbase_data must not contain \"$YED!\" or \"1YED!\": the Yellowback coinbase tag \
         scan takes the first such pattern after the height push, so this text would void or \
         replace the tag of every block this node builds"
    )]
    YedTagPattern,
}

/// Ycash (beta4 P1): the Yellowback tag patterns, a v1 (`0x24`) or v2 (`0x31`) push length
/// followed by `YED!` (`FindTag`, tag spec TAG-5): the first occurrence in the coinbase input
/// script decides, and the configured data precedes the node's own tag push.
#[cfg(feature = "ycash")]
const YED_TAG_PATTERNS: [&str; 2] = ["$YED!", "1YED!"];

impl TryFrom<String> for ExtraCoinbaseData {
    type Error = ExtraCoinbaseDataError;

    fn try_from(data: String) -> Result<Self, Self::Error> {
        if data.len() > MAX_USER_COINBASE_DATA_LEN {
            return Err(ExtraCoinbaseDataError::TooLong(data.len()));
        }
        #[cfg(feature = "ycash")]
        if YED_TAG_PATTERNS
            .iter()
            .any(|pattern| data.contains(pattern))
        {
            return Err(ExtraCoinbaseDataError::YedTagPattern);
        }
        Ok(Self(data))
    }
}

impl<'de> Deserialize<'de> for ExtraCoinbaseData {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::try_from(String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

impl Serialize for ExtraCoinbaseData {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

/// The desired address type for the `mining.miner_address` field in the config.
#[derive(Eq, PartialEq, Default, Hash)]
pub enum MinerAddressType {
    /// A unified address, containing the components of all the other address types.
    Unified,
    /// A Sapling address.
    Sapling,
    /// A transparent address.
    #[default]
    Transparent,
}

/// Returns the hard-coded default miner address string for a given network and address type.
///
/// All addresses come from a single address:
///
/// - addresses for different networks are only different encodings of the same address;
/// - addresses of different types are components of the same unified address.
pub fn default_miner_address(kind: NetworkKind, addr_type: &MinerAddressType) -> &'static str {
    MINER_ADDRESS[&kind][addr_type]
}

#[cfg(not(feature = "ycash"))]
static MINER_ADDRESS: LazyLock<HashMap<NetworkKind, HashMap<MinerAddressType, &'static str>>> =
    LazyLock::new(|| {
        [
    (NetworkKind::Mainnet, [
        (MinerAddressType::Unified, "u1cymdny2u2vllkx7t5jnelp0kde0dgnwu0jzmggzguxvxj6fe7gpuqehywejndlrjwgk9snr6g69azs8jfet78s9zy60uepx6tltk7ee57jlax49dezkhkgvjy2puuue6dvaevt53nah7t2cc2k4p0h0jxmlu9sx58m2xdm5f9sy2n89jdf8llflvtml2ll43e334avu2fwytuna404a"),
        // (MinerAddressType::Orchard, "u1hmfjpqdxaec3mvqypl7fkqcy53u438csydljpuepsfs7jx6sjwyznuzlna8qsslj3tg6sn9ua4q653280aqv4m2fjd4csptwxq3fjpwy"),
        (MinerAddressType::Sapling, "zs1xl84ekz6stprmvrp39s77mf9t953nqjndwlcjtzfrr3cgjjez87639xm4u9pfuvylrhec3uryy5"),
        (MinerAddressType::Transparent, "t1T92bmyoPM7PTSWUnaWnLGcxkF6Jp1AwMY"),
    ].into()),
    (NetworkKind::Testnet, [
        (MinerAddressType::Unified, "utest10a8k6aw5w33kvyt7x6fryzu7vvsjru5vgcfnvr288qx2zm6p63ygcajtaze0px08t583dyrgr42vasazjhhnntus2tqrpkzu0dm2l4cgf3ld6wdqdrf3jv8mvfx9c80e73syer9l2wlgawjtf7yvj0eqwdf354trtelxnr0fhpw9792eaf49ghstkyftc9lwqqwy4ye0cleagp4nzyt"),
        // (MinerAddressType::Orchard, "utest10zg6frxk32ma8980kdv9473e4aclw7clq9hydzcj6l349pkqzxk2mmj3cn7j5x38w6l4wyryv50whnlrw0k9agzpdf5fxyj7kq96ukcp"),
        (MinerAddressType::Sapling, "ztestsapling1xl84ekz6stprmvrp39s77mf9t953nqjndwlcjtzfrr3cgjjez87639xm4u9pfuvylrhecet38rq"),
        (MinerAddressType::Transparent, "tmJymvcUCn1ctbghvTJpXBwHiMEB8P6wxNV"),
    ].into()),
    (NetworkKind::Regtest, [
        (MinerAddressType::Unified, "uregtest1efxggx6lduhm2fx5lnrhxv7h7kpztlpa3ahf3n4w0q0zj5epj4av9xjq6ljsja3xk8z7rzd067kc7mgpy9448rdfzpfjz5gq389zdmpgnk6rp4ykk0xk6cmqw6zqcrnmsuaxv3yzsvcwsd4gagtalh0uzrdvy03nhmltjz2eu0232qlcs0zvxuqyut73yucd9gy5jaudnyt7yqhgpqv"),
        // (MinerAddressType::Orchard, "uregtest1pszqlgxaf5w8mu2yd9uygg8cswp0ec4f7eejqnqc35tztw4tk0sxnt3pym2f3s2872cy2ruuc5n8y9cen5q6ngzlmzu8ztrjesv8zm9j"),
        (MinerAddressType::Sapling, "zregtestsapling1xl84ekz6stprmvrp39s77mf9t953nqjndwlcjtzfrr3cgjjez87639xm4u9pfuvylrhecx0c2j8"),
        (MinerAddressType::Transparent, "tmJymvcUCn1ctbghvTJpXBwHiMEB8P6wxNV"),
    ].into()),
].into()
    });

/// Ycash (W7-c): the same key's Ycash encodings, so the default miner address of every network,
/// Regtest's above all, is one a Ycash node accepts: the transparent receiver re-encoded with
/// ycashd's P2PKH prefixes (`s1…` `0x1C28`, `sm…` `0x1C95`) and the Sapling receiver with its
/// HRPs (`ys`, `ytestsapling`, `yregtestsapling`; `ycash6 src/chainparams.cpp:171,186,478,493,
/// 781`). Ycash has no NU5, so a unified miner address is the Sapling receiver's own address
/// (ycashd takes a UA only for its receiver of the latest settled upgrade).
#[cfg(feature = "ycash")]
static MINER_ADDRESS: LazyLock<HashMap<NetworkKind, HashMap<MinerAddressType, &'static str>>> =
    LazyLock::new(|| {
        [
    (NetworkKind::Mainnet, [
        (MinerAddressType::Unified, "ys1xl84ekz6stprmvrp39s77mf9t953nqjndwlcjtzfrr3cgjjez87639xm4u9pfuvylrhec336jlf"),
        (MinerAddressType::Sapling, "ys1xl84ekz6stprmvrp39s77mf9t953nqjndwlcjtzfrr3cgjjez87639xm4u9pfuvylrhec336jlf"),
        (MinerAddressType::Transparent, "s1WUAp94K9NPDh2S1GAYtWDRg7bzUSmZCNP"),
    ].into()),
    (NetworkKind::Testnet, [
        (MinerAddressType::Unified, "ytestsapling1xl84ekz6stprmvrp39s77mf9t953nqjndwlcjtzfrr3cgjjez87639xm4u9pfuvylrhecne5py3"),
        (MinerAddressType::Sapling, "ytestsapling1xl84ekz6stprmvrp39s77mf9t953nqjndwlcjtzfrr3cgjjez87639xm4u9pfuvylrhecne5py3"),
        (MinerAddressType::Transparent, "smNJv8yYiY2tiqGdSvtrdMt6Rib5HwQ7Xr5"),
    ].into()),
    (NetworkKind::Regtest, [
        (MinerAddressType::Unified, "yregtestsapling1xl84ekz6stprmvrp39s77mf9t953nqjndwlcjtzfrr3cgjjez87639xm4u9pfuvylrhec7x0pw7"),
        (MinerAddressType::Sapling, "yregtestsapling1xl84ekz6stprmvrp39s77mf9t953nqjndwlcjtzfrr3cgjjez87639xm4u9pfuvylrhec7x0pw7"),
        (MinerAddressType::Transparent, "smNJv8yYiY2tiqGdSvtrdMt6Rib5HwQ7Xr5"),
    ].into()),
].into()
    });

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn miner_address_preserves_string_encoding_and_optional_defaults() {
        #[cfg(not(feature = "ycash"))]
        let encoded = "t1bmMa1wJDFdbc2TiURQP5BbBz6jHjUBuHq";
        // kogany: a Ycash Mainnet transparent address (a Zcash `t1` address does not parse).
        #[cfg(feature = "ycash")]
        let encoded = "s1WUAp94K9NPDh2S1GAYtWDRg7bzUSmZCNP";
        let config: Config = toml::from_str(&format!("miner_address = {encoded:?}")).unwrap();
        assert_eq!(config.miner_address.as_ref().unwrap().to_string(), encoded);
        let serialized = toml::to_string(&config).unwrap();
        assert_eq!(toml::from_str::<Config>(&serialized).unwrap(), config);
        assert_eq!(
            serde_json::to_value(&config).unwrap()["miner_address"],
            encoded
        );

        for json in [
            serde_json::json!({}),
            serde_json::json!({"miner_address": null}),
        ] {
            assert!(serde_json::from_value::<Config>(json)
                .unwrap()
                .miner_address
                .is_none());
        }
        assert!(toml::from_str::<Config>("miner_address = 'invalid'").is_err());
        assert!(toml::from_str::<Config>("miner_address = 42").is_err());
    }

    /// kogany F-S5-9: `yellowback_payout_default` defaults on (ycashd's MINER-2 default) and is
    /// written only when off.
    #[cfg(feature = "ycash")]
    #[test]
    fn ycash_yellowback_payout_default_parses_and_defaults_on() {
        assert!(Config::default().yellowback_payout_default);
        assert!(!toml::to_string(&Config::default())
            .unwrap()
            .contains("yellowback_payout_default"));
        let config: Config = toml::from_str("yellowback_payout_default = false").unwrap();
        assert!(!config.yellowback_payout_default);
        assert_eq!(
            toml::from_str::<Config>(&toml::to_string(&config).unwrap()).unwrap(),
            config
        );
    }

    /// `yellowback_payout_address` (ycashd `-yellowbackpayoutaddress`) is optional and round-trips.
    #[cfg(feature = "ycash")]
    #[test]
    fn ycash_yellowback_payout_address_parses() {
        assert!(Config::default().yellowback_payout_address.is_none());
        assert!(!toml::to_string(&Config::default())
            .unwrap()
            .contains("yellowback_payout_address"));
        assert!(toml::from_str::<Config>("yellowback_payout_address = 'invalid'").is_err());
        // beta4 D-T3: a plain-YEC post-quantum address parses and round-trips as written
        let pq = kogany_yellowback::codecs::address::encode_pq(
            &kogany_vault::PqOwner {
                scheme: 2,
                hash: kogany_vault::Hash32([0x5a; 32]),
            },
            &kogany_yellowback::codecs::address::PLAIN_PQ_VERSIONS_REGTEST,
        )
        .unwrap();
        assert!(pq.starts_with("rqf"));
        let config =
            toml::from_str::<Config>(&format!("yellowback_payout_address = '{pq}'")).unwrap();
        assert_eq!(
            config.yellowback_payout_address.as_deref(),
            Some(pq.as_str())
        );
        assert_eq!(
            toml::from_str::<Config>(&toml::to_string(&config).unwrap()).unwrap(),
            config
        );
    }

    /// beta4 P1: `extra_coinbase_data` holding a Yellowback tag pattern (`$YED!`, `1YED!`) fails
    /// the config load with a message that names the patterns; other text, and `YED!` after any
    /// other byte, loads.
    #[cfg(feature = "ycash")]
    #[test]
    fn ycash_extra_coinbase_data_refuses_tag_patterns() {
        use super::{ExtraCoinbaseData, ExtraCoinbaseDataError, MAX_USER_COINBASE_DATA_LEN};

        for text in ["$YED!", "1YED!", "/pool/$YED!x", "a1YED!", "$YED!$YED!"] {
            let error = toml::from_str::<Config>(&format!("extra_coinbase_data = '{text}'"))
                .expect_err(text)
                .to_string();
            assert!(
                error.contains(r#"must not contain "$YED!" or "1YED!""#),
                "{text}: {error}"
            );
            assert!(matches!(
                ExtraCoinbaseData::try_from(text.to_string()),
                Err(ExtraCoinbaseDataError::YedTagPattern)
            ));
        }
        for text in ["/pool/", "YED!", "2YED!", "$YED", "1 YED!", "$yed!"] {
            let config = toml::from_str::<Config>(&format!("extra_coinbase_data = '{text}'"))
                .unwrap_or_else(|error| panic!("{text}: {error}"));
            assert_eq!(config.extra_coinbase_data.as_deref(), Some(text));
        }
        // the length limit is checked first and keeps its message
        assert!(matches!(
            ExtraCoinbaseData::try_from(format!("$YED!{}", "x".repeat(MAX_USER_COINBASE_DATA_LEN))),
            Err(ExtraCoinbaseDataError::TooLong(_))
        ));
    }

    /// `ydf` (ycashd `-ydf=<n>`): 0 by default and then not written; 0..=100 is taken as given;
    /// anything else is reset to the default, as ycashd's init does, and never fails the start.
    #[cfg(feature = "ycash")]
    #[test]
    fn ycash_ydf_defaults_to_zero_and_resets_out_of_range() {
        assert_eq!(Config::default().ydf, 0);
        assert_eq!(Config::default().ydf_percentage(), 0);
        assert!(!toml::to_string(&Config::default()).unwrap().contains("ydf"));
        for (text, percentage) in [
            ("ydf = 0", 0),
            ("ydf = 1", 1),
            ("ydf = 5", 5),
            ("ydf = 100", 100),
            ("ydf = 101", 0),
            ("ydf = -1", 0),
            ("ydf = 9223372036854775807", 0),
        ] {
            let config: Config = toml::from_str(text).unwrap();
            assert_eq!(config.ydf_percentage(), percentage, "{text}");
            assert_eq!(
                toml::from_str::<Config>(&toml::to_string(&config).unwrap()).unwrap(),
                config
            );
        }
        assert!(toml::from_str::<Config>("ydf = 'five'").is_err());
    }

    /// `sapling_output_params`: unset by default and then not written; unset, the path is
    /// ycashd's parameter directory; set, it is taken as given.
    #[cfg(feature = "ycash")]
    #[test]
    fn ycash_sapling_output_params_default_to_ycashds_directory() {
        let default = Config::default();
        assert!(!toml::to_string(&default)
            .unwrap()
            .contains("sapling_output_params"));
        let path = default
            .sapling_output_params_path()
            .expect("the test machine has a home directory");
        assert!(path.ends_with("sapling-output.params"));
        let dir = path.parent().unwrap().file_name().unwrap();
        assert!(dir == "ZcashParams" || dir == ".zcash-params", "{path:?}");

        let config: Config = toml::from_str("sapling_output_params = '/x/out.params'").unwrap();
        assert_eq!(
            config.sapling_output_params_path(),
            Some(std::path::PathBuf::from("/x/out.params"))
        );
        assert_eq!(
            toml::from_str::<Config>(&toml::to_string(&config).unwrap()).unwrap(),
            config
        );
    }
}
