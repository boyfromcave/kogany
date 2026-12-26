//! The Ycash mining hooks of `getblocktemplate` (kogany plan W8), compiled under the `ycash`
//! feature.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.
//!
//! Every function here is called from one hook in an upstream body, so the upstream code stays as
//! it is. Each value cites the ycashd line it mirrors: `ycash6` at `65cb4ae0f`
//! (`vaults/kogany-compat` = `upgrade/vault`).
//!
//! - **The coinbase tag (W8-b, M24-19).** ycashd appends `COINBASE_FLAGS` to its coinbase input
//!   script, and with Yellowback live that is the miner's tag push built from the node-local
//!   quote (`src/miner.cpp:291,354`, `yellowback::policy::BuildTagScript`,
//!   `src/yellowback/policy.cpp:27-39`). kogany builds the same tag from the same inputs
//!   ([`YellowbackMiner::tag`]) and appends the same 37 bytes after Zakura's own coinbase data
//!   ([`append_coinbase_flags`]), so the tag bytes equal ycashd's for the same quote; the
//!   template reports them as `coinbaseaux.flags` and its `yellowback` object
//!   ([`template_fields`], `src/rpc/mining.cpp:790-847`, `src/yellowback/index.cpp:794-831`).
//! - **The health refusal.** ycashd refuses `getblocktemplate` while the YED index is unhealthy
//!   (`src/rpc/mining.cpp:519-523`): [`unhealthy_error`].
//! - **The `sigops` field.** ycashd's mempool entry counts 20 policy sigops per `OP_CHECKPQSIG`
//!   in the spend (`src/main.cpp:2087-2089`, `GetPQSigOpCount`, `src/policy/policy.cpp:436-473`),
//!   and its miner charges and reports that count: [`pq_sigops`].
//! - **The template filter (W8-a).** ycashd's `BlockAssembler::TestForBlock` applies each
//!   candidate's acts and template rules to a running copy of the set state and skips one that
//!   fails (`vault::TemplateRun::Try`, `src/vault/node.cpp:316-358`; the TPL-1 analogue), then
//!   asks the YED module (`yellowback::policy::FilterTemplate`, `src/miner.cpp:555-609`):
//!   [`TemplateFilter`]. Templates are still verified through `Request::Prepare`, which runs
//!   the scripts and BIP68 that `TemplateRun::Try` also re-runs.

use std::sync::Arc;

use async_trait::async_trait;
use kogany_vault::{
    act::is_act_output,
    state::{
        check_tx, CoinAccessor, ModuleEntry, Rules, SetState, SpentCoin, StateRead, VaultTx,
        VaultTxIn, VaultTxOut,
    },
    template::{match_intent, match_vault, parse_intent, parse_vault, Shape},
    Hash32, OutPoint,
};
use kogany_yellowback::codecs::{
    address::{
        decode_pq, encode_pq, plain_pq_address_versions, PqAddressVersions, PLAIN_PQ_VERSIONS_TEST,
    },
    tag::{find_tag, tag_push, CoinbaseTag, Payee},
};
use zakura_chain::{
    amount::NegativeOrZero,
    block::{self, Height},
    parameters::{Network, PqFeature},
    transaction::{self, Transaction, VerifiedUnminedTx},
    transparent,
};
use zakura_consensus::{
    error::TransactionError,
    transaction::check::ycash_standard::{pq_feature_relay_refusal_if, pq_sig_op_count},
};
use zcash_transparent::coinbase::MAX_COINBASE_SCRIPT_LEN;

use crate::{
    config::mining::ZAKURA_COINBASE_MARKER, methods::types::transaction::TransactionTemplate,
    server::error::LegacyCode,
};

#[cfg(test)]
mod tests;

// ---- the node-side hooks ----------------------------------------------------------------

/// What the template builder asks of the node's Yellowback module and vault state.
///
/// `zakurad` installs one with `RpcImpl::with_ycash_mining`; until then (and on a node where
/// Yellowback is not live) [`NotLive`] answers: no tag, no `yellowback` field, no refusal, and
/// no YED filter. kogany-rpc implements it over the `yed_*` read state, so `yed_setquote` and the
/// template read one quote.
#[async_trait]
pub trait YcashMining: Send + Sync + 'static {
    /// The miner's Yellowback state for the next template (ycashd `g_yellowback`,
    /// `GetMinerStatus`, `GetQuote`).
    ///
    /// `Ok(None)` when Yellowback is not live on this node (ycashd: `g_yellowback` null).
    /// `Err(reason)` when the YED index is unhealthy (`UnhealthyReason()`): `getblocktemplate`
    /// then refuses with [`unhealthy_error`].
    async fn yellowback_miner(&self) -> Result<Option<YellowbackMiner>, String>;

    /// The set state after the block `parent` (ycash6 `vault::TemplateRun`'s copy of the set
    /// state at the tip), `None` when it is not available. kogany-rpc answers it from
    /// `zakura_state::ReadRequest::VaultSnapshot` (plan W4-d). While it is `None` and Vault is active, the
    /// template leaves out every candidate that touches the vault primitive (fail closed).
    async fn vault_state(&self, parent: block::Hash) -> Option<Arc<SetState>> {
        let _ = parent;
        None
    }

    /// The YED half of the template filter for a template at `height` on `parent` (ycash6
    /// `yellowback::policy::FilterTemplate` over a `TemplateView`), `None` = keep every
    /// candidate. kogany-rpc serves it over the registered index (plan W5-f).
    async fn yed_template_filter(
        &self,
        height: Height,
        parent: block::Hash,
    ) -> Option<Box<dyn YedTemplateFilter>> {
        let _ = (height, parent);
        None
    }

    /// The vault rules' module table and ancestor hashes for a template on `parent` (ycash6
    /// `TemplateRun`: the registered modules, `SetBlockHashes(AncestorHashes(tip))`,
    /// `src/vault/node.cpp:322`; plan W5-f). `None`: the primitive's own table, no hashes.
    async fn vault_modules(&self, parent: block::Hash) -> Option<VaultModules> {
        let _ = parent;
        None
    }
}

/// The module context of the template's vault rules (plan W5-f): `YED\0` registered where
/// Yellowback is configured, and the hashes of the template's ancestors for the module hooks.
#[derive(Clone)]
pub struct VaultModules {
    /// The module table (`vault::Modules()`).
    pub table: &'static [ModuleEntry<'static>],
    /// The hash of the ancestor at a height below the template's (`blockHashAt`).
    pub block_hash_at: Arc<dyn Fn(i64) -> Option<Hash32> + Send + Sync>,
}

impl<Mempool, State, ReadState, Tip, AddressBook, BlockVerifierRouter, SyncStatus>
    crate::methods::RpcImpl<
        Mempool,
        State,
        ReadState,
        Tip,
        AddressBook,
        BlockVerifierRouter,
        SyncStatus,
    >
where
    Mempool: zakura_node_services::mempool::MempoolService,
    State: zakura_state::State,
    ReadState: zakura_state::ReadState,
    Tip: zakura_chain::chain_tip::ChainTip + Clone + Send + Sync + 'static,
    AddressBook:
        zakura_network::address_book_peers::AddressBookPeers + Clone + Send + Sync + 'static,
    BlockVerifierRouter: zakura_consensus::router::service_trait::BlockVerifierService,
    SyncStatus: zakura_chain::chain_sync_status::ChainSyncStatus + Clone + Send + Sync + 'static,
{
    /// These RPC methods with the node's Ycash mining hooks `hooks` (the default is
    /// [`NotLive`]).
    pub fn with_ycash_mining(mut self, hooks: Arc<dyn YcashMining>) -> Self {
        self.ycash_mining = hooks;
        self
    }
}

/// Yellowback is not live: the hooks of a node without the YED module (the default).
#[derive(Clone, Copy, Debug, Default)]
pub struct NotLive;

#[async_trait]
impl YcashMining for NotLive {
    async fn yellowback_miner(&self) -> Result<Option<YellowbackMiner>, String> {
        Ok(None)
    }
}

/// The reject the template's own block check gives (ycashd `CreateNewBlock`'s
/// `TestNewBlockAtTipValidity`), set by a filter that kept a candidate the module refuses: only
/// `yellowback.test_fault = "template"` (regtest) does that. `getblocktemplate` takes it after
/// selection and refuses the template with it.
static TEMPLATE_BLOCK_CHECK_REJECT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Records the reject the template's block check gives (see [`TEMPLATE_BLOCK_CHECK_REJECT`]).
pub fn refuse_template_block_check(reject: String) {
    *TEMPLATE_BLOCK_CHECK_REJECT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reject);
}

/// Takes the reject [`refuse_template_block_check`] recorded, as ycashd's error text.
pub fn take_template_block_check_reject() -> Option<String> {
    TEMPLATE_BLOCK_CHECK_REJECT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .map(|reject| {
            format!("CreateNewBlock: TestNewBlockAtTipValidity failed: {reject} (code 16)")
        })
}

/// The YED half of the template filter (ycash6 `yellowback::policy::FilterTemplate`,
/// `src/yellowback/policy.cpp:49-94`), one per template.
///
/// The template asks it about each candidate in selection order, after the candidate has passed
/// the block limits and the vault filter. It keeps a candidate iff the candidate is valid under
/// the YED module at the template's height after the candidates it kept before (in-block
/// chaining and first-claim-wins exactly as block validation evaluates them); a kept
/// candidate's effect joins the filter's own overlay. A non-Yellowback transaction is a no-op
/// that it keeps. While the index is unhealthy it keeps nothing.
pub trait YedTemplateFilter: Send {
    /// Keep `tx` (and apply its effect to the template overlay), or skip it.
    fn keep(&mut self, tx: &VerifiedUnminedTx) -> bool;
}

/// The miner's Yellowback state for one template (ycashd `MinerStatus` with the tag
/// `BuildTagScript` would build).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct YellowbackMiner {
    /// The tag the next coinbase carries, `None` for no tag (MINER-1..3: no payout key, an
    /// unhealthy index, or no fresh quote). [`YellowbackMiner::flags`] encodes it.
    pub tag: Option<CoinbaseTag>,
    /// The payout key (`-yellowbackpayoutaddress`, else the miner address's key), `None` without
    /// one: a P2PKH payee (tag v1) or a post-quantum one (tag v2).
    pub payout_key: Option<Payee>,
    /// Seconds since the held quote was set, `None` without one.
    pub quote_age_seconds: Option<i64>,
    /// REG-1 of the payout key at the tip.
    pub registered: bool,
    /// Membership of the payout key in `E(tip)` (FEE-2).
    pub eligible: bool,
}

impl YellowbackMiner {
    /// `BuildTagScript` (`src/yellowback/policy.cpp:27-39`): the tag for a held quote, or `None`.
    ///
    /// `fresh_quote` is `MinerStatus.kind == "quote"` (healthy, a payout key, a non-zero quote at
    /// most `-yellowbackquotemaxage` old). The flags byte is 0 (no signal bit since the vault
    /// upgrade), and a tag that fails TAG-2 is no tag.
    pub fn build_tag(
        fresh_quote: bool,
        payout_key: Option<Payee>,
        price_micro_usd: i64,
        source_mask: u16,
    ) -> Option<CoinbaseTag> {
        let payout_key = payout_key.filter(|_| fresh_quote)?;
        let tag = CoinbaseTag {
            flags: 0,
            price_micro_usd: u64::try_from(price_micro_usd).ok()?,
            source_mask,
            payee: payout_key,
        };
        tag.is_valid().then_some(tag)
    }

    /// ycashd's `COINBASE_FLAGS`: the tag push (`0x24 ‖ 36 bytes` for a P2PKH payee,
    /// `0x31 ‖ 49 bytes` for a post-quantum one), or nothing.
    pub fn flags(&self) -> Vec<u8> {
        self.tag.as_ref().map(tag_push).unwrap_or_default()
    }
}

/// The plain-YEC post-quantum address versions of `network` (`sqf`/`sqs`, `tqf`/`tqs`,
/// `rqf`/`rqs`; D-9).
fn plain_pq_versions(network: &Network) -> &'static PqAddressVersions {
    let name = if network.is_regtest() {
        "regtest"
    } else {
        match network {
            Network::Mainnet => "main",
            Network::Testnet(_) => "test",
        }
    };
    plain_pq_address_versions(name).unwrap_or(&PLAIN_PQ_VERSIONS_TEST)
}

/// The address of a Yellowback fee payee (beta4 tag v2, D-T3): a P2PKH payee's transparent
/// address (`s1…`/`sm…`), a post-quantum payee's plain-YEC address of this network
/// (`sqf…`/`sqs…`, `tqf…`/`tqs…`, `rqf…`/`rqs…`; ycashd `EncodeDestination(payee.Destination())`).
pub fn payee_address(network: &Network, payee: &Payee) -> String {
    match (payee.key_id(), payee.pq_owner()) {
        (Some(key), _) => transparent::Address::from_pub_key_hash(network.kind(), key).to_string(),
        (None, Some(owner)) => encode_pq(&owner, plain_pq_versions(network)).unwrap_or_default(),
        (None, None) => String::new(),
    }
}

/// The post-quantum key a post-quantum `mining.miner_address` of `network` names: a plain-YEC post-quantum
/// address in its scheme-visible form with a registered scheme, `None` for anything else (a
/// transparent, Sapling or Yellowback address, the pre-D-9 form, another network's address).
pub fn decode_pq_miner_address(network: &Network, encoded: &str) -> Option<transparent::PqKeyId> {
    let decoded = crate::methods::types::ycash::decode_pq_address(network, encoded)?;
    let script = hex::decode(decoded.script_pub_key).ok()?;
    transparent::Script::new(&script).pq_key_id()
}

/// Is `encoded` a Falcon multisig address of `network` (where built): a `mining.miner_address`
/// that the start refuses, as ycashd refuses it for `-mineraddress`.
pub fn is_pq_multisig_address(network: &Network, encoded: &str) -> bool {
    crate::methods::types::ycash::decode_pq_multisig_address(network, encoded).is_some()
}

/// The coinbase output script of a post-quantum miner key: its TX_PQPKH.
pub fn pq_miner_script(key: &transparent::PqKeyId) -> Option<transparent::Script> {
    transparent::pq_multisig::pq_key_script_if(key, transparent::pq_multisig::pq_forms_built())
}

/// What a pool reads of the PQ coinbase rule (pqready plan PQ-D4, PQ-D5, PQ-D22; ycashd
/// `PQCoinbaseInfo`, `ycash6 src/rpc/mining.cpp`): the step in force at a height and the two
/// step heights of the network.
///
/// `step` is 0 before the step 1 height (or with none), 1 in the grace period, 2 from the step 2
/// height. At step 1 a coinbase may pay a post-quantum address and such an output is exempt
/// from forced shielding; at step 2 it must: every coinbase output with a non-zero value pays
/// a post-quantum address and a Sapling coinbase output is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PqCoinbaseInfo {
    /// The step in force at the height the object is reported for: 0, 1 or 2.
    pub step: u8,
    /// The network's step 1 height, -1 when it has none.
    #[serde(rename = "step1height")]
    pub step1_height: i64,
    /// The network's step 2 height, -1 when step 2 is never enforced.
    #[serde(rename = "step2height")]
    pub step2_height: i64,
}

impl PqCoinbaseInfo {
    /// The `pqcoinbase` field of `getblocktemplate` and `getcoinbasetemplatefor` for a block at
    /// `height` on `network`: present only on a network that has a step 1 height, so on every
    /// other network the two calls answer as before (ycashd, `ycash6 src/rpc/mining.cpp`).
    pub fn field(network: &Network, height: Height) -> Option<Self> {
        network
            .pq_coinbase_step1_height()
            .map(|_| Self::at(network, height))
    }

    /// The step in force at `height` on `network` and the network's two step heights.
    pub fn at(network: &Network, height: Height) -> Self {
        let or_unset = |step: Option<Height>| step.map_or(-1, |h| i64::from(h.0));
        Self {
            step: network.pq_coinbase_step(height),
            step1_height: or_unset(network.pq_coinbase_step1_height()),
            step2_height: or_unset(network.pq_coinbase_step2_height()),
        }
    }
}

/// The refusal of a coinbase at `height` whose Yugen record run `run` (script, value) the PQ
/// coinbase rule does not accept (pqready plan PQ-D11: no exception for prover payouts;
/// ycashd's texts and order, `ycash6 src/rpc/mining.cpp`):
///
/// - from step 2, a run that pays a prover at a script that is not a coinbase-eligible
///   post-quantum script;
/// - from step 1, a run that pays a prover at a post-quantum script whose scheme is not active
///   at `height`, or not in use yet ([`Network::is_pq_coinbase_scheme_unusable`], ycashd
///   `IsPQCoinbaseSchemeUnusable`).
///
/// `None` below step 1 and for a run the rule accepts. A zero-value entry is not examined.
pub fn pq_run_conflict(
    network: &Network,
    height: Height,
    run: &[(Vec<u8>, u64)],
) -> Option<String> {
    pq_run_conflict_if(network, height, run, PqFeature::is_built)
}

/// [`pq_run_conflict`] with `built` in place of [`PqFeature::is_built`] for the scheme in use,
/// for tests.
pub(super) fn pq_run_conflict_if(
    network: &Network,
    height: Height,
    run: &[(Vec<u8>, u64)],
    built: fn(PqFeature) -> bool,
) -> Option<String> {
    let step = network.pq_coinbase_step(height);
    let paid = || run.iter().filter(|(_, value)| *value != 0);
    if step >= 2
        && paid().any(|(script, _)| {
            !transparent::Script::new(script).is_pq_coinbase_eligible(network, height)
        })
    {
        return Some(
            "pq-coinbase-record-run-not-pq: a named Yugen bundle pays a prover at a script that \
             is not post-quantum"
                .to_string(),
        );
    }
    if step >= 1
        && paid().any(|(script, _)| {
            network.is_pq_coinbase_scheme_unusable_if(
                height,
                &transparent::Script::new(script),
                built,
            )
        })
    {
        return Some(
            "pq-coinbase-record-run-scheme-inactive: a named Yugen bundle pays a prover at a \
             post-quantum script whose scheme is not active"
                .to_string(),
        );
    }
    None
}

/// The Yellowback fee payee an address of `network` names (ycashd's `-yellowbackpayoutaddress`
/// and `-yellowbackpreferredpayee`, beta4 D-T2/D-T3): a transparent P2PKH address, or a plain-YEC
/// post-quantum address in its scheme-visible form. Anything else (P2SH, Sapling, unified, a YED
/// `yb…` address, another network's address) is `None`.
pub fn decode_payee_address(network: &Network, encoded: &str) -> Option<Payee> {
    // The post-quantum form first: a ycash build of zakura-chain parses it as a
    // transparent::Address too.
    if let Some(owner) = decode_pq(encoded, plain_pq_versions(network)) {
        return Payee::pq(&owner);
    }
    let address = encoded.parse::<transparent::Address>().ok()?;
    let payee = Payee::p2pkh(&address.hash_bytes());
    // a P2PKH address of this network: it re-encodes to itself here (regtest shares testnet's
    // prefixes, so the parsed network kind alone cannot tell)
    (!address.is_script_hash() && payee_address(network, &payee) == encoded).then_some(payee)
}

/// The YED parameters [`falcon_payout_refusal`] reads (`zakura_state`'s `yed_params`).
pub use kogany_yellowback::params::Params as YedParams;

/// The start-time refusal of an FN-DSA-512 (Falcon, scheme 0x02) YED payout address `address`
/// (decoded: `payee`) while Falcon is not active at `next_height`, the block after the chain tip
/// (beta4 P1 follow-up, policy only), in ycashd's init text (ycash-dd/ycash6 `src/init.cpp`,
/// `-yellowbackpayoutaddress`). Falcon is the YED parameters' ([`Params::is_pq_falcon_active`]:
/// from the larger of the Vault and Falcon heights), so this applies only while Yellowback is
/// configured, as ycashd checks inside its Yellowback setup. `None` for any other payee, or once
/// Falcon is active.
pub fn falcon_payout_refusal(
    params: &YedParams,
    address: &str,
    payee: &Payee,
    next_height: i64,
) -> Option<String> {
    (payee.kind == kogany_vault::template::PQ_SCHEME_FN_DSA_512
        && !params.is_pq_falcon_active(next_height))
    .then(|| {
        let falcon = if params.pq_falcon_height >= 0 {
            params.pq_falcon_height.to_string()
        } else {
            "none".to_owned()
        };
        format!(
            "-yellowbackpayoutaddress: an FN-DSA-512 address is refused before Falcon is active \
             (next block {next_height}, Falcon height {falcon}); use a P2PKH or SLH-DSA address \
             until then: '{address}'"
        )
    })
}

/// ycashd's refusal while the YED index is unhealthy (`src/rpc/mining.cpp:521-523`):
/// `RPC_VERIFY_REJECTED`, `"yellowback-unhealthy: <reason>; restart with -reindex-yellowback"`.
pub fn unhealthy_error(reason: &str) -> crate::server::jsonrpc::ErrorObject {
    crate::server::jsonrpc::ErrorObject::new(
        LegacyCode::VerifyRejected,
        format!("yellowback-unhealthy: {reason}; restart with -reindex-yellowback"),
    )
}

// ---- the coinbase tag -------------------------------------------------------------------

/// Appends ycashd's `COINBASE_FLAGS` (`flags`) to the input script of the coinbase `template`
/// (`src/miner.cpp:291`: `(CScript() << nHeight << OP_0) + COINBASE_FLAGS`).
///
/// Zakura's coinbase input script is the height push and one push of Zakura's coinbase data; the
/// flags follow it, so the script reads `<height> <data> <tag>` and the tag is found by the same
/// scan (`FindTag`) at the same place relative to ycashd's two leading pushes. If the configured
/// `extra_coinbase_data` leaves no room for the tag push (37 bytes for v1, 50 for v2) under the 100-byte limit, the data
/// push shrinks to Zakura's marker alone, so the tag is never dropped for a pool's text.
///
/// The txid and the serialized data are recomputed; the sigop count and the fee are unchanged
/// (the flags are pushes).
pub fn append_coinbase_flags(
    mut template: TransactionTemplate<NegativeOrZero>,
    flags: &[u8],
) -> Result<TransactionTemplate<NegativeOrZero>, TransactionError> {
    if flags.is_empty() {
        return Ok(template);
    }

    let mut tx = Transaction::zcash_deserialize_bounded(&mut template.data.as_ref())
        .map_err(|error| TransactionError::CoinbaseConstruction(error.to_string()))?;
    let Some(transparent::Input::Coinbase { height, data, .. }) = coinbase_input_mut(&mut tx)
    else {
        return Err(TransactionError::CoinbaseConstruction(
            "the coinbase template has no coinbase input".to_string(),
        ));
    };

    let height_len = transparent::Input::Coinbase {
        height: *height,
        data: Vec::new(),
        sequence: 0,
    }
    .coinbase_script()
    .map_or(0, |script| script.len());

    if height_len + data.len() + flags.len() > MAX_COINBASE_SCRIPT_LEN {
        // The marker's direct push: 4 bytes, so its length byte is the push opcode.
        let marker = ZAKURA_COINBASE_MARKER.as_bytes();
        let mut marker_only = vec![u8::try_from(marker.len()).unwrap_or(u8::MAX)];
        marker_only.extend_from_slice(marker);
        *data = marker_only;
    }
    if height_len + data.len() + flags.len() > MAX_COINBASE_SCRIPT_LEN {
        return Err(TransactionError::CoinbaseConstruction(
            "the coinbase input script has no room for the Yellowback tag".to_string(),
        ));
    }
    data.extend_from_slice(flags);

    template.hash = tx.hash();
    if let Some(auth_digest) = tx.auth_digest() {
        template.auth_digest = auth_digest;
    }
    template.data = (&tx).into();
    Ok(template)
}

/// The coinbase input of `tx`, if its first input is one.
fn coinbase_input_mut(tx: &mut Transaction) -> Option<&mut transparent::Input> {
    match tx {
        Transaction::V1 { inputs, .. }
        | Transaction::V2 { inputs, .. }
        | Transaction::V3 { inputs, .. }
        | Transaction::V4 { inputs, .. }
        | Transaction::V5 { inputs, .. }
        | Transaction::V6 { inputs, .. } => inputs.first_mut(),
    }
}

/// The input script of a coinbase template's transaction.
pub fn coinbase_script_sig(template: &TransactionTemplate<NegativeOrZero>) -> Option<Vec<u8>> {
    let tx = Transaction::zcash_deserialize_bounded(&mut template.data.as_ref()).ok()?;
    tx.inputs().first()?.coinbase_script()
}

/// One script operation as ycashd's `CScript::GetOp` reads it: the opcode and its push data
/// (empty for a non-push opcode), or `None` for a truncated push.
fn get_op(script: &[u8], pc: &mut usize) -> Option<(u8, Vec<u8>)> {
    let opcode = *script.get(*pc)?;
    *pc += 1;
    let len = match opcode {
        0x01..=0x4b => usize::from(opcode),
        0x4c => {
            let n = usize::from(*script.get(*pc)?);
            *pc += 1;
            n
        }
        0x4d => {
            let b = script.get(*pc..*pc + 2)?;
            *pc += 2;
            usize::from(u16::from_le_bytes([b[0], b[1]]))
        }
        0x4e => {
            let b = script.get(*pc..*pc + 4)?;
            *pc += 4;
            usize::try_from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok()?
        }
        _ => 0,
    };
    let data = script.get(*pc..pc.checked_add(len)?)?.to_vec();
    *pc += len;
    Some((opcode, data))
}

/// `CoinbaseFlagsOf` (`src/yellowback/index.cpp:794-804`): everything after the input script's
/// two leading operations, the bytes the coinbase flags contributed; empty when the script has
/// fewer than two.
pub fn coinbase_flags_of(script_sig: &[u8]) -> Vec<u8> {
    let mut pc = 0;
    for _ in 0..2 {
        if get_op(script_sig, &mut pc).is_none() {
            return Vec::new();
        }
    }
    script_sig.get(pc..).map(<[u8]>::to_vec).unwrap_or_default()
}

/// `coinbaseaux` (`src/rpc/mining.cpp:790-792,830-832`): the coinbase flags as hex.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CoinbaseAux {
    /// `flags`: the hex of the template coinbase's flags.
    pub flags: String,
}

/// The template's `yellowback` object (`YellowbackIndex::TemplateInfo`,
/// `src/yellowback/index.cpp:806-831`), in ycashd's field order.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct YellowbackTemplateInfo {
    /// The hex of the coinbase flags.
    pub tag: String,
    /// `"none"`, `"quote"` or `"signal"`: the tag the coinbase carries, decoded by `FindTag`.
    pub kind: String,
    /// The tag's quote, 0 without one.
    #[serde(rename = "priceMicroUsd")]
    pub price_micro_usd: i64,
    /// Seconds since the held quote was set, `null` without one.
    #[serde(rename = "quoteAgeSeconds")]
    pub quote_age_seconds: Option<i64>,
    /// The tag's payout key, else the node's, as a P2PKH or plain-YEC post-quantum address;
    /// `null` without either.
    #[serde(rename = "payoutAddress")]
    pub payout_address: Option<String>,
    /// REG-1 of the payout key at the tip.
    pub registered: bool,
    /// The payout key's membership in `E(tip)`.
    pub eligible: bool,
    /// The index is healthy (always, in a template: an unhealthy index refuses one).
    pub healthy: bool,
}

/// The `coinbaseaux` and `yellowback` fields of a template at `height` whose coinbase input
/// script is `script_sig`, for the miner state `miner`.
///
/// As ycashd, the tag is read back from the coinbase through the scan a node applies to the
/// mined block, not from the quote (audit A-7).
pub fn template_fields(
    network: &Network,
    height: Height,
    script_sig: &[u8],
    miner: &YellowbackMiner,
) -> (CoinbaseAux, YellowbackTemplateInfo) {
    let flags = coinbase_flags_of(script_sig);
    let tag = if flags.is_empty() {
        None
    } else {
        i32::try_from(height.0)
            .ok()
            .and_then(|h| find_tag(script_sig, h))
    };
    let payout = tag.map(|t| t.payee).or(miner.payout_key);
    let info = YellowbackTemplateInfo {
        tag: hex::encode(&flags),
        kind: match tag {
            None => "none",
            Some(t) if t.is_quote() => "quote",
            Some(_) => "signal",
        }
        .to_string(),
        price_micro_usd: tag
            .filter(CoinbaseTag::is_quote)
            .and_then(|t| i64::try_from(t.price_micro_usd).ok())
            .unwrap_or(0),
        quote_age_seconds: miner.quote_age_seconds,
        payout_address: payout.map(|payee| payee_address(network, &payee)),
        registered: miner.registered,
        eligible: miner.eligible,
        healthy: true,
    };
    (
        CoinbaseAux {
            flags: hex::encode(&flags),
        },
        info,
    )
}

/// The BIP 22 `mutable` entry ycashd adds while Yellowback is live (`src/rpc/mining.cpp:802`).
pub const MUTABLE_COINBASE_APPEND: &str = "coinbase/append";

// ---- sigops -----------------------------------------------------------------------------

/// The policy sigops of `OP_CHECKPQSIG` in a candidate (`GetPQSigOpCount(tx, view)`,
/// `src/policy/policy.cpp:448-473`): 20 per `OP_CHECKPQSIG` in each input script, in the
/// script it spends, and, when that is P2SH and the input script is push-only, in the redeem
/// script (its last push). An input whose spent output is unknown counts its input script only.
///
/// ycashd adds this to the entry's legacy and P2SH count (`src/main.cpp:2087-2089`), charges it
/// against `MAX_BLOCK_SIGOPS` when it selects and reports it as the template's `sigops`. So this is
/// the count of the mempool's own limit.
pub fn pq_sigops(tx: &VerifiedUnminedTx) -> u32 {
    pq_sig_op_count(tx.transaction.transaction(), &tx.spent_outputs)
}

// ---- the template filter ----------------------------------------------------------------

/// The per-template filter of ZIP-317 selection (the ycashd `TestForBlock` checks that follow the
/// block limits): the vault half, then the YED half.
pub struct TemplateFilter {
    height: Height,
    /// The network and its "built" test, for the first use of the beta7 post-quantum features
    /// (`None`: not asked).
    pq_features: Option<(Network, fn(PqFeature) -> bool)>,
    vault: VaultFilter,
    yed: Option<Box<dyn YedTemplateFilter>>,
    /// kogany (Yugen M5, Y10): the Yugen half, asked first (`None`: Yugen inactive).
    #[cfg(feature = "yugen")]
    yugen: Option<YugenFilter>,
}

/// kogany (Yugen M5, Y10): ycashd's Yugen checks in `TestForBlock` and the running counters
/// of `AddToBlock` (ycash6 `src/miner.cpp:605-626, 752-757` at `b5/free-movement` `d82a72002`):
/// a stale candidate is left out; a bundle reserves the bytes its payee table may add to the
/// coinbase's record run, and the reserve counts against the block size for every candidate
/// after it; once the template holds sidecar proofs, every candidate, Yugen or not, keeps the
/// block plus the proofs, the reserve and 50,000 bytes within W3, the bundles within W3 less
/// `LEAF_RESERVE` (W5); the pool balance after the template's transactions, in order, stays in
/// `[0, MAX_MONEY]`; a leaf deposit (`value_balance < 0`) may not take it above `cap(h)`. A
/// bundle's deposit that only the template's earlier transactions crowd out is not tested: the
/// block skips it (S3) and the template withholds its fee.
#[cfg(feature = "yugen")]
#[derive(Debug)]
pub struct YugenFilter {
    /// `cap(h)`: the pool cap in force at the template's height (§13.3.6).
    cap: i64,
    /// `None`: the pool state was unavailable, every Yugen candidate is left out.
    state: Option<YugenFilterState>,
    /// `nBlockSize`, from ycashd's 1,000-byte coinbase reserve (a transparent or Sapling miner),
    /// or the template's own reserve when that is larger ([`Self::reserve_block_bytes`]).
    block_size: u64,
    proof_bytes: u64,
    /// `nYugenRunBytes`: the selected bundles' record run reserve.
    run_bytes: u64,
    /// The template's sigops: those reserved before any candidate, and the kept candidates'.
    block_sigops: u32,
    /// The legacy sigops the selected bundles' record run may add to the coinbase.
    run_sigops: u32,
    w5: u64,
    /// `nYugenW5Bytes`: the selected bundles' transaction bytes (W5's byte bound).
    w5_bytes: u64,
    pool_debit: i64,
    /// The PQ coinbase rule at the template's height (pqready plan PQ-D11), `None` below step
    /// 1: the record run would pay a bundle's payees from the coinbase, so from step 2 a bundle
    /// whose payee table names a script that is not a coinbase-eligible post-quantum script is
    /// left out, and from step 1 one that names a post-quantum script of a scheme that is not
    /// active at that height, or not in use yet.
    pq_coinbase: Option<(Network, Height)>,
}

/// What [`YugenFilter`] read of the pool before selection.
#[cfg(feature = "yugen")]
#[derive(Debug)]
pub struct YugenFilterState {
    /// The pool balance after the tip.
    pub balance: i64,
    /// The candidates stale at the template's height.
    pub stale: std::collections::HashSet<transaction::Hash>,
    /// Each Yugen candidate's pool debit.
    pub debits: std::collections::HashMap<transaction::Hash, i64>,
}

/// What [`YugenFilter`] counts for a kept candidate.
#[cfg(feature = "yugen")]
#[derive(Clone, Copy, Debug, Default)]
struct YugenCounted {
    proof_bytes: u64,
    run_bytes: u64,
    run_sigops: u32,
    bundle: bool,
    debit: i64,
}

/// The sigops of `tx` as the template's selection charges them (legacy, P2SH and ycashd's
/// policy charge for `OP_CHECKPQSIG`).
#[cfg(feature = "yugen")]
fn template_sigops(tx: &VerifiedUnminedTx) -> u32 {
    tx.block_sigop_count().saturating_add(pq_sigops(tx))
}

#[cfg(feature = "yugen")]
impl YugenFilter {
    /// The filter of a template at a height where the pool cap in force is `cap`, over `state`.
    pub fn new(cap: i64, state: Option<YugenFilterState>) -> Self {
        Self {
            cap,
            state,
            block_size: 1000,
            proof_bytes: 0,
            run_bytes: 0,
            block_sigops: 0,
            run_sigops: 0,
            w5: 0,
            w5_bytes: 0,
            pool_debit: 0,
            pq_coinbase: None,
        }
    }

    /// This filter for a template at `height` on `network`, under the PQ coinbase step in
    /// force there (`Network::pq_coinbase_step`).
    pub fn with_pq_coinbase(mut self, network: &Network, height: Height) -> Self {
        self.pq_coinbase =
            (network.pq_coinbase_step(height) >= 1).then(|| (network.clone(), height));
        self
    }

    /// The bytes the template reserves for its header, transaction count and coinbase before
    /// any candidate, when more than ycashd's 1,000, and the coinbase's sigops.
    fn reserve(&mut self, bytes: u64, sigops: u32) {
        self.block_size = self.block_size.max(bytes);
        self.block_sigops = sigops;
    }

    /// `TestForBlock`'s Yugen half: `None` leaves `tx` out, else what it adds to the counters.
    fn check(&self, tx: &VerifiedUnminedTx) -> Option<YugenCounted> {
        use kogany_yugen::params::{
            BLOCK_BYTES_MAX, BLOCK_WEIGHT_MAX, LEAF_BYTES_RESERVE, LEAF_RESERVE, MAX_MONEY,
        };
        let transaction = tx.transaction.transaction();
        let size = tx.transaction.size() as u64;
        let field = transaction.yugen();
        let bundle = field.is_some_and(|f| f.is_bundle());
        // ycashd `TxRunBytesMax`: the record run a bundle may add to the coinbase, and the
        // legacy sigops of that run, which count against the block's limit as any coinbase
        // output's do (ycash6 `GetLegacySigOpCount` over the block, `src/main.cpp:3927, 6281`).
        let (run, run_sigops) = match field {
            Some(field) if bundle => {
                let decoded = kogany_yugen::bundle::decode(&field.transfer).ok()?;
                // The PQ coinbase rule (template policy over a consensus rule): the record run
                // pays the payees from the coinbase. From step 2 a coinbase pays value only to
                // post-quantum scripts, and from step 1 to none of a scheme that is not active
                // at the height, or not in use yet. The run's pays are not known here, so a
                // bundle with any such payee script is left out (ycashd `TestForBlock`,
                // `TxRunScriptsAll`, `IsPQCoinbaseSchemeUnusable`).
                if let Some((network, height)) = &self.pq_coinbase {
                    let step2 = network.pq_coinbase_step(*height) >= 2;
                    if decoded.tree.payees().iter().any(|script| {
                        let script = transparent::Script::new(script);
                        (step2 && !script.is_pq_coinbase_eligible(network, *height))
                            || network.is_pq_coinbase_scheme_unusable(*height, &script)
                    }) {
                        return None;
                    }
                }
                let sigops = decoded.tree.payees().iter().fold(0u32, |acc, script| {
                    acc.saturating_add(zakura_script::legacy_sigop_count(script))
                });
                (kogany_yugen::bundle::run_bytes_max(&decoded), sigops)
            }
            _ => (0, 0),
        };
        // The run's sigops are reserved for every candidate once a bundle is in or coming in
        // (ycashd `TestForBlock`: `nBlockSigOps + sigops + nYugenRunSigOps + TxRunSigOpsMax >=
        // MAX_BLOCK_SIGOPS` leaves the candidate out).
        if self.run_sigops.saturating_add(run_sigops) > 0
            && self
                .block_sigops
                .saturating_add(template_sigops(tx))
                .saturating_add(self.run_sigops)
                .saturating_add(run_sigops)
                >= zakura_consensus::MAX_BLOCK_SIGOPS
        {
            return None;
        }
        // W2: the reserve counts against the block size (ycashd `nBlockMaxSize`, the block
        // size limit less 1,000) for every candidate once a bundle is in or coming in.
        if self.run_bytes + run > 0
            && self.block_size + size + self.run_bytes + run
                >= zakura_chain::block::MAX_BLOCK_BYTES - 1000
        {
            return None;
        }
        let Some(field) = field else {
            // W3 for a candidate that is not Yugen's, once the template holds proofs.
            if self.proof_bytes > 0
                && self.block_size
                    + size
                    + self.proof_bytes
                    + self.run_bytes
                    + zakura_consensus::transaction::yugen_mempool::TEMPLATE_COINBASE_RESERVE
                    > BLOCK_WEIGHT_MAX
            {
                return None;
            }
            return Some(YugenCounted::default());
        };
        let txid = tx.transaction.id().mined_id();
        let state = self.state.as_ref()?;
        if state.stale.contains(&txid) {
            return None;
        }
        let pb = if bundle {
            // ycashd `TxProofBytes` over `GetProofs`: a bundle without its proofs in the
            // mempool has no sidecar entry, so a block with it would be refused (B5).
            zakura_consensus::transaction::yugen_mempool::proofs(&txid)?
                .iter()
                .map(|p| p.len() as u64)
                .sum()
        } else {
            0
        };
        if self.block_size
            + size
            + self.proof_bytes
            + pb
            + self.run_bytes
            + run
            + zakura_consensus::transaction::yugen_mempool::TEMPLATE_COINBASE_RESERVE
            > BLOCK_WEIGHT_MAX
        {
            return None;
        }
        if bundle
            && self.w5
                + size
                + pb
                + self.run_bytes
                + run
                + zakura_consensus::transaction::yugen_mempool::TEMPLATE_COINBASE_RESERVE
                > BLOCK_WEIGHT_MAX - LEAF_RESERVE as u64
        {
            return None;
        }
        // W5's byte bound, as consensus tests it (`bad-yugen-bundle-weight-w5`): the bundles'
        // transaction bytes and the run within `BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE`.
        if bundle
            && self.w5_bytes + size + self.run_bytes + run
                > BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE as u64
        {
            return None;
        }
        let debit = *state.debits.get(&txid)?;
        let nb = state
            .balance
            .saturating_sub(self.pool_debit)
            .saturating_sub(debit);
        if !(0..=MAX_MONEY).contains(&nb) {
            return None;
        }
        // ycashd `DepositsFit` for a leaf: a deposit is a transfer with `value_balance < 0`,
        // as consensus tests it (its net debit is not negative when its fee is larger).
        if !bundle
            && kogany_yugen::leaf::decode_transfer(&field.transfer)
                .is_ok_and(|t| t.value_balance < 0)
            && nb > self.cap
        {
            return None;
        }
        Some(YugenCounted {
            proof_bytes: pb,
            run_bytes: run,
            run_sigops,
            bundle,
            debit,
        })
    }

    /// `AddToBlock`'s Yugen counters.
    fn commit(&mut self, tx: &VerifiedUnminedTx, counted: YugenCounted) {
        let size = tx.transaction.size() as u64;
        self.block_size += size;
        self.proof_bytes += counted.proof_bytes;
        self.run_bytes += counted.run_bytes;
        self.block_sigops = self.block_sigops.saturating_add(template_sigops(tx));
        self.run_sigops = self.run_sigops.saturating_add(counted.run_sigops);
        if counted.bundle {
            self.w5 += size + counted.proof_bytes;
            self.w5_bytes += size;
        }
        self.pool_debit = self.pool_debit.saturating_add(counted.debit);
    }
}

/// The vault half of the template filter.
enum VaultFilter {
    /// Vault is not active at the template's height (ycashd builds no `TemplateRun` there).
    Inactive,
    /// Vault is active but no set state is available: every candidate that touches the
    /// primitive is left out, so a template never carries an unchecked act.
    Unavailable,
    /// ycashd's `TemplateRun`: the running set state of the template.
    Running {
        state: Box<SetState>,
        rules: Rules<'static>,
        /// kogany (W5-f): the registered module table's ancestor hashes, if known.
        block_hash_at: Option<Arc<dyn Fn(i64) -> Option<Hash32> + Send + Sync>>,
    },
}

impl std::fmt::Debug for TemplateFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let vault = match self.vault {
            VaultFilter::Inactive => "inactive",
            VaultFilter::Unavailable => "unavailable",
            VaultFilter::Running { .. } => "running",
        };
        f.debug_struct("TemplateFilter")
            .field("height", &self.height)
            .field("vault", &vault)
            .field("yed", &self.yed.is_some())
            .finish()
    }
}

impl TemplateFilter {
    /// The filter of a template at `height` on the parent `parent`, from the node's hooks.
    pub async fn prepare(
        network: &Network,
        height: Height,
        parent: block::Hash,
        hooks: &dyn YcashMining,
    ) -> Self {
        let vault = if !network.is_vault_active(height) {
            VaultFilter::Inactive
        } else {
            match (
                zakura_state::vault::vault_network_params(network),
                hooks.vault_state(parent).await,
            ) {
                (Some(params), Some(state)) => {
                    let mut rules = params.rules();
                    let modules = hooks.vault_modules(parent).await;
                    if let Some(m) = &modules {
                        rules.modules = m.table;
                    }
                    VaultFilter::Running {
                        state: Box::new(Arc::unwrap_or_clone(state)),
                        rules,
                        block_hash_at: modules.map(|m| m.block_hash_at),
                    }
                }
                _ => {
                    tracing::debug!(
                        ?height,
                        "Vault is active but its set state is unavailable: \
                         the template leaves out every vault transaction"
                    );
                    VaultFilter::Unavailable
                }
            }
        };
        Self {
            height,
            pq_features: Some((network.clone(), PqFeature::is_built)),
            vault,
            yed: hooks.yed_template_filter(height, parent).await,
            #[cfg(feature = "yugen")]
            yugen: None,
        }
    }

    /// kogany (Yugen, template policy): the bytes (header, transaction count, coinbase) and
    /// the coinbase sigops the template reserves before any candidate, which the Yugen half's
    /// size and sigop tests start from.
    #[cfg(feature = "yugen")]
    pub fn reserve(&mut self, bytes: u64, sigops: u32) {
        if let Some(yugen) = self.yugen.as_mut() {
            yugen.reserve(bytes, sigops);
        }
    }

    /// kogany (Yugen M5, Y10): this filter with its Yugen half.
    #[cfg(feature = "yugen")]
    pub fn with_yugen(mut self, yugen: Option<YugenFilter>) -> Self {
        self.yugen = yugen;
        self
    }

    /// A filter with the vault half running over `state` under `rules` (`None`: Vault inactive)
    /// and the YED half `yed`.
    #[cfg(test)]
    pub fn new(
        height: Height,
        vault: Option<(SetState, Rules<'static>)>,
        yed: Option<Box<dyn YedTemplateFilter>>,
    ) -> Self {
        Self {
            height,
            pq_features: None,
            vault: match vault {
                Some((state, rules)) => VaultFilter::Running {
                    state: Box::new(state),
                    rules,
                    block_hash_at: None,
                },
                None => VaultFilter::Inactive,
            },
            yed,
            #[cfg(feature = "yugen")]
            yugen: None,
        }
    }

    /// A filter of a template at `height` where Vault is active and its state unavailable.
    #[cfg(test)]
    pub fn unavailable(height: Height) -> Self {
        Self {
            height,
            pq_features: None,
            vault: VaultFilter::Unavailable,
            yed: None,
            #[cfg(feature = "yugen")]
            yugen: None,
        }
    }

    /// This filter asking the first use of the post-quantum features on `network`, with `built`
    /// in place of [`PqFeature::is_built`].
    #[cfg(test)]
    pub fn with_pq_features(mut self, network: &Network, built: fn(PqFeature) -> bool) -> Self {
        self.pq_features = Some((network.clone(), built));
        self
    }

    /// The running set state, `None` unless the vault half runs.
    #[cfg(test)]
    pub fn vault_state(&self) -> Option<&SetState> {
        match &self.vault {
            VaultFilter::Running { state, .. } => Some(state),
            _ => None,
        }
    }

    /// `TestForBlock`'s Yugen checks (kogany Yugen M5, Y10), vault trial, the YED filter and
    /// the vault commit (`src/miner.cpp:555-609`): keep `tx` and apply its effect, or skip it and
    /// change nothing.
    pub fn keep(&mut self, tx: &VerifiedUnminedTx) -> bool {
        // ycash6 `src/miner.cpp`, `PQFeatureRelayRefusal`: a transaction the pool held from before
        // a reorganisation is not mined below the first-use height.
        if let Some((network, built)) = &self.pq_features {
            if let Some(reason) = pq_feature_relay_refusal_if(
                tx.transaction.transaction(),
                &tx.spent_outputs,
                network,
                self.height,
                *built,
            ) {
                tracing::debug!(
                    txid = ?tx.transaction.id().mined_id(),
                    reason,
                    "template filter: skipping a candidate"
                );
                return false;
            }
        }
        #[cfg(feature = "yugen")]
        let yugen = match &self.yugen {
            Some(filter) => match filter.check(tx) {
                Some(counted) => Some(counted),
                None => {
                    tracing::debug!(
                        txid = ?tx.transaction.id().mined_id(),
                        "template filter: skipping a candidate (Yugen: stale, size, weight, turnstile or cap)"
                    );
                    return false;
                }
            },
            None => None,
        };
        let keep = self.keep_vault_and_yed(tx);
        #[cfg(feature = "yugen")]
        if keep {
            if let (Some(filter), Some(counted)) = (self.yugen.as_mut(), yugen) {
                filter.commit(tx, counted);
            }
        }
        keep
    }

    fn keep_vault_and_yed(&mut self, tx: &VerifiedUnminedTx) -> bool {
        let height = i64::from(self.height.0);
        let delta = match &self.vault {
            VaultFilter::Inactive => None,
            VaultFilter::Unavailable => {
                if touches_primitive(tx, None) {
                    tracing::debug!(
                        txid = ?tx.transaction.id().mined_id(),
                        "template filter: skipping a vault candidate, the set state is unavailable"
                    );
                    return false;
                }
                None
            }
            VaultFilter::Running {
                state,
                rules,
                block_hash_at,
            } => {
                let hashes = block_hash_at.clone();
                let hash_at = move |h: i64| hashes.as_ref().and_then(|f| f(h));
                let rules = &Rules {
                    block_hashes: block_hash_at.is_some().then_some(&hash_at as _),
                    ..*rules
                };
                let Some(coins) = TemplateCoins::new(tx, state, height, rules.activation_height)
                else {
                    // The spent outputs are not all known: a candidate the primitive cannot
                    // evaluate is left out; any other is a no-op for the primitive.
                    if touches_primitive(tx, Some(state)) {
                        tracing::debug!(
                            txid = ?tx.transaction.id().mined_id(),
                            spent_outputs = tx.spent_outputs.len(),
                            "template filter: skipping a vault candidate whose spent outputs are unknown"
                        );
                        return false;
                    }
                    if self.yed.as_mut().is_some_and(|yed| !yed.keep(tx)) {
                        return false;
                    }
                    return true;
                };
                let vtx = vault_tx(
                    tx.transaction.transaction(),
                    &tx.transaction.id().mined_id(),
                );
                match check_tx(state.as_ref(), &vtx, height, &coins, rules) {
                    Ok(delta) => Some(delta),
                    Err(reject) => {
                        tracing::debug!(
                            txid = ?tx.transaction.id().mined_id(),
                            ?height,
                            reason = reject.reason(),
                            "template filter: skipping a candidate the vault rules refuse"
                        );
                        return false;
                    }
                }
            }
        };

        if self.yed.as_mut().is_some_and(|yed| !yed.keep(tx)) {
            return false;
        }

        if let (Some(delta), VaultFilter::Running { state, .. }) = (delta, &mut self.vault) {
            state.apply(&delta);
        }
        true
    }
}

/// Does `tx` touch the vault primitive: an act, a vault or intent output (or a malformed one),
/// a spend of a vault or intent, or (with the state) a spend of an indexed template output or
/// bond?
fn touches_primitive(tx: &VerifiedUnminedTx, state: Option<&SetState>) -> bool {
    let transaction = tx.transaction.transaction();
    let template_shaped = |spk: &[u8]| {
        !matches!(match_vault(spk), Shape::NotTemplate)
            || !matches!(match_intent(spk), Shape::NotTemplate)
    };
    if transaction.outputs().iter().any(|o| {
        let spk = o.lock_script.as_raw_bytes();
        is_act_output(spk) || template_shaped(spk)
    }) {
        return true;
    }
    if tx.spent_outputs.iter().any(|o| {
        let spk = o.lock_script.as_raw_bytes();
        parse_vault(spk).is_some() || parse_intent(spk).is_some()
    }) {
        return true;
    }
    let Some(state) = state else {
        return false;
    };
    transaction.inputs().iter().any(|input| {
        input.outpoint().is_some_and(|op| {
            let op = vault_outpoint(&op);
            state.bond(&op).is_some() || state.template_out(&op).is_some()
        })
    })
}

/// The coins a candidate spends, as the vault rules read them (ycashd's `ViewCoinAccessor` over
/// the tip and the mempool at the template's height).
///
/// Script and value come from the mempool's spent outputs. Only a template coin's height is
/// read by the rules: an indexed template output's is its record's (a template output created
/// earlier in this template is indexed at the template's height by then), and a template-shaped
/// coin outside the index predates the activation height (every valid vault or intent output
/// from activation on is indexed), so it gets the height below it, which S-0 refuses.
struct TemplateCoins {
    coins: Vec<(OutPoint, SpentCoin)>,
}

impl TemplateCoins {
    /// `None` unless every transparent input of `tx` has its spent output.
    fn new(
        tx: &VerifiedUnminedTx,
        state: &SetState,
        height: i64,
        activation_height: i64,
    ) -> Option<Self> {
        let transaction = tx.transaction.transaction();
        let mut coins = Vec::new();
        for (i, input) in transaction.inputs().iter().enumerate() {
            let Some(outpoint) = input.outpoint() else {
                continue;
            };
            let spent = tx.spent_outputs.get(i)?;
            let op = vault_outpoint(&outpoint);
            let script_pubkey = spent.lock_script.as_raw_bytes().to_vec();
            let coin_height = match state.template_out(&op) {
                Some(record) => record.height,
                None if parse_vault(&script_pubkey).is_some()
                    || parse_intent(&script_pubkey).is_some() =>
                {
                    activation_height.saturating_sub(1)
                }
                None => height,
            };
            coins.push((
                op,
                SpentCoin {
                    script_pubkey,
                    value: spent.value.zatoshis(),
                    height: coin_height,
                },
            ));
        }
        Some(Self { coins })
    }
}

impl CoinAccessor for TemplateCoins {
    fn spent_coin(&self, prevout: &OutPoint) -> Option<SpentCoin> {
        self.coins
            .iter()
            .find(|(op, _)| op == prevout)
            .map(|(_, coin)| coin.clone())
    }
}

/// A Zakura outpoint in the vault crate's byte form (txid in internal order), as
/// `zakura_state`'s `vault_outpoint` converts it.
fn vault_outpoint(outpoint: &transparent::OutPoint) -> OutPoint {
    OutPoint {
        txid: Hash32(outpoint.hash.0),
        n: outpoint.index,
    }
}

/// The vault rules' view of a Zakura transaction, as `zakura_state`'s `vault_tx` builds it for
/// blocks (`service/finalized_state/zakura_db/vault.rs`).
fn vault_tx(tx: &Transaction, txid: &transaction::Hash) -> VaultTx {
    let inputs = tx
        .inputs()
        .iter()
        .map(|input| match input {
            transparent::Input::PrevOut {
                outpoint,
                unlock_script,
                ..
            } => VaultTxIn {
                prevout: vault_outpoint(outpoint),
                script_sig: unlock_script.as_raw_bytes().to_vec(),
            },
            transparent::Input::Coinbase { .. } => VaultTxIn {
                prevout: OutPoint {
                    txid: Hash32::ZERO,
                    n: u32::MAX,
                },
                script_sig: Vec::new(),
            },
        })
        .collect();
    let outputs = tx
        .outputs()
        .iter()
        .map(|output| VaultTxOut {
            value: output.value.zatoshis(),
            script_pubkey: output.lock_script.as_raw_bytes().to_vec(),
        })
        .collect();
    VaultTx {
        txid: Hash32(txid.0),
        coinbase: tx.is_coinbase(),
        inputs,
        outputs,
    }
}

/// The `depends` field of each template transaction, as ycashd computes it
/// (`src/rpc/mining.cpp:743-766`): for every transparent input whose previous output is created
/// by a transaction earlier in the block, that transaction's index in the block, where the
/// coinbase is index 0, so the first `transactions` entry is 1. One entry per such input, in
/// input order. Template policy only.
pub fn fill_depends(
    templates: &mut [super::TransactionTemplate<zakura_chain::amount::NonNegative>],
    txs: &[&zakura_chain::transaction::Transaction],
) {
    let mut index: std::collections::HashMap<zakura_chain::transaction::Hash, u16> =
        std::collections::HashMap::new();
    for (i, (template, tx)) in templates.iter_mut().zip(txs).enumerate() {
        template.depends = tx
            .inputs()
            .iter()
            .filter_map(|input| input.outpoint())
            .filter_map(|outpoint| index.get(&outpoint.hash).copied())
            .collect();
        index.insert(template.hash, u16::try_from(i + 1).unwrap_or(u16::MAX));
    }
}
