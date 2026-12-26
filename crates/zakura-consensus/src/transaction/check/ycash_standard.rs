// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash relay standardness, before and from the Vault upgrade (kogany W6-a `standardness`).
//!
//! On a Ycash network these functions replace Zakura's `IsStandardTx` / `AreInputsStandard`
//! ports ([`super::are_inputs_standard`], the mempool storage's `reject_if_non_standard_tx`);
//! Zcash networks (the feature-off build) keep those untouched. They are ported by meaning from
//! ycashd 6.22 (`ycash6` at `65cb4ae0f`), `src/policy/policy.cpp`, `src/script/standard.cpp` and
//! the `AcceptToMemoryPool` hooks in `src/main.cpp`:
//!
//! - [`is_standard_tx`] (`IsStandardTx`, at the next block's height): the scriptSig bound
//!   becomes [`MAX_STANDARD_PQ_SCRIPTSIG`] from PQREADY (every input; [`are_inputs_standard`]
//!   re-checks [`MAX_STANDARD_SCRIPTSIG`] for non-PQ prevouts, F-6); a `YV` act `OP_RETURN` may
//!   carry up to [`MAX_VAULT_ACT_BYTES`] from Vault (the carrier limit is height-dependent); V
//!   and I outputs are standard only from Vault, TX_PQPKH and TX_PQCHANNEL outputs only from
//!   PQREADY, and scheme-2 (Falcon) ones
//!   only from the Falcon height (A-1); TX_PQPKH / TX_PQCHANNEL dust prices the real PQ spend
//!   ([`pq_dust_threshold`], review A F8); bare multisig up to x-of-3 is standard
//!   (`-permitbaremultisig` defaults to true on ycashd, where Zakura refuses it);
//! - [`are_inputs_standard`] (`AreInputsStandard`): TX_PQPKH spends need exactly `s + p + 2`
//!   pushes (A-14), TX_PQCHANNEL spends `s + p + 4` (cooperative) or `s + p + 3` (refund), and a
//!   V/I input's scriptSig carries no more than its selector's branch consumes
//!   ([`is_standard_template_script_sig`], audit 01/V-4); a P2SH redeem script's
//!   `OP_CHECKPQSIG` costs [`kogany_pq::SIGOP_COST`] policy sigops (R-B2);
//! - [`pq_sig_op_count`] (`GetPQSigOpCount`): the policy sigops `AcceptToMemoryPool` adds to
//!   `MAX_STANDARD_TX_SIGOPS`;
//! - [`find_vault_template_input`], [`is_vault_set_state_script_error`] and
//!   [`vault_template_fails_on_set_state`]: `AcceptToMemoryPool`'s classification of a failed
//!   template-input script as set-state-dependent (DoS 0, audit 07/F-1), for the tip re-check
//!   (W6-c) to wire into the verifier's error scoring;
//! - [`require_standard`]: `chainparams.RequireStandard()`, which regtest turns off unless the
//!   mempool says otherwise (`-acceptnonstdtxn=0`).
//!
//! The standard script verification flags (`STANDARD_SCRIPT_VERIFY_FLAGS`, applied in every
//! mempool, regtest included) are [`zakura_script::standard_script_flags`]; the mempool storage
//! runs them through [`standard_script_check`].

use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};

use kogany_vault::{
    act::{is_act_output, RECOVERABLE_SIG_SIZE},
    state::StateRead,
    template::{
        parse_intent, parse_selector, parse_template_spend, parse_vault, IntentParams,
        TemplateParams, VaultParams, ROLE_CANCEL, ROLE_UNLOCK, SEL_APP, SEL_OWNER, SEL_RELEASED,
        SEL_UNLOCK,
    },
    PqOwner, SetId,
};
use kogany_yellowback::codecs::script::{match_pq_channel, PqChannelParams};
use zakura_chain::{
    block::Height,
    parameters::{Network, NetworkUpgrade, PqFeature},
    transaction::Transaction,
    transparent::{self, PqKeyId},
};
use zakura_script::Sigops;

use super::{pq_multisig_standard, pq_shared_standard};
use zcash_script::{
    interpreter,
    script::{self, Evaluable as _},
    solver,
};

use super::{ycash_standard_script_kind, YcashScriptKind, MAX_P2SH_SIGOPS};

/// `MAX_VAULT_ACT_BYTES` (ycash6 `policy/policy.h`): the largest `YV` act `OP_RETURN`
/// scriptPubKey relayed once the Vault upgrade is active (plan §15.5).
pub const MAX_VAULT_ACT_BYTES: usize = 1_200;

/// `MAX_STANDARD_PQ_SCRIPTSIG`: the largest standard scriptSig of an input spending TX_PQPKH,
/// TX_PQCHANNEL or a vault template once Vault is active (an SLH-DSA spend is 7,939 bytes).
pub const MAX_STANDARD_PQ_SCRIPTSIG: usize = 9_000;

/// `MAX_STANDARD_SCRIPTSIG`: the largest standard scriptSig of every other input.
pub const MAX_STANDARD_SCRIPTSIG: usize = 1_650;

/// `MAX_OP_RETURN_RELAY` (ycash6 `script/standard.h`): the default `-datacarriersize`.
pub const MAX_OP_RETURN_RELAY: usize = 83;

/// `ONE_THIRD_DUST_THRESHOLD_RATE` (ycash6 `policy/policy.h`), zatoshis per 1,000 bytes.
pub const ONE_THIRD_DUST_THRESHOLD_RATE: u64 = 100;

/// `MAX_STANDARD_TX_SIGOPS` (ycash6 `policy/policy.h`): `MAX_BLOCK_SIGOPS / 5`.
pub const MAX_STANDARD_TX_SIGOPS: u32 = 4_000;

/// `MAX_SCRIPT_ELEMENT_SIZE`: the largest push `EvalScript` accepts.
const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;

/// `MAX_STACK_SIZE`: the deepest stack `EvalScript` accepts.
const MAX_STACK_SIZE: usize = 1_000;

/// `MAX_SCRIPT_SIZE`: the longest script `EvalScript` runs; longer is unspendable.
const MAX_SCRIPT_SIZE: usize = 10_000;

/// The serialized size of the input that spends a P2PKH output, `CTxOut::GetDustThreshold`'s
/// assumption.
const P2PKH_SPEND_INPUT_SIZE: usize = 148;

const OP_0: u8 = 0x00;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_1NEGATE: u8 = 0x4f;
const OP_RESERVED: u8 = 0x50;
const OP_1: u8 = 0x51;
pub(super) const OP_16: u8 = 0x60;
const OP_RETURN: u8 = 0x6a;
pub(super) const OP_CHECKPQSIG: u8 = 0xc2;

// ---- the node's relay configuration -------------------------------------------------------

/// `!RequireStandard()` on regtest: true (ycashd's `-acceptnonstdtxn` default there) unless the
/// mempool was configured with `accept_non_standard = false`.
static REGTEST_ACCEPT_NON_STANDARD: AtomicBool = AtomicBool::new(true);

/// `nMaxDatacarrierBytes`: the mempool's configured `max_datacarrier_bytes`.
static MAX_DATACARRIER_BYTES: AtomicUsize = AtomicUsize::new(MAX_OP_RETURN_RELAY);

/// Records the mempool's `accept_non_standard` and `max_datacarrier_bytes` for the transaction
/// verifier, which checks standard inputs before script verification where [`require_standard`]
/// holds, and names a non-standard output before some of its own refusals (ycashd's
/// `fRequireStandard` and `nMaxDatacarrierBytes` are process-wide too). Called when the mempool
/// storage is created for its network.
pub fn configure_relay_policy(regtest_accept_non_standard: bool, max_datacarrier_bytes: usize) {
    REGTEST_ACCEPT_NON_STANDARD.store(regtest_accept_non_standard, Ordering::Relaxed);
    MAX_DATACARRIER_BYTES.store(max_datacarrier_bytes, Ordering::Relaxed);
}

/// The node's relay knobs, as [`configure_relay_policy`] recorded them; ycashd's defaults before.
pub fn configured_relay_policy() -> RelayPolicy {
    RelayPolicy {
        max_datacarrier_bytes: MAX_DATACARRIER_BYTES.load(Ordering::Relaxed),
        ..RelayPolicy::default()
    }
}

/// `chainparams.RequireStandard()`: always on mainnet and testnet; on regtest only when the
/// mempool was configured with `accept_non_standard = false`.
pub fn require_standard(network: &Network) -> bool {
    !network.is_regtest() || !REGTEST_ACCEPT_NON_STANDARD.load(Ordering::Relaxed)
}

/// The relay knobs [`is_standard_tx`] reads (ycashd's globals).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayPolicy {
    /// `nMaxDatacarrierBytes` (`-datacarriersize`, default [`MAX_OP_RETURN_RELAY`]).
    pub max_datacarrier_bytes: usize,
    /// `fAcceptDatacarrier` (`-datacarrier`, default true).
    pub accept_datacarrier: bool,
    /// `fIsBareMultisigStd` (`-permitbaremultisig`, default true).
    pub permit_bare_multisig: bool,
}

impl Default for RelayPolicy {
    fn default() -> Self {
        Self {
            max_datacarrier_bytes: MAX_OP_RETURN_RELAY,
            accept_datacarrier: true,
            permit_bare_multisig: true,
        }
    }
}

// ---- script helpers -------------------------------------------------------------------------

/// One opcode of `script` at `pos`: `(opcode, push data, next position)`; `None` when the push
/// runs past the end (`CScript::GetOp` failing).
pub(super) fn get_op(script: &[u8], pos: usize) -> Option<(u8, &[u8], usize)> {
    let op = *script.get(pos)?;
    let pos = pos.checked_add(1)?;
    let (len, pos) = match op {
        0x01..=0x4b => (usize::from(op), pos),
        OP_PUSHDATA1 => (usize::from(*script.get(pos)?), pos.checked_add(1)?),
        OP_PUSHDATA2 => {
            let b = script.get(pos..pos.checked_add(2)?)?;
            (
                usize::from(u16::from_le_bytes([b[0], b[1]])),
                pos.checked_add(2)?,
            )
        }
        OP_PUSHDATA4 => {
            let b = script.get(pos..pos.checked_add(4)?)?;
            let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            (usize::try_from(n).ok()?, pos.checked_add(4)?)
        }
        _ => (0, pos),
    };
    let end = pos.checked_add(len)?;
    Some((op, script.get(pos..end)?, end))
}

/// The stack `EvalScript(stack, scriptSig, SCRIPT_VERIFY_NONE, BaseSignatureChecker())` leaves
/// for a push-only script, or `None` where it fails: a push above 520 bytes, more than 1,000
/// stack items, an executed `OP_RESERVED`, a non-push opcode, a truncated push or a script above
/// 10,000 bytes.
pub fn push_only_stack(script: &[u8]) -> Option<Vec<Vec<u8>>> {
    if script.len() > MAX_SCRIPT_SIZE {
        return None;
    }
    let mut stack = Vec::new();
    let mut pos = 0;
    while pos < script.len() {
        let (op, data, next) = get_op(script, pos)?;
        pos = next;
        let item = match op {
            OP_0..=OP_PUSHDATA4 => {
                if data.len() > MAX_SCRIPT_ELEMENT_SIZE {
                    return None;
                }
                data.to_vec()
            }
            OP_1NEGATE => vec![0x81],
            OP_RESERVED => return None,
            OP_1..=OP_16 => vec![op - (OP_1 - 1)],
            _ => return None,
        };
        stack.push(item);
        if stack.len() > MAX_STACK_SIZE {
            return None;
        }
    }
    Some(stack)
}

/// `GetPQSigOpCount(script)`: [`kogany_pq::SIGOP_COST`] for each `OP_CHECKPQSIG` opcode and
/// [`pq_multisig_standard::PQ_MULTISIG_SIGOP_COST`] for each `OP_CHECKPQMULTISIG` (not inside a
/// push), up to the first unparsable opcode; `OP_CHECKPQMULTISIG` costs nothing while the forms
/// of Falcon multisig are not built (ycash6 `PQMultisigOpcodeSigOps`).
pub fn pq_sig_op_count_script(script: &[u8]) -> u32 {
    if multisig_forms() {
        return pq_multisig_standard::pq_sig_op_count_script(script);
    }
    let mut n: u32 = 0;
    let mut pos = 0;
    while let Some((op, _, next)) = get_op(script, pos) {
        if op == OP_CHECKPQSIG {
            n = n.saturating_add(kogany_pq::SIGOP_COST);
        }
        pos = next;
    }
    n
}

/// `GetPQSigOpCount(tx, view)`: the policy sigops of `OP_CHECKPQSIG` in what each input
/// executes: its scriptSig, the spent scriptPubKey and, for P2SH, the redeem script (the
/// scriptSig's last push, when the scriptSig is push-only). `spent_outputs` is in input order;
/// an input without its spent output counts its scriptSig only.
///
/// A spend of a Falcon multisig output whose scriptSig names its policy costs `20k` in place of
/// its spent script's count (ycash6 `PQMultisigInputSigOps`), and a member of a shared signature
/// group costs nothing: its leader's scriptSig is counted (ycash6 `PQSharedPolicyRoles`).
///
/// The one place where a new kind of post-quantum signature check adds its policy cost: the
/// verifier's limit ([`mempool_sig_op_count`]), the mempool storage's limit (`zakurad`
/// `ycash_policy.rs`) and the block template (`zakura-rpc` `get_block_template/ycash.rs`,
/// `pq_sigops`) all call it. A block's consensus count is another function and holds none of it.
pub fn pq_sig_op_count(tx: &Transaction, spent_outputs: &[transparent::Output]) -> u32 {
    if tx.is_coinbase() {
        return 0;
    }
    let roles = shared_policy_roles(tx, spent_outputs);
    let multisig = multisig_forms();
    let mut n: u32 = 0;
    for (i, input) in tx.inputs().iter().enumerate() {
        let transparent::Input::PrevOut { unlock_script, .. } = input else {
            continue;
        };
        if is_shared_member(&roles, i) {
            continue;
        }
        let script_sig = unlock_script.as_raw_bytes();
        n = n.saturating_add(pq_sig_op_count_script(script_sig));
        let Some(spent) = spent_outputs.get(i) else {
            continue;
        };
        let prev = spent.lock_script.as_raw_bytes();
        if multisig {
            n = n.saturating_add(pq_multisig_standard::spent_script_sig_op_count(
                script_sig, prev,
            ));
            continue;
        }
        n = n.saturating_add(pq_sig_op_count_script(prev));
        if is_pay_to_script_hash(prev) {
            if let Some(redeem) = last_push_if_push_only(script_sig) {
                n = n.saturating_add(pq_sig_op_count_script(redeem));
            }
        }
    }
    n
}

/// The shared-signature role of each input of `tx`, in input order, as ycash6's relay policy
/// asks them (`PQSharedPolicyRoles`): empty unless shared signatures are built, `spent_outputs`
/// has the coin of every input and the consensus rule finds a group.
fn shared_policy_roles(
    tx: &Transaction,
    spent_outputs: &[transparent::Output],
) -> Vec<zakura_script::PqShareRole> {
    if !pq_built()(PqFeature::Shared) || spent_outputs.len() != tx.inputs().len() {
        return Vec::new();
    }
    zakura_script::pq_share_roles(tx, spent_outputs).unwrap_or_default()
}

/// Input `i` is a member of a shared signature group: AreInputsStandard and GetPQSigOpCount skip
/// it, its leader's scriptSig stands for it. An input past the end of `roles` has no role.
fn is_shared_member(roles: &[zakura_script::PqShareRole], i: usize) -> bool {
    roles.get(i) == Some(&zakura_script::PqShareRole::Member)
}

/// `CScript::IsPayToScriptHash`: exactly `OP_HASH160 <20 bytes> OP_EQUAL`.
pub(super) fn is_pay_to_script_hash(script: &[u8]) -> bool {
    matches!(script, [0xa9, 0x14, .., 0x87] if script.len() == 23)
}

/// The data of a push-only script's last opcode (empty for `OP_n`), as `GetSigOpCount(scriptSig)`
/// reads the redeem script; `None` when an opcode fails to parse or is above `OP_16`.
pub(super) fn last_push_if_push_only(script: &[u8]) -> Option<&[u8]> {
    let mut last: &[u8] = &[];
    let mut pos = 0;
    while pos < script.len() {
        let (op, data, next) = get_op(script, pos)?;
        if op > OP_16 {
            return None;
        }
        last = data;
        pos = next;
    }
    Some(last)
}

/// `CScript::IsUnspendable`: begins with `OP_RETURN`, or is longer than 10,000 bytes.
fn is_unspendable(script: &[u8]) -> bool {
    script.first() == Some(&OP_RETURN) || script.len() > MAX_SCRIPT_SIZE
}

// ---- output kinds ---------------------------------------------------------------------------

/// ycash6 `Solver`'s kind of a scriptPubKey (`txnouttype`), with its parameters.
pub enum TxOutType {
    /// A kind the `zcash_script` solver recognises (P2PK with a valid key size, P2PKH, P2SH,
    /// multisig, `OP_RETURN` data).
    Solver(solver::ScriptKind),
    /// TX_PQPKH.
    PqPubKeyHash(PqKeyId),
    /// TX_PQMULTISIG: `20 <policyHash:32> 52 c3`, while the forms of Falcon multisig are built.
    PqMultisig(transparent::pq_multisig::PqMultisigId),
    /// TX_PQCHANNEL (quantum spec D-Q-19).
    PqChannel(PqChannelParams),
    /// TX_VAULT: a vault V (exact template).
    Vault(VaultParams),
    /// TX_VAULT_INTENT: an intent I (exact template).
    Intent(IntentParams),
}

impl TxOutType {
    /// ycash6's `GetTxnOutputType` name.
    pub fn as_str(&self) -> &'static str {
        match self {
            TxOutType::Solver(kind) => kind.as_str(),
            TxOutType::PqPubKeyHash(_) => "pqpubkeyhash",
            TxOutType::PqMultisig(_) => "pqmultisig",
            TxOutType::PqChannel(_) => "pqchannel",
            TxOutType::Vault(_) => "vault",
            TxOutType::Intent(_) => "vaultintent",
        }
    }

    /// The post-quantum kinds (TX_PQPKH, TX_PQCHANNEL, V, I): TX_PQPKH and TX_PQCHANNEL are
    /// standard from PQREADY, V and I from Vault. Also the
    /// spends that may carry [`MAX_STANDARD_PQ_SCRIPTSIG`].
    pub fn is_pq(&self) -> bool {
        !matches!(self, TxOutType::Solver(_))
    }

    /// `PQScriptScheme`: the owner or holder scheme of a TX_PQPKH, TX_PQCHANNEL, V or I.
    pub fn pq_scheme(&self) -> Option<u8> {
        match self {
            TxOutType::Solver(_) => None,
            TxOutType::PqPubKeyHash(id) => Some(id.scheme),
            // its keys' scheme (ycash6 `PQScriptScheme`)
            TxOutType::PqMultisig(_) => Some(kogany_pq::Scheme::FnDsa512.byte()),
            TxOutType::PqChannel(cp) => Some(cp.client.scheme),
            TxOutType::Vault(vp) => Some(vp.owner.scheme),
            TxOutType::Intent(ip) => Some(ip.owner.scheme),
        }
    }
}

/// ycash6 `Solver`: the standard templates, then TX_PQPKH, TX_PQCHANNEL, V and I (disjoint
/// shapes). `None` is TX_NONSTANDARD. The `OP_RETURN` size is not checked here (`IsStandard`
/// does).
pub fn solver(spk: &transparent::Script) -> Option<TxOutType> {
    // TX_PQPKH, with scheme 3 while Bonsai is built (ycash6 `MatchPayToPQKeyHash`)
    if let Some(id) = spk.pq_plain_key_id_if(pq_built()) {
        return Some(TxOutType::PqPubKeyHash(id));
    }
    if let Some(kind) = ycash_standard_script_kind(spk) {
        return Some(match kind {
            YcashScriptKind::Solver(kind) => TxOutType::Solver(kind),
            YcashScriptKind::PqPubKeyHash(id) => TxOutType::PqPubKeyHash(id),
        });
    }
    if multisig_forms() {
        if let Some(id) = spk.pq_multisig_id() {
            return Some(TxOutType::PqMultisig(id));
        }
    }
    let bytes = spk.as_raw_bytes();
    if let Some(cp) = match_pq_channel(bytes) {
        return Some(TxOutType::PqChannel(cp));
    }
    if let Some(vp) = parse_vault(bytes) {
        return Some(TxOutType::Vault(vp));
    }
    parse_intent(bytes).map(TxOutType::Intent)
}

/// `ScriptSigArgsExpected` for the solver kinds (the PQ and template kinds are -1: checked by
/// [`are_inputs_standard`] itself).
fn script_sig_args_expected(kind: &TxOutType) -> Option<usize> {
    match kind {
        TxOutType::Solver(kind) => super::script_sig_args_expected(kind),
        _ => None,
    }
}

// ---- dust -----------------------------------------------------------------------------------

/// `CFeeRate(rate_per_k).GetFee(size)`: `rate * size / 1000`, the rate itself when that rounds
/// to zero.
pub fn fee_at_rate(rate_per_k: u64, size: usize) -> u64 {
    let size = u64::try_from(size).unwrap_or(u64::MAX);
    let fee = rate_per_k.saturating_mul(size) / 1_000;
    if fee == 0 && rate_per_k > 0 {
        rate_per_k
    } else {
        fee
    }
}

/// `GetSerializeSize(txout, SER_DISK, 0)`: value, compact size and script.
fn output_serialized_size(output: &transparent::Output) -> usize {
    let len = output.lock_script.as_raw_bytes().len();
    let compact = match len {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        _ => 5,
    };
    8usize.saturating_add(compact).saturating_add(len)
}

/// `CTxOut::GetDustThreshold`: 3 × the fee of the output plus a 148-byte spend at
/// [`ONE_THIRD_DUST_THRESHOLD_RATE`]; 0 for an unspendable output.
pub fn dust_threshold(output: &transparent::Output) -> u64 {
    if is_unspendable(output.lock_script.as_raw_bytes()) {
        return 0;
    }
    let size = output_serialized_size(output).saturating_add(P2PKH_SPEND_INPUT_SIZE);
    fee_at_rate(ONE_THIRD_DUST_THRESHOLD_RATE, size).saturating_mul(3)
}

/// `PQStackPushes(scheme)`: `s + p + 2`, the pushes of a post-quantum owner or holder stack
/// `<sig_1>..<sig_s> <s> <pk_1>..<pk_p> <p>`; 0 for an unregistered scheme.
pub fn pq_stack_pushes(scheme: u8) -> usize {
    pq_chunks(scheme).map_or(0, |(s, p)| s.saturating_add(p).saturating_add(2))
}

/// `(s, p)`: the chunk counts of a scheme's signature (with its hash-type byte) and key.
fn pq_chunks(scheme: u8) -> Option<(usize, usize)> {
    let sig = kogany_pq::sig_size(scheme);
    let pk = kogany_pq::pubkey_size(scheme);
    if sig == 0 || pk == 0 {
        return None;
    }
    Some((
        sig.saturating_add(1).div_ceil(kogany_pq::MAX_CHUNK),
        pk.div_ceil(kogany_pq::MAX_CHUNK),
    ))
}

/// The bytes of a minimal push of `len` data bytes: the opcode, its length field and the data.
fn push_size(len: usize) -> usize {
    let header = if len < usize::from(OP_PUSHDATA1) {
        1
    } else if len <= 0xff {
        2
    } else {
        3
    };
    len.saturating_add(header)
}

/// `PQSpendInputSize(scheme)`: the serialized size of the input that spends a TX_PQPKH output
/// of `scheme` (outpoint and sequence, the scriptSig's compact size and the chunked scriptSig:
/// SLH-DSA 7,938 + 43 bytes, Falcon 1,577 + 43); 0 for an unknown scheme.
pub fn pq_spend_input_size(scheme: u8) -> usize {
    let bonsai = scheme == kogany_pq::bonsai::SCHEME && pq_built()(PqFeature::Bonsai);
    if !kogany_pq::is_known_scheme(scheme) && !bonsai {
        return 0;
    }
    let chunked = |total: usize| {
        let mut size = 0usize;
        let mut left = total;
        while left > 0 {
            let c = left.min(kogany_pq::MAX_CHUNK);
            size = size.saturating_add(push_size(c));
            left = left.saturating_sub(c);
        }
        size
    };
    let script_sig = chunked(kogany_pq::sig_size(scheme).saturating_add(1))
        .saturating_add(chunked(kogany_pq::pubkey_size(scheme)))
        .saturating_add(2);
    let compact = if script_sig > 252 { 3 } else { 1 };
    40usize.saturating_add(compact).saturating_add(script_sig)
}

/// `GetPQDustThreshold(txout, CFeeRate(ONE_THIRD_DUST_THRESHOLD_RATE))`: a TX_PQPKH output
/// prices its real spend ([`pq_spend_input_size`]); a TX_PQCHANNEL its cooperative spend (the
/// client's PQ spend, the server's signature push of 74 bytes and the selector); any other
/// output [`dust_threshold`].
pub fn pq_dust_threshold(output: &transparent::Output) -> u64 {
    let spend = if let Some(cp) = match_pq_channel(output.lock_script.as_raw_bytes()) {
        pq_spend_input_size(cp.client.scheme).saturating_add(74 + 1)
    } else if let Some(dust) = pq_multisig_dust(output) {
        return dust;
    } else if let Some(id) = output.lock_script.pq_plain_key_id_if(pq_built()) {
        pq_spend_input_size(id.scheme)
    } else {
        return dust_threshold(output);
    };
    let size = output_serialized_size(output).saturating_add(spend);
    fee_at_rate(ONE_THIRD_DUST_THRESHOLD_RATE, size).saturating_mul(3)
}

/// The dust limit of a Falcon multisig output while its forms are built
/// ([`pq_multisig_standard::dust_threshold`]), else `None`.
fn pq_multisig_dust(output: &transparent::Output) -> Option<u64> {
    if !multisig_forms() {
        return None;
    }
    pq_multisig_standard::dust_threshold(output)
}

// ---- IsStandardTx ---------------------------------------------------------------------------

/// Why [`is_standard_tx`] refuses a transaction: ycashd's `reason` strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonStandardReason {
    /// `scriptsig-size`.
    ScriptSigSize,
    /// `scriptsig-not-pushonly`.
    ScriptSigNotPushOnly,
    /// `scriptpubkey`: a non-standard output, or a PQ/template output before Vault (or a
    /// Falcon one before the Falcon height).
    ScriptPubKey,
    /// `scriptpubkey` for an `OP_RETURN` above the data carrier limit (or with the carrier off).
    DataCarrier,
    /// `bare-multisig` (only with `-permitbaremultisig=0`).
    BareMultisig,
    /// `dust`.
    Dust,
    /// `multi-op-return`.
    MultiOpReturn,
}

impl NonStandardReason {
    /// ycashd's reject reason.
    pub fn as_str(&self) -> &'static str {
        match self {
            NonStandardReason::ScriptSigSize => "scriptsig-size",
            NonStandardReason::ScriptSigNotPushOnly => "scriptsig-not-pushonly",
            NonStandardReason::ScriptPubKey | NonStandardReason::DataCarrier => "scriptpubkey",
            NonStandardReason::BareMultisig => "bare-multisig",
            NonStandardReason::Dust => "dust",
            NonStandardReason::MultiOpReturn => "multi-op-return",
        }
    }
}

/// `IsStandardTx`'s scriptSig rules for every input at `height`: at most
/// [`MAX_STANDARD_PQ_SCRIPTSIG`] bytes from PQREADY ([`MAX_STANDARD_SCRIPTSIG`] before),
/// push-only.
/// Returns the failing input's index and the reason.
pub fn standard_script_sigs(
    tx: &Transaction,
    network: &Network,
    height: Height,
) -> Result<(), (usize, NonStandardReason)> {
    let limit = if network.is_pqready_active(height) {
        MAX_STANDARD_PQ_SCRIPTSIG
    } else {
        MAX_STANDARD_SCRIPTSIG
    };
    for (index, input) in tx.inputs().iter().enumerate() {
        let transparent::Input::PrevOut { unlock_script, .. } = input else {
            continue;
        };
        if unlock_script.as_raw_bytes().len() > limit {
            return Err((index, NonStandardReason::ScriptSigSize));
        }
        if !script::Code(unlock_script.as_raw_bytes().to_vec()).is_push_only() {
            return Err((index, NonStandardReason::ScriptSigNotPushOnly));
        }
    }
    Ok(())
}

/// `IsStandard(scriptPubKey, whichType)` (the multisig and data carrier bounds) with the kind.
fn is_standard_output_script(
    spk: &transparent::Script,
    policy: &RelayPolicy,
) -> Result<TxOutType, NonStandardReason> {
    let kind = solver(spk).ok_or(NonStandardReason::ScriptPubKey)?;
    match &kind {
        TxOutType::Solver(solver::ScriptKind::MultiSig { required, pubkeys })
            if !(1..=3).contains(&pubkeys.len())
                || *required < 1
                || usize::from(*required) > pubkeys.len() =>
        {
            return Err(NonStandardReason::ScriptPubKey);
        }
        TxOutType::Solver(solver::ScriptKind::NullData { .. })
            if !policy.accept_datacarrier
                || spk.as_raw_bytes().len() > policy.max_datacarrier_bytes =>
        {
            return Err(NonStandardReason::DataCarrier);
        }
        _ => {}
    }
    Ok(kind)
}

/// `vault::IsActOutput(spk) && spk.size() <= MAX_VAULT_ACT_BYTES && spk.IsPushOnly(begin + 1)`.
fn is_relayable_act(spk: &[u8]) -> bool {
    is_act_output(spk)
        && spk.len() <= MAX_VAULT_ACT_BYTES
        && spk.get(1..).is_some_and(kogany_vault::script::is_push_only)
}

/// `IsStandardTx(tx, reason, chainparams, height)` without its version rules (Zakura's
/// consensus checks refuse every version ycashd's standardness does): the scriptSig rules
/// ([`standard_script_sigs`]), then each output in order, then one `OP_RETURN` at most.
/// `height` is the next block's height.
pub fn is_standard_tx(
    tx: &Transaction,
    network: &Network,
    height: Height,
    policy: &RelayPolicy,
) -> Result<(), NonStandardReason> {
    standard_script_sigs(tx, network, height).map_err(|(_, reason)| reason)?;

    let pqready_active = network.is_pqready_active(height);
    let vault_active = network.is_vault_active(height);
    let falcon_active = zakura_script::is_pq_falcon_active(network, height);

    let mut data_out: u32 = 0;
    for output in tx.outputs() {
        let spk = output.lock_script.as_raw_bytes();
        if vault_active && policy.accept_datacarrier && is_relayable_act(spk) {
            data_out = data_out.saturating_add(1);
            continue;
        }
        let kind = is_standard_output_script(&output.lock_script, policy)?;
        // TX_PQPKH and TX_PQCHANNEL are standard from PQREADY; V and I from Vault.
        let kind_active = match kind {
            TxOutType::Solver(_) => true,
            TxOutType::PqPubKeyHash(_) | TxOutType::PqChannel(_) => pqready_active,
            TxOutType::Vault(_) | TxOutType::Intent(_) => vault_active,
            TxOutType::PqMultisig(_) => true,
        };
        if !kind_active {
            return Err(NonStandardReason::ScriptPubKey);
        }
        // An output of Falcon multisig or Bonsai only where the form is usable at the next block
        // (ycash6 `IsStandardTx`, doc/pqready.md).
        let usable = |feature| network.is_pq_feature_usable_if(feature, height, pq_built());
        let form_waits = match &kind {
            TxOutType::PqMultisig(_) => !usable(PqFeature::Multisig),
            TxOutType::PqPubKeyHash(id) if id.scheme == kogany_pq::bonsai::SCHEME => {
                !usable(PqFeature::Bonsai)
            }
            _ => false,
        };
        if form_waits {
            return Err(NonStandardReason::ScriptPubKey);
        }
        // No new scheme-2 (FN-DSA-512) PQPKH, V or I output before Falcon is active (A-1).
        if !falcon_active && kind.pq_scheme() == Some(kogany_pq::Scheme::FnDsa512.byte()) {
            return Err(NonStandardReason::ScriptPubKey);
        }
        let value = u64::try_from(i64::from(output.value)).unwrap_or(0);
        match kind {
            TxOutType::Solver(solver::ScriptKind::NullData { .. }) => {
                data_out = data_out.saturating_add(1);
            }
            TxOutType::Solver(solver::ScriptKind::MultiSig { .. })
                if !policy.permit_bare_multisig =>
            {
                return Err(NonStandardReason::BareMultisig);
            }
            TxOutType::PqPubKeyHash(_) | TxOutType::PqChannel(_) | TxOutType::PqMultisig(_) => {
                if value < pq_dust_threshold(output) {
                    return Err(NonStandardReason::Dust);
                }
            }
            _ => {
                if value < dust_threshold(output) {
                    return Err(NonStandardReason::Dust);
                }
            }
        }
    }

    if data_out > 1 {
        return Err(NonStandardReason::MultiOpReturn);
    }
    Ok(())
}

// ---- AreInputsStandard ----------------------------------------------------------------------

/// The set-signed branch of a template spend: at least one push, every push a 65-byte
/// signature, and no more than the role's threshold when the set state is at hand (an unknown
/// set fails the script anyway).
fn set_signed_shape(
    pushes: &[Vec<u8>],
    set_id: &SetId,
    role: u8,
    state: Option<&dyn StateRead>,
) -> bool {
    if pushes.is_empty() || pushes.iter().any(|sig| sig.len() != RECOVERABLE_SIG_SIZE) {
        return false;
    }
    match state.and_then(|state| state.threshold(set_id, role)) {
        Some(k) => pushes.len() <= usize::from(k),
        None => true,
    }
}

/// The owner branch of a template spend: at most the owner scheme's `s + p + 2` pushes.
fn owner_shape(pushes: &[Vec<u8>], owner: &PqOwner) -> bool {
    pushes.len() <= pq_stack_pushes(owner.scheme)
}

/// `IsStandardTemplateScriptSig(spk, scriptSig, snapshot)` (audit 01/V-4): a template input's
/// scriptSig carries no more than its selector's branch consumes. Set-signed branches (V
/// selector 1, I selector 2): only 65-byte signatures, at most the role's threshold when
/// `state` is given; owner branches (V 2/3, I 3): at most the owner scheme's `s + p + 2`
/// pushes; the APP branch (V 4) and the RELEASE (I 1): the selector alone. Relay policy only.
pub fn is_standard_template_script_sig(
    spk: &[u8],
    script_sig: &[u8],
    state: Option<&dyn StateRead>,
) -> bool {
    let Some(ts) = parse_template_spend(spk, script_sig) else {
        // A MALFORMED-shaped coin is no template input: the size bound only; a template one
        // needs a selector.
        return parse_vault(spk).is_none() && parse_intent(spk).is_none();
    };
    let pushes = &ts.sigs;
    match (&ts.params, ts.selector) {
        (TemplateParams::Vault(v), SEL_UNLOCK) => {
            set_signed_shape(pushes, &v.set_id, ROLE_UNLOCK, state)
        }
        (TemplateParams::Vault(v), SEL_OWNER | SEL_RELEASED) => owner_shape(pushes, &v.owner),
        (TemplateParams::Vault(_), SEL_APP) => pushes.is_empty(),
        (TemplateParams::Intent(_), SEL_UNLOCK) => pushes.is_empty(),
        (TemplateParams::Intent(i), SEL_OWNER) => {
            set_signed_shape(pushes, &i.cancel_set_id, ROLE_CANCEL, state)
        }
        (TemplateParams::Intent(i), SEL_RELEASED) => owner_shape(pushes, &i.owner),
        _ => false,
    }
}

/// `AreInputsStandard(tx, view, branchId, snapshot)`. `spent_outputs` is in input order;
/// `state` is the set state at the tip (`None`: only the set signatures' size is checked).
///
/// Per input: the spent scriptPubKey must solve; the scriptSig is at most
/// [`MAX_STANDARD_PQ_SCRIPTSIG`] for a PQ or template prevout and [`MAX_STANDARD_SCRIPTSIG`]
/// otherwise; a template input passes [`is_standard_template_script_sig`]; a TX_PQPKH spend
/// leaves exactly `s + p + 2` items, a TX_PQCHANNEL spend `s + p + 4` (selector `OP_1`) or
/// `s + p + 3` (selector empty); every other kind its `ScriptSigArgsExpected`, a P2SH input
/// adding its redeem script's (a non-standard redeem script with at most [`MAX_P2SH_SIGOPS`]
/// sigops, `OP_CHECKPQSIG` counted at 20, accepts the transaction as ycashd does).
pub fn are_inputs_standard(
    tx: &Transaction,
    spent_outputs: &[transparent::Output],
    state: Option<&dyn StateRead>,
) -> bool {
    if tx.is_coinbase() {
        return true;
    }
    if tx.inputs().len() != spent_outputs.len() {
        return false;
    }
    let roles = shared_policy_roles(tx, spent_outputs);
    for (i, (input, prev)) in tx.inputs().iter().zip(spent_outputs).enumerate() {
        let transparent::Input::PrevOut { unlock_script, .. } = input else {
            continue;
        };
        // A member of a shared signature group has an empty scriptSig: its leader's is checked.
        if is_shared_member(&roles, i) {
            continue;
        }
        let script_sig = unlock_script.as_raw_bytes();
        let Some(kind) = solver(&prev.lock_script) else {
            return false;
        };
        let limit = if kind.is_pq() {
            MAX_STANDARD_PQ_SCRIPTSIG
        } else {
            MAX_STANDARD_SCRIPTSIG
        };
        if script_sig.len() > limit {
            return false;
        }
        match &kind {
            TxOutType::Vault(_) | TxOutType::Intent(_) => {
                if !is_standard_template_script_sig(
                    prev.lock_script.as_raw_bytes(),
                    script_sig,
                    state,
                ) {
                    return false;
                }
                continue;
            }
            TxOutType::PqPubKeyHash(id) => {
                let Some((s, p)) = pq_chunks(id.scheme) else {
                    return false;
                };
                match push_only_stack(script_sig) {
                    Some(stack) if stack.len() == s.saturating_add(p).saturating_add(2) => {}
                    _ => return false,
                }
                continue;
            }
            TxOutType::PqMultisig(_) => {
                if !pq_multisig_standard::is_standard_input(script_sig) {
                    return false;
                }
                continue;
            }
            TxOutType::PqChannel(cp) => {
                let Some((s, p)) = pq_chunks(cp.client.scheme) else {
                    return false;
                };
                let Some(stack) = push_only_stack(script_sig) else {
                    return false;
                };
                let want = match stack.last().map(Vec::as_slice) {
                    Some([0x01]) => s.saturating_add(p).saturating_add(4),
                    Some([]) => s.saturating_add(p).saturating_add(3),
                    _ => return false,
                };
                if stack.len() != want {
                    return false;
                }
                continue;
            }
            TxOutType::Solver(_) => {}
        }

        let Some(mut args_expected) = script_sig_args_expected(&kind) else {
            return false;
        };
        let Some(stack) = push_only_stack(script_sig) else {
            return false;
        };

        if matches!(
            kind,
            TxOutType::Solver(solver::ScriptKind::ScriptHash { .. })
        ) {
            let Some(redeem) = stack.last() else {
                return false;
            };
            match solver(&transparent::Script::new(redeem)) {
                Some(inner) => match script_sig_args_expected(&inner) {
                    Some(n) => args_expected = args_expected.saturating_add(n),
                    None => return false,
                },
                None => {
                    // Any other script with at most 15 sigops (OP_CHECKPQSIG's 20 included)
                    // is OK, and so is the rest of the transaction (ycashd returns here).
                    let sigops = script::Code(redeem.clone())
                        .sig_op_count(true)
                        .saturating_add(pq_sig_op_count_script(redeem));
                    return sigops <= MAX_P2SH_SIGOPS;
                }
            }
        }

        if stack.len() != args_expected {
            return false;
        }
    }
    true
}

/// The transaction verifier's standardness pre-check for a mempool transaction, where
/// [`require_standard`] holds: ycashd's input rules (`IsStandardTx`'s scriptSig rules at the
/// next block's `height`, the first use of the post-quantum features, then `AreInputsStandard`),
/// before script verification as in
/// `AcceptToMemoryPool`. The output rules of `IsStandardTx` run in the mempool storage, as
/// Zakura's do, so a transaction with a non-standard output *and* a failing script is
/// reject-consensus here and reject-policy on ycashd (finding W6-a/F-3).
pub fn mempool_standard_checks(
    tx: &Transaction,
    spent_outputs: &[transparent::Output],
    network: &Network,
    height: Height,
) -> Result<(), crate::error::TransactionError> {
    use crate::error::TransactionError;

    if tx.inputs().len() != spent_outputs.len() {
        return Err(TransactionError::Other(format!(
            "spent_outputs must align with transaction inputs for non-coinbase txs: inputs={}, spent_outputs={}",
            tx.inputs().len(),
            spent_outputs.len(),
        )));
    }
    if let Err((input_index, reason)) = standard_script_sigs(tx, network, height) {
        return Err(match reason {
            NonStandardReason::ScriptSigSize => TransactionError::NonStandardScriptSigSize {
                input_index,
                size: tx.inputs().get(input_index).map_or(0, |input| match input {
                    transparent::Input::PrevOut { unlock_script, .. } => {
                        unlock_script.as_raw_bytes().len()
                    }
                    transparent::Input::Coinbase { .. } => 0,
                }),
            },
            _ => TransactionError::NonStandardScriptSigNotPushOnly { input_index },
        });
    }
    // ycashd asks the first use of the post-quantum features here, before `AreInputsStandard`.
    mempool_pq_feature_check(tx, spent_outputs, network, height)?;
    if !are_inputs_standard(tx, spent_outputs, None) {
        return Err(TransactionError::NonStandardInputs);
    }
    Ok(())
}

/// The policy signature operations of a non-coinbase mempool transaction, as ycashd's
/// `AcceptToMemoryPool` sums them (`GetLegacySigOpCount`, `GetP2SHSigOpCount` and
/// `GetPQSigOpCount`), and as the mempool storage counts them again. `spent_outputs` is in input
/// order, one for each input.
///
/// A new kind of post-quantum signature check adds its cost in [`pq_sig_op_count`], which the
/// storage and the block template use too.
pub fn mempool_sig_op_count(tx: &Transaction, spent_outputs: &[transparent::Output]) -> u32 {
    let legacy = tx.sigops();
    #[cfg(feature = "yugen")]
    let legacy = legacy.saturating_add(crate::transaction::yugen::record_output_sigops(tx));
    legacy
        .saturating_add(zakura_script::p2sh_sigop_count(tx, spent_outputs))
        .saturating_add(pq_sig_op_count(tx, spent_outputs))
}

/// ycashd's `bad-txns-too-many-sigops` for a mempool transaction, before any of its scripts
/// runs: more than [`MAX_STANDARD_TX_SIGOPS`] by [`mempool_sig_op_count`], whether or not
/// [`require_standard`] holds. The mempool storage keeps its own check of the same limit.
///
/// Call it where `AcceptToMemoryPool` does: after the input standardness rules
/// ([`mempool_standard_checks`]) and before the fee rules. ycashd has checked the outputs by
/// then too (`IsStandardTx`), and here the storage does so later, so a transaction with both
/// faults is refused for its outputs, as there.
pub fn mempool_sig_op_limit(
    tx: &Transaction,
    spent_outputs: &[transparent::Output],
    network: &Network,
    height: Height,
) -> Result<(), crate::error::TransactionError> {
    if mempool_sig_op_count(tx, spent_outputs) <= MAX_STANDARD_TX_SIGOPS {
        return Ok(());
    }
    Err(
        crate::transaction::vault_mempool::non_standard_first(network, tx, height).unwrap_or_else(
            || crate::error::TransactionError::NonStandardTransaction {
                reason: "bad-txns-too-many-sigops".to_owned(),
            },
        ),
    )
}

// ---- STANDARD_SCRIPT_VERIFY_FLAGS -------------------------------------------------------------

/// Verifies every input of `tx` with the standard script verification flags at `height` (the
/// next block's): `STANDARD_SCRIPT_VERIFY_FLAGS | GetVaultScriptFlags(height)`. A failure of a
/// transaction that passed consensus verification is ycashd's
/// `non-mandatory-script-verify-flag` (REJECT_NONSTANDARD, DoS 0).
///
/// Returns the first failing input and its error.
///
/// From Vault, the input spending a vault template (V/I) is skipped: its scripts read the set
/// state at the tip, which this check does not have, and the transaction verifier has already
/// run it with the standard flags and that state (kogany W6-c,
/// `vault_mempool::check_template_input`). Before Vault there is no set state and the verifier
/// makes no such check, so a V- or I-shaped coin is checked here like any other, as ycashd's
/// `ContextualCheckInputs` does at every height.
pub fn standard_script_check(
    tx: Arc<Transaction>,
    spent_outputs: Arc<Vec<transparent::Output>>,
    network: &Network,
    height: Height,
) -> Result<(), (usize, zakura_script::Error)> {
    if tx.is_coinbase() {
        return Ok(());
    }
    let nu = NetworkUpgrade::current(network, height);
    let inputs = tx.inputs().len();
    let template_input = if network.is_vault_active(height) {
        find_vault_template_input(
            spent_outputs
                .iter()
                .map(|o| Some(o.lock_script.as_raw_bytes())),
        )
    } else {
        None
    };
    let cached = zakura_script::CachedFfiTransaction::new_on(network, tx, spent_outputs, nu)
        .map_err(|error| (0, error))?;
    let context =
        zakura_script::ScriptContext::new(network.clone(), height, None).with_standard_policy();
    for input_index in 0..inputs {
        if template_input == Some(input_index) {
            continue;
        }
        cached
            .is_valid_in(input_index, &context)
            .map_err(|error| (input_index, error))?;
    }
    Ok(())
}

// ---- the set-state classification of a template input's script error ----------------------

/// `FindVaultTemplateInput(tx, view)`: the index of the first input whose spent coin is an
/// exact V or I (`ParseVault` / `ParseIntent`, a MALFORMED shape is none), given each input's
/// spent scriptPubKey (`None`: the coin is missing).
pub fn find_vault_template_input<'a>(
    spent_scripts: impl IntoIterator<Item = Option<&'a [u8]>>,
) -> Option<usize> {
    spent_scripts.into_iter().position(|spk| {
        spk.is_some_and(|spk| parse_vault(spk).is_some() || parse_intent(spk).is_some())
    })
}

/// `IsVaultSetStateScriptError(scriptSig, err)`: does the template input's script error depend
/// on the set state at this node's tip? `OP_CHECKSETSIG`'s / `OP_CHECKSETDORMANT`'s failure,
/// and a failed `OP_VERIFY` under selector 3 (OWNER-RELEASED, whose only `OP_VERIFY` follows
/// `OP_CHECKSETDORMANT`). Never `SetSigCount`.
///
/// The forked interpreter reports `OP_EQUALVERIFY` and `OP_CHECKSIGVERIFY` failures as
/// [`interpreter::Error::Verify`] too (ycash6 has distinct codes); the V and I templates
/// contain neither opcode, so a template input's `Verify` is its `OP_VERIFY`.
pub fn is_vault_set_state_script_error(script_sig: &[u8], err: &interpreter::Error) -> bool {
    match err {
        interpreter::Error::SetSig => true,
        interpreter::Error::Verify => {
            parse_selector(script_sig).is_some_and(|(selector, _)| selector == SEL_RELEASED)
        }
        _ => false,
    }
}

/// `VaultTemplateFailsOnSetState(scriptSig, branch, prevBranch, run)`: `run(branch_id)`
/// evaluates the template input alone under that consensus branch ID: `Ok(())` on success,
/// `Err(Some(error))` for an interpreter error, `Err(None)` for any other failure (the script
/// left false). True: refuse at DoS 0 (a set-state-dependent failure). False: the stock route.
/// A set-state error that disappears under the previous epoch's branch ID takes the stock
/// route (old-consensus-branch-id). `run` is called at most twice.
pub fn vault_template_fails_on_set_state(
    script_sig: &[u8],
    consensus_branch_id: u32,
    prev_consensus_branch_id: u32,
    mut run: impl FnMut(u32) -> Result<(), Option<interpreter::Error>>,
) -> bool {
    let Err(Some(err)) = run(consensus_branch_id) else {
        return false;
    };
    if !is_vault_set_state_script_error(script_sig, &err) {
        return false;
    }
    if prev_consensus_branch_id != consensus_branch_id && run(prev_consensus_branch_id).is_ok() {
        return false;
    }
    true
}

// ---- the beta7 post-quantum features: relay refusal below the first-use height ---------------

/// One script of [`any_input_opcode`]: does `hit(opcode, previous opcode)` answer for an opcode
/// of `script`? An unparsable rest counts if it holds the byte of `OP_CHECKPQSIG` or
/// `OP_CHECKPQMULTISIG`. Also returns the data of the script's last opcode (empty for a
/// non-push or an unparsable script), where a P2SH spend has its redeem script.
fn any_opcode(script: &[u8], hit: impl Fn(u8, Option<u8>) -> bool) -> (bool, &[u8]) {
    let (mut pos, mut prev, mut last) = (0, None, &script[..0]);
    while pos < script.len() {
        let Some((op, data, next)) = get_op(script, pos) else {
            let rest = &script[pos..];
            return (
                rest.iter().any(|byte| {
                    [OP_CHECKPQSIG, transparent::pq_multisig::OP_CHECKPQMULTISIG].contains(byte)
                }),
                &script[..0],
            );
        };
        if hit(op, prev) {
            return (true, last);
        }
        (pos, prev, last) = (next, Some(op), data);
    }
    (false, last)
}

/// Does `hit(opcode, previous opcode)` answer for an opcode of a script an input of `tx` runs:
/// its scriptSig, the spent scriptPubKey and, for P2SH, the redeem script (ycash6
/// `AnyInputOpcode`, `src/policy/pqfeatures.cpp`)? Executed or not: the test is wide on
/// purpose, it only delays a spend and never decides over a block. `spent` has the coin of each
/// input, in input order; an input beyond it is not looked at.
pub(super) fn any_input_opcode(
    tx: &Transaction,
    spent: &[transparent::Output],
    hit: impl Fn(u8, Option<u8>) -> bool,
) -> bool {
    tx.inputs().iter().zip(spent).any(|(input, spent)| {
        let script_sig = match input {
            transparent::Input::PrevOut { unlock_script, .. } => unlock_script.as_raw_bytes(),
            transparent::Input::Coinbase { .. } => &[],
        };
        let prev = spent.lock_script.as_raw_bytes();
        let (in_script_sig, redeem) = any_opcode(script_sig, &hit);
        in_script_sig
            || any_opcode(prev, &hit).0
            || (is_pay_to_script_hash(prev) && any_opcode(redeem, &hit).0)
    })
}

/// An input of `tx` runs a script with an `OP_CHECKPQSIG` that does not directly follow the
/// push `OP_1` or `OP_2`: a Bonsai spend, or a script this test cannot tell from one (ycash6
/// `HasPQBonsaiInput`). No height is asked. `false` while Bonsai is not built.
pub fn has_pq_bonsai_input(tx: &Transaction, spent: &[transparent::Output]) -> bool {
    has_pq_bonsai_input_if(tx, spent, PqFeature::is_built)
}

/// [`has_pq_bonsai_input`] with `built` in place of [`PqFeature::is_built`], for tests.
fn has_pq_bonsai_input_if(
    tx: &Transaction,
    spent: &[transparent::Output],
    built: fn(PqFeature) -> bool,
) -> bool {
    built(PqFeature::Bonsai)
        && any_input_opcode(tx, spent, |op, prev| {
            op == OP_CHECKPQSIG && !matches!(prev, Some(0x51 | 0x52))
        })
}

/// Why relay, the mempool and a block template refuse `tx` for the block at `next_height`: it
/// uses a beta7 post-quantum feature that is not usable there yet
/// ([`Network::is_pq_feature_usable`]). `None` for every other transaction (ycash6
/// `PQFeatureRelayRefusal`, `src/policy/pqfeatures.cpp`).
///
/// Policy, never consensus: reject code 64, no misbehaviour score, and also where the
/// standardness rules are off. The reasons, tested in this order: `pq-shared-signature-not-yet`,
/// `pq-multisig-not-yet`, `pq-bonsai-not-yet`. `spent` has the coin of each input, in input
/// order.
pub fn pq_feature_relay_refusal(
    tx: &Transaction,
    spent: &[transparent::Output],
    network: &Network,
    next_height: Height,
) -> Option<&'static str> {
    pq_feature_relay_refusal_if(tx, spent, network, next_height, PqFeature::is_built)
}

/// [`pq_feature_relay_refusal`] with `built` in place of [`PqFeature::is_built`], for tests.
pub fn pq_feature_relay_refusal_if(
    tx: &Transaction,
    spent: &[transparent::Output],
    network: &Network,
    next_height: Height,
    built: fn(PqFeature) -> bool,
) -> Option<&'static str> {
    let waits = |feature: PqFeature| {
        built(feature) && !network.is_pq_feature_usable_if(feature, next_height, built)
    };
    if waits(PqFeature::Shared) && pq_shared_standard::has_pq_shared_group_if(tx, spent, built) {
        return Some("pq-shared-signature-not-yet");
    }
    if waits(PqFeature::Multisig)
        && pq_multisig_standard::has_pq_multisig_input_if(tx, spent, built)
    {
        return Some("pq-multisig-not-yet");
    }
    if waits(PqFeature::Bonsai) && has_pq_bonsai_input_if(tx, spent, built) {
        return Some("pq-bonsai-not-yet");
    }
    None
}

/// [`pq_feature_relay_refusal`] as the transaction verifier's error: reject code 64 with the
/// reason, no misbehaviour score.
pub fn mempool_pq_feature_check(
    tx: &Transaction,
    spent_outputs: &[transparent::Output],
    network: &Network,
    height: Height,
) -> Result<(), crate::error::TransactionError> {
    mempool_pq_feature_check_if(tx, spent_outputs, network, height, pq_built())
}

/// The relay forms of Falcon multisig are on: [`PqFeature::Multisig`] is built and so are its
/// forms ([`PqFeature::multisig_forms_built`]), or a test says so on this thread.
fn multisig_forms() -> bool {
    #[cfg(test)]
    if let Some(forms) = pq_feature_tests::FORCED_FORMS.with(std::cell::Cell::get) {
        return forms;
    }
    pq_built()(PqFeature::Multisig) && PqFeature::multisig_forms_built()
}

/// [`PqFeature::is_built`], or a test's stand-in for it on this thread.
fn pq_built() -> fn(PqFeature) -> bool {
    #[cfg(test)]
    if let Some(built) = pq_feature_tests::FORCED_BUILT.with(std::cell::Cell::get) {
        return built;
    }
    PqFeature::is_built
}

/// [`mempool_pq_feature_check`] with `built` in place of [`PqFeature::is_built`], for tests.
fn mempool_pq_feature_check_if(
    tx: &Transaction,
    spent_outputs: &[transparent::Output],
    network: &Network,
    height: Height,
    built: fn(PqFeature) -> bool,
) -> Result<(), crate::error::TransactionError> {
    match pq_feature_relay_refusal_if(tx, spent_outputs, network, height, built) {
        Some(reason) => Err(crate::error::TransactionError::NonStandardTransaction {
            reason: reason.into(),
        }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod pq_feature_tests;
#[cfg(test)]
mod tests;
