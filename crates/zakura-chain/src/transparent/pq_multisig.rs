// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): the Falcon k-of-n multisig output and its policy (multisig spec section 3:
//! `docs/plans/yellowback-pq-multisig-spec.md` of the workspace repository). The policy parser
//! and the policy hash are also ycash6's `ParsePQMultisigPolicy` and `PQMultisigPolicyHash`
//! (`src/script/pqmultisig.cpp`); the output form and the sizes have the specification as
//! their authority (sections 3 and 3.4). ycash6's twin package (`b7/ms-policy`, not on
//! `upgrade/pqready` yet) has the same rules in `src/policy/pqmultisigpolicy.cpp`:
//! [`pq_multisig_spend_input_size`] answers as its `PQMultisigSpendInputSize` and
//! [`PqMultisigSpend::parse`] reads a scriptSig as its `PQMultisigInputSigOps`.
//!
//! ```text
//! policy     = k:1 || n:1 || keyHash_1:32 || .. || keyHash_n:32
//! policyHash = SHA256("YcashPQMultisig1" || 0x02 || policy)
//! output     = 20 <policyHash:32> 52 c3
//! scriptSig  = k times <sig[0..520]> <sig[520..667]> <pk[0..520]> <pk[520..897]>, then <policy>
//! ```
//!
//! Forms and sizes only. The forked interpreter evaluates the opcode; nothing here verifies a
//! signature or asks a height.

use kogany_vault::script::tokenize;
use sha2::{Digest, Sha256};

use super::Script;

/// `OP_CHECKPQMULTISIG`.
pub const OP_CHECKPQMULTISIG: u8 = 0xc3;

/// The scheme byte of every key of a policy: FN-DSA-512 (Falcon), the only one allowed.
pub const PQ_MULTISIG_SCHEME: u8 = 2;

/// The tag that begins the hashed policy.
pub const PQ_MULTISIG_POLICY_TAG: [u8; 16] = *b"YcashPQMultisig1";

/// `MAX_PQ_MULTISIG_KEYS`: the most keys of a policy.
pub const MAX_PQ_MULTISIG_KEYS: usize = 16;

/// `MAX_STANDARD_PQ_MULTISIG_K`: the largest `k` whose spend fits a standard scriptSig. Consensus
/// has no bound of its own on `k`.
pub const MAX_STANDARD_PQ_MULTISIG_K: usize = 5;

/// The sizes of one signer's four pushes: the signature with its hash type byte (667 bytes) and
/// the key (897), each cut at 520.
pub const PQ_MULTISIG_CHUNK_SIZES: [usize; 4] = [520, 147, 520, 377];

/// The length of the output script.
const OUTPUT_SCRIPT_LEN: usize = 35;

/// The length of a key hash and of a policy hash.
const HASH_LEN: usize = 32;

/// `OP_2`, which pushes the scheme byte in the output script.
const OP_2: u8 = 0x52;

/// A well-formed policy (ycash6 `PQMultisigPolicy`): `1 <= k <= n <= 16`, key hashes strictly
/// ascending as unsigned bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqMultisigPolicy {
    /// The number of signers a spend needs.
    pub k: u8,
    /// The `n` key hashes, each `SHA256(0x02 || publicKey)`.
    pub key_hashes: Vec<[u8; HASH_LEN]>,
}

impl PqMultisigPolicy {
    /// `policy` if it is well formed, else `None` (ycash6 `ParsePQMultisigPolicy`).
    pub fn parse(policy: &[u8]) -> Option<Self> {
        let [k, n, hashes @ ..] = policy else {
            return None;
        };
        let count = usize::from(*n);
        if !(1..=MAX_PQ_MULTISIG_KEYS).contains(&count) || *k < 1 || k > n {
            return None;
        }
        let (key_hashes, rest) = hashes.as_chunks::<HASH_LEN>();
        if key_hashes.len() != count || !rest.is_empty() {
            return None;
        }
        // Arrays of bytes compare as ycash6's uint256 does: byte by byte, in memory order.
        key_hashes
            .windows(2)
            .all(|pair| pair[0] < pair[1])
            .then(|| Self {
                k: *k,
                key_hashes: key_hashes.to_vec(),
            })
    }
}

/// `SHA256("YcashPQMultisig1" || 0x02 || policy)`, the hash in the output (ycash6
/// `PQMultisigPolicyHash`). Does not test the policy.
pub fn pq_multisig_policy_hash(policy: &[u8]) -> [u8; HASH_LEN] {
    Sha256::new()
        .chain_update(PQ_MULTISIG_POLICY_TAG)
        .chain_update([PQ_MULTISIG_SCHEME])
        .chain_update(policy)
        .finalize()
        .into()
}

/// What a multisig output pays to (multisig spec section 3). A type of its own: a policy hash
/// is never a key hash.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PqMultisigId {
    /// The scheme byte, always [`PQ_MULTISIG_SCHEME`].
    pub scheme: u8,
    /// The policy hash.
    pub policy_hash: [u8; HASH_LEN],
}

impl PqMultisigId {
    /// The output script `20 <policyHash:32> 52 c3` (multisig spec section 3).
    pub fn script(&self) -> Script {
        let mut bytes = Vec::with_capacity(OUTPUT_SCRIPT_LEN);
        bytes.push(0x20);
        bytes.extend_from_slice(&self.policy_hash);
        bytes.extend_from_slice(&[OP_2, OP_CHECKPQMULTISIG]);
        Script::new(&bytes)
    }
}

impl Script {
    /// The id of a multisig output (multisig spec section 3): exactly the 35 bytes
    /// `20 <policyHash:32> 52 c3`, else `None`.
    pub fn pq_multisig_id(&self) -> Option<PqMultisigId> {
        let [0x20, policy_hash @ .., OP_2, OP_CHECKPQMULTISIG] = self.as_raw_bytes() else {
            return None;
        };
        Some(PqMultisigId {
            scheme: PQ_MULTISIG_SCHEME,
            policy_hash: <[u8; HASH_LEN]>::try_from(policy_hash).ok()?,
        })
    }
}

/// What a scriptSig says about the multisig spend it carries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqMultisigSpend {
    /// The policy in the last push.
    pub policy: PqMultisigPolicy,
    /// The number of pushes, the policy's included. A spend the opcode accepts with nothing left
    /// over has `4k + 1`.
    pub pushes: usize,
}

impl PqMultisigSpend {
    /// Reads `script_sig`: `Some` if every opcode is a push (`CScript::IsPushOnly`) and the data
    /// of the last one is a well-formed policy. Tests no size and no count: a push may be
    /// above 520 bytes, as for ycash6 `PQMultisigInputSigOps` ("the scriptSig may have any
    /// form").
    pub fn parse(script_sig: &[u8]) -> Option<Self> {
        let tokens = tokenize(script_sig)?;
        if tokens
            .iter()
            .any(|token| token.op > kogany_vault::script::op::OP_16)
        {
            return None;
        }
        Some(Self {
            policy: PqMultisigPolicy::parse(tokens.last()?.data)?,
            pushes: tokens.len(),
        })
    }

    /// Whether the scriptSig has exactly the pushes of its policy: four for each of the `k`
    /// signers and the policy.
    pub fn has_exact_pushes(&self) -> bool {
        self.pushes == pq_multisig_spend_pushes(self.policy.k)
    }
}

/// `4k + 1`: the pushes of a spend by `k` signers.
pub fn pq_multisig_spend_pushes(k: u8) -> usize {
    PQ_MULTISIG_CHUNK_SIZES
        .len()
        .saturating_mul(usize::from(k))
        .saturating_add(1)
}

/// The bytes of a push of `len` data bytes: the opcode, its length field and the data.
fn push_size(len: usize) -> usize {
    let header = match len {
        0..=0x4b => 1,
        0x4c..=0xff => 2,
        _ => 3,
    };
    len.saturating_add(header)
}

/// The length of the scriptSig of a spend by `k` signers of an `n`-key policy (multisig spec
/// 3.4): `1,575k`, and the policy's push. The formula alone: it does not ask whether a policy
/// may have this `k` and `n` ([`pq_multisig_spend_input_size`] does).
pub fn pq_multisig_script_sig_size(k: usize, n: usize) -> usize {
    let signer: usize = PQ_MULTISIG_CHUNK_SIZES
        .iter()
        .map(|len| push_size(*len))
        .sum();
    let policy = n.saturating_mul(HASH_LEN).saturating_add(2);
    signer.saturating_mul(k).saturating_add(push_size(policy))
}

/// The serialized size of the input that spends a multisig output (multisig spec 3.4): the
/// outpoint, the sequence, the scriptSig's compact size and the scriptSig. 0 unless
/// `1 <= k <= n <= 16`, as ycash6 `PQMultisigSpendInputSize`: no policy has another `k` and `n`.
pub fn pq_multisig_spend_input_size(k: usize, n: usize) -> usize {
    if k < 1 || k > n || n > MAX_PQ_MULTISIG_KEYS {
        return 0;
    }
    let script_sig = pq_multisig_script_sig_size(k, n);
    let compact = if script_sig > 252 { 3 } else { 1 };
    40usize.saturating_add(compact).saturating_add(script_sig)
}

#[cfg(test)]
mod tests;
