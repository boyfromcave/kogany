// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! Ycash (kogany): the Falcon k-of-n multisig output and its policy (multisig spec section 3:
//! `docs/plans/yellowback-pq-multisig-spec.md` of the workspace repository). The policy parser
//! and the policy hash are also ycash6's `ParsePQMultisigPolicy` and `PQMultisigPolicyHash`
//! (`src/script/pqmultisig.cpp`); the output form and the sizes have the specification as
//! their authority (sections 3 and 3.4). ycash6 `upgrade/pqready` has the same rules in `src/policy/pqmultisigpolicy.cpp`:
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
//!
//! The beta7 output forms outside consensus, as ycash6 names them (`src/script/standard.cpp`
//! `MatchPayToPQKeyHash`, `MatchPQMultisig`, `GetScriptForPQKey`, `GetScriptForPQMultisig`;
//! `src/key_io.cpp` the address versions), are here too: Bonsai, a TX_PQPKH of scheme 0x03
//! (`0x20 <keyHash:32> OP_3 OP_CHECKPQSIG`), and the multisig output above. The `_if` matchers
//! and [`Script::pq_multisig_id_if_built`] match a form only where this build has the feature
//! ([`PqFeature::is_built`]), so a build without it reads both as ordinary scripts, as
//! 6.25.0-beta6 did; [`Script::pq_multisig_id`] is the plain form match the relay policy uses.
//! No match depends on the height: the index key of a script is the same in every block.

use kogany_vault::script::tokenize;
use sha2::{Digest, Sha256};

use crate::parameters::{NetworkKind, PqFeature};

use super::{PqKeyId, Script};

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

/// Scheme number 3, Bonsai (ycash6 `pq::SCHEME_BONSAI`).
pub const SCHEME_BONSAI: u8 = 3;
/// The scheme byte of a multisig policy's keys, FN-DSA-512 (ycash6 `pq::SCHEME_FN_DSA_512`).
pub const MULTISIG_SCHEME: u8 = PQ_MULTISIG_SCHEME;
/// `OP_CHECKPQSIG`.
pub const OP_CHECKPQSIG: u8 = 0xc2;
/// `OP_RESERVED`: `OP_n` minus `n`.
const OP_RESERVED: u8 = 0x50;

#[cfg(any(test, feature = "proptest-impl"))]
thread_local! {
    static FORCED_BUILT: std::cell::Cell<Option<fn(PqFeature) -> bool>> =
        const { std::cell::Cell::new(None) };
}

/// [`PqFeature::is_built`], or the stand-in a test set on this thread
/// ([`force_pq_forms_built`]). Every reader of the two forms outside consensus asks this.
pub fn pq_forms_built() -> fn(PqFeature) -> bool {
    #[cfg(any(test, feature = "proptest-impl"))]
    if let Some(built) = FORCED_BUILT.with(std::cell::Cell::get) {
        return built;
    }
    PqFeature::is_built
}

/// Test builds only: replace [`PqFeature::is_built`] for [`pq_forms_built`] on this thread
/// (`None` restores it).
#[cfg(any(test, feature = "proptest-impl"))]
pub fn force_pq_forms_built(built: Option<fn(PqFeature) -> bool>) {
    FORCED_BUILT.with(|cell| cell.set(built));
}

/// May a TX_PQPKH name `scheme`: the registry's schemes always, Bonsai where `built` has it.
pub fn is_pq_key_scheme_if(scheme: u8, built: fn(PqFeature) -> bool) -> bool {
    kogany_vault::template::is_known_pq_scheme(scheme)
        || (scheme == SCHEME_BONSAI && built(PqFeature::Bonsai))
}

/// ycash6 `MatchPayToPQKeyHash`: exactly `0x20 <keyHash:32> OP_n OP_CHECKPQSIG`, 35 bytes, with
/// a scheme [`is_pq_key_scheme_if`] accepts.
pub fn match_pq_key_hash_if(bytes: &[u8], built: fn(PqFeature) -> bool) -> Option<PqKeyId> {
    let [32, hash @ .., n, OP_CHECKPQSIG] = bytes else {
        return None;
    };
    let key_hash = <[u8; 32]>::try_from(hash).ok()?;
    let scheme = n.checked_sub(OP_RESERVED)?;
    is_pq_key_scheme_if(scheme, built).then_some(PqKeyId { scheme, key_hash })
}

/// ycash6 `MatchPQMultisig`: exactly `0x20 <policyHash:32> OP_2 OP_CHECKPQMULTISIG`, 35 bytes,
/// and only where `built` has multisig.
pub fn match_pq_multisig_if(bytes: &[u8], built: fn(PqFeature) -> bool) -> Option<PqMultisigId> {
    if !built(PqFeature::Multisig) {
        return None;
    }
    let [32, hash @ .., OP_2, OP_CHECKPQMULTISIG] = bytes else {
        return None;
    };
    let policy_hash = <[u8; 32]>::try_from(hash).ok()?;
    Some(PqMultisigId {
        scheme: PQ_MULTISIG_SCHEME,
        policy_hash,
    })
}

/// ycash6 `GetScriptForPQKey`: the 35-byte TX_PQPKH, or `None` for a scheme
/// [`is_pq_key_scheme_if`] refuses.
pub fn pq_key_script_if(id: &PqKeyId, built: fn(PqFeature) -> bool) -> Option<Script> {
    if !is_pq_key_scheme_if(id.scheme, built) {
        return None;
    }
    let mut bytes = Vec::with_capacity(35);
    bytes.push(32);
    bytes.extend_from_slice(&id.key_hash);
    bytes.push(OP_RESERVED + id.scheme);
    bytes.push(OP_CHECKPQSIG);
    Some(Script::new(&bytes))
}

/// ycash6 `GetScriptForPQMultisig`: the 35-byte TX_PQMULTISIG. Like ycash6 it does not ask
/// whether multisig is built.
pub fn pq_multisig_script(id: &PqMultisigId) -> Script {
    id.script()
}

/// The address-index key of a post-quantum form (ycash6 `CScript::AddressHash`):
/// `Hash160(n || hash)`, `n` being the script's `OP_n` minus `OP_RESERVED` (the scheme of a
/// TX_PQPKH, 2 for a multisig).
pub fn pq_index_hash(n: u8, hash: &[u8; 32]) -> [u8; 20] {
    let mut id = [0u8; 33];
    id[0] = n;
    id[1..].copy_from_slice(hash);
    kogany_vault::template::hash160(&id)
}

/// The position of a network kind in the version tables of `codecs::address`.
fn version_index(network_kind: NetworkKind) -> usize {
    match network_kind {
        NetworkKind::Mainnet => 0,
        NetworkKind::Testnet => 1,
        NetworkKind::Regtest => 2,
    }
}

/// The Bonsai address version of `network_kind` (`sqb…`, `tqb…`, `rqb…`).
pub fn bonsai_address_version(network_kind: NetworkKind) -> &'static [u8; 3] {
    &kogany_yellowback::codecs::address::PQ_BONSAI_VERSIONS[version_index(network_kind)]
}

/// The multisig address version of `network_kind` (`sqk…`, `tqk…`, `rqk…`).
pub fn multisig_address_version(network_kind: NetworkKind) -> &'static [u8; 3] {
    &kogany_yellowback::codecs::address::PQ_MULTISIG_VERSIONS[version_index(network_kind)]
}

impl Script {
    /// The TX_PQMULTISIG policy id where this build has multisig ([`match_pq_multisig_if`] with
    /// [`pq_forms_built`]).
    pub fn pq_multisig_id_if_built(&self) -> Option<PqMultisigId> {
        match_pq_multisig_if(self.as_raw_bytes(), pq_forms_built())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod form_tests {
    use super::*;

    const ALL: fn(PqFeature) -> bool = |_| true;
    const NONE: fn(PqFeature) -> bool = |_| false;

    fn form(n: u8, op: u8) -> Vec<u8> {
        let mut s = vec![32];
        s.extend_from_slice(&[0xab; 32]);
        s.extend_from_slice(&[n, op]);
        s
    }

    /// The forms are matched only where built, and their scripts round-trip.
    #[test]
    fn forms_match_only_where_built() {
        let bonsai = form(0x53, OP_CHECKPQSIG);
        let multisig = form(0x52, OP_CHECKPQMULTISIG);
        assert_eq!(match_pq_key_hash_if(&bonsai, NONE), None);
        assert_eq!(match_pq_multisig_if(&multisig, NONE), None);
        let id = match_pq_key_hash_if(&bonsai, ALL).expect("Bonsai");
        assert_eq!(id.scheme, SCHEME_BONSAI);
        assert_eq!(
            pq_key_script_if(&id, ALL).unwrap().as_raw_bytes(),
            &bonsai[..]
        );
        assert_eq!(pq_key_script_if(&id, NONE), None);
        let ms = match_pq_multisig_if(&multisig, ALL).expect("multisig");
        assert_eq!(pq_multisig_script(&ms).as_raw_bytes(), &multisig[..]);
        // Neighbours: OP_1/OP_3 multisig, OP_4 key hash, wrong length.
        for bad in [
            form(0x51, OP_CHECKPQMULTISIG),
            form(0x53, OP_CHECKPQMULTISIG),
        ] {
            assert_eq!(match_pq_multisig_if(&bad, ALL), None);
        }
        assert_eq!(match_pq_key_hash_if(&form(0x54, OP_CHECKPQSIG), ALL), None);
        assert_eq!(match_pq_key_hash_if(&bonsai[1..], ALL), None);
    }

    /// The index key is ycash6's `Hash160(n || hash)`.
    #[test]
    fn index_hash_is_hash160_of_n_and_hash() {
        let mut pre = vec![3u8];
        pre.extend_from_slice(&[0xab; 32]);
        assert_eq!(
            pq_index_hash(3, &[0xab; 32]),
            kogany_vault::template::hash160(&pre)
        );
    }

    /// Step 1 of IN-7b: with Bonsai forced on, an `OP_3` script is a key and no YED holder; for
    /// every other 35-byte script of every vector file the key id is the one kogany-yellowback's
    /// holder rule gave before (`holder_key` + `pq_key_script`), built or not.
    #[test]
    fn the_key_matcher_agrees_with_the_holder_rule_on_every_vector_file() {
        use kogany_yellowback::codecs::script::{holder_key, pq_key_script, Holder};
        let today = |bytes: &[u8]| {
            let Some(Holder::Pq(owner)) = holder_key(bytes) else {
                return None;
            };
            (pq_key_script(&owner).as_deref() == Some(bytes)).then_some(PqKeyId {
                scheme: owner.scheme,
                key_hash: owner.hash.0,
            })
        };
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/yellowback");
        let mut seen = 0;
        let mut bonsai = 0;
        for entry in std::fs::read_dir(dir).expect("vector dir") {
            let text = std::fs::read_to_string(entry.expect("entry").path()).unwrap_or_default();
            for word in text.split(|c: char| !c.is_ascii_hexdigit()) {
                if word.len() != 70 {
                    continue;
                }
                let bytes = hex::decode(word).expect("hex");
                seen += 1;
                if bytes[33] == 0x53 && bytes[34] == OP_CHECKPQSIG && bytes[0] == 32 {
                    bonsai += 1;
                    assert!(match_pq_key_hash_if(&bytes, ALL).is_some());
                    assert_eq!(match_pq_key_hash_if(&bytes, NONE), None);
                    assert!(!matches!(holder_key(&bytes), Some(Holder::Pq(_))));
                    continue;
                }
                assert_eq!(match_pq_key_hash_if(&bytes, ALL), today(&bytes), "{word}");
                assert_eq!(match_pq_key_hash_if(&bytes, NONE), today(&bytes), "{word}");
            }
        }
        assert!(seen > 0 && bonsai > 0, "{seen} {bonsai}");
    }
}
