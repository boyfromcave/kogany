//! Tests of the Ycash mining hooks (kogany W8): the coinbase tag against ycash6's bytes
//! (`testdata/yellowback/yellowback_golden.json`, `src/test/yellowback_tag_tests.cpp`), the
//! template fields, the policy sigops (`src/test/pq_script_tests.cpp` `pq_sigops`) and the template
//! filter on a scripted mempool.

use std::{collections::HashSet, sync::Arc};

use kogany_vault::{
    act::{
        act_msg, encode_act, encode_payload, public_key, sign_recoverable, Act, ActBody,
        SetCreateBody, SetJoinBody, SET_FLAG_OPEN,
    },
    state::{MemberStatus, Rules, SetRecord, SetState, StateRead},
    template::bond_script_pubkey,
    Hash32, PubKeyBytes,
};
use kogany_yellowback::codecs::tag::{
    encode_tag, find_tag, height_prefix, tag_push, CoinbaseTag, Payee, TAG_VERSION_V2,
};
use zcash_transparent::{address::TransparentAddress, coinbase::MAX_COINBASE_SCRIPT_LEN};

use zakura_chain::{
    amount::{Amount, NonNegative},
    block::Height,
    parameters::Network,
    serialization::ZcashDeserializeInto,
    transaction::{self, LockTime, Transaction, UnminedTx, VerifiedUnminedTx},
    transparent::{self, Output, Script},
};
use zakura_node_services::mempool::TransactionDependencies;

use super::*;
use crate::{
    config::mining::{ZAKURA_COINBASE_MARKER, ZAKURA_COINBASE_SEPARATOR},
    methods::types::{
        get_block_template::{
            coinbase_data, zip317::select_mempool_transactions_filtered, MinerAddress, MinerParams,
        },
        transaction::TransactionTemplate,
    },
};

// ---- helpers ----------------------------------------------------------------------------

fn golden() -> serde_json::Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/yellowback/yellowback_golden.json"
    );
    let text = std::fs::read_to_string(path).expect("the pinned golden vector is in the tree");
    serde_json::from_str(&text).expect("the pinned golden vector is JSON")
}

fn miner_params(data: Option<&[u8]>, yellowback: Option<YellowbackMiner>) -> MinerParams {
    MinerParams {
        addr: MinerAddress::from(TransparentAddress::PublicKeyHash([0x7e; 20])),
        data: data.map(|d| {
            zcash_script::pv::push_value(&coinbase_data(d)).expect("the test data fits a push")
        }),
        memo: None,
        yellowback,
        block_unpaid_action_limit: u32::MAX,
        ydf_percentage: 0,
    }
}

fn miner_with(tag: CoinbaseTag) -> YellowbackMiner {
    YellowbackMiner {
        tag: Some(tag),
        payout_key: Some(tag.payee),
        quote_age_seconds: Some(0),
        registered: false,
        eligible: false,
    }
}

/// The input script of a serialized v4 coinbase, read byte by byte (the golden vector's
/// synthetic coinbases need not satisfy Zakura's parser: some carry a one-byte script).
fn raw_coinbase_script(tx: &[u8]) -> Vec<u8> {
    // header 4, version group 4, one input (count 1), null prevout 36, then the script length.
    assert_eq!(tx[8], 1, "one coinbase input");
    let len = usize::from(tx[45]);
    assert!(len < 0xfd, "a coinbase script fits a one-byte length");
    tx[46..46 + len].to_vec()
}

fn coinbase_script(template: &TransactionTemplate<NegativeOrZero>) -> Vec<u8> {
    coinbase_script_sig(template).expect("a coinbase template has a coinbase script")
}

/// ycash6 `yellowback_tag_tests.cpp` `QuoteTag()`: flags 1, $0.05, mask 7, key `ab…ab`.
fn cxx_quote_tag(price: u64) -> CoinbaseTag {
    CoinbaseTag {
        flags: 0x01,
        price_micro_usd: price,
        source_mask: 7,
        payee: Payee::p2pkh(&[0xab; 20]),
    }
}

fn coinbase(
    network: &Network,
    height: u32,
    params: &MinerParams,
) -> TransactionTemplate<NegativeOrZero> {
    TransactionTemplate::new_coinbase(network, Height(height), params, Amount::zero(), None)
        .expect("the test coinbase builds")
}

// ---- the coinbase tag ---------------------------------------------------------------------

/// S5: with no `extra_coinbase_data` the coinbase input script is ycashd's
/// `<height> OP_0 <COINBASE_FLAGS>` (`src/miner.cpp:291`), with and without a tag.
#[test]
fn untagged_data_is_ycashd_op_0() {
    let network = Network::new_regtest(Default::default());
    let tag = cxx_quote_tag(50_000);
    for yellowback in [None, Some(miner_with(tag))] {
        let flags = yellowback
            .as_ref()
            .map(YellowbackMiner::flags)
            .unwrap_or_default();
        let params = MinerParams {
            data: zcash_script::pv::push_value(&[]),
            ..miner_params(None, yellowback)
        };
        for height in [10, 200] {
            let script = coinbase_script(&coinbase(&network, height, &params));
            let mut tail = vec![0x00];
            tail.extend_from_slice(&flags);
            assert!(
                script.ends_with(&tail),
                "{height}: {}",
                hex::encode(&script)
            );
            let push_len = if height <= 16 { 1 } else { 3 };
            assert_eq!(script.len(), push_len + tail.len(), "{height}");
        }
    }
}

/// Every tagged coinbase of the golden vector: the tag kogany appends for the same tag fields is
/// the bytes ycash6 wrote, it reads back the same, and `coinbaseaux.flags` is exactly those bytes.
#[test]
fn tag_bytes_equal_ycash6_for_the_golden_coinbases() {
    let regtest = Network::new_regtest(Default::default());
    let g = golden();
    let mut tagged = 0;
    let mut v2 = 0;
    for block in g["blocks"].as_array().expect("blocks") {
        let height = u32::try_from(block["height"].as_u64().expect("height")).expect("u32");
        let data = hex::decode(block["txs"][0].as_str().expect("coinbase hex")).expect("hex");
        let script = raw_coinbase_script(&data);
        let h = i32::try_from(height).expect("i32");
        let Some(tag) = find_tag(&script, h) else {
            continue;
        };
        tagged += 1;

        // ycash6's bytes: the direct push 0x24 ‖ 36 bytes (v1) or 0x31 ‖ 49 bytes (tag v2),
        // found after the height prefix.
        let push = tag_push(&tag);
        if tag.version() == TAG_VERSION_V2 {
            v2 += 1;
            assert_eq!(push.len(), 50);
            assert_eq!(push[0], 0x31);
        } else {
            assert_eq!(push.len(), 37);
            assert_eq!(push[0], 0x24);
        }
        assert_eq!(&push[1..], &encode_tag(&tag)[..]);
        let after_height = &script[height_prefix(h).len()..];
        assert!(
            after_height
                .windows(push.len())
                .any(|w| w == push.as_slice()),
            "height {height}: ycash6's coinbase carries the tag push"
        );

        // kogany's coinbase for the same tag at the same height.
        let params = miner_params(Some(b""), Some(miner_with(tag)));
        let cb = coinbase(&regtest, height, &params);
        let kogany = coinbase_script(&cb);
        assert!(
            kogany.starts_with(&height_prefix(h)),
            "height {height}: BIP34 prefix"
        );
        assert_eq!(
            coinbase_flags_of(&kogany),
            push,
            "height {height}: coinbaseaux.flags"
        );
        assert_eq!(
            find_tag(&kogany, h),
            Some(tag),
            "height {height}: the tag reads back"
        );
        assert!(kogany.len() <= MAX_COINBASE_SCRIPT_LEN);

        let (aux, info) = template_fields(&regtest, Height(height), &kogany, &miner_with(tag));
        assert_eq!(aux.flags, hex::encode(&push));
        assert_eq!(info.tag, hex::encode(&push));
        assert_eq!(info.kind, if tag.is_quote() { "quote" } else { "signal" });
    }
    assert!(tagged > 0, "the golden vector carries tagged coinbases");
    assert_eq!(
        v2, 18,
        "the golden vector's v2 quote tags (FN-DSA and SLH-DSA)"
    );
}

/// `tag1_encoding_is_36_bytes_one_direct_push`'s bytes, and the coinbase that carries them.
#[test]
fn tag_push_matches_the_cxx_encoding_vector() {
    let tag = cxx_quote_tag(50_000);
    let push = tag_push(&tag);
    assert_eq!(
        hex::encode(&push),
        concat!(
            "24",
            "59454421",
            "01",
            "01",
            "50c3000000000000",
            "0700",
            "abababababababababababababababababababab"
        )
    );
    let cb = coinbase(
        &Network::Mainnet,
        1_000_000,
        &miner_params(Some(b""), Some(miner_with(tag))),
    );
    let script = coinbase_script(&cb);
    // <height> <the Zakura marker push> <the tag push>
    let mut expected = height_prefix(1_000_000);
    expected.push(4);
    expected.extend_from_slice(ZAKURA_COINBASE_MARKER.as_bytes());
    expected.extend_from_slice(&push);
    assert_eq!(script, expected);
    assert_eq!(coinbase_flags_of(&script), push);
}

/// `tag1_byte_budget_at_every_height_push_width`: the tag fits after every height push width,
/// with the largest `extra_coinbase_data` (which then gives way to the marker alone).
#[test]
fn tag_fits_at_every_height_push_width() {
    let tag = cxx_quote_tag(50_000);
    let longest = vec![b'p'; crate::config::mining::MAX_USER_COINBASE_DATA_LEN];
    let regtest = Network::new_regtest(Default::default());
    for height in [1u32, 16, 17, 65_535, 16_777_215, 16_777_216] {
        let h = i32::try_from(height).expect("i32");
        for data in [&b""[..], &b"/pool/"[..], longest.as_slice()] {
            let cb = coinbase(
                &regtest,
                height,
                &miner_params(Some(data), Some(miner_with(tag))),
            );
            let script = coinbase_script(&cb);
            assert!(script.len() <= MAX_COINBASE_SCRIPT_LEN, "height {height}");
            assert_eq!(find_tag(&script, h), Some(tag), "height {height}");
            assert_eq!(
                coinbase_flags_of(&script),
                tag_push(&tag),
                "height {height}"
            );
            let marker_and_data = &script[height_prefix(h).len()..script.len() - 37];
            if data.len() < 10 {
                // The pool's data stays when it fits.
                let mut expected = coinbase_data(data);
                expected.insert(0, u8::try_from(expected.len()).expect("small"));
                assert_eq!(marker_and_data, expected.as_slice(), "height {height}");
            } else {
                assert_eq!(&marker_and_data[1..], ZAKURA_COINBASE_MARKER.as_bytes());
            }
        }
    }
    // Without a tag the coinbase is Zakura's own, byte for byte.
    let plain = coinbase(
        &Network::Mainnet,
        1_000_000,
        &miner_params(Some(b"/pool/"), None),
    );
    let none = coinbase(
        &Network::Mainnet,
        1_000_000,
        &miner_params(Some(b"/pool/"), Some(YellowbackMiner::default())),
    );
    assert_eq!(coinbase_script(&plain), coinbase_script(&none));
    assert!(coinbase_script(&plain)
        .windows(ZAKURA_COINBASE_SEPARATOR.len())
        .any(|w| w == ZAKURA_COINBASE_SEPARATOR.as_bytes()));
}

/// The txid and serialization of a tagged coinbase are its own, its fee and sigops unchanged.
#[test]
fn tagged_coinbase_is_consistent() {
    let net = Network::Mainnet;
    let plain = coinbase(&net, 1_000_000, &miner_params(Some(b""), None));
    let tagged = coinbase(
        &net,
        1_000_000,
        &miner_params(Some(b""), Some(miner_with(cxx_quote_tag(50_000)))),
    );
    let tx: Transaction = tagged
        .data
        .as_ref()
        .zcash_deserialize_into()
        .expect("decodes");
    assert_eq!(tx.hash(), tagged.hash);
    assert_ne!(tagged.hash, plain.hash);
    assert_eq!(tagged.fee, plain.fee);
    assert_eq!(tagged.sigops, plain.sigops);
    assert_eq!(tx.outputs(), {
        let p: Transaction = plain
            .data
            .as_ref()
            .zcash_deserialize_into()
            .expect("decodes");
        p.outputs().to_vec()
    });
}

/// `BuildTagScript`: a fresh quote and a payout key make a quote tag with no signal bit; a stale
/// quote, no key or a price outside TAG-2 make none.
#[test]
fn build_tag_follows_build_tag_script() {
    let key = Some(Payee::p2pkh(&[0x11; 20]));
    let tag = YellowbackMiner::build_tag(true, key, 2_000_000, 3).expect("a quote tag");
    assert_eq!(tag.flags, 0);
    assert_eq!(tag.price_micro_usd, 2_000_000);
    assert_eq!(tag.source_mask, 3);
    assert_eq!(tag.payee, Payee::p2pkh(&[0x11; 20]));
    assert!(YellowbackMiner::build_tag(false, key, 2_000_000, 3).is_none());
    assert!(YellowbackMiner::build_tag(true, None, 2_000_000, 3).is_none());
    assert!(
        YellowbackMiner::build_tag(true, key, i64::from(u32::MAX) * 1_000_000_000, 3).is_none()
    );
    assert!(YellowbackMiner::build_tag(true, key, -1, 3).is_none());
    let miner = YellowbackMiner {
        tag: Some(tag),
        ..Default::default()
    };
    assert_eq!(miner.flags(), tag_push(&tag));
    assert!(YellowbackMiner::default().flags().is_empty());
}

/// `CoinbaseFlagsOf`: the bytes after the two leading operations.
#[test]
fn coinbase_flags_of_skips_two_operations() {
    let tag = tag_push(&cxx_quote_tag(50_000));
    // ycashd's own `<height> OP_0 <flags>`.
    let mut ycashd = height_prefix(1234);
    ycashd.push(0x00);
    ycashd.extend_from_slice(&tag);
    assert_eq!(coinbase_flags_of(&ycashd), tag);
    // IncrementExtraNonce's `<height> <extranonce>`.
    let mut extranonce = height_prefix(1234);
    extranonce.extend_from_slice(&[0x04, 1, 2, 3, 4]);
    extranonce.extend_from_slice(&tag);
    assert_eq!(coinbase_flags_of(&extranonce), tag);
    assert!(coinbase_flags_of(&height_prefix(1234)).is_empty());
    assert!(coinbase_flags_of(&[]).is_empty());
    // A truncated second push.
    let mut truncated = height_prefix(1234);
    truncated.extend_from_slice(&[0x05, 1, 2]);
    assert!(coinbase_flags_of(&truncated).is_empty());
}

/// `TemplateInfo`: the tag decoded from the coinbase, the node's miner status beside it.
#[test]
fn template_info_matches_ycashd_fields() {
    let net = Network::Mainnet;
    let tag = YellowbackMiner::build_tag(true, Some(Payee::p2pkh(&[0x22; 20])), 1_500_000, 1)
        .expect("a tag");
    let miner = YellowbackMiner {
        tag: Some(tag),
        payout_key: Some(Payee::p2pkh(&[0x22; 20])),
        quote_age_seconds: Some(12),
        registered: true,
        eligible: false,
    };
    let cb = coinbase(
        &net,
        1_000_000,
        &miner_params(Some(b""), Some(miner.clone())),
    );
    let (aux, info) = template_fields(&net, Height(1_000_000), &coinbase_script(&cb), &miner);
    assert_eq!(aux.flags, hex::encode(tag_push(&tag)));
    let json = serde_json::to_value(&info).expect("serializes");
    assert_eq!(
        json,
        serde_json::json!({
            "tag": hex::encode(tag_push(&tag)),
            "kind": "quote",
            "priceMicroUsd": 1_500_000,
            "quoteAgeSeconds": 12,
            "payoutAddress": transparent::Address::from_pub_key_hash(net.kind(), [0x22; 20]).to_string(),
            "registered": true,
            "eligible": false,
            "healthy": true,
        })
    );
    // No tag: kind none, price 0, the node's payout key.
    let untagged = YellowbackMiner {
        tag: None,
        quote_age_seconds: None,
        ..miner
    };
    let cb = coinbase(
        &net,
        1_000_000,
        &miner_params(Some(b""), Some(untagged.clone())),
    );
    let (aux, info) = template_fields(&net, Height(1_000_000), &coinbase_script(&cb), &untagged);
    assert_eq!(aux.flags, "");
    assert_eq!(info.kind, "none");
    assert_eq!(info.price_micro_usd, 0);
    assert_eq!(info.quote_age_seconds, None);
    assert!(info.payout_address.is_some());
    // The unhealthy refusal is ycashd's.
    let error = unhealthy_error("storage failure in ConnectBlock");
    assert_eq!(error.code(), -26);
    assert_eq!(
        error.message(),
        "yellowback-unhealthy: storage failure in ConnectBlock; restart with -reindex-yellowback"
    );
}

// ---- sigops -----------------------------------------------------------------------------

const OP_CHECKPQSIG: u8 = 0xc2;

fn spend(script_sig: Vec<u8>, spent: Vec<u8>) -> VerifiedUnminedTx {
    verified(
        vec![input(0x02, 0, script_sig)],
        vec![Output::new(amount(1), Script::new(&[0x51]))],
        vec![Output::new(amount(1), Script::new(&spent))],
    )
}

/// `pq_sigops`: 20 per OP_CHECKPQSIG executed (scriptSig, spent script, P2SH redeem), none
/// inside pushes, none in a coinbase.
#[test]
fn pq_sigops_count_as_ycash6() {
    // A PQPKH-like spent script with one OP_CHECKPQSIG; pushes of 0xc2 bytes count nothing.
    let spk = vec![
        0x76,
        0xa9,
        0x14,
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
        9,
        10,
        11,
        12,
        13,
        14,
        15,
        16,
        17,
        18,
        19,
        20,
        0x88,
        OP_CHECKPQSIG,
    ];
    let pushes = vec![
        0x03,
        OP_CHECKPQSIG,
        OP_CHECKPQSIG,
        OP_CHECKPQSIG,
        0x01,
        OP_CHECKPQSIG,
    ];
    assert_eq!(pq_sigops(&spend(pushes.clone(), spk.clone())), 20);
    // P2SH of it: the redeem script, the scriptSig's last push, counts.
    let mut p2sh_sig = pushes.clone();
    p2sh_sig.push(u8::try_from(spk.len()).expect("small"));
    p2sh_sig.extend_from_slice(&spk);
    let p2sh = [&[0xa9u8, 0x14][..], &[0u8; 20][..], &[0x87u8][..]].concat();
    assert_eq!(pq_sigops(&spend(p2sh_sig.clone(), p2sh.clone())), 20);
    // Not push-only: the redeem script is not read.
    let mut not_push_only = p2sh_sig;
    not_push_only.insert(0, 0x76);
    assert_eq!(pq_sigops(&spend(not_push_only, p2sh)), 0);
    // In the scriptSig itself, and two in the spent script.
    assert_eq!(
        pq_sigops(&spend(vec![OP_CHECKPQSIG, OP_CHECKPQSIG], vec![0x51])),
        40
    );
    assert_eq!(pq_sigops(&spend(vec![0x51], vec![0x51])), 0);
    let mixed = vec![0xac, OP_CHECKPQSIG, 0xad, OP_CHECKPQSIG];
    assert_eq!(pq_sigops(&spend(vec![], mixed)), 40);
    // The template entry reports it on top of the legacy and P2SH count.
    let tx = spend(vec![OP_CHECKPQSIG], vec![0x51]);
    let template = TransactionTemplate::<NonNegative>::from(&tx);
    assert_eq!(template.sigops, tx.block_sigop_count() + 20);
}

// ---- the template filter ----------------------------------------------------------------

fn amount(zat: i64) -> Amount<NonNegative> {
    Amount::try_from(zat).expect("a valid amount")
}

fn input(seed: u8, index: u32, script_sig: Vec<u8>) -> transparent::Input {
    transparent::Input::PrevOut {
        outpoint: transparent::OutPoint {
            hash: transaction::Hash([seed; 32]),
            index,
        },
        unlock_script: Script::new(&script_sig),
        sequence: u32::MAX,
    }
}

fn verified(
    inputs: Vec<transparent::Input>,
    outputs: Vec<Output>,
    spent: Vec<Output>,
) -> VerifiedUnminedTx {
    let tx = Transaction::V4 {
        inputs,
        outputs,
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    };
    VerifiedUnminedTx::new(UnminedTx::from(tx), amount(100_000), 0, 0, Arc::new(spent))
        .expect("the test transaction pays the relay fee")
}

fn key(seed: u8) -> [u8; 32] {
    let mut secret = [0u8; 32];
    secret[0] = 0x33;
    secret[31] = seed;
    secret
}

fn pubkey(seed: u8) -> PubKeyBytes {
    public_key(&key(seed)).expect("a valid secret")
}

/// An open set (`vault_state_tests` `Params(true)`), created at height 100.
fn open_set() -> (SetState, Hash32) {
    let params = SetCreateBody {
        seats: 5,
        unlock_threshold: 2,
        cancel_threshold: 1,
        slash_threshold: 2,
        flags: SET_FLAG_OPEN,
        rate_limit_bps: 0,
        rate_window: 100,
        liveness_window: 50,
        bond_min: 1000,
        bond_lock_min: 10,
        maturity: 5,
        admit_key: pubkey(200),
    };
    let set_id = Hash32([0x5e; 32]);
    let mut state = SetState::new();
    state.sets.insert(set_id, SetRecord::new(params, 100));
    (state, set_id)
}

/// A `SET_JOIN` of the key `member` to `set_id`, funded by the outpoint `(funding, 0)`, with
/// its bond at output 0.
fn join(set_id: Hash32, member: u8, funding: u8) -> VerifiedUnminedTx {
    let body = SetJoinBody {
        set_id,
        member_key: pubkey(member),
        bond_locktime: 1101,
        bond_vout: 0,
    };
    let vin0 = kogany_vault::OutPoint {
        txid: Hash32([funding; 32]),
        n: 0,
    };
    let msg = act_msg(&encode_payload(&ActBody::Join(body)), &vin0);
    let sig = sign_recoverable(&key(member), &msg).expect("signs");
    let act = encode_act(&Act {
        body: ActBody::Join(body),
        sigs: vec![sig],
    });
    let bond = bond_script_pubkey(1101, &pubkey(member)).expect("a bond script");
    verified(
        vec![input(funding, 0, vec![])],
        vec![
            Output::new(amount(1000), Script::new(&bond)),
            Output::new(amount(0), Script::new(&act)),
        ],
        vec![Output::new(amount(1_000_000), Script::new(&[0x51]))],
    )
}

/// An ordinary payment, funded by `(funding, 0)`.
fn payment(funding: u8) -> VerifiedUnminedTx {
    verified(
        vec![input(funding, 0, vec![])],
        vec![Output::new(amount(5000), Script::new(&[0x51]))],
        vec![Output::new(amount(1_000_000), Script::new(&[0x51]))],
    )
}

fn rules() -> Rules<'static> {
    Rules::new(0, 0)
}

/// The TPL-1 analogue: of two acts that conflict (the same key joining the same set twice), a
/// template keeps the first it meets and skips the other; the kept one's effect is in the
/// running state; ordinary transactions pass.
#[test]
fn filter_keeps_the_first_of_two_conflicting_acts() {
    let (state, set_id) = open_set();
    let (a, b, pay) = (join(set_id, 1, 0x41), join(set_id, 1, 0x42), payment(0x43));
    let mut filter = TemplateFilter::new(Height(101), Some((state, rules())), None);
    assert!(filter.keep(&a));
    let member = filter
        .vault_state()
        .and_then(|s| s.member(&set_id, &pubkey(1)))
        .expect("the kept join's member");
    assert_eq!(member.status, MemberStatus::Active);
    assert!(
        !filter.keep(&b),
        "the second join of the same key conflicts"
    );
    assert!(filter.keep(&pay));
    // A different key joins.
    assert!(filter.keep(&join(set_id, 2, 0x44)));
    // A join to an unknown set is refused.
    assert!(!filter.keep(&join(Hash32([0x77; 32]), 3, 0x45)));
}

/// While Vault is active but its state is unavailable, no candidate that touches the
/// primitive enters a template; others do.
#[test]
fn filter_without_state_leaves_out_vault_transactions() {
    let (_, set_id) = open_set();
    let mut filter = TemplateFilter::unavailable(Height(101));
    assert!(!filter.keep(&join(set_id, 1, 0x41)));
    assert!(filter.keep(&payment(0x43)));
}

/// The YED half is asked after the vault half and can refuse; a refusal leaves the vault state
/// unchanged.
#[test]
fn filter_asks_the_yed_half_last() {
    struct RefuseSecond(usize);
    impl YedTemplateFilter for RefuseSecond {
        fn keep(&mut self, _: &VerifiedUnminedTx) -> bool {
            self.0 += 1;
            self.0 != 2
        }
    }
    let (state, set_id) = open_set();
    let mut filter = TemplateFilter::new(
        Height(101),
        Some((state, rules())),
        Some(Box::new(RefuseSecond(0))),
    );
    assert!(filter.keep(&payment(0x43)));
    assert!(
        !filter.keep(&join(set_id, 1, 0x41)),
        "the YED half refuses the second candidate"
    );
    assert!(filter
        .vault_state()
        .and_then(|s| s.member(&set_id, &pubkey(1)))
        .is_none());
    assert!(
        filter.keep(&join(set_id, 1, 0x42)),
        "then the same key can join"
    );
}

/// A scripted mempool through ZIP-317 selection: whatever the random order, no template carries
/// both conflicting acts, and every other candidate is selected.
#[test]
fn no_template_carries_two_conflicting_acts() {
    let network = Network::new_regtest(Default::default());
    let (state, set_id) = open_set();
    let mempool = vec![
        join(set_id, 1, 0x41),
        join(set_id, 1, 0x42),
        join(set_id, 2, 0x44),
        payment(0x43),
    ];
    let conflicting: HashSet<_> = mempool[..2]
        .iter()
        .map(|tx| tx.transaction.id().mined_id())
        .collect();
    let params = miner_params(None, None);
    let mut kept_first = HashSet::new();
    for _ in 0..64 {
        let filter = TemplateFilter::new(Height(101), Some((state.clone(), rules())), None);
        let selected = select_mempool_transactions_filtered(
            &network,
            Height(101),
            &params,
            None,
            mempool.clone(),
            TransactionDependencies::default(),
            Some(filter),
        )
        .expect("the template is built");
        let ids: Vec<_> = selected
            .iter()
            .map(|(_, tx)| tx.transaction.id().mined_id())
            .collect();
        assert_eq!(ids.len(), 3, "one of the two conflicting joins is left out");
        let kept: Vec<_> = ids.iter().filter(|id| conflicting.contains(id)).collect();
        assert_eq!(kept.len(), 1);
        kept_first.insert(*kept[0]);
    }
    // Without a filter (Vault inactive) all four are selected.
    let selected = select_mempool_transactions_filtered(
        &network,
        Height(101),
        &params,
        None,
        mempool,
        TransactionDependencies::default(),
        None,
    )
    .expect("the template is built");
    assert_eq!(selected.len(), 4);
    assert!(!kept_first.is_empty());
}

/// Hooks that serve one set state.
struct WithState(Arc<SetState>);

#[async_trait::async_trait]
impl YcashMining for WithState {
    async fn yellowback_miner(&self) -> Result<Option<YellowbackMiner>, String> {
        Ok(None)
    }
    async fn vault_state(&self, _: zakura_chain::block::Hash) -> Option<Arc<SetState>> {
        Some(self.0.clone())
    }
}

/// `prepare`: no vault filter before activation (ycashd builds no `TemplateRun` there), the
/// fail-closed filter without a state, the running one with the state and the network's rules
/// (ycash6 regtest's set maturity, 2).
#[tokio::test]
async fn prepare_follows_the_vault_activation() {
    use zakura_chain::parameters::testnet::{ConfiguredActivationHeights, RegtestParameters};

    let network = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        vault: Some(101),
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        ..Default::default()
    }));
    let (state, set_id) = open_set();
    let parent = zakura_chain::block::Hash([0; 32]);
    let a = join(set_id, 1, 0x41);

    let mut before = TemplateFilter::prepare(&network, Height(100), parent, &NotLive).await;
    assert!(before.keep(&a), "no vault filter below activation");

    let mut no_state = TemplateFilter::prepare(&network, Height(101), parent, &NotLive).await;
    assert!(!no_state.keep(&a), "fail closed without a set state");
    assert!(no_state.keep(&payment(0x43)));

    // With the state, under the network's Vault parameters (`vault_network_params`).
    let hooks = WithState(Arc::new(state));
    let mut running = TemplateFilter::prepare(&network, Height(101), parent, &hooks).await;
    assert!(running.keep(&a));
    assert!(!running.keep(&join(set_id, 1, 0x42)));
}

/// S5 parity (`yellowback_stock_node.py`, `yellowback_mining.py`): a Ycash template carries
/// ycashd's key set, so neither Zakura's `maxtime` nor its `workid`; one read back from JSON
/// still parses (the internal `maxtime` is the latest time).
#[test]
fn ycash_template_has_no_maxtime_or_workid() {
    let json = include_str!("../../../../../tests/vectors/getblocktemplate_response_template.json");
    let parsed: crate::methods::types::get_block_template::GetBlockTemplateResponse =
        serde_json::from_str(json).expect("the vector parses");
    let out = serde_json::to_value(&parsed).expect("serializes");
    assert!(out.get("curtime").is_some() && out.get("mintime").is_some());
    assert!(out.get("maxtime").is_none(), "{out}");
    assert!(out.get("workid").is_none(), "{out}");
    let mut without: serde_json::Value = serde_json::from_str(json).expect("json");
    let object = without.as_object_mut().expect("an object");
    object.remove("maxtime");
    object.remove("workid");
    let back: crate::methods::types::get_block_template::GetBlockTemplateResponse =
        serde_json::from_value(without).expect("ycashd's key set parses");
    let crate::methods::types::get_block_template::GetBlockTemplateResponse::TemplateMode(t) = back
    else {
        panic!("a template");
    };
    assert_eq!(t.max_time(), zakura_chain::serialization::DateTime32::MAX);
}

/// F-S5-19: a chained spend's `depends` is the 1-based block index of its parent, one entry per
/// input that spends an earlier template transaction (`ycash6 src/rpc/mining.cpp:743-766`).
#[test]
fn depends_are_one_based_block_indexes() {
    let a = payment(1);
    let b = payment(2);
    let a_id = a.transaction.id().mined_id();
    let b_id = b.transaction.id().mined_id();
    let child = verified(
        vec![
            input(0, 0, vec![]),
            transparent::Input::PrevOut {
                outpoint: transparent::OutPoint {
                    hash: b_id,
                    index: 0,
                },
                unlock_script: Script::new(&[]),
                sequence: u32::MAX,
            },
            transparent::Input::PrevOut {
                outpoint: transparent::OutPoint {
                    hash: a_id,
                    index: 0,
                },
                unlock_script: Script::new(&[]),
                sequence: u32::MAX,
            },
        ],
        vec![Output::new(amount(1000), Script::new(&[0x51]))],
        vec![Output::new(amount(1_000_000), Script::new(&[0x51])); 3],
    );
    let txs = [a, b, child];
    let mut templates: Vec<TransactionTemplate<NonNegative>> = txs.iter().map(Into::into).collect();
    let refs: Vec<&Transaction> = txs
        .iter()
        .map(|tx| tx.transaction.transaction().as_ref())
        .collect();
    fill_depends(&mut templates, &refs);
    assert!(templates[0].depends.is_empty());
    assert!(templates[1].depends.is_empty());
    assert_eq!(templates[2].depends, vec![2, 1]);
}

// ---- the development-fund share (beta3 item 4) -----------------------------------------------

/// The coinbase a template carries, across the regtest mandate end (height 5) and the node's
/// `mining.ydf` setting, with 734 zatoshis of fees: below the end the required 5 % output is built
/// whatever the setting says; from the end on the default 0 pays the miner the whole subsidy and
/// every fee in one output, and an opted-in share adds the second output ycashd's `-ydf=<n>` adds
/// (`ycash6 src/miner.cpp`, `SetFoundersRewardAndGetMinerValue`). The fees are the miner's on
/// every row.
#[test]
fn coinbase_pays_the_configured_fund_share_after_the_mandate() {
    let network = Network::new_regtest(Default::default());
    let fees = 734;
    let subsidy = 625_000_000;
    for (height, ydf, miner, fund) in [
        (4, 0, 593_750_000, Some(31_250_000)),
        (4, 5, 593_750_000, Some(31_250_000)),
        (4, 100, 593_750_000, Some(31_250_000)),
        (5, 0, 625_000_000, None),
        (6, 0, 625_000_000, None),
        (5, 1, 618_750_000, Some(6_250_000)),
        (5, 5, 593_750_000, Some(31_250_000)),
        (100, 5, 593_750_000, Some(31_250_000)),
        (5, 100, 0, Some(625_000_000)),
    ] {
        let params = miner_params(None, None).with_ydf_percentage(ydf);
        let template = TransactionTemplate::new_coinbase(
            &network,
            Height(height),
            &params,
            amount(fees),
            None,
        )
        .expect("the test coinbase builds");
        let tx: Transaction = template
            .data
            .as_ref()
            .zcash_deserialize_into()
            .expect("the coinbase parses");
        let values: Vec<i64> = tx.outputs().iter().map(|o| i64::from(o.value)).collect();
        let mut want = vec![miner + fees];
        want.extend(fund);
        assert_eq!(values, want, "outputs at height {height} with ydf {ydf}");
        assert_eq!(values.iter().sum::<i64>(), subsidy + fees);
        assert_eq!(
            template.founders_reward.map(i64::from),
            (height < 5).then_some(31_250_000),
            "foundersreward at height {height}"
        );
    }
}

/// Tag v2 (beta4 D-T3): a post-quantum payout key builds a 49-byte v2 tag, the template carries
/// its `0x31` push and `payoutAddress` is the plain-YEC post-quantum address of the network.
#[test]
fn template_info_post_quantum_payout_builds_a_v2_tag() {
    let net = Network::Mainnet;
    let payee = Payee::pq(&kogany_vault::PqOwner {
        scheme: 2,
        hash: kogany_vault::Hash32([0x5a; 32]),
    })
    .expect("FN-DSA-512 is registered");
    let tag = YellowbackMiner::build_tag(true, Some(payee), 1_500_000, 1).expect("a tag");
    assert_eq!(tag.version(), TAG_VERSION_V2);
    assert_eq!(encode_tag(&tag).len(), 49);
    let miner = YellowbackMiner {
        tag: Some(tag),
        payout_key: Some(payee),
        quote_age_seconds: Some(1),
        registered: false,
        eligible: false,
    };
    assert_eq!(miner.flags()[0], 0x31);
    let cb = coinbase(&net, 8_388_607, &miner_params(None, Some(miner.clone())));
    let script = coinbase_script(&cb);
    assert!(script.len() <= 100);
    assert_eq!(find_tag(&script, 8_388_607), Some(tag));
    let (_, info) = template_fields(&net, Height(8_388_607), &script, &miner);
    let address = info.payout_address.expect("a payout address");
    assert!(address.starts_with("sqf"), "{address}");
    assert_eq!(decode_payee_address(&net, &address), Some(payee));
}

/// beta4 P1 follow-up: an FN-DSA-512 payout address is refused while Falcon (the YED parameters'
/// `max(Vault, Falcon)` height) is not active at the next height, in ycashd's init text, and
/// accepted from it; P2PKH and SLH-DSA payout addresses are never refused.
#[test]
fn falcon_payout_refused_before_falcon() {
    let mut p = kogany_yellowback::params::Params {
        start_height: 7,
        pq_falcon_height: 12,
        ..Default::default()
    };
    let pq = |scheme| {
        Payee::pq(&kogany_vault::PqOwner {
            scheme,
            hash: kogany_vault::Hash32([0x5a; 32]),
        })
        .expect("a registered scheme")
    };
    let falcon = pq(2);
    for h in [0, 7, 11] {
        assert_eq!(
            falcon_payout_refusal(&p, "rqfX", &falcon, h).as_deref(),
            Some(
                format!(
                    "-yellowbackpayoutaddress: an FN-DSA-512 address is refused before Falcon is \
                     active (next block {h}, Falcon height 12); use a P2PKH or SLH-DSA address \
                     until then: 'rqfX'"
                )
                .as_str()
            )
        );
    }
    for h in [12, 13, 1_000] {
        assert_eq!(falcon_payout_refusal(&p, "rqfX", &falcon, h), None);
    }
    for payee in [pq(1), Payee::p2pkh(&[7; 20])] {
        for h in [0, 7, 12] {
            assert_eq!(falcon_payout_refusal(&p, "x", &payee, h), None);
        }
    }
    // Falcon never activates (regtest without -pqfalconheight): always refused, height "none"
    p.pq_falcon_height = -1;
    let refusal = falcon_payout_refusal(&p, "rqfX", &falcon, 1_000).expect("refused");
    assert!(
        refusal.contains("(next block 1000, Falcon height none)"),
        "{refusal}"
    );
}

// ---- the PQ coinbase steps (pqready plan PQ-D4, PQ-D5) --------------------------------------

/// Ycash regtest with the Ycash upgrade at 1 (the fund mandate ends at 5), PQREADY at
/// `pqready`, the given PQ coinbase step heights, and FN-DSA-512 active wherever PQREADY is.
fn pq_coinbase_regtest(pqready: u32, step1: u32, step2: Option<u32>) -> Network {
    pq_coinbase_regtest_with_falcon(pqready, step1, step2, Some(0))
}

/// The same with the Falcon height `falcon`; Regtest's default is none.
fn pq_coinbase_regtest_with_falcon(
    pqready: u32,
    step1: u32,
    step2: Option<u32>,
    falcon: Option<u32>,
) -> Network {
    use zakura_chain::parameters::testnet::{ConfiguredActivationHeights, RegtestParameters};

    Network::new_regtest(RegtestParameters {
        activation_heights: ConfiguredActivationHeights {
            pq_falcon: falcon,
            overwinter: Some(1),
            sapling: Some(1),
            ycash: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            pqready: Some(pqready),
            pq_coinbase_step1: Some(step1),
            pq_coinbase_step2: step2,
            ..Default::default()
        },
        ..Default::default()
    })
}

fn pq_miner_key(scheme: u8) -> transparent::PqKeyId {
    transparent::PqKeyId {
        scheme,
        key_hash: [0x5a; 32],
    }
}

/// The outputs (value, script) of the coinbase `new_coinbase` builds, or its refusal.
#[allow(clippy::unwrap_in_result)]
fn coinbase_outputs(
    network: &Network,
    height: u32,
    params: &MinerParams,
) -> Result<Vec<(i64, Vec<u8>)>, String> {
    let template =
        TransactionTemplate::new_coinbase(network, Height(height), params, amount(734), None)
            .map_err(|error| error.to_string())?;
    let tx: Transaction = template
        .data
        .as_ref()
        .zcash_deserialize_into()
        .expect("the coinbase parses");
    // What the node builds is what the node accepts.
    assert_eq!(
        zakura_consensus::transaction::check::pq_coinbase_outputs(&tx, network, Height(height)),
        Ok(()),
        "the template's coinbase at {height}"
    );
    // The reserve covers the built coinbase.
    let usage = TransactionTemplate::coinbase_resource_usage(network, Height(height), params, None)
        .expect("the plan is the same");
    assert!(template.data.as_ref().len() <= usage.max_serialized_size);
    Ok(tx
        .outputs()
        .iter()
        .map(|o| (i64::from(o.value), o.lock_script.as_raw_bytes().to_vec()))
        .collect())
}

/// From step 2 a node without a post-quantum miner address builds no coinbase, and the refusal
/// names the height and the setting; in the grace period it mines to its legacy address.
#[test]
fn step2_needs_a_pq_miner_address() {
    let network = pq_coinbase_regtest(8, 20, Some(40));
    let params = miner_params(None, None);
    assert_eq!(
        coinbase_outputs(&network, 39, &params)
            .expect("builds")
            .len(),
        1
    );
    for height in [40, 41, 9_000] {
        let refusal = coinbase_outputs(&network, height, &params).expect_err("refused");
        assert!(
            refusal.contains(
                "pq-coinbase-miner-address: from height 40 a coinbase pays post-quantum \
                 addresses only (the post-quantum-only coinbase height, step 2)"
            ) && refusal.contains(
                ", and mining.miner_address is not a post-quantum address. Put miner_address = \
                 \"<post-quantum address>\" in the [mining] section of the configuration file \
                 and restart the node"
            ),
            "{refusal}"
        );
    }
    // No step 2 height: never refused.
    let grace_only = pq_coinbase_regtest(8, 20, None);
    assert!(coinbase_outputs(&grace_only, 9_000, &params).is_ok());
}

/// A post-quantum miner address is paid from the PQREADY upgrade and not before (ycashd's
/// rule for a post-quantum `-mineraddress`; before step 1 its reward is under the
/// forced-shielding rule like any coinbase output): below PQREADY the refusal names the
/// PQREADY height, or says the network has none.
#[test]
fn a_pq_miner_mines_from_pqready() {
    let network = pq_coinbase_regtest(8, 20, Some(40));
    let key = pq_miner_key(1);
    let params = MinerParams::from(MinerAddress::Pq(key));
    assert_eq!(params.pq_addr(), Some(key));
    for height in [1, 7] {
        let refusal = coinbase_outputs(&network, height, &params).expect_err("below PQREADY");
        assert!(
            refusal.contains(&format!(
                "pq-coinbase-miner-address: the post-quantum mining.miner_address is paid \
                 from height 8 (the PQREADY upgrade); the next block is {height}"
            )),
            "{refusal}"
        );
    }
    let pq = pq_miner_script(&key)
        .expect("registered")
        .as_raw_bytes()
        .to_vec();
    // From PQREADY: before step 1, in the grace period and under step 2.
    for height in [8, 19, 20, 39, 40] {
        let outputs = coinbase_outputs(&network, height, &params).expect("builds");
        assert_eq!(outputs, vec![(625_000_000 + 734, pq.clone())], "{height}");
    }

    // A network with no PQREADY upgrade never pays it.
    let no_pqready = Network::new_regtest(Default::default());
    let refusal = coinbase_outputs(&no_pqready, 9_000, &params).expect_err("no PQREADY");
    assert!(
        refusal.contains(
            "pq-coinbase-miner-address: the post-quantum mining.miner_address cannot be \
             used: this network has no PQREADY upgrade"
        ),
        "{refusal}"
    );
}

/// A post-quantum miner address is paid only where its signature scheme is active at the
/// template's height (from step 1 consensus refuses the output, `bad-cb-pq-scheme-inactive`;
/// before it the coin could not be spent): an FN-DSA-512 address with a Falcon height of 30 is
/// refused below 30 and paid from it, and with none it is never paid.
#[test]
fn a_pq_miner_address_of_an_inactive_scheme_is_refused() {
    let params = MinerParams::from(MinerAddress::Pq(pq_miner_key(2)));
    let refused = |network: &Network, height: u32| {
        let refusal = coinbase_outputs(network, height, &params).expect_err("inactive");
        assert!(
            refusal.contains(&format!(
                "pq-coinbase-miner-address: the signature scheme of the post-quantum \
                 mining.miner_address is not active at height {height}, so its reward could \
                 not be spent; use an address of an active scheme (an SLH-DSA-SHA2-128s \
                 address)"
            )),
            "{refusal}"
        );
    };
    let at_30 = pq_coinbase_regtest_with_falcon(8, 20, Some(40), Some(30));
    for height in [8, 19, 20, 29] {
        refused(&at_30, height);
    }
    for height in [30, 39, 40] {
        assert_eq!(
            coinbase_outputs(&at_30, height, &params)
                .expect("builds")
                .len(),
            1,
            "{height}"
        );
    }
    let never = pq_coinbase_regtest_with_falcon(8, 20, Some(40), None);
    for height in [8, 20, 40, 9_000] {
        refused(&never, height);
    }
    // The SLH-DSA-SHA2-128s address is paid on both.
    let slh = MinerParams::from(MinerAddress::Pq(pq_miner_key(1)));
    for network in [&at_30, &never] {
        assert!(coinbase_outputs(network, 20, &slh).is_ok());
    }
}

/// `mining.extra_coinbase_data` is written for a post-quantum miner address as for any other:
/// the coinbase input script of the post-quantum coinbase is the stock coinbase's, byte for
/// byte, with and without the configured text, and with the Yellowback tag after it.
#[test]
fn a_pq_coinbase_writes_the_miner_data() {
    let network = pq_coinbase_regtest(8, 20, Some(40));
    let tag = cxx_quote_tag(50_000);
    for data in [None, Some(&b"pool text"[..])] {
        for yellowback in [None, Some(miner_with(tag))] {
            // Without the setting `MinerParams::new` writes ycashd's `OP_0` (an empty push).
            let with_data = |mut params: MinerParams| {
                if data.is_none() {
                    params.data = zcash_script::pv::push_value(&[]);
                }
                params
            };
            let legacy = with_data(miner_params(data, yellowback.clone()));
            let pq = with_data(miner_params(data, yellowback.clone()))
                .with_addr(MinerAddress::Pq(pq_miner_key(1)));
            let script = |params: &MinerParams| {
                coinbase_script(
                    &TransactionTemplate::new_coinbase(
                        &network,
                        Height(30),
                        params,
                        Amount::zero(),
                        None,
                    )
                    .expect("builds"),
                )
            };
            let pq_script = script(&pq);
            assert_eq!(pq_script, script(&legacy), "{data:?}");
            if let Some(data) = data {
                assert!(
                    pq_script.windows(data.len()).any(|window| window == data),
                    "the configured text is in the script"
                );
            }
            assert_eq!(
                find_tag(&pq_script, 30),
                yellowback.as_ref().and_then(|miner| miner.tag)
            );
        }
    }
}

/// `MinerParams::new` reads a post-quantum `mining.miner_address` (the one key, as ycashd's
/// `-mineraddress`), and refuses one of another network.
#[test]
fn miner_params_read_a_pq_miner_address() {
    use crate::config::mining::{Config, MinerAddressSetting};
    use crate::methods::types::get_block_template::MinerParamsError;

    let network = pq_coinbase_regtest(8, 20, Some(40));
    let key = pq_miner_key(2);
    let address = transparent::Address::PayToPqKeyHash {
        network_kind: zakura_chain::parameters::NetworkKind::Regtest,
        scheme: key.scheme,
        key_hash: key.key_hash,
    }
    .to_string();
    assert!(address.starts_with("rqf"), "{address}");
    assert_eq!(decode_pq_miner_address(&network, &address), Some(key));

    // The setting parses a post-quantum address and an address `ZcashAddress` knows, keeps
    // each as written, and reads it back from a config file under the one key.
    let setting: MinerAddressSetting = address.parse().expect("a post-quantum address");
    assert_eq!(setting, MinerAddressSetting::Pq(address.clone()));
    assert_eq!(setting.to_string(), address);
    let legacy =
        transparent::Address::from_pub_key_hash(network.t_addr_kind(), [0x7e; 20]).to_string();
    let legacy_setting: MinerAddressSetting = legacy.parse().expect("a Ycash address");
    assert!(matches!(legacy_setting, MinerAddressSetting::Address(_)));
    assert_eq!(legacy_setting.pq(), None);
    let config: Config =
        toml::from_str(&format!("miner_address = {address:?}")).expect("the one key");
    assert_eq!(config.miner_address, Some(setting.clone()));
    assert_eq!(
        toml::from_str::<Config>(&toml::to_string(&config).expect("serializes"))
            .expect("reads back"),
        config
    );
    assert!(toml::from_str::<Config>(&format!("pq_miner_address = {address:?}")).is_err());

    let legacy_params = MinerParams::new(
        &network,
        Config {
            miner_address: Some(legacy_setting),
            ..Default::default()
        },
    )
    .expect("a legacy address");
    assert_eq!(legacy_params.pq_addr(), None);
    assert!(matches!(legacy_params.addr(), MinerAddress::Transparent(_)));

    let pq_params = MinerParams::new(
        &network,
        Config {
            miner_address: Some(setting),
            ..Default::default()
        },
    )
    .expect("a post-quantum address is a miner address");
    assert_eq!(pq_params.addr(), &MinerAddress::Pq(key));
    assert_eq!(pq_params.pq_addr(), Some(key));

    // The same key on mainnet is no address of this network.
    let refused = transparent::Address::PayToPqKeyHash {
        network_kind: zakura_chain::parameters::NetworkKind::Mainnet,
        scheme: key.scheme,
        key_hash: key.key_hash,
    }
    .to_string();
    assert_eq!(decode_pq_miner_address(&network, &refused), None);
    let error = MinerParams::new(
        &network,
        Config {
            miner_address: Some(MinerAddressSetting::Pq(refused.clone())),
            ..Default::default()
        },
    )
    .expect_err("refused");
    assert!(
        matches!(error, MinerParamsError::InvalidPqAddr(_)),
        "{error}"
    );
    assert_eq!(
        error.to_string(),
        format!(
            "Invalid address for mining.miner_address: Unable to parse '{refused}' as a Ycash \
             address."
        )
    );
}

/// The node's optional fund share (`mining.ydf`) is a P2SH output: paid in the grace period,
/// not paid from step 2, where the miner receives the whole subsidy.
#[test]
fn the_optional_fund_share_ends_at_step2() {
    let network = pq_coinbase_regtest(8, 20, Some(40));
    let params = miner_params(None, None)
        .with_addr(MinerAddress::Pq(pq_miner_key(1)))
        .with_ydf_percentage(5);
    let values = |height| -> Vec<i64> {
        coinbase_outputs(&network, height, &params)
            .expect("builds")
            .into_iter()
            .map(|(value, _)| value)
            .collect()
    };
    assert_eq!(values(39), vec![593_750_000 + 734, 31_250_000]);
    assert_eq!(values(40), vec![625_000_000 + 734]);
    let subsidy = amount(625_000_000);
    assert_eq!(
        crate::methods::types::ycash::optional_ydf_share(&network, Height(39), subsidy, 5),
        amount(31_250_000)
    );
    assert_eq!(
        crate::methods::types::ycash::optional_ydf_share(&network, Height(40), subsidy, 5),
        Amount::<NonNegative>::zero()
    );
}

/// A step 2 height below the end of the fund mandate would leave no valid coinbase (the mandated
/// output pays a P2SH address), so such a schedule is refused at start-up and the builders never
/// meet it. At the end of the mandate the coinbase is the miner's output alone.
#[test]
fn step2_is_never_below_the_end_of_the_fund_mandate() {
    use zakura_chain::parameters::testnet::{
        ConfiguredActivationHeights, Parameters, RegtestParameters,
    };

    // PQREADY and step 1 at 2; the regtest mandate ends at 5.
    let schedule = |step2| {
        Parameters::new_regtest(RegtestParameters {
            activation_heights: ConfiguredActivationHeights {
                overwinter: Some(1),
                sapling: Some(1),
                ycash: Some(1),
                blossom: Some(1),
                heartwood: Some(1),
                canopy: Some(1),
                pqready: Some(2),
                pq_coinbase_step2: Some(step2),
                ..Default::default()
            },
            ..Default::default()
        })
    };
    for step2 in [3, 4] {
        assert_eq!(
            schedule(step2).expect_err("refused").to_string(),
            "The post-quantum-only coinbase height (step 2) must not be below the end of the \
             development-fund mandate"
        );
    }
    let network = pq_coinbase_regtest(2, 2, Some(5));
    let params = miner_params(None, None).with_addr(MinerAddress::Pq(pq_miner_key(1)));
    // The mandated fund output in the grace period, none from step 2.
    assert_eq!(
        coinbase_outputs(&network, 4, &params)
            .expect("builds")
            .len(),
        2
    );
    assert_eq!(
        coinbase_outputs(&network, 5, &params)
            .expect("builds")
            .len(),
        1
    );
}

/// The Yellowback price tag rides in the coinbase input script, not in an output: a
/// post-quantum coinbase at step 2 carries it, v1 (a P2PKH payee) and v2 (a post-quantum payee).
#[test]
fn a_pq_coinbase_at_step2_carries_the_price_tag() {
    let network = pq_coinbase_regtest(8, 20, Some(40));
    let v2_payee = Payee::pq(&kogany_vault::bytes::PqOwner {
        scheme: 1,
        hash: Hash32([0x33; 32]),
    })
    .expect("a registered scheme");
    for payee in [Payee::p2pkh(&[0xab; 20]), v2_payee] {
        let tag = CoinbaseTag {
            payee,
            ..cxx_quote_tag(50_000)
        };
        let params =
            miner_params(None, Some(miner_with(tag))).with_addr(MinerAddress::Pq(pq_miner_key(2)));
        let template =
            TransactionTemplate::new_coinbase(&network, Height(40), &params, Amount::zero(), None)
                .expect("builds");
        let script = coinbase_script(&template);
        assert_eq!(find_tag(&script, 40), Some(tag));
        let tx: Transaction = template
            .data
            .as_ref()
            .zcash_deserialize_into()
            .expect("the coinbase parses");
        assert_eq!(tx.outputs().len(), 1, "the tag is no output");
        assert!(tx.outputs()[0]
            .lock_script
            .is_pq_coinbase_eligible(&network, Height(40)));
    }
}

/// The Yugen record run on a post-quantum coinbase: appended after the miner's output, in
/// order, and paid out of the miner's reward.
#[test]
fn a_pq_coinbase_carries_the_record_run() {
    let network = pq_coinbase_regtest(8, 20, Some(40));
    let key = pq_miner_key(1);
    let params = miner_params(None, None).with_addr(MinerAddress::Pq(key));
    let prover = pq_miner_script(&pq_miner_key(2))
        .expect("registered")
        .as_raw_bytes()
        .to_vec();
    let run = vec![(prover.clone(), 300u64)];
    let template = TransactionTemplate::new_coinbase_with_yugen_run(
        &network,
        Height(40),
        &params,
        amount(1_000),
        None,
        &run,
    )
    .expect("builds");
    let tx: Transaction = template
        .data
        .as_ref()
        .zcash_deserialize_into()
        .expect("the coinbase parses");
    let outputs: Vec<(i64, Vec<u8>)> = tx
        .outputs()
        .iter()
        .map(|o| (i64::from(o.value), o.lock_script.as_raw_bytes().to_vec()))
        .collect();
    let miner = pq_miner_script(&key)
        .expect("registered")
        .as_raw_bytes()
        .to_vec();
    assert_eq!(
        outputs,
        vec![(625_000_000 + 1_000 - 300, miner), (300, prover)]
    );
    assert_eq!(
        zakura_consensus::transaction::check::pq_coinbase_outputs(&tx, &network, Height(40)),
        Ok(())
    );
}

/// X-20: a candidate that uses a beta7 post-quantum feature is left out of a template below the
/// first-use height and kept from it. A template is built at tip + 1, so the heights below are
/// the tips `USE - 2`, `USE - 1` and `USE`.
#[test]
fn a_template_skips_a_post_quantum_feature_below_its_first_use_height() {
    use zakura_chain::parameters::{
        testnet::{self, ConfiguredActivationHeights, RegtestParameters},
        PqFeature,
    };

    const USE: u32 = 30;
    fn all(_: PqFeature) -> bool {
        true
    }
    let network = Network::new_configured_testnet(
        testnet::Parameters::new_regtest(RegtestParameters {
            activation_heights: ConfiguredActivationHeights {
                overwinter: Some(1),
                sapling: Some(1),
                blossom: Some(1),
                heartwood: Some(1),
                canopy: Some(1),
                pqready: Some(8),
                pq_falcon: Some(0),
                pq_bonsai: Some(12),
                pq_features_use: Some(USE),
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("a valid schedule"),
    );
    let pqpkh = |scheme: u8| {
        let mut script = vec![0x20];
        script.extend([0x11; 32]);
        script.extend([0x50 + scheme, OP_CHECKPQSIG]);
        script
    };
    let kept = |coin: Vec<u8>, height: u32, built: fn(PqFeature) -> bool| {
        TemplateFilter::new(Height(height), None, None)
            .with_pq_features(&network, built)
            .keep(&spend(vec![], coin))
    };

    // Bonsai (scheme 3) and a script with OP_CHECKPQMULTISIG.
    for coin in [pqpkh(3), vec![0x51, 0xc3]] {
        assert!(!kept(coin.clone(), USE - 1, all));
        assert!(kept(coin.clone(), USE, all));
        assert!(kept(coin.clone(), USE + 1, all));
        // This build: no feature is built, nothing is skipped.
        if !PqFeature::Multisig.is_built() && !PqFeature::Bonsai.is_built() {
            assert!(kept(coin.clone(), USE - 1, PqFeature::is_built));
        }
        // A filter that is not given the network asks nothing.
        assert!(TemplateFilter::new(Height(USE - 1), None, None).keep(&spend(vec![], coin)));
    }
    // The schemes of PQREADY are no feature.
    for scheme in [1, 2] {
        assert!(kept(pqpkh(scheme), USE - 1, all));
    }
}
