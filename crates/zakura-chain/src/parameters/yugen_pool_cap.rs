//! kogany (Yugen, free movement): the Yugen pool cap schedule, a consensus parameter of each
//! network (yugen-spec 0.6.0 §13.3.6, SPEC-227; ycash6 `Consensus::Params::vYugenPoolCap`,
//! `yugen::CapScheduleValid`, `yugen::PoolCap` in `src/primitives/yugen.h`).
//!
//! Entries are `(height, cap in zatoshi)`. The cap at a height is that of the last entry at or
//! below it; the first entry (height 0) applies from Yugen's activation, whatever that height
//! is. Heights are absolute chain heights, not offsets from the activation. A leaf deposit that
//! takes the pool balance above the cap is invalid and a bundled one is skipped (S3); a
//! withdrawal is never tested against it.
//!
//! Every network: 1,000,000 YEC from the activation. A later release raises the cap by one
//! added entry (raise height, new cap, at most `MAX_MONEY`), with no new branch ID: every node
//! must run that release before the raise height. Regtest alone can replace the schedule
//! (`testnet_parameters.yugen_test_value_cap`, ycashd's `-yugentestvaluecap`), TEST ONLY.

use crate::{amount::MAX_MONEY, block::Height, parameters::Network};

/// One entry of the schedule: the height it applies from and the cap in zatoshi.
pub type PoolCapEntry = (u32, i64);

/// The cap from Yugen's activation on every network: 1,000,000 YEC (ycash6
/// `POOL_CAP_ACTIVATION`).
pub const POOL_CAP_ACTIVATION: i64 = 100_000_000_000_000;

/// The schedule of every network (ycash6 `vYugenPoolCap`'s default).
pub const DEFAULT_SCHEDULE: [PoolCapEntry; 1] = [(0, POOL_CAP_ACTIVATION)];

/// ycashd holds a height as a signed 32-bit integer: no entry can name a larger one.
const HEIGHT_MAX: u32 = i32::MAX.unsigned_abs();

/// ycash6 `CapScheduleValid`: not empty, the first height 0, heights strictly rising, caps
/// never falling, every cap in `[0, MAX_MONEY]`.
pub fn schedule_valid(schedule: &[PoolCapEntry]) -> bool {
    if schedule.first().map(|e| e.0) != Some(0) {
        return false;
    }
    let mut previous: Option<PoolCapEntry> = None;
    for &(height, cap) in schedule {
        if !(0..=MAX_MONEY).contains(&cap) || height > HEIGHT_MAX {
            return false;
        }
        if previous.is_some_and(|(h, c)| height <= h || cap < c) {
            return false;
        }
        previous = Some((height, cap));
    }
    true
}

/// ycash6 `PoolCap`: `cap(h)`, the cap of the last entry whose height is at or below `height`
/// (the first entry's if none is; 0 for an empty schedule, which is never well formed).
pub fn pool_cap(schedule: &[PoolCapEntry], height: u32) -> i64 {
    let mut cap = schedule.first().map_or(0, |e| e.1);
    for &(h, c) in schedule {
        if h <= height {
            cap = c;
        }
    }
    cap
}

/// ycash6 `ParseYugenPoolCap`: a schedule from `-yugentestvaluecap`'s form
/// `<zat>[,<height>:<zat>...]` (the first element is the cap from height 0, written bare; the
/// others `<height>:<zat>`). `None` if malformed or not a well-formed schedule.
pub fn parse_test_value_cap(arg: &str) -> Option<Vec<PoolCapEntry>> {
    // ycashd's ParseInt32 / ParseInt64: a decimal integer with an optional sign, nothing else.
    fn int<T: std::str::FromStr>(text: &str) -> Option<T> {
        let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.strip_prefix('+').unwrap_or(text).parse().ok()
    }
    let mut schedule = Vec::new();
    for (i, part) in arg.split(',').enumerate() {
        let entry = match (i, part.split_once(':')) {
            (0, None) => (0, int::<i64>(part)?),
            (0, Some(_)) | (_, None) => return None,
            (_, Some((height, cap))) => {
                let height = u32::try_from(int::<i32>(height)?).ok()?;
                (height, int::<i64>(cap)?)
            }
        };
        schedule.push(entry);
    }
    schedule_valid(&schedule).then_some(schedule)
}

/// The form [`parse_test_value_cap`] reads.
pub fn format_test_value_cap(schedule: &[PoolCapEntry]) -> String {
    let mut parts = Vec::with_capacity(schedule.len());
    for (i, (height, cap)) in schedule.iter().enumerate() {
        parts.push(if i == 0 {
            cap.to_string()
        } else {
            format!("{height}:{cap}")
        });
    }
    parts.join(",")
}

impl Network {
    /// The Yugen pool cap schedule of this network (ycash6 `vYugenPoolCap`).
    pub fn yugen_pool_cap_schedule(&self) -> &[PoolCapEntry] {
        match self {
            Network::Mainnet => &DEFAULT_SCHEDULE,
            Network::Testnet(params) => params.yugen_pool_cap_schedule(),
        }
    }

    /// `cap(h)`: the Yugen pool cap in force at `height`, in zatoshi.
    pub fn yugen_pool_cap(&self, height: Height) -> i64 {
        pool_cap(self.yugen_pool_cap_schedule(), height.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parameters::testnet::{self, ConfiguredActivationHeights, RegtestParameters};

    const YEC: i64 = 100_000_000;

    fn pool_cap_vectors() -> Vec<serde_json::Value> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/safety.json");
        let text = std::fs::read_to_string(path).expect("the vector file is committed");
        let doc: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        doc["vectors"]
            .as_array()
            .expect("vectors")
            .iter()
            .filter(|x| x["kind"] == "pool-cap")
            .cloned()
            .collect()
    }

    /// A vector's schedule; `None` where an entry is outside this type (a cap above `i64`),
    /// which no schedule can hold.
    fn schedule_of(v: &serde_json::Value) -> Option<Vec<PoolCapEntry>> {
        v.as_array()
            .expect("schedule")
            .iter()
            .map(|e| {
                let height = u32::try_from(e[0].as_u64().expect("height")).expect("height");
                let cap: i64 = e[1].as_str().expect("cap").parse().ok()?;
                Some((height, cap))
            })
            .collect()
    }

    /// yugen-spec 0.6.0 `safety.json` kind `pool-cap` (ycash6 `Yugen.PoolCapVectors`): every
    /// schedule's well-formedness and lookups (a lookup height above 2^31 - 1 included), and
    /// `cap(h)` of every block case.
    #[test]
    fn pool_cap_schedule_vectors() {
        let (mut schedules, mut lookups, mut blocks) = (0, 0, 0);
        for x in pool_cap_vectors() {
            let name = x["name"].as_str().expect("name");
            let schedule = schedule_of(&x["schedule"]);
            match x["case"].as_str() {
                Some("schedule") => {
                    let well_formed = schedule.as_deref().is_some_and(schedule_valid);
                    assert_eq!(well_formed, x["well_formed"], "{name}");
                    assert_eq!(well_formed, x["error"].is_null(), "{name}");
                    for l in x["lookups"].as_array().into_iter().flatten() {
                        let h = u32::try_from(l[0].as_u64().expect("h")).expect("h");
                        let cap: i64 = l[1].as_str().expect("cap").parse().expect("cap");
                        let schedule = schedule.as_deref().expect("well formed");
                        assert_eq!(pool_cap(schedule, h), cap, "{name} at {h}");
                        lookups += 1;
                    }
                    schedules += 1;
                }
                Some("block") => {
                    let schedule = schedule.expect("a block case's schedule is well formed");
                    assert!(schedule_valid(&schedule), "{name}");
                    let h = u32::try_from(x["h"].as_u64().expect("h")).expect("h");
                    let cap: i64 = x["cap"].as_str().expect("cap").parse().expect("cap");
                    assert_eq!(pool_cap(&schedule, h), cap, "{name}");
                    blocks += 1;
                }
                other => panic!("{name}: an unknown case {other:?}"),
            }
        }
        assert_eq!((schedules, blocks), (16, 30));
        assert!(lookups > 20);
    }

    /// ycash6 `Yugen.PoolCapSchedule`: every network's schedule is 1,000,000 YEC from height 0
    /// and well formed; the lookup is by absolute height.
    #[test]
    fn every_network_has_the_flat_cap() {
        let regtest = Network::new_regtest(Default::default());
        let testnet = Network::new_default_testnet();
        for network in [Network::Mainnet, testnet, regtest] {
            let schedule = network.yugen_pool_cap_schedule();
            assert_eq!(schedule, [(0, 1_000_000 * YEC)], "{network}");
            assert!(schedule_valid(schedule));
            for h in [0, 1, 3_200_000, Height::MAX.0] {
                assert_eq!(network.yugen_pool_cap(Height(h)), POOL_CAP_ACTIVATION);
            }
        }
    }

    #[test]
    fn a_raise_applies_from_its_own_height() {
        let schedule = [(0, 1_000_000 * YEC), (600_000, MAX_MONEY)];
        assert_eq!(MAX_MONEY, 21_000_000 * YEC);
        assert!(schedule_valid(&schedule));
        assert_eq!(pool_cap(&schedule, 599_999), 1_000_000 * YEC);
        assert_eq!(pool_cap(&schedule, 600_000), MAX_MONEY);
        assert_eq!(pool_cap(&schedule, u32::MAX), MAX_MONEY);
        assert!(!schedule_valid(&[(0, 1), (600_000, MAX_MONEY + 1)]));
        assert!(!schedule_valid(&[(0, -1)]));
        assert!(!schedule_valid(&[]));
        // ycashd's heights are signed 32-bit.
        assert!(schedule_valid(&[(0, 1), (HEIGHT_MAX, 2)]));
        assert!(!schedule_valid(&[(0, 1), (HEIGHT_MAX + 1, 2)]));
    }

    /// ycash6 `ParseYugenPoolCap` (`-yugentestvaluecap`).
    #[test]
    fn the_test_value_cap_form_parses_as_ycashd_s() {
        assert_eq!(
            parse_test_value_cap("40000000000"),
            Some(vec![(0, 40_000_000_000)])
        );
        assert_eq!(
            parse_test_value_cap("40000000000,120:60000000000,130:60000000000"),
            Some(vec![
                (0, 40_000_000_000),
                (120, 60_000_000_000),
                (130, 60_000_000_000)
            ])
        );
        assert_eq!(parse_test_value_cap("0"), Some(vec![(0, 0)]));
        assert_eq!(parse_test_value_cap("+5"), Some(vec![(0, 5)]));
        for bad in [
            "",
            "0:5",
            "5,6",
            "5,10:4",
            "5,10:6,10:7",
            "5,10:6,9:7",
            "5,0:6",
            "5,-1:6",
            "-1",
            "2100000000000001",
            "5,",
            "5,10:",
            "5,:6",
            "5, 10:6",
            "5,10:6x",
            "5,2147483648:6",
        ] {
            assert_eq!(parse_test_value_cap(bad), None, "{bad:?}");
        }
        let schedule = vec![(0, 5), (10, 6)];
        assert_eq!(
            parse_test_value_cap(&format_test_value_cap(&schedule)),
            Some(schedule)
        );
    }

    /// The test override reaches Regtest only, and a malformed one is refused (ycashd does not
    /// start).
    #[test]
    fn only_regtest_replaces_the_schedule() {
        let schedule = vec![(0, 400 * YEC), (120, 600 * YEC)];
        let network = Network::new_regtest(RegtestParameters {
            activation_heights: ConfiguredActivationHeights::default(),
            yugen_test_value_cap: Some(schedule.clone()),
            ..Default::default()
        });
        assert_eq!(network.yugen_pool_cap_schedule(), schedule);
        assert_eq!(network.yugen_pool_cap(Height(119)), 400 * YEC);
        assert_eq!(network.yugen_pool_cap(Height(120)), 600 * YEC);
        let refused = testnet::Parameters::new_regtest(RegtestParameters {
            yugen_test_value_cap: Some(vec![(0, 2), (5, 1)]),
            ..Default::default()
        });
        assert_eq!(
            refused.expect_err("a falling cap").to_string(),
            "The Yugen pool cap schedule of this network is malformed"
        );
    }
}
