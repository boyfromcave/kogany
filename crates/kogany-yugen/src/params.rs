//! The Yugen upgrade's identity and the pinned dependency revisions.

/// The consensus branch ID of the Yugen network upgrade (`"YGN0"`; librustzcash6
/// `upgrade/yugen` `BranchId::Yugen`, ycash6 `UPGRADE_YUGEN`).
pub const BRANCH_ID: u32 = 0x5947_4e30;

/// The version group of a Yugen transaction (`"YGNG"`; ycash6 `YUGEN_VERSION_GROUP_ID`). The
/// transaction is `nVersion` 4 with the v4 layout and the Yugen field last.
pub const VERSION_GROUP_ID: u32 = 0x5947_4e47;

/// One pinned Yugen repository: its public URL and the exact commit linked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    /// The repository's public git URL.
    pub url: &'static str,
    /// The full commit hash.
    pub rev: &'static str,
}

/// The four Yugen repositories, exactly as ycash6 `upgrade/yugen`
/// `contrib/yugen-leafverify/PINS` names them. `Cargo.toml` must use these revisions
/// (`tests/pins.rs`).
pub const PINS: [Pin; 4] = [
    Pin {
        url: "https://github.com/boyfromcave/yugen-spec.git",
        rev: "e93f9775c017bd359e90866c3fea3e0718e6119c",
    },
    Pin {
        url: "https://github.com/boyfromcave/yugen-falcon.git",
        rev: "874438b9f6c119ae917b1121fe32da45e09b99a4",
    },
    Pin {
        url: "https://github.com/boyfromcave/yugen-proof-a.git",
        rev: "bbe5c5f6441a8f4eb757d27a47ad0483ee8b388a",
    },
    Pin {
        url: "https://github.com/boyfromcave/yugen-proof-b2.git",
        rev: "3e7a5d061285f56ad5941264741248c4bd7f5325",
    },
];
