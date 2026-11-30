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

// Spec 0.5.5 §2 and §16.2, as ycash6 `src/primitives/yugen.h` holds them (provisional, §13.3.1).

/// The largest proof A of a leaf, in bytes (§2).
pub const LEAF_PROOF_MAX_A: usize = 719_116;
/// The largest proof B of a leaf, in bytes (§2).
pub const LEAF_PROOF_MAX_B: usize = 817_736;
/// A leaf's bytes outside its proofs, at most (§2).
pub const LEAF_BYTES_RESERVE: usize = 18_480;
/// A leaf's whole serialized size, at most (§2), and W5's reserve for leaves.
pub const LEAF_RESERVE: usize = 1_556_000;
/// W2: a block without its sidecar, at most (§16.2).
pub const BLOCK_BYTES_MAX: u64 = 2_000_000;
/// W3: a block with its sidecar, at most (§16.2, `W`).
pub const BLOCK_WEIGHT_MAX: u64 = 4_000_000;
/// The anchor grid (§8.1).
pub const ANCHOR_GRID: u32 = 16;
/// The anchor window: a transfer anchored at `h_a` is valid up to `h_a + ANCHOR_WINDOW` (§8.1).
pub const ANCHOR_WINDOW: u32 = 96;
/// MAX_MONEY in zatoshi.
pub const MAX_MONEY: i64 = 2_100_000_000_000_000;
