APPROVE dcc9e7ff565160f2f0e7ea16fd034523c03d1226

Reviewer B. No blocker. Findings 1 and 2 must be settled before `PqFeature::Multisig` is switched on or the common-fork pin moves; neither can change an answer today, because nothing calls the code.
`ms` = `crates/zakura-consensus/src/transaction/check/pq_multisig_standard`, `ch` = `crates/zakura-chain/src/transparent/pq_multisig`.

## Findings

1. **should** `ms.rs:131-134`, pinned by `ms/tests.rs:340-342`. `is_standard_input` counts opcodes and accepts an `OP_RESERVED` (0x50) or a push above 520 bytes among the `4k` pushes. ycash6 runs `EvalScript(scriptSig)` first for its other post-quantum inputs (`policy.cpp:299,314` at 0a72f5302), and its unmerged multisig hook does too (`b7/in-hooks-policy` f325d2580, `policy.cpp:322-328`): both scriptSigs fail there and give `bad-txns-nonstandard-inputs`. In kogany they would pass and fail later in the script check, so the transaction is refused either way but with another reason. MS-9 asks for equal relay verdicts. kogany has the right helper, `ycash_standard::push_only_stack`, used for TX_PQPKH. Use it, and replace the 9,000-byte case, whose first push is 1,128 bytes.
   Why not a blocker: 0a72f5302 has no multisig input rule to differ from, and spec 3.6 and `pq_multisig.py standard_input` say what the Rust code does. The spec should name the `EvalScript` step.
2. **should** `ms/tests.rs:1008-1010` and `crates/zakura-chain/src/parameters/network_upgrade.rs:857`. `is_built` is called "the one switch", but nothing connects `Multisig` to the interpreter: the common-fork pin alone turns `0xc3` on. With `eval` filled in and `is_built` still false, a 1-of-1 spend verifies as `OK`, and `spend_rows_decided_without_the_opcode` fails. Blocks would then accept multisig while `has_pq_multisig_input` still answers false. Move the pin and the switch in one commit, or gate the opcode.
3. **nit** `ms/tests.rs:559`. No test notices the gate asking for the wrong feature (fault P10): `built` answers true for every feature. Use `|f| f == PqFeature::Multisig`.
4. **nit** `ms.rs:85`. No test notices that an unparsable scriptSig leaves its last good push as the redeem script (P11). The differential check does (82 of 100,000 cases). Add a case: P2SH coin, scriptSig `01 c3 05 00`, answer false.
5. **nit** `ms.rs:49`. No test notices P2SH matched without its length (P12). Add a 22- or 24-byte `a9 14 .. 87` script.
6. **nit** `ch.rs:98,109,120,197` and `ms.rs:6-7` cite ycash6 names that 0a72f5302 does not have: `CPQMultisigID`, `GetScriptForPQMultisig`, `TX_PQMULTISIG`, `PQMultisigSpendInputSize`, and the multisig part of `policy.cpp`. The authority for dust, sigops, input and output kind is spec 3.6; say so.
7. **nit, for the hook-up**
   - `ms.rs:100-101`: an input without its coin is skipped. ycash6 passes an empty `CTxOut` and still reads that scriptSig (`pqfeatures.cpp:67`). The caller must do the same.
   - `ycash_standard.rs` counts a P2SH redeem script against the 15-sigop limit with its own `pq_sig_op_count_script`, which gives `0xc3` nothing. It must take the new count too.

## Vector files

Both are byte for byte ycash6's at 0a72f5302, and `PIN` has the same SHA-256: static `d027bf3c...`, spends `e6e8ed1b...`. The static file also equals the workspace master.

## Differential check (not committed)

The oracle links ycash6's own `script.cpp`, `pqmultisig.cpp`, `sha256.cpp` and `uint256.cpp` at 0a72f5302 (small stand-ins for unrelated headers), with `AnyOpcode`/`AnyInputOpcode` cut verbatim from `pqfeatures.cpp`. Output form, input rule, sigops and dust do not exist there, so they are written from spec 3.6 and the call sites of f325d2580.
300,000 generated cases (3 seeds): `k` and `n` 0 to 18 and 255, short, long, duplicate, swapped and late-differing hashes, wrong and non-minimal push opcodes, truncation, `OP_RESERVED`, 8,999 to 9,002-byte scriptSigs, mutated outputs, P2SH, random scripts.

| Rule | Differences |
|---|---|
| Policy parser, policy hash, output form and `script()` | 0 |
| `0xc3` form test, flat sigops, sigops of an input | 0 |
| Dust limit; dust at 20,002 rates; the sizes of 3.4 for all k, n in 1..16 | 0 |
| Input rule as spec 3.6 and the model write it | 0 |
| Input rule with ycash6's `EvalScript` step | 3,143 (finding 1, all refused later by the script check) |

## Planted faults (one at a time, the author's `pq_multisig` tests)

| Fault | First failing assertion |
|---|---|
| P1 9,000-byte bound `<` | `ms/tests.rs:342` |
| P2 `20k` added to 320 | `ms/tests.rs:403` (340, want 20) |
| P3 0xc2 left out of the unparsable tail | `ms/tests.rs:615` |
| P4 redeem script not searched | `ms/tests.rs:589` |
| P5 dust at k = 4 | `ms/tests.rs:271` (2,070, want 2,541) |
| P6 redeem script of a scriptSig that is not push-only | `ms/tests.rs:541`, `:459` |
| P7 every input reads coin 0 | `ms/tests.rs:629`, `:483` |
| P8 scriptSig's own sigops dropped | `ms/tests.rs:541`, `:226` |
| P9 push count not tested | `ms/tests.rs:302`, `:816` |
| P10 gate asks `PqFeature::Shared` | **not caught** |
| P11 redeem script kept from an unparsable scriptSig | **not caught** |
| P12 P2SH without its length | **not caught** |
| P13 switch ignored | `ms/tests.rs:644` |
| P14 byte search starts one byte later | not caught; no answer changes (only a push opcode can fail to parse) |
| C1 k = n refused | `ch/tests.rs:200`, `:137` |
| C2 equal neighbours accepted | `ch/tests.rs:240`, `:186` |
| C3 bytes after the hashes accepted | `ch/tests.rs:218`, `:186` |
| C4 scheme byte not hashed | `ch/tests.rs:262`, `:156` |
| C5 any opcode at the scheme's place | `ch/tests.rs:309` |
| C6 `OP_NOP` taken as a push | `ch/tests.rs:349` |
| C7 more than 4k + 1 pushes | `ch/tests.rs:345` |
| C8 17 keys | `ch/tests.rs:210`, `:186` |
| C9 hashes compared from the last byte | `ch/tests.rs:246`, `:186`, `:137` |
| C10 push header one byte short from 256 | `ch/tests.rs:387`, `:167` |
| C11 first push read as the policy | `ch/tests.rs:331`, `:171` |

## Not called, no verdict changed

The only non-test references outside the two modules are their `mod` lines (`transparent.rs`, `check.rs`), both behind `ycash`. The diff changes no existing function, manifest or lock file. `PqFeature::Multisig.is_built()` is false.

## Common fork

The branch changes nothing there. What it says (`ms/tests.rs`, the ignore note) is that `eval` in `crates/zcash_script/src/pq_multisig.rs` is a stub at 8da60c95. Right and minimal: I filled that one file with a port of `EvalPQMultisig` (local copy, not pushed), and the ignored `spend_rows_interpreter_replay` passed on all 104 rows, by name and text. `SIGOP_COST` there is 0 and should become 320 with it; kogany does not read it.

## Checks run

- `cargo fmt --all -- --check`: clean.
- `cargo clippy --all-targets -D warnings`, zakura-chain and zakura-consensus: clean with `ycash`, with `ycash` and `yugen`, and with neither.
- All tests of both crates with `ycash`: 0 failed, before any fault was planted.
- `qa/test_kogany_audit.py`: 49 passed. All 20 new tests that run are in `qa/kogany-own-tests.txt`.

## Not verified

- Tests with `yugen`, tests of crates the branch does not touch, and a release build.
- Any run against a live ycashd: the C++ was linked in parts, not built as a node.
- ycash6's final multisig input, sigop and dust code, which is not written yet (stubs at f325d2580).
- The valid `sqk`/`tqk`/`rqk` addresses: this branch has no decoder, so `invalid_address_rows_are_refused` would pass whatever the reason.
- No author's report other than the commit messages and the ignore note was found or read.
