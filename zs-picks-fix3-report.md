351e57e775c20d3ab75d7d6c9dff23de0e56f7ff

# Fix round 3, b7/zs-picks

Base head: 8a093a3b1bf3696d71692fdd0c544ffeb6d824db. Four commits were added, fast-forward.
All findings of reviews D and E are closed. Only tests and the ledger changed. No production defect was found.

## Findings

| finding | fix (one line) | test | fault caught |
| --- | --- | --- | --- |
| D1 = E1, should: `admit_deferred` drops a hash that is already downloading | The reviewers' sequence is now a test: A has X, A announces H (deferred), B announces H (downloads), X finishes. | `kogany_a_deferred_block_already_downloading_is_not_started_again` | Check removed: "blocks are only queued once", the test aborts |
| D2, nit: a retry skips an alternate that is missing the transaction | The rule is right; it had no test. | `kogany_a_tx_retry_skips_an_announcer_that_is_missing_it` | Filter off: fails |
| D3, nit: a retry whose caller gave up is dropped | The rule is right; it had no test. | `kogany_a_tx_retry_without_a_caller_is_dropped` | Check off: fails |
| D3, nit: a held request whose caller gave up is dropped | The rule is right; it had no test. | `kogany_a_held_tx_request_without_a_caller_is_dropped` | Check off: fails |
| D4, nit: `*peer != retry.first` | Not redundant when the registry still lists the first peer as an advertiser; tested in that state. | `kogany_a_tx_retry_never_asks_the_first_peer_again` | Check off: fails |
| D5, nit: the ledger does not name the changelog files left out | One entry in the ledger's introduction names them for all five picks. | none, text only; `kogany_audit.py decisions` passes | none |
| E2, nit: a silent peer starts no second request | The rule is right; it had no test. | `kogany_a_silent_peer_starts_no_tx_retry` | Every error retried: fails |
| E3, nit: an expired held request waits while no peer is ready | The rule is right; it had no test. | `kogany_an_expired_held_tx_request_waits_for_a_ready_peer` | Check off: fails |
| E4, nit: only yugen tested the hash of an unfinalized UTXO | A test without a feature gate now covers it. | `kogany_address_utxo_transaction_ids_are_read_from_the_chain` | Chain branch off: fails |
| E5, nit: the demand for the remaining outbound peers | With a target of 10, the node must dial 10; the crawler alone stops at 8. | `kogany_startup_demands_every_missing_outbound_peer` | Demand not sent: fails, 3 of 3 |
| E6, nit: the owner is woken after a routed retry | The test reads the wake directly. | `kogany_a_routed_tx_retry_wakes_the_owner` | Wake removed: fails |
| E6, nit: the owner is woken after a routed held request | The test reads the wake directly, with no timer set. | `kogany_a_routed_held_tx_request_wakes_the_owner` | Wake removed: fails |

11 new tests, 11 faults planted, 11 caught. Each fault failed only its own test in the module it ran against.
E5 ran against its own test only. D1 aborts the process, so the rest of its module gave no result.
The faults were behind a switch in one build, one active in each run. All were reverted. With none active, the new tests pass.

## What ran

Toolchain 1.100.0. The test binaries of `cargo test --locked --lib --no-run` ran directly, because `cargo-nextest` is not installed.

| check | default | ycash |
| --- | --- | --- |
| lib tests of zakura-network | 2991 passed, 13 failed (IPv6), 13 ignored | 2951 passed, 13 failed (IPv6), 13 ignored |
| lib tests of kogany (zakurad) | 707 passed, 0 failed, 5 ignored | 704 passed, 0 failed, 5 ignored |
| lib tests of zakura-state | 941 passed, 0 failed, 7 ignored | 904 passed, 0 failed, 7 ignored |
| the 11 new tests, repeated | 10 of 10 | 10 of 10 |
| clippy `-D warnings`, all targets, the three crates | passed | passed |

- `cargo fmt --all -- --check`: passed.
- `python3 qa/kogany_audit.py decisions`: passed.
- ycash means `kogany/ycash,zakura-network/ycash,zakura-state/ycash`.
- The 13 failures are the same tests in both builds, and the same 13 that both reviews list. Each fails with "Address family not supported by protocol": this machine has no IPv6.

## Deviations

- Three crates were touched, not one, because the nits are in three crates. All checks ran on all three.
- The tests for D2 to D4, E3 and E6 call the peer set directly, not through its owner task. The effect is not visible on the wire in every case.
- The changelog clause is one entry above the table, not five changed rows.
- Uncaught faults 6, 19, 35 and 37 of review E got no test. E does not list them as findings: low effect, no effect, unreachable, or only at shutdown.
- `qa/kogany-own-tests.txt` is not changed. It is outside the task, and it does not list the kogany tests of the earlier rounds of this branch either.

## Limits

- When D1's check is removed, the poisoned lock makes the test process abort. `cargo test` then shows no results for the tests after it.
- E5's test needs 10 seconds to fail. It passes in well under a second.

## Not verified

- The 13 IPv6 tests.
- The planted faults in the ycash build.
- The yugen feature, integration tests, ignored tests, and other crates.
- Behaviour with live peers.
