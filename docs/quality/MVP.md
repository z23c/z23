<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# z23 — MVP target

MVP means a person unfamiliar with Z23 can install it, use it and leave it
running for a week without intervention. The MVP Readiness Score (MRS) counts
only the eight full operator claims below; 8/8 is necessary for public-node v1,
not proof that the wider C23 platform is complete. Current priorities are in
[FORWARD_PLAN.md](../work/FORWARD_PLAN.md).

## Acceptance criteria

| # | Full operator claim | Full proof | Supporting regression floor |
|---|---|---|---|
| C1 | Install a single-binary node on clean Ubuntu/Debian; installed service starts and serves RPC. | `make ci-install-linger` exercises an isolated installed service; establish clean-host and portability scope separately. | `make ci-install` and `make ci-symbol-floor` test an isolated install and the declared symbol floor. |
| C2 | Tor onion reaches ready in **less than 60 seconds** from start. | `make mvp-onion-local`, with Tor egress, must measure the actual bootstrap. | The `onion_slice` test checks timing logic and address shape; it does not establish real Tor timing. |
| C3 | A fresh datadir reaches the serving peer's captured tip in **less than 10 minutes** over a **100 Mbps** link. | `make mvp-coldstart-to-tip-stopwatch` measures a genuinely wiped isolated node; judge its recorded result with `make c3-stopwatch-report`. `make mvp-coldstart-to-tip-local` measures the separate assisted-bundle route. | `make ci-mvp-gates` exercises the cold-start state machine. Bundle integrity does not alone establish sovereign state provenance, and reaching a tip does not alone prove full-history validation. |
| C4 | A previously uncredited wallet receives a shielded payment and its balance reflects it within **two blocks**. | `make test-shielded-payment` exercises an isolated real proof, send and receive with the required proving parameters. | `make mvp-shielded-receive` and `make mvp-shielded-receive-persist` cover receive and durable reopen without a proving set. |
| C5 | A seller lists a file, a buyer pays shielded, and the buyer receives the matching file over onion. | `tools/dev/store_onion_acceptance.sh` exercises two isolated regtest nodes and real Tor circuits; retain its exact candidate and artifact evidence. | The `store_e2e` and `store_e2e_shielded` slices under `make ci-mvp-gates` cover in-process persistence, memo-bound payment and file access. |
| C6 | Run a live node under synthetic load for **168 hours** with zero operator intervention and a stable RSS plateau. | Collect the window with `make soak-7day` and require qualifying evidence judged by `make soak-evidence-report`. Require a sovereign candidate, exact same-height parity, gap **≤1**, complete security posture, continuous restart-counter and nonfuture service-start evidence, and no manual restart. | `make soak-ci` tests the scoring machinery in an isolated short proxy; it cannot prove a seven-day window. |
| C7 | After `kill -9` during block processing, recover and catch up to peer tip in **less than two minutes**. | `make test-crash-bootstrap` and `make test-two-node-peer-tip` exercise full-binary isolated recovery and peer catch-up. | The `kill9` and `chain_advance_atomicity` slices under `make ci-mvp-gates` test database atomicity, not full peer-tip recovery. |
| C8 | Show **zero byte mismatches** against zclassicd across the seven-day soak. | Require exact same-height parity throughout the window. Candidate qualification also needs a genesis replay PASS aged **≤7 days**, `exact_tier=match`, an empty params directory, source and executable binding, and live coarse agreement; use `make replay-canary-genesis` and the canary ledger. One canary does not prove the continuous window. | `make mvp-parity-slice` tests mismatch-detection machinery; height-only agreement is not UTXO set equality. |

A target, passing slice, historical result or named command is not a current
qualification. Bind evidence to its source, executable, inputs and scope;
retain failures and report absent, stale, mismatched, skipped or incomplete
proof as unqualified. A live spend needs explicit owner authority; isolated
fixtures use disposable keys and funds. Do not delete or reindex a canonical
datadir as part of a proof.

C3 needs evidence of the tested **100 Mbps** condition; a loopback run alone
does not establish it. C7 needs an actual candidate-bound measurement of the
end-to-end recovery and peer catch-up within its **two-minute** bound.
`make mvp-verify` aggregates local proof members; inspect each member's scope
and verdict rather than treating a skipped dependency as acceptance.

Earlier measurements and the withdrawn 2026-09-09 C3 claims and unverified
2026-09-11 C3 claim remain in the [published historical record](https://github.com/z23c/z23/blob/901fb265fd4b7b3b86d91dd3537f7bb9238614d3/docs/quality/MVP.md).
They do not qualify a current candidate.
The historical [CI map](https://github.com/z23c/z23/blob/901fb265fd4b7b3b86d91dd3537f7bb9238614d3/docs/quality/mvp-ci-map.md)
and [live probe guide](https://github.com/z23c/z23/blob/901fb265fd4b7b3b86d91dd3537f7bb9238614d3/docs/quality/mvp-live-gate.md)
retain earlier reporter details; use the current source for behavior.

### Inspecting evidence

`make mvp` runs the compatibility scoreboard and focused slices; it exits zero
even when it prints FAIL or BLOCKED. Its MRS is not sufficient evidence of
full acceptance: some PASS rows rely on a supporting slice or availability
rather than the full proof. Inspect the applicable candidate-bound receipt.
`make ci-mvp-gates` provides regression checks, not all eight operator claims.

`tools/mvp_gate.sh` inspects the selected running node and supporting evidence;
`--json` prints JSON, and `--strict` exits 1 for a live criterion marked FAIL.
Without `--strict` it is a non-fatal reporter. Select a target explicitly with
`ZCL_DATADIR` and `ZCL_RPCPORT` when needed; `ZCL_NODE_UNIT` and
`ZCL_SOAK_UNIT` select service information, `ZCL_RPC_BIN` the RPC client, and
`ZD_DATADIR`/`ZD_RPCPORT` the separate zclassicd oracle. The probe neither
creates a wallet address nor kills a node.
`TIP_GAP_OK` defaults to 10 for coarse live proximity; it cannot loosen C6's
**≤1** acceptance requirement. `ZCL_NODE_BIN` selects the native probe binary.

The soak-accrual line is an instantaneous observation, not a 168-hour verdict.
Only the evidence judge can qualify the window; insufficient or unqualified
records cannot establish it. For C3 and C8, distinguish the receipt bound to a
candidate from live reachability or coarse height agreement.

## Why these and not others

These criteria prioritize installation, sync, shielded payments, commerce and
unattended operation. Other features do not replace the eight acceptance claims.

<!-- claim: symbol-present mvp-verify Makefile # local proof aggregate -->
<!-- claim: symbol-present ci-mvp-gates Makefile # supporting regression floors -->
<!-- claim: symbol-present FULL_PASS tools/scripts/mvp_scoreboard.sh # compatibility reporter labels are not full qualification -->
<!-- claim: symbol-present LIVE_FAIL tools/mvp_gate.sh # strict live failure status -->
