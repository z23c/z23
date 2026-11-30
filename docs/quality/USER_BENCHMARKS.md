# User benchmark targets

## The five numbers

> **Live values are tracked in one place:** [`BENCHMARKS_LOG.md`](./BENCHMARKS_LOG.md)
> (append-only, measured, dated). This table is the *spec* — targets and how to
> measure. Never quote an estimate here; the ledger is the only source for
> measured numbers.

| # | Benchmark | Target | How measured |
|---|---|---|---|
| 1 | **Cold-start to operational** (empty datadir → tip current within 100 blocks, RPC + wallet ready) | ≤ **60 s** | Elapsed time from isolated node launch to verified readiness |
| 2 | **Warm-start to operational** (restart with synced datadir → same tip, RPC ready) | ≤ **10 s** | Elapsed time from isolated restart to verified readiness |
| 3 | **Stay-in-sync MTBF** (mean time between unattended stalls > 60 s) | ≥ **30 days** | 30-day chaos soak (kill -9, net blip, peer churn) |
| 4 | **RAM budget steady-state** | ≤ **1 GB RSS** | `z23 core status` → `memory_rss_mb` over a soak |
| 5 | **Recovery from kill -9** | ≤ **60 s** | scripted kill loop, recovery histogram |

### Soak: hermetic proxy vs. operational acceptance (#3/#4)

`make soak-ci` is a **3–5 min hermetic PROXY**: it spawns an isolated
`/tmp` regtest node with synthetic `generate`-load and scores the run
through the *same* verdict math (`tests/harness/src/soak_harness.c`) as the
real soak — crash → `FAIL_CRASH`, tip stall → `FAIL_TIP_STALL`, RSS walk
past the post-warmup baseline → `FAIL_RSS_WALK`. It gives a fast green/red
CI signal that the soak machinery and RSS-plateau logic are sound.

It is **not** the acceptance run. The real #3 (≥ 30-day MTBF) and #4
(≤ 1 GB steady-state RSS) require **168 h+ of live wall time under real
tx load** with zero operator restarts, starting only after a complete
self-verified cure passes copy proof (complete shielded anchors/nullifiers,
not just transparent state) — check current sync state with
`z23 status` / `z23 dumpstate reducer_frontier`;
[Handoff](../agent/HANDOFF.md) describes the status checks. Once the cure passes, start a fresh
exact-same-height-parity window with complete security posture and zero
intervention. Run that with `make soak-7day` against the pinned candidate.

> **Gap to call out:** `make soak-7day` defaults to a **7-day** window,
> while this table's #3 target is **30 days**. The 7-day target is the
> CI-affordable floor; the 30-day MTBF is the user-facing bar. Neither
> is established by a proxy result; consult exact-candidate evidence for status.

## Quality-of-life numbers

- Cold sync to last 10 blocks: ≤ 30 s (FlyClient + UTXO snapshot path)
- Wallet UI first paint: ≤ 1 s
- Send tx → broadcast acknowledged: ≤ 2 s
- Block-explorer page render: ≤ 200 ms
- Disk 30 days: ≤ 15 GB
- Network egress idle: ≤ 100 KB/s
- CPU idle: ≤ 5%

## The halt clause

Operator paging rate target: **0/month**.
The user is not an operator. If z23 stalls, recovery is automatic or the node
is broken. There is no acceptable middle ground where "operator manually deletes a
sentinel from consensus.db" is the answer.

## How we know we hit them

`make bench` reports five rows and appends them to `docs/bench-history.csv`
(overridable with `ZCL_BENCH_HISTORY`). Timing rows remain pending: running
`-bench-coldstart` or `-bench-warmstart` does not launch or time a node.
Record isolated launch/recovery timings and soak receipts separately.

`make ci` includes `bench-regress`, which tracks up to 32 benchmark names and
compares their last two numeric samples when the previous value is positive,
failing on degradation above 20%. Missing or unusable samples cannot establish
regression coverage.

By default the harness never touches the live service. Set
`ZCL_BENCH_LIVE_READONLY=1` to add read-only `/proc` samples for current RSS
and uptime when a live `zclassic23.pid` is available. Uptime is not an MTBF soak.
Restart and kill experiments require isolated fixtures and their own evidence.

<!-- claim: symbol-present bench_run_one engine/entry/main_cli_modes.c # reporter does not launch a timing experiment -->
<!-- claim: symbol-present bench-regress Makefile # numeric history regression check -->

## Architecture levers and sequencing

The architecture levers and wave sequencing that move each benchmark live in
[`docs/work/FORWARD_PLAN.md`](../work/FORWARD_PLAN.md) and
[`docs/commons/FRAMEWORK.md`](../commons/FRAMEWORK.md) §9 (the open-item debt board). Deferred
waves (M, Z, T, R-release) wait until the five are green.
