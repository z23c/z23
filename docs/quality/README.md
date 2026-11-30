<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Quality and measurement

Start with [MVP acceptance](MVP.md), its [CI checks](mvp-ci-map.md) and the [read-only live probe](mvp-live-gate.md).

| Task | References |
|---|---|
| Write a simulation | [Simulator actions](SIMULATOR.md), [determinism](SIM_DETERMINISM.md), [transparent transactions](SIMULATOR_TXNS.md) |
| Exercise failures | [Chaos and kill harnesses](CHAOS_HARNESS.md), [network I/O harness](io-harness-design.md) |
| Measure performance | [User benchmarks](USER_BENCHMARKS.md), [results ledger](BENCHMARKS_LOG.md), [simnet performance](SIMNET_PERF.md), [stopwatch gates](stopwatch-gates.md) |
| Check cryptography | [CPU tier matrix](NEON_CRYPTO_MATRIX.md), [Sapling spend parity](GROTH16-SPEND-PARITY.md) |
| Trace a transaction demonstration | [Live coverage](LIVE_TRANSACTION_DEMONSTRATIONS.md), [lab notebook](TRANSACTION_LAB.md) and [events](transaction-lab-events.jsonl), [owner-gated micro lab](TRANSACTION_MICRO_LAB.md) and [events](transaction-micro-lab-events.jsonl) |

See [development safeguards](CODE_FEARLESSLY.md) for the working environment.
