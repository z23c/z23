<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Crypto performance gates

The standing target is C23 crypto at least as fast as the pinned Rust/blst
reference, without self-regression. Consensus verdicts stay bit-identical;
performance work does not authorize a validity change or a sealed-core edit.
Follow [AGENTS.md](../AGENTS.md#authority-and-safety) and the
[parity doctrine](CONSENSUS_PARITY_DOCTRINE.md).

## The three pieces

| Authority | Purpose |
|---|---|
| [Baseline CSV](../tools/crypto_perf_baseline.csv) | Per-primitive C ceiling, Rust reference, gate mode and provenance |
| `make bench-crypto-vs-rust` | Run production primitives and report median ns/op |
| `make check-crypto-perf` | Enforce the pinned ratchet and ratio policy |

The CSV contains thresholds and cited reference values. It is not evidence of
a fresh measurement on this machine. The comparison uses pinned Rust numbers;
no Rust is linked into the shipped node.

The Make benchmark target writes `build/bench-history.csv`. Direct invocation
of `build/bin/z23 -bench-crypto-vs-rust` has a separate default history path,
`docs/bench-history.csv`; use the Make target for ordinary measurements.

<!-- claim: symbol-present bench-crypto-vs-rust Makefile # benchmark target and output selection -->
<!-- claim: file-present tools/crypto_perf_baseline.csv # pinned thresholds -->

## The gate rules

Use a quiet, qualified host matching the baseline conditions. On a maintainer
host, run heavy benchmarks through `devbuild --wait`. Microbench timing is
excluded from the default lint aggregate because concurrent load distorts it.
Missing benchmark rows are reported as `SKIP` and are not evaluated. Inspect
measured and skipped rows before making a coverage or performance claim.

- Ratchet: `measured_c_ns <= c_ns_baseline * (1 + margin)`.
- `gate_mode=beat`: C must also remain strictly below the Rust reference; the
  gate checks configuration headroom.
- `gate_mode=behind`: the ratchet still applies, and the gate reports the
  remaining gap. It does not claim parity.

`ZCL_CRYPTO_PERF_MARGIN` controls the margin. Shrink a baseline only after a
qualified measurement; do not raise it to make a regression pass.

<!-- claim: file-present tools/lint/lintc/gate_crypto_perf.c # ratchet and ratio implementation -->

## Parity and dispatch

Run the existing `crypto_perf_selftest` group for correctness teeth and
`make check-groth16-parity` for the frozen Groth16 verdict corpus. An
optimization must preserve accept/reject decisions, including adversarial
encodings. Re-recording golden verdicts is a separate consensus action, not
an optimization repair.

ISA selection stays runtime-qualified so an artifact does not depend on the
builder's CPU. SHA-NI uses CPUID and a known-answer check against the portable
transform; `test_sha256_isa_parity` guards that dispatch. AVX paths also need
OS-state qualification; preserve portable fallbacks and the parity tests.

<!-- claim: symbol-present detect_sha_ni core/modules/crypto/src/sha256.c # runtime SHA-NI qualification -->

## Historical measurements

The July optimization tables and earlier ADX, pairing and comb experiments
remain in [the published historical record](https://github.com/z23c/z23/blob/75b6366834ef81efc79215da8607e754160266d2/docs/CRYPTO_PERF.md).
Use that record for its stated source and host; use the CSV and a new admitted
run to evaluate current performance.
