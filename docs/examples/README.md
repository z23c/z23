# z23 teaching examples

Eleven C23 examples exercise node components through the simulator, without a
live chain, network or real funds. The simulator runs real validation,
projection and P2P code. It skips proof-of-work and expensive script checks, so it is not a full consensus-validation proof. See each source and its [walkthrough](../cookbook/)
for scope and production counterparts.

## Quickstart

Start in the repository root. Select LLVM Clang 23.1.6 for C and C++ as in
[build prerequisites](../dev/BUILD.md#prerequisites). Use GNU Make 4 or later.
On Linux, run

```sh
export ZCL_BOOTSTRAP_CC=clang VENDOR_CC=clang HOSTCC=clang
export MAKEFLAGS="${MAKEFLAGS:+$MAKEFLAGS }CC=clang CXX=clang++"
make -j8 -C docs/examples run
```

On macOS with GNU Make installed as `gmake`, run `gmake -C docs/examples run`
using the same compiler settings. Substitute `gmake` for `make` throughout on macOS. For one example use `make -j8 -C docs/examples run-06_htlc_swap`. On managed
hosts, prefix heavy builds with `devbuild --wait` and follow the host's resource
policy. A first build may compile the root test-fast candidate and dependencies.

## Build and run

`make -j8 -C docs/examples` builds and lists the examples; `run` runs all and
stops on the first failure; `run-<name>` runs one. `make -C docs/examples clean`
removes the private example binaries and objects from every build. The
[Makefile](Makefile) delegates to the root build and shares its test-fast epoch,
flags and library objects. Example binaries are under `docs/examples/bin/<epoch>/`.

## The examples

| Example | Topic |
| --- | --- |
| [01 mint and spend](01_mint_and_spend.c) | Coinbase maturity and UTXO fold |
| [02 multi-IO and P2SH](02_multi_io_p2sh.c) | Transparent transactions and HTLC redeem |
| [03 OP_RETURN](03_op_return_overlay.c) | Data carrier and overlay payload |
| [04 ZSLP](04_zslp_token.c) | Token lifecycle; MINT projection does not update `total_minted` |
| [05 ZNAM](05_znam_names.c) | Registry and owner-check rejection |
| [06 HTLC swap](06_htlc_swap.c) | Redeem, timeout and refund |
| [07 cluster reorg](07_cluster_reorg.c) | Simulated convergence and UTXO digest |
| [08 Byzantine blocks](08_byzantine_blocks.c) | Invalid block and header rejection |
| [09 seed replay](09_seed_replay.c) | Snapshot and crash-capsule replay |
| [10 wire adversaries](10_wire_adversaries.c) | Partition, flooding and recovery |
| [11 collectible market](11_collectible_market.c) | Deed, storefront and escrow lifecycle |

Examples 06 and 11 use OS CSPRNG secrets, so output is not byte-reproducible.
Example 09 creates a temporary directory and PID-suffixed capsule; it checks
its replayed continuation. Treat output and protocol coverage as described by
each example, not as proof of production deployment.

## Where to go next

Read the [cookbook](../cookbook/), [simulator design](../quality/SIMULATOR.md),
[transaction coverage](../quality/SIMULATOR_TXNS.md), and [code map](../dev/CODEBASE_MAP.md).
`tests/harness/src/test_simnet*.c` supplies simulator test coverage.

## Also in this directory

[_shim.c](_shim.c) supplies the process-global shutdown symbol.
