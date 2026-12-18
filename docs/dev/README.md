<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Developer references

Read [AGENTS.md](../../AGENTS.md), follow [the development loop](../THE_Z23_WAY.md), and open the relevant section of [DEVELOPING.md](DEVELOPING.md).

## Build and test loop

| Document | Purpose |
|---|---|
| [BUILD.md](./BUILD.md) | build options and tools |
| [COOKBOOK.md](./COOKBOOK.md) | recipes for common development tasks |
| [fast-path.md](./fast-path.md) | the information algorithm and fast inner-loop commands for any change |
| [HOTSWAP.md](./HOTSWAP.md) | the dev-only hot-swap mechanisms |
| [COMPOSABLE_DEV_PLUGINS.md](./COMPOSABLE_DEV_PLUGINS.md) | opt-in Linux composable dev shared-library mode (`make dev-shared`, `ZCL_DEV_SHARED=1`) |
| [test-result-cache.md](./test-result-cache.md) | content-addressed per-group test result cache |
| [BUILD_BENCH.md](./BUILD_BENCH.md) | `make build-bench` scenario harness and its measured baseline |
| [BUILD_HOST_ACCELERATOR.md](./BUILD_HOST_ACCELERATOR.md) | disposable RAM workspace for rotating-disk hosts |
| [C23_DEV_LOOP_PERFORMANCE.md](./C23_DEV_LOOP_PERFORMANCE.md) | coverage and latency ledger for live reload, fast restart, affected proofs and cache reuse |
| [REFLEX_REACTOR.md](./REFLEX_REACTOR.md) | local zero-wait reflex reactor: edit C23, receive the first exact next-build result |
| [NATIVE_MACOS_RUNBOOK.md](./NATIVE_MACOS_RUNBOOK.md) | native arm64 macOS maintenance and known host quirks |
| [HOST_GC.md](./HOST_GC.md) | host garbage collector for worktrees, proof generations and compiler caches |

## Code navigation and lint

| Document | Purpose |
|---|---|
| [CODEBASE_MAP.md](./CODEBASE_MAP.md) | where things live and how to work with them |
| [NATIVE_COMMAND_INTERFACE.md](./NATIVE_COMMAND_INTERFACE.md) | native command interface and discovery |
| [MIND.md](./MIND.md) | the per-node resident that owns rebuilding the code index |
| [DATA_INDEX.md](./DATA_INDEX.md) | local data-source ingest and search (`z23-dev dev index`) |
| [palace-design.md](./palace-design.md) | code-legibility layer: file and group purpose, `code room`, gates P1 to P3 |
| [lint-gate-hollowness-audit.md](./lint-gate-hollowness-audit.md) | the fail-loud scan-floor lint-gate pattern |

## Extension points

| Document | Purpose |
|---|---|
| [FLAGS.md](./FLAGS.md) | the closed catalog of environment flags |
| [LAB.md](./LAB.md) | the one-file lab: compile, run confined, return a JSON receipt |
| [PLUGINS.md](./PLUGINS.md) | signed plugin store |
| [SERVICES.md](./SERVICES.md) | declaring a service binding |

## Contributors

[CONTRIBUTORS.md](./CONTRIBUTORS.md) recognizes contributors and states the licensing terms.

## Also in this directory

- [PROMOTION_RECEIPTS.md](./PROMOTION_RECEIPTS.md): evidence that outlives the machine that made it.
