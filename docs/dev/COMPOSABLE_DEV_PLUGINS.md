<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Composable Dev Shared-Library Mode (`ZCL_DEV_SHARED=1`)

By default on Linux, `make dev-bin` links `build/bin/z23-dev` as a single ~83 MiB unstripped binary across all 3,645 development translation units. Editing one `.c` file in a command handler or feature room relinks the entire binary.

Composable dev shared-library mode (`make dev-shared` or `make ZCL_DEV_SHARED=1 dev-bin`) is an **opt-in Linux development profile** that partitions the dev object graph into four standard ELF shared libraries plus a thin executable linked with `-Wl,-rpath,'$ORIGIN'`.

- **Zero `dlopen` additions:** all four layer DSOs use ordinary ELF `DT_NEEDED` dynamic linking resolved via `$ORIGIN`, keeping `check-hotswap-dev-only` unchanged and green.
- **Zero pollution of default dev or release builds:** PIC objects live in `build/dev-shared/obj/` (completely separate from `DEV_OBJ_DIR` and `DEV_COMPILE_EPOCH`). Default `ZCL_DEV_SHARED=0` and `RELEASE` profiles are untouched (`make check-dev-loop-profiles`).

## Usage

```bash
# Build composable dev shared libraries + thin build/bin/z23-dev-shared side-by-side
make -j"$(getconf _NPROCESSORS_ONLN)" dev-shared

# Verify dynamic symbol resolution (ldd -r), $ORIGIN runpath, and discover help JSON
make dev-shared-selftest

# Or opt in so make dev-bin hard-links build/bin/z23-dev to build/bin/z23-dev-shared
make -j"$(getconf _NPROCESSORS_ONLN)" ZCL_DEV_SHARED=1 dev-bin
```

Run the thin binary directly without setting `LD_LIBRARY_PATH`:

```bash
./build/bin/z23-dev-shared discover help
./build/bin/z23-dev-shared lab brief
```

## Layer Partition

Every development translation unit in `DEV_SRCS` (excluding the lazy GUI sources `wallet_gui.c` and `wallet_gui_bot.c`, and adding `tools/dev/wallet_gui_load.c`) is placed into exactly one of five disjoint partitions:

| Artifact | Sources / Inputs | TUs | Rebuild Trigger |
|---|---:|---:|---|
| `build/bin/libz23_core.so` | `core/` (sealed consensus, crypto, script, validation, chainparams, net) | 317 | Only on explicit unseal/reseal (`core/MANIFEST.sha3`) |
| `build/bin/libz23_platform.so` | `platform/` (excluding `clientversion.c`) + PIC-safe `vendor/lib/*.a` archives (excluding `libtor_stub.a`) | 276 | Only when `platform/` or `vendor/lib/*.a` changes; invariant across `ZCL_TOR=full` and `ZCL_TOR=stub` |
| `build/bin/libz23_engine.so` | `engine/` (excluding `engine/entry/`) + `cognition/` | 1,576 | Only when `engine/` or `cognition/` changes |
| `build/bin/libz23_contexts.so` | `contexts/` feature rooms (wallet, explorer, naming, messaging, market, commons, clips; excluding GUI views) | 651 | Only when `contexts/` changes |
| `build/bin/z23-dev-shared` | `tools/` + `engine/entry/` + `platform/modules/util/src/clientversion.c` + generated tables (+ non-PIC `vendor/tor/libtor.a` when `ZCL_TOR=full`, or `vendor/lib/libtor_stub.a` when `ZCL_TOR=stub`) | 825 | Thin executable linked with `-Wl,--no-undefined` against the 4 DSOs |

### Why `libz23_core.so` Stays Sealed and Never Rebuilds

`core/` is byte-sealed by `core/MANIFEST.sha3` (see [`core/UNSEAL.md`](../../core/UNSEAL.md)). Because `libz23_core.so` contains only `core/` PIC objects (compiled with the same `DEV_HOT_CFLAGS` `-O2` hot-directory optimization as `z23-dev`) and does not depend on `BUILD_IDENTITY_STAMP`, it is compiled and linked **once** per checkout/epoch and never relinks during ordinary edits to `tools/`, `contexts/`, `engine/`, `cognition/`, or `platform/`.

Similarly, `platform/modules/util/src/clientversion.c` (which carries the per-mutation build identity stamp) is placed in the thin executable `z23-dev-shared` rather than `libz23_platform.so`, so dirty-tree mutations never force `libz23_platform.so` to relink.

## How This Fits With Existing Dev Modularity

`make dev-shared` complements the repository's existing dev-only dynamic boundaries without overlapping them:

1. **`libz23walletgui.so` (lazy GUI sidecar):** Headless `z23-dev` and `z23-dev-shared` both exclude `wallet_gui.c` and `wallet_gui_bot.c` from the base link and load `build/bin/libz23walletgui.so` via `tools/dev/wallet_gui_load.c` only when `-gui` / `--gui` is requested. Because `z23-dev-shared` links with `-rdynamic` and loads all four `libz23_*.so` libraries as global `DT_NEEDED` images, `libz23walletgui.so` resolves every node symbol seamlessly.
2. **Resident command hot-swap (`make hotswap-module-so`, [`HOTSWAP.md`](./HOTSWAP.md)):** Swaps single allowlisted command translation units into a running dev node without restarting. `dev-shared` covers the complementary case: edits to any `.c` file across the whole tree (including non-swappable files and multi-file refactors) where a fast rebuild/restart is needed.
3. **Game hot-modules (`build/bin/z23-game-module-build` / `apps/skycombat/skycombat.mk`):** Compiles standalone hot-reloadable C23 game logic modules (`zhotcc`-style module loop) outside the node binary. `dev-shared` applies the same composable DSO principle to the dev node itself using standard ELF shared libraries instead of a custom loader.

## Measured Sizes and Incremental Relink Benchmarks

Measured on this Linux x86_64 host (GCC 14.2 + `zcc`, full embedded Tor `vendor/tor/libtor.a` enabled):

### Artifact Sizes

| Artifact | Size (bytes) | Size (MiB) | Notes |
|---|---:|---:|---|
| Monolithic `build/bin/z23-dev` | 87,048,336 | 83.0 MiB | All 3,645 TUs + vendor + Tor in one ELF |
| Thin `build/bin/z23-dev-shared` | 34,075,032 | 32.5 MiB | 825 `tools/` + `engine/entry/` TUs (~12.5 MiB) + non-PIC `vendor/tor/libtor.a` (~20 MiB) |
| `build/bin/libz23_core.so` | 6,300,688 | 6.0 MiB | Sealed `core/` (317 TUs); never relinks on normal edits |
| `build/bin/libz23_platform.so` | 12,266,680 | 11.7 MiB | `platform/` (276 TUs) + PIC-safe `vendor/lib/*.a` |
| `build/bin/libz23_engine.so` | 27,185,520 | 25.9 MiB | `engine/` + `cognition/` (1,576 TUs) |
| `build/bin/libz23_contexts.so` | 12,058,832 | 11.5 MiB | `contexts/` feature rooms (651 TUs) |
| `build/bin/libz23walletgui.so` | 9,728 | 9.5 KiB | Lazy-loaded GTK/WebKit GUI DSO |

### Single-File Incremental Rebuild (`make -j8`, `mold`)

| Scenario (1-line comment edit + rebuild) | Monolithic `make -j8 dev-bin` | Composable `make -j8 dev-shared` | DSOs Relinked | Wall Speedup | CPU Reduction |
|---|---:|---:|---|---:|---:|
| `tools/command/app_build_make.c` | 5.51 s wall (6.06 u + 5.13 s = 11.19 s CPU) | 2.88 s wall (1.85 u + 1.26 s = 3.11 s CPU) | **0 of 4** (thin exe only) | **1.91x** | **-72.2%** |
| `contexts/messaging/controllers/src/messaging_controller.c` | 5.65 s wall (6.04 u + 5.24 s = 11.28 s CPU) | 2.87 s wall (1.94 u + 1.37 s = 3.31 s CPU) | **1 of 4** (`libz23_contexts.so` + thin exe check) | **1.97x** | **-70.7%** |

### Pure Linker Step (excluding Make parse & compile)

| Link Target | `mold` (wall / user+sys CPU) | `ld.lld` (wall / user+sys CPU) |
|---|---:|---:|
| Monolithic `z23-dev` (3,645 `.o`) | 0.44 s / 0.29 s | 0.25 s / 0.97 s |
| Thin `z23-dev-shared` (825 `.o` + 4 `.so`) | 0.13 s / 0.06 s (**3.4x wall, 4.8x CPU**) | 0.08 s / 0.29 s (**3.1x wall, 3.3x CPU**) |
| Single DSO `libz23_contexts.so` (651 `.o`) | 0.09 s / 0.05 s (**4.9x wall, 5.8x CPU**) | 0.05 s / 0.18 s (**5.0x wall, 5.4x CPU**) |

## Why `RELEASE` Remains a Single Static LTO Binary

Production `make z23` (`RELEASE`) deliberately **never** uses `ZCL_DEV_SHARED=1`:

1. **Whole-program LTO inlining:** `RELEASE` compiles all node translation units together with `-flto` so consensus, script, Sapling, and SHA3 hot paths inline across layer boundaries (`core/` ↔ `platform/` ↔ `engine/`). Shared-library PLT/GOT indirection would sever cross-layer inlining.
2. **Self-contained deployment & verification:** A shipped `z23` binary must be one reproducible, hash-verifiable ELF/PE/Mach-O executable with zero sidecar `.so` files to drift, mismatch, or fail runtime loader lookup (`check_c23_node_binary.sh`).
3. **Closed attack surface:** `RELEASE` strips dev-only executors (`DEV_ONLY_SRCS`), drops `-rdynamic`, and keeps the release dependency contract pinned to the system libc runtime alone.
