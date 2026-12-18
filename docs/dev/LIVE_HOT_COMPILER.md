<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Live streaming C23 hot-compiler (`zhotcc`, `dev.hotcc`, and `z23-openworld`)

This document specifies Z23's Streaming C23 Hot-Compiler and Live Game
Object Linker across Phase 1 (`contexts/commons/packages/zhotcc`), Phase 2
(persistent streaming compiler daemon in `tools/dev/devloop_game_module_daemon.c`
and native `z23-dev dev hotcc` commands in `tools/command/native_dev_hotcc.c`),
and Phase 3 (live 60 Hz binary-object hot-linking inside `z23-openworld` via
`apps/skycombat/src/openworld_live_mod.c` and
`apps/skycombat/features.d/hotcc_live.mk`). It pairs a sub-second interactive
compile-and-swap loop with Z23's canonical static release pipeline while
preserving the strict `check-hotswap-dev-only` containment boundary.

See [HOTSWAP.md](./HOTSWAP.md) for the dev-only in-process loader boundary and
[C23_DEV_LOOP_PERFORMANCE.md](./C23_DEV_LOOP_PERFORMANCE.md) for the node dev
loop baseline.

## Two-tier decoupled architecture

Interactive simulation iteration and canonical release publication have opposite
constraints and remain permanently decoupled:

1. **Tier 1 — Interactive streaming hot-compile and swap (`< 2,000,000 us` budget):**
   - An editor or AI coding agent emits C23 source wrapped in a
     `zhotcc.stream.v1` Compile Request Capsule (`ZHCCREQ1`).
   - A host dev runner validates the frame, looks up the deterministic PCH key
     via `zhcc_compute_pch_key()`, and builds a zero-shell `argv` vector via
     `zhcc_build_stream_argv()`.
   - `clang-23` compiles directly from stdin (`-x c -`) against a warm
     precompiled ABI header (`-include-pch`) and links with `ld.lld` (`-O1
     -fno-lto -fPIC -shared -fuse-ld=lld`) into a native `.so` or cross-built
     Windows `.dll`.
   - On compilation failure, Clang stderr is parsed by
     `zhcc_parse_diagnostics()` into bounded `struct zhcc_diag` records
     (`file`, `line`, `column`, `severity`, `message`) so agents can repair
     syntax or type errors in one turn.
   - On success, the resulting object is framed as a Binary Object Capsule
     (`ZHCCBIN1`), checked by `zhcc_verify_capsule()` (binary header magic,
     target architecture, constant-time SHA-256 `image_digest`, and
     `struct zgm_manifest` compatibility), stored in the 8-slot `struct zhcc_cache`
     ring, verified against a live snapshot via `zgm_shadow_verify()`, and
     published atomically at the next simulation frame boundary via
     `zgm_host_stage()` and `zgm_host_commit_frame()`.
2. **Tier 2 — Asynchronous canonical R1 publication:**
   - Approved source edits land through the standard Z23 review, full
     `make lint`, static LTO `RELEASE` build, and native land queue onto
     `origin/main`.
   - Tier-1 dynamic artifacts are dev-only interactive state and never act as
     canonical node or release publication authority.

## Integration boundaries

### `zgamemodule` and `zcontract`

`zhotcc` integrates natively with `contexts/commons/packages/zgamemodule/include/zgamemodule/zgamemodule.h`
and `contexts/commons/packages/zcontract/include/zcontract/zcontract.h`:

- `zhcc_verify_capsule()` validates `struct zgm_manifest` against
  `ZGM_ABI_VERSION`, matching `generation`, constant-time `image_digest[32]`
  equality, non-zero `state_bytes`, and power-of-two `state_align`.
- `zhcc_eval_deploy_receipt()` populates a `struct zgm_deploy_receipt`
  (summing compile and link times with overflow guards, computing
  `zgm_receipt_digest()`), enforces the Tier-1 `< 2,000,000 us` total budget
  and zero dropped frames, and delegates baseline latency regression checks to
  `zgm_check_latency_regression()`.
- Deterministic cache and diagnostic state digests fold canonical little-endian
  fields through `zcontract_digest_init()`, `zcontract_digest_update()`, and
  `zcontract_digest_finish()`.

### Resident hot-swap authority and milestone alignment

`zhotcc` aligns directly with the existing resident dev-loop builder in
`tools/dev/devloop_hotswap_build.c` (which enforces no-Make action plans and
rejects `-flto` and `-fuse-linker-plugin` before invoking compilers) and with
live hot-reload workstreams `#8822` (streaming hot-compile capsule framing),
`#8836` (frame-boundary `zgamemodule` shadow verification and atomic swap), and
`#8845` (dev-only loader containment and cross-platform LAN artifact delivery).

### `check-hotswap-dev-only` containment

The `check-hotswap-dev-only` lint gate pins every dynamic loader call site in
`tools/lint/hotswap_dl_baseline.txt`. To preserve that invariant without
widening any baseline:

- `contexts/commons/packages/zhotcc` contains **zero** dynamic-loader calls
  (`dlopen`, `dlsym`, `LoadLibrary`), **zero** process execution calls
  (`system`, `popen`, `exec*`), and **zero** heap allocations (`malloc`,
  `calloc`, `realloc`, `free`).
- All buffers (`zhcc_stream_ingest`, `zhcc_argv_plan`, `zhcc_diag_list`,
  `zhcc_cache`) are fixed-capacity and caller-owned.
- Actual child spawning and dev-only image mapping remain exclusively in
  confined dev-lane host runners governed by `check-hotswap-dev-only`.

## `zhotcc.stream.v1` wire format

All multi-byte integers are canonical little-endian with zero native struct
padding. Decoders fail closed on bad magic, ABI mismatch, invalid target,
non-canonical padding, truncated input, trailing bytes, or SHA-256 digest
mismatch (`zsha256_compare()`).

### Compile Request Capsule (`ZHCCREQ1`)

Total wire size: `172 + source_len` bytes (`1 <= source_len <= 1,048,576`).

| Offset | Size | Type | Field |
|---:|---:|---|---|
| 0 | 8 | ASCII | `magic` = `"ZHCCREQ1"` |
| 8 | 4 | `u32` LE | `abi_version` (`ZHCC_ABI_VERSION` = 1) |
| 12 | 4 | `u32` LE | `target` (1 = Linux x64 `.so`, 2 = Win64 `.dll`, 3 = macOS `.dylib`) |
| 16 | 8 | `u64` LE | `generation` |
| 24 | 32 | bytes | `abi_hash[32]` |
| 56 | 48 | ASCII+NUL | `module_name[48]` (NUL-terminated identifier, all trailing bytes `0x00`) |
| 104 | 4 | `u32` LE | `source_len` |
| 108 | `source_len` | bytes | C23 source UTF-8 bytes |
| `108 + source_len` | 32 | bytes | `source_digest[32]` = SHA-256(`source`) |
| `140 + source_len` | 32 | bytes | `frame_digest[32]` = SHA-256(`frame[0 .. 140 + source_len)`) |

### Binary Object Capsule (`ZHCCBIN1`)

Total wire size: `176 + binary_len` bytes (`1 <= binary_len <= 8,388,608`).

| Offset | Size | Type | Field |
|---:|---:|---|---|
| 0 | 8 | ASCII | `magic` = `"ZHCCBIN1"` |
| 8 | 4 | `u32` LE | `abi_version` (`ZHCC_ABI_VERSION` = 1) |
| 12 | 4 | `u32` LE | `target` |
| 16 | 8 | `u64` LE | `generation` |
| 24 | 32 | bytes | `abi_hash[32]` |
| 56 | 32 | bytes | `source_digest[32]` |
| 88 | 32 | bytes | `image_digest[32]` = SHA-256(`binary`) |
| 120 | 8 | `u64` LE | `compile_us` |
| 128 | 8 | `u64` LE | `link_us` |
| 136 | 1 | `u8` | `pch_hit` (`0` or `1`; any other value fails closed) |
| 137 | 3 | bytes | `reserved[3]` (must be `0, 0, 0`) |
| 140 | 4 | `u32` LE | `binary_len` |
| 144 | `binary_len` | bytes | Native shared object (ELF64 / PE32+ / Mach-O 64) |
| `144 + binary_len` | 32 | bytes | `capsule_digest[32]` = SHA-256(`frame[0 .. 144 + binary_len)`) |

Chunked network or pipe ingestion uses `zhcc_stream_ingest_init()`,
`zhcc_stream_ingest_chunk()`, and `zhcc_stream_ingest_finish()`. Magic bytes
are classified as soon as 8 bytes arrive, headers and bounds are checked as
soon as the fixed header arrives, and overflow or trailing bytes fail
immediately without waiting for EOF.

## Deterministic PCH key derivation and zero-shell `argv` policy

`zhcc_compute_pch_key()` derives a 32-byte SHA-256 cache key over the domain
separator `"zhotcc.pch.key.v1\0"` concatenated with little-endian `target`,
`opt_level`, `compiler_id` byte length, `compiler_id` bytes, and
`abi_header_digest[32]`. Any toolchain, target, optimization, or ABI header
change produces a distinct PCH key and forces clean regeneration.

`zhcc_build_pch_argv()` and `zhcc_build_stream_argv()` emit NULL-terminated
`argv` tables suitable for direct `posix_spawn()` without any shell:

- **Linux x64 `.so`:** `clang-23 -std=c23 -x c - -include-pch <pch> -fPIC -shared -O1 -fno-lto -fuse-ld=lld ... -o <out>`
- **Windows x64 `.dll` (Clang):** `clang-23 --target=x86_64-pc-windows-gnu -std=c23 -x c - -include-pch <pch> -shared -O1 -fno-lto -fuse-ld=lld ... -o <out>`
- **Windows x64 `.dll` (MinGW GCC):** `x86_64-w64-mingw32-gcc -std=c2x -x c - -shared -O1 -fno-lto ... -o <out>`
- **macOS `.dylib`:** `clang-23 -std=c23 -x c - -include-pch <pch> -fPIC -dynamiclib -O1 -fno-lto ... -o <out>`

Every token (`compiler`, paths, include directories, extra flags) is checked
against a strict fail-closed policy rejecting:

- `-flto` (including `-flto=thin` / `-flto=full`), `-fuse-linker-plugin`,
  `--plugin`, `-Wl,--plugin`, `-fplugin`, `-Xclang`, `-include`, `-imacros`, `-B`
- Path traversal segments (`..`)
- ASCII control characters (`< 0x20` or `>= 0x7f`) and embedded whitespace
- Shell metacharacters (``; | & $ ` ( ) < > ' " \ * ? [ ] { } ! ~ #``)

## Windows LAN `.dll` cross-streaming

A Linux build host can compile a Windows `zgamemodule` artifact directly from
stdin into a PE32+ `.dll`, validate the binary headers before transmission, and
stream the authenticated `ZHCCBIN1` capsule to a Windows game client over LAN:

- `zhcc_verify_binary_format(ZHCC_TARGET_WIN64_DLL, ...)` verifies the DOS
  `"MZ"` magic, overflow-safe `e_lfanew` bounds (`64 <= e_lfanew <= len - 24`),
  `"PE\0\0"` signature, COFF machine `0x8664` (`IMAGE_FILE_MACHINE_AMD64`), and
  the `0x2000` (`IMAGE_FILE_DLL`) characteristic bit.
- Similarly, Linux targets verify ELF64 little-endian `ET_DYN` + `EM_X86_64`,
  and macOS targets verify Mach-O 64 `MH_MAGIC_64` + `x86_64`/`arm64` +
  `MH_DYLIB`/`MH_BUNDLE`.

## Cache ring and rollback invariants

`struct zhcc_cache` manages `ZHCC_CACHE_SLOTS = 8` fixed slots backed by a
single caller-owned byte pool (`slot_stride = pool_cap / 8`):

- **Key:** `(target, abi_hash[32], source_digest[32])`.
- **Verification before admit:** `zhcc_cache_store()` runs
  `zhcc_verify_capsule()` before copying bytes into the ring.
- **Eviction:** Existing keys update in place; new keys claim the first empty
  slot or evict the lowest monotonic `seq` entry.
- **Instant rollback:** `zhcc_cache_rollback()` locates the highest stored
  `generation < current_generation` matching `(target, abi_hash)` in O(8) time,
  allowing the host to restore a previously verified binary before frame-drop
  or invariant failures cascade, matching `zgm_host_rollback()`'s monotonic
  generation contract.

## Measured live `clang-23` streaming PCH benchmarks

Measured on this maintainer host compiling a 112-line `zgamemodule`-compatible
C23 physics module (using `contexts/commons/packages/zgamemodule/include/zgamemodule/zgamemodule.h`,
`contexts/commons/packages/zcontract/include/zcontract/zcontract.h`, and
`<math.h>`):

- **Host CPU:** AMD Ryzen 9 7950X3D 16-Core Processor (32 hardware threads)
- **Native toolchain:** `clang version 23.1.6` + `LLD 23.1.6`
- **Windows cross-compiler:** `x86_64-w64-mingw32-gcc (GCC) 13-win32`

| Workload | Command profile | Artifact size | 5-run individual timings (ms) | 5-run mean (ms) | Share of 2,000 ms Tier-1 budget |
|---|---|---:|---|---:|---:|
| One-time PCH build | `clang-23 -std=c23 -O1 -fPIC -fno-lto -x c-header` | 802,380 B | 20.393 (single build) | 20.393 | amortized per ABI |
| Cold compile from disk | `clang-23 -std=c23 -O1 -fPIC -shared -fuse-ld=lld` | 6,832 B | 37.239, 35.752, 31.600, 33.005, 31.310 | **33.781** | 1.69% |
| Warm streaming PCH (stdin) | `clang-23 -std=c23 -x c - -include-pch <pch> -O1 -fno-lto -fPIC -shared -fuse-ld=lld` | 6,816 B | 27.840, 28.266, 35.194, 27.372, 28.548 | **29.444** | **1.47%** |
| Cross-compiled Win64 `.dll` (stdin) | `x86_64-w64-mingw32-gcc -std=c2x -x c - -shared -O1` | 97,361 B | 60.904, 38.293, 38.054, 37.840, 36.924 | **42.403** | **2.12%** |

All measured paths complete native compilation and shared-library linking in
**29.4 ms** (Linux streaming PCH) to **42.4 ms** (cross-compiled Windows PE32+
`.dll`), leaving over **97%** of the 2,000 ms Tier-1 interactive budget for
transport, `zgm_shadow_verify()`, and frame-boundary swap.

## Phase 2+3: End-to-end streaming daemon & live `z23-openworld` hot-linker

```text
  Agent / Editor (C23 source bytes)
        │  stdin: PING | QUIT | COMPILE <linux|win64> <module> <bytes>\n<payload>
        ▼
  z23-dev dev hotcc daemon --plan=... --cache-dir=... --publish-dir=... --pch
  (or standalone build/bin/z23-game-module-build --daemon --pch)
        │  1. Pre-warms frozen ABI PCH once on startup (zero shell, zero Make)
        │  2. Stages content-addressed source, compiles via posix fork/exec
        │  3. Verifies zgm_module_manifest SHA3-256 bind (Linux) or
        │     freestanding PE32+ DLL link (Win64)
        │  4. Atomically publishes <publish-dir>/<module>_gen<N>_<hash>.so|.dll
        │     and atomically swaps <publish-dir>/<module>.live
        ▼
  z23-openworld --live-module-dir=<publish-dir> --live-module=<module>
        │  60 Hz frame loop (apps/skycombat/src/openworld_live_mod.c):
        │  1. ow_live_host_poll(): stat() (POSIX) or 100 ns
        │     GetFileInformationByHandle() (Windows) on <dir>/<module>.live
        │  2. Strict 3-line pointer check + canonical containment (realpath /
        │     GetFinalPathNameByHandleA stays strictly inside <dir>)
        │  3. Single bounded read (<= 16 MiB) + SHA3-256 verification against
        │     .live digest + private shadow stage (POSIX 0700 pinned shadow
        │     copy or Windows sky_pe_stage_shadow() in .ow_shadow)
        │  4. dlopen + dlinfo/dladdr1 ownership check (Linux) or
        │     sky_pe_load_shadow (Windows, zero imports)
        │  5. Verify zgm_module_manifest (ZGM_BUILD_ABI_V1 + bind_image)
        │  6. Resolve ow_live_on_frame -> atomic pointer swap -> retire old
        │     private shadow (published artifact is never locked or deleted)
        ▼
  HUD indicator: `LIVE C23 GEN #<G>: <banner_text>` (next 60 Hz frame)
```

### Native `z23-dev dev hotcc` surface

The persistent streaming compiler is exposed directly inside `z23-dev` via
`engine/composition/commands/dev.def` and `tools/command/native_dev_hotcc.c`
(linking `tools/dev/devloop_game_module_build.c`,
`tools/dev/devloop_game_module_daemon.c`, and
`tools/dev/devloop_game_module_deps.c` into `DEV_ONLY_SRCS`, never into the
release `z23` binary):

- `z23-dev dev hotcc status [--plan=PATH]` — read-only JSON inspection of the
  frozen plan (`build/skycombat/openworld-module-plan.txt` by default), warm
  Clang / LLD / MinGW toolchain readiness on `PATH`, the `zhotcc.stream.v1` and
  `zcl.hotcc_daemon.v1` schemas, and `ZGM_BUILD_ABI_V1` (`zgm_module_manifest`).
- `z23-dev dev hotcc daemon [--plan=PATH] [--cache-dir=DIR] [--publish-dir=DIR] [--jobs=N] [--pch]`
  (alias `dev.hotcc.stream`) — invokes `zcl_game_module_daemon_run()` in-process
  with zero external shell (`zcl_native_envelope_to_stderr()` keeps stdout pure
  `zcl.hotcc_daemon.v1` NDJSON).

### Daemon wire protocol (`zcl.hotcc_daemon.v1`)

The daemon reads newline-delimited commands on `stdin` and emits one JSON line
per event/response on `stdout`:

| Request on `stdin` | Response on `stdout` |
| --- | --- |
| *(startup)* | `{"schema":"zcl.hotcc_daemon.v1","event":"ready","pch_warm":true,"startup_us":...}` |
| `PING\n` | `{"schema":"zcl.hotcc_daemon.v1","ok":true,"event":"pong","requests":N,"pch_warm":true}` |
| `COMPILE <linux\|win64> <module> <bytes>\n` followed by exact `<bytes>` raw C23 source | Success: `{"schema":"zcl.hotcc_daemon.v1","ok":true,"target":"...","module":"...","generation":G,"published_path":"...","image_sha3":"<64-hex>","pch_hit":true,"compile_us":...,"link_us":...,"total_us":...,"make_invocations":0}`<br>Failure: `{"schema":"zcl.hotcc_daemon.v1","ok":false,"target":"...","module":"...","error_msg":"..."}` |
| `QUIT\n` | `{"schema":"zcl.hotcc_daemon.v1","event":"bye","requests":N}` |

Validation is fail-closed: payloads > 1 MiB, empty payloads, embedded NUL bytes,
overlong command lines, invalid targets, path traversal (`..`), or bad module
identifiers are rejected with structured JSON errors while preserving the
previously published live generation untouched.

### Atomic `.live` pointer format

On each successful build, the daemon atomically writes (via `mkstemp` + `fsync`
+ `rename`) `<publish-dir>/<module>.live` containing exactly three newline-terminated
lines:

```text
<published_path>
<image_sha3_64_lower_hex>
<generation_uint64>
```

### Live OpenWorld Hook ABI (`OW_LIVE_ABI_V1`)

`apps/skycombat/include/sky_combat/openworld_live_mod.h` defines the minimal,
caller-owned live-game hook ABI compiled into `z23-openworld` via the drop-in
build fragment `apps/skycombat/features.d/hotcc_live.mk`:

- Required exported symbols in every live module:
  - `zgm_module_manifest` (`struct zgm_build_manifest` from
    `apps/skycombat/include/game_module_abi.h`, `ZGM_BUILD_ABI_V1 = 1`)
  - `ow_live_on_frame` (`void ow_live_on_frame(struct ow_live_frame_state *state)`)
- `struct ow_live_frame_state` passes `tick`, `dt`, `player_x/y/z`,
  `banner_text[96]`, `tint_rgb[3]`, `speed_scale`, `snow_boost`, and
  `generation` on every 60 Hz frame.
- `ow_live_host_step()` sanitizes control characters in `banner_text`, clamps
  `speed_scale` to `[0.25, 4.0]` and `snow_boost` to `[0.0, 1.0]`, and renders
  the live HUD bar `LIVE C23 GEN #<G>: <banner_text>` in
  `apps/skycombat/src/openworld_house_tv.c`.

### Security & containment boundaries

1. **TOCTOU-free single-read SHA3-256 + private shadow staging:** Every Linux
   `.so` and Windows `.dll` is read once into a bounded buffer (`<= 16 MiB`)
   through a non-following handle (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`),
   hashed with SHA3-256 (`platform/modules/sha3/src/sha3.c`) against the exact
   3-line `.live` digest, and staged to a private shadow file before mapping:
   - On POSIX, the verified bytes are written exclusively (`O_CREAT | O_EXCL`,
     mode `0700`) to a private pinned shadow `.so`, mapped with
     `dlopen(RTLD_NOW | RTLD_LOCAL)`, and unlinked immediately. On Linux,
     `dlinfo(RTLD_DI_LINKMAP)` + `dladdr1(RTLD_DL_LINKMAP)` confirm that both
     `zgm_module_manifest` and `ow_live_on_frame` belong to the newly loaded
     DSO itself rather than a dependency.
   - On Windows (`#if defined(_WIN32)`), `sky_pe_stage_shadow()` stages the
     verified bytes into a private `.ow_shadow` subdirectory with a unique
     shadow generation name, `sky_pe_load_shadow()` (`apps/skycombat/part/pe_load.c`)
     loads the shadow with `SKY_PE_REQUIRE_ZERO_IMPORTS` (`sky_pe_validate()` in
     `apps/skycombat/part/pe_admit.c`), and `sky_pe_unload_shadow()` unloads and
     deletes only the private shadow file on retirement or shutdown so the
     published `.dll` in `--live-module-dir` is never locked or deleted.
2. **Canonical directory containment & sub-second polling:** `ow_live_host_poll()`
   polls `<dir>/<module>.live` using `stat()` (`st_mtim` + `st_ino` + `st_size`)
   on POSIX and `GetFileInformationByHandle()` (100 ns `ftLastWriteTime` +
   `nFileIndex` + `nFileSize`) on Windows so sub-second swaps are never missed.
   It rejects `..` path segments, embedded NULs, extra lines, or missing
   newlines, and resolves canonical paths via `realpath()` (POSIX) or
   `CreateFileA(FILE_FLAG_BACKUP_SEMANTICS)` + `GetFinalPathNameByHandleA(VOLUME_NAME_DOS)`
   (Windows) so symlinks and NTFS directory junctions pointing outside
   `--live-module-dir` are strictly rejected.
3. **Fail-closed generation retention:** If a candidate fails compilation,
   path containment, SHA3-256 check, PE validation, manifest check, or symbol
   ownership/lookup, the currently active live generation remains running
   without a drop.
4. **Release & tree isolation:** `check-hotswap-dev-only` keeps all `dl*` calls
   in `tools/` out of the node/dev toolchain (`tools/dev/devloop_game_module_build.c`
   uses `engine/modules/hotswap/include/hotswap/dev_library.h`); `apps/skycombat/`
   links zero `core/` or `engine/` objects; and `apps/skycombat/features.d/hotcc_live.mk`
   excludes `openworld_live_mod.h` from `make -f apps/skycombat/skycombat.mk print-game-closure`.

### Quickstart: stream live C23 into a running `z23-openworld`

```bash
# 1. Freeze the module build plan and build z23-dev + z23-openworld
make -f apps/skycombat/skycombat.mk openworld-module-plan
make -j8 dev-bin
make -j4 openworld

# 2. Verify toolchain readiness
./build/bin/z23-dev dev hotcc status

# 3. Start the running OpenWorld session watching the publish directory
./build/bin/z23-openworld \
  --live-module-dir=build/hotcc-live \
  --live-module=openworld_live

# 4. In another terminal (or from an agent), run the warm streaming daemon
./build/bin/z23-dev dev hotcc daemon \
  --plan=build/skycombat/openworld-module-plan.txt \
  --cache-dir=build/hotcc-cache \
  --publish-dir=build/hotcc-live \
  --pch
```

Send a `COMPILE linux openworld_live <byte_len>\n<C23 source>` frame to the
daemon's `stdin`; on the next 60 Hz frame, `z23-openworld` verifies the new
`.so`, swaps `ow_live_on_frame` atomically, retires the prior generation, and
displays `LIVE C23 GEN #1: <banner_text>` on the HUD.

### Measured end-to-end live timings on this host

Measured via `make -f apps/skycombat/skycombat.mk openworld-module-build-test hotcc-live-test`
on AMD Ryzen 9 7950X3D (Linux x86-64, warm ABI PCH, `make_invocations=0`):

| Proof benchmark | Measured latency | Verification scope |
| --- | ---: | --- |
| Daemon warm PCH startup (`dev.hotcc.daemon --pch`) | **28.74 ms** – **29.84 ms** | Frozen plan load + ABI PCH warm |
| Stream C23 v1 → `.so` + `.live` → `ow_live_host_poll()` bind | **55.07 ms** – **60.21 ms** | Full compile + link + SHA3-256 + `zgm_module_manifest` + `dlopen` |
| Stream C23 v2 → live hot-swap on next 60 Hz frame | **49.53 ms** – **54.85 ms** | Preserved world state + atomic swap + old gen `dlclose` |
| Unchanged 60 Hz frame poll (`ow_live_host_poll()`) | **1.08 us** – **1.11 us** | Single `stat()` mtime/inode/size check (`< 5 us` budget) |
| Stream freestanding Win64 PE32+ `.dll` → `sky_pe_validate()` | **73.11 ms** | MinGW cross-build + zero-import PE32+ admission |
| Broken C23 / tampered `..` path / tampered SHA3-256 | **preserved (0 drops)** | Active live generation untouched on every refusal |
