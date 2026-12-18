<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Game Development Trust, Privacy & Verification Evidence

This page answers practical security, privacy, licensing, and scope questions
for Z23's game-only path based on inspected source code and recorded host
measurements — not aspirations.

---

## Security & Privacy FAQ

### Can I play and develop games without a ZClassic node, wallet, keys, account, or AI subscription?

**Yes.** The opt-in game targets (`make game`, `make openworld`, `make export-game-sdk`)
and the standalone C23 game packages under [`contexts/commons/packages/`](../../contexts/commons/packages/)
require no running blockchain node, no wallet, no keys, no account, no cloud
service, and no AI subscription.

- [`apps/skycombat/skycombat.mk`](../../apps/skycombat/skycombat.mk) links zero objects from `core/`, `engine/`, `contexts/wallet/`, or `vendor/tor/`.
- The standalone SDK exported by `make export-game-sdk` (`tools/export_game_sdk.c`) extracts only the 20 curated C23 game packages, starter examples, licenses, and the minimal vendored `raylib`/RGFW/X11/XDL windowing closure — with zero references to `core/`, `engine/`, or wallet state.

### What gets written to disk? How do I remove it? Does the game read existing wallets or node state?

- **No wallet or node reads:** `z23-skycombat` never reads or writes ZClassic node databases, wallet files, or keys.
- **Interactive best-score file:** During normal interactive play (and `--agent-stdio`), finishing a match with a higher Red-team score writes a one-line `v1 <score>` record atomically via a lock + temp file rename to:
  - `$XDG_STATE_HOME/z23/skycombat/best-score` if `XDG_STATE_HOME` is set;
  - Windows: `%APPDATA%\z23\skycombat\best-score` (fallback `%USERPROFILE%\z23\skycombat\best-score`);
  - Linux / macOS: `$HOME/.local/state/z23/skycombat/best-score`.
- **QA mode (`--qa-frames=N`):** Neither reads nor writes `best-score` (zero disk writes unless you explicitly pass `--capture=<path>`).
- **Optional HUD flags (`--hud-part` / `--hud-pin-file`):** Read-only bounded open of the explicitly supplied file path, verified against its SHA-256 pin before evaluating inert HUD drawing expressions (never loads or runs native code).
- **Removal / uninstall:** Delete the extracted portable directory (or `build/bin/z23-skycombat`) and optionally delete the `skycombat` directory under the state path above. No background service, registry key, or startup entry is installed by `make game` or a portable archive.

### What network sockets, telemetry, or background processes exist?

- **None opened at runtime during normal play, QA, or `--agent-stdio`.** `apps/skycombat/src/sky_combat_multiplayer_ultimate.c` makes zero calls to `socket()`, `connect()`, `bind()`, `listen()`, `sendto()`, or `recvfrom()`.
  - *Binary import-table note:* `apps/skycombat/src/world_scene_part.c` is currently linked into `z23-skycombat` and contains an uninvoked loopback-only (`127.0.0.1`) UDP helper (`sky_world_live_rx_open`/`sky_world_live_rx_poll`), which is why `socket`/`bind`/`recvfrom` (Linux) or `WS2_32.dll` (Windows) appear in symbol/DLL inspection tables even though no socket is opened during play. Under POSIX `--resident`, the game communicates only over a pre-inherited parent file descriptor, never opening a listener or outbound connection.
- **No telemetry or phone-home:** There is no analytics SDK, crash uploader, update checker, or background daemon in the game executable.
- **Offline play:** Both `z23-skycombat` and the standalone C23 game SDK build and run completely offline.
- **Optional opt-in transport:** Multi-host peer-to-peer multiplayer (`gamelink`, `boot_mesh_game`, `znetplay`) is under active integration on the node side and is **not** wired into the playable `z23-skycombat` link closure today. See [GAMELINK.md](../node/GAMELINK.md).

### What third-party libraries and licenses are included?

- **Project-owned code:** [Apache-2.0](../../LICENSE).
- **Vendored game renderer:** [raylib 6.1-dev](../../vendor/raylib/LICENSE) (`Copyright (c) 2013-2026 Ramon Santamaria (@raysan5)`, zlib/libpng license, pinned commit `550dd0e3a86a0261f3cc7dd0bf59d1b8d03ea138`). Z23 explicitly credits `raylib` for windowing and 3D rendering in Sky Combat and OpenWorld; Z23's own `zrender` package is a separate software framebuffer rasterizer.
- **Linux zero-`-dev` windowing headers:** [`vendor/x11/`](../../vendor/x11/) (X.Org MIT / Mesa MIT / Khronos MIT) and [`vendor/xdl/`](../../vendor/xdl/) (RGFW XDL, Public Domain / zlib), allowing Linux builds without system X11/GL `-dev` packages while loading host display libraries at runtime via `dlopen`.
- Full upstream notices and provenance live in [`NOTICE`](../../NOTICE) and [`docs/ATTRIBUTIONS.md`](../ATTRIBUTIONS.md).

### What executes native third-party code, and what is actually sandboxed?

- **Downloading or cloning source is inert** until compiled and run under your own host toolchain and policy.
- **Native admission is not an execution sandbox:** SHA-256 checksums, SLH-DSA signatures, and manifest pins verify byte integrity and signer identity — they do not sandbox an arbitrary native binary.
- **Actual sandboxing:** On Linux, `z23 lab run` runs single-file C23 programs in a networkless Landlock/seccomp sandbox (see [`docs/dev/LAB.md`](../dev/LAB.md)). The game binary itself runs as a normal unprivileged desktop process using your host graphics driver.
- **Vulnerability reporting:** Follow the private disclosure path in [`.github/SECURITY.md`](../../.github/SECURITY.md).

### How is AI used in Z23 development?

Z23 is developed openly by the maintainer together with AI coding agents (noted in `Co-Authored-By:` commit trailers). Every change still goes through non-author review, strict ISO C23 compiler warnings (`-Wall -Wextra -Werror -pedantic`), registered test suites, architecture/lint gates, and the native landing queue before reaching `main`. AI agents do not hold signing keys or override consensus/custody gates.

---

## Feature & Platform Scope (Honest Status)

| Area | Current Status |
|---|---|
| **Sky Combat (`make game`)** | Playable local 3D aerial combat: 1 human pilot vs. 4 computer pilots, single camera view, guns/boost/throttle/powerups, 15s or first-to-3 match, restart (`R`), scripted `--agent-stdio`, and `--qa-frames=N`. Single-machine today; no local split-screen, no building entry, no ground AI. |
| **OpenWorld (`make openworld`)** | Separate opt-in showcase executable in `apps/skycombat/` (VTOL flyover, Cyber-Coupe, Coin Pusher, Bowling, Redshift/Snowplow modules). |
| **Standalone Game SDK (`make export-game-sdk`)** | Generates a self-contained C23 archive (20 packages, 3 runnable examples, minimal `raylib`/RGFW/X11/XDL windowing closure, licenses, `manifest.json`) verified to build and pass tests completely outside the Z23 checkout. |
| **Multiplayer / Networking** | Modular `zsession`, `zreplicate`, `znetplay`, and authenticated `gamelink` primitives exist; integrated two-host Sky Combat play is **in progress** and not shipped in `z23-skycombat` yet. |
| **Deterministic Replay** | Fixed-step simulation compiled with `-ffp-contract=off`. Exact state-hash equality is measured under declared build/platform conditions (not a blanket guarantee across arbitrary host `libm` implementations — see `zterrain` note below). |
| **Linux x86-64** | Verified from source (`Ubuntu 24.04.3 LTS`, `Clang 23.1.6` & `GCC 14.2.0`); ELF `DT_NEEDED` is only `libm.so.6` and `libc.so.6` (glibc `2.38` floor). |
| **Windows x86-64** | Verified from source (`Windows 10 19045`, MSYS2 UCRT64 `GCC 16.2.0` & `Clang 22.1.8`); static MinGW runtime yields zero MinGW/MSYS2 DLL dependencies. Portable binary is currently unsigned (no Authenticode signature yet). |
| **macOS ARM64** | Build recipe present (`Cocoa`/`IOKit`/`OpenGL`/`CoreVideo`, deployment target 14.0), pending fresh independent clean-host qualification in this cycle. |

---

## Verified Build, Runtime & Benchmark Evidence

Baseline measured against `origin/main` commit `83b3dc9b76a6f21e2d601e933b5570be0b2ca9f8` (with `make game-check` and `make export-game-sdk` verified on the launch-prep candidate).

### Platform Qualification Matrix

| Host | Compiler | Target / Check | Result | Key Measurement |
|---|---|---|---|---|
| **Ubuntu 24.04.3 LTS** (`x86_64`, `6.8.0-139`) | `clang 23.1.6` (via `zcc`) | `make -j8 game` | **PASS** | 10.14 s wall; `1,317,712` bytes; `DT_NEEDED`: `libm.so.6`, `libc.so.6` (`GLIBC_2.38`) |
| **Ubuntu 24.04.3 LTS** | `clang 23.1.6` | `xvfb-run` `--qa-frames=120` (Mesa llvmpipe) | **PASS** | exit 0; `p50_ms=15.613`; `state_digest=5f23e8fe85c650de` |
| **Ubuntu 24.04.3 LTS** | `clang 23.1.6` | `make -j8 openworld` | **PASS** | 3.89 s warm wall; `1,690,584` bytes; `DT_NEEDED`: `libm.so.6`, `libc.so.6` |
| **Ubuntu 24.04.3 LTS** | `clang 23.1.6` | `skycombat_models`, `skycombat_qa_frames`, `skycombat_fp_contract` | **3/3 PASS** | `0.171 s`, `1.097 s`, `0.020 s` |
| **Ubuntu 24.04.3 LTS** | `gcc 14.2.0` & `clang 23.1.6` | Best-20 compile & run recipe | **20/20 PASS** | Both compilers: `pass=20 fail=0` |
| **Ubuntu 24.04.3 LTS** | `clang 23.1.6` & `gcc 14.2.0` | Standalone SDK external build (`make test` + `make window-demo --headless`) | **PASS** | 322 files (`1.1 MiB` `.tar.gz`); all 20 package tests + 3 examples pass; bit-identical digests (`be43e089dd3ad237`, `0xe56e84bf`) to Windows |
| **Windows 10** (`10.0.19045`, i9-9900K, RTX 2080 SUPER) | MSYS2 UCRT64 `gcc 16.2.0` | `make -j16 game` | **PASS** | `1,692,098` bytes; 0 MinGW DLLs (6 Windows system DLLs + 12 UCRT API sets) |
| **Windows 10** | MSYS2 UCRT64 `gcc 16.2.0` | Portable `.zip` (`655,118` bytes) extracted to path with spaces, minimal `PATH=C:\Windows\System32;C:\Windows`, `--qa-frames=120` | **PASS** | exit 0; 2.456 s wall; `p50_ms=7.580`; `state_digest=5f23e8fe85c650de` (**bit-identical to Linux Mesa run**) |
| **Windows 10** | MSYS2 UCRT64 `gcc 16.2.0` | `make -j16 openworld` | **PASS** | `2,029,265` bytes; 0 MinGW DLLs |
| **Windows 10** | MSYS2 UCRT64 `clang 22.1.8` | Best-20 with `-std=c23 -O2 -Wall -Wextra` | **20/20 PASS** | **0 errors, 0 warnings** across all 20 packages |
| **Windows 10** | MSYS2 UCRT64 `gcc 16.2.0` & `clang 22.1.8` | Standalone SDK external build (`make test` + `make window-demo` + live edit rebuild) | **PASS** | 322 files (`1.1 MiB` `.tar.gz`); all 20 package tests + 3 examples pass; single-file edit incremental rebuild `0.42 s` (Clang) |

### Repeatable Package Micro-Benchmarks (Windows 10, i9-9900K, `clang 22.1.8 -std=c23 -O2`, 5 Runs)

| Package | Workload | Min (ms) | Median (ms) | Max (ms) | Digest & Cross-Platform Determinism Note |
|---|---|---:|---:|---:|---|
| `zphysics` | 1,200 steps, 10 bodies, 1,200 raycasts + 1,000-body broadphase (`0.146 ms/step` median) | 79.89 | 87.48 | 92.72 | `50e25e071ff2b48e` — **5/5 identical**; matches `-O0` and Linux GCC 14.2 / Clang 23.1 |
| `zreplay` | Fixed-tick input record & replay | 4.20 | 4.26 | 8.03 | `37ac8a6e6fd1f453` — **5/5 identical**; matches Linux GCC 14.2 / Clang 23.1 |
| `zrender` | Clustered rasterization & `selftest` | 27.96 | 28.37 | 35.81 | `48e7766d4fd60b25` — **5/5 identical** |
| `zcloth` | XPBD cloth + cape wind simulation | 313.02 | 316.74 | 328.56 | **5/5 byte-identical** stdout across `-O0` and `-O2`; matches Linux |
| `zterrain` | Heightfield generation, erosion & raycast | 10.60 | 11.01 | 13.43 | `5a024b1dc81e4823` (Windows, **5/5 identical**) vs. `d4a7a5f9a2c02ec8` (Linux) — differs across host `libm` implementations, illustrating why cross-platform floating-point determinism is measured rather than assumed |

### Known Limitations

1. **Windows executable signing:** Portable Windows builds are currently unsigned (no Authenticode certificate), so Windows SmartScreen may warn on downloads from the Internet. Always verify published SHA-256 digests and signed release manifests rather than bypassing OS security dialogs.
2. **Same-workstation Windows trial:** The minimal-PATH Windows clean-directory run was executed on the build workstation (NVIDIA RTX 2080 SUPER) rather than a separate fresh Windows PC with integrated AMD/Intel graphics.
3. **macOS qualification:** Apple Silicon clean-host testing is not yet recorded for this candidate.
4. **Multiplayer:** Sky Combat runs single-player today; two-host peer-to-peer gameplay remains in active integration.
5. **Upstream `raylib` Clang warnings:** When compiling the standalone SDK's optional `window-demo` under `CC=clang`, verbatim upstream `vendor/raylib/src/rcore.c` emits non-fatal warnings; all Z23 packages and examples compile with `-Wall -Wextra -Werror -pedantic` and zero warnings on both GCC and Clang.
