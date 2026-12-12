<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Building z23

This is the focused build reference — vendored-library sources/versions, the
fast dev-compile targets, and the sanitizer profiles. For the full setup
path (build → run in production → run in development), start at
[`docs/node/GETTING_STARTED.md`](../node/GETTING_STARTED.md) instead; this page is what it
links to for build detail.

Select Clang 23.1.6 as described in [Prerequisites](#prerequisites) for the first-party make commands on this page.

The release node is built from C23 with LTO and linked against pinned static
third-party archives in `vendor/lib/`.

Linux and macOS use the same C23 source graph. The host-specific layer selects
ELF or Mach-O linking, GNU libstdc++ or Apple libc++, system capability
implementations, and the matching dependency audit. On macOS, `make z23`
produces a native executable and an unstripped `build/bin/z23.debug` sidecar;
it does not invoke a VM. The first native secp256k1 build is derived from the
checksum-pinned v0.8.0 source and cached as
`vendor/lib/libsecp256k1-darwin.a`.

## What the first build costs

`make first-build-timing` measures a fresh clone, setup, build and test suite;
`make timings` reads the local result and marks missing, stale or failed runs.
Host load, cache state, network and admission affect the result. On managed
hosts run heavy jobs through the installed `devbuild --wait` policy.

## Budget disk space for a native Linux build

<!-- claim: symbol-present --peak-gib tools/command/native_ops_host_build.c # peak estimate -->
<!-- claim: symbol-present ba_finish_epochs tools/command/build_run.c # job completion -->
<!-- claim: symbol-present host_gc_epochs tools/command/host_gc_epochs.c # protected checkout collection -->

Run `z23-dev ops host build --plan --peak-gib 12` to inspect the policy.
Pass the same estimate before `-- COMMAND` to require 12 GiB above the
configured reserve on the home filesystem before queuing and after waiting.
The estimate defaults to zero. Concurrent jobs can consume the same headroom.
Keep using the installed admission wrapper on managed hosts.

After a successful top-level native job launched at a compatible checkout
root, Z23 collects old build generations across profiles. It keeps the
current generation and two recent idle generations per profile by default.
Set `DEVBUILD_EPOCH_KEEP` from 1 to 32 to choose the total, or 0 to disable
this pass. A failed command or `DEVBUILD_KEEP_SCRATCH=1` skips collection.
Active leases, uncertain state and tracked output stay protected.
This pass leaves other checkouts and project data alone.

Inspect `devbuild.jobs.jsonl` in the development state directory.
The fields `disk_free_before_bytes` and `disk_free_after_bytes` measure
available bytes around the admitted job and cleanup. A value of -1 means
unavailable. Concurrent writes affect the difference. Check `epoch_gc` and
`epochs_removed` for the result and number of newly retired generations.
Recovery of previously staged removals is excluded from that count.
Cleanup problems leave the command exit status intact.

## The compile cache is in the repository

The in-tree `tools/zcc.c` compiler cache is bootstrapped by
`tools/dev/zcc_bootstrap.sh`. Cache reuse depends on the inputs and the
actual invocation; inspect the result rather than assuming a hit.

The cache can reuse keyed single-output compiler invocations, including eligible
compile-and-link commands. Inspect its current behavior with:

```bash
make cc-cache-stats      # hits, misses, bypasses, size on disk
make cc-cache-trim       # evict oldest entries down to ZCC_TRIM_MB (4096)
make cc-cache-clear      # remove cached compiler results
make cc-cache-audit      # recompile every hit and byte-compare it
ZCL_USE_CCACHE=0 make …  # one build with no cache at all
ZCC_LOG=/tmp/zcc.log make …   # one line per compile: HIT / MISS / BYPASS
```

### Why you can believe a hit

For eligible invocations the content key includes compiler-preprocessed input,
flags and modeled environment; the fast-path manifest rechecks its input files.
Unmodeled invocations bypass or report unkeyable rather than claiming a hit.
`make cc-cache-audit` recompiles hits and compares bytes. `ZCC_STRICT=1` skips
the fast path. Reproducibility targets disable compiler caching. Vendor archive
cache restores are verified against their provenance stamp; `VENDOR_FORCE=1`,
`VENDOR_NO_CACHE=1` and `ZCL_USE_CCACHE=0` bypass that cache.

## One command: `make vendor`

The static third-party archives in `vendor/lib/` are **built from source** by
`make vendor`. Only `vendor/lib/libsecp256k1.a` (a custom Bitcoin Core fork
build) is committed to git; everything else is produced locally from
SHA256-pinned sources. For a first build, follow [Getting started](../node/GETTING_STARTED.md#build).

`make z23` first crosses a Make restart barrier when vendor archives are
missing. The first parse invokes `tools/scripts/build_vendor.sh`; the restarted
parse then captures source identity from the final archive bytes. Link targets
also retain the archives as order-only prerequisites. This prevents a fresh
clone from baking an identity that omitted inputs generated later in the same
build. To build them explicitly:

```bash
make CC=clang CXX=clang++ vendor        # build every missing vendor/lib/*.a (idempotent — no-op if present)
make CC=clang CXX=clang++ vendor-force  # rebuild all of them from scratch
tools/scripts/build_vendor.sh libz.a libsqlite3.a   # a subset
ZCL_VENDOR_OFFLINE=1 make CC=clang CXX=clang++ vendor  # cached pinned sources only; network refused
```

`ZCL_VENDOR_OFFLINE=1` turns a missing or checksum-invalid source archive into
an immediate named failure before either downloader is invoked. P2P source
carriers include the five default-build archives under `vendor/.cache/`, so a
Git-free consumer can prove it did not fall back to GitHub while retaining the
same pin checks and source-build recipes. See
[`P2P_SOURCE_HOSTING.md`](../commons/P2P_SOURCE_HOSTING.md#git-free-consumer-build) for
the complete trust inputs and commands.

Release reproduction is intentionally stricter than the ordinary first-build
convenience path. `make ci-reproducible` and `make repro-verify` always force
`ZCL_VENDOR_OFFLINE=1`, including during Make's early vendor-input parse
barrier, and direct invocation of either backing script enforces the same
policy. The scripts also pin C locale, UTC, `/nonexistent` HOME,
`/usr/bin:/bin` search path and umask 022, and disable host compiler caches.
Run `make vendor` as a separate checksum-pinned acquisition phase first. A
missing or corrupt cached source then leaves reproduction RED; the release
gate never downloads, retries, or falls back to a clean online build.

The exact source identity also recursively covers generated headers under
`vendor/include/`, including ignored SQLite, OpenSSL, and zlib headers used by
the global include path. Unsupported file types and symlinks there fail closed.
The generated wallet-template and explorer-CSS headers use the same ordering
rule: an included-Makefile barrier regenerates stale view outputs and restarts
parsing before the source record is captured.

`make build-only` compiles the library object set without a final link; it
does not prove the entry point or linked executable. Vendor inputs and generated
headers still follow the build's prerequisite and identity rules.

## Fast development binary

Use `make dev-bin` or `make fast-rebuild` for the local non-LTO
`build/bin/z23-dev`; these are not release artifacts. `make fast-compile`
and `make fast-changed-compile` are no-link checks. `make agent-index`
updates the compilation database. The admitted edit, focused-test and landing
loop is in [Developing](DEVELOPING.md#4-receive-fast-local-feedback); persistent
watchers require an explicit request.
`make dev-watch` supports only the verify and check modes. The auto, apply,
hotswap, reload and stage modes refuse publication. See the [agent API](../agent/AGENT_API.md)
for cycle details.

The foreground `z23 ops selftest` validates the candidate's native leaves and
schemas. `z23 dumpstate hotswap` reports generation provenance. Module ABI,
platform, verification, and explicitly gated activation boundaries are in
[Hot-swap](HOTSWAP.md); a build or proof does not itself activate a runtime.

## Cached full test suite (`test_parallel`)

The release-profile test runner is built from per-translation-unit objects and
an epoch candidate; `make t-fast ONLY=<group>` uses the separate non-LTO fast
profile. List groups with `make t-list`, and do not run `test_zcl` directly.
Check groups actually run, cached, failed and skipped rather than relying on a
headline. [test-result-cache.md](test-result-cache.md) describes cache keys,
refusals and the cold landing-proof boundary; [Developing](DEVELOPING.md#4-receive-fast-local-feedback)
owns the verification recipe.

## Sanitizer profiles (opt-in)

The GCC-specific observations below describe historical runs; select Clang 23.1.6 for first-party builds.

Two ASan/UBSan profiles extend the fuzz-only sanitizer coverage to the test
suite and the dev node. Both compile with
`-fsanitize=address,undefined -fno-omit-frame-pointer` (plus
`-fno-sanitize=alignment`, mirroring the fuzz harnesses' established UBSan
profile), no LTO, into their own epoch-keyed object trees — the flags are
referenced only by these profiles and can never leak into the
release/dev/test default builds.

- **`make t-asan ONLY=<group>`** — one test group under the instrumented
  harness (`build/bin/test-asan`, object tree `build/test-asan-obj/`).
  ASan aborts the failing child, so a memory error is a red group with the
  full report in its replayed log; UBSan stays in gcc's recover-and-continue
  default so one run collects every finding (export
  `UBSAN_OPTIONS=halt_on_error=1` to make reports fatal). Findings are the
  point — fix forward, don't suppress.
- **`make asan-ci`** — opt-in smoke: a small set of fast, params-free groups
  under test-asan with `UBSAN_OPTIONS=halt_on_error=1` so any report fails
  the run. Deliberately **not** wired into `make ci` (instrumented runs are
  several times slower and push times must stay stable). Override the set
  with `ASAN_CI_GROUPS="..."`.
- **`make zcode-package-asan`** — permanent self-hosted-package gate. It first
  builds and runs `base`, `sha3`, and `codec` from their authoritative package
  trees with full ASan+UBSan instrumentation, then runs the package registry,
  prepare/seal, accept/publish, work/proof/PROVEN, and score paths through the
  instrumented monolith harness. UBSan is fail-fast and no sanitizer class is
  suppressed.
- **`make dev-asan`** — the dev node under ASan/UBSan
  (`build/bin/z23-dev-asan`, `-Og`, non-LTO, object tree
  `build/dev-asan-obj/`). For local memory/UB debugging on a scratch
  datadir; boot with `ASAN_OPTIONS=detect_leaks=0` until leak triage is
  done.

<!-- claim: symbol-present zcode-package-asan Makefile -->

The test runners set a large **finite** stack limit (1 GiB) rather than the
usual `ulimit -s unlimited`: ASan + PIE with an unlimited stack
intermittently aborts at startup with "Shadow memory range interleaves with
an existing memory mapping" (google/sanitizers#856).

**Known limitation — UBSan "left shift" in `core/modules/crypto/src/ed25519.c` and
`curve25519.c`:** `make t-asan` flags UBSan shift-base reports at
`ed25519.c:81`/`:304` and `curve25519.c:50`, the TweetNaCl `int64_t`
carry-propagation idiom (`o[i] -= c << 16;`). The left operand is
legitimately negative (gf limbs are signed by design); the project builds
`-std=c23`, which redefines signed left shift as modular (the C++20 rule), so
this is not UB at the language level even though gcc's UBSan instrumentation
still flags it under the pre-C23 rule. Not a live miscompilation: both
expressions lower to a plain `shlq`, identical to the C23-defined result, and
the reachable magnitudes (`|c| <= 2^47`, `|carry| << 2^24`) never approach
overflow. Fix not yet applied — Ed25519 is consensus-adjacent per
`docs/CONSENSUS_PARITY_DOCTRINE.md`, so silencing it needs the full
replay-canary bar, not just green ASan: cast through `uint64_t` before the
shift, `(int64_t)((uint64_t)c << 16)` — bit-exact for all inputs, same `shlq`
codegen (objdump-diff verifiable), silencing the sanitizer noise without
touching consensus-relevant math.

## ThreadSanitizer profiles (opt-in)

Two TSan profiles mirror the ASan ones above for data-race detection. Both
compile with `-fsanitize=thread -fno-omit-frame-pointer`, `-g`, **no LTO**,
into their own epoch-keyed object trees. LTO is deliberately off (beyond
mirroring every instrumented profile here): race reports need precise per-TU
PC/stack attribution, whole-program LTO inlining degrades exactly that, and
`-fsanitize=thread` under `-flto=auto` is a far less-traveled gcc path.
`-fsanitize=thread` is mutually exclusive with address/undefined, so these
are sibling profiles, not an extension of the ASan flag set. Vendored static
archives (OpenSSL/leveldb/libevent/rustzcash) are NOT rebuilt — TSan works
fine against uninstrumented libraries, with proportionally less coverage
inside them.

- **`make t-tsan ONLY=<group>`** — one test group under the
  thread-instrumented harness (`build/bin/test-tsan`, object tree
  `build/test-tsan-obj/`). TSan's default report-and-continue mode collects
  every race in one run, then exits the failing child with `exitcode=66`,
  so a group with reports surfaces red with the full stacks in its replayed
  log. Findings are the point — fix forward, don't suppress.
- **`make tsan-ci`** — opt-in smoke: a small set of fast, thread-spawning
  groups (supervisor / workpool / mailbox / parallel fold / parallel
  validation / net bootstrap / cpu topology) with
  `TSAN_OPTIONS=halt_on_error=1` so the first report fails the run.
  Deliberately **not** wired into `make ci` (instrumented runs are several
  times slower and push times must stay stable). Override the set with
  `TSAN_CI_GROUPS="..."`.
- **`make dev-tsan`** — the dev node under TSan
  (`build/bin/z23-dev-tsan`, `-Og`, non-LTO, object tree
  `build/dev-tsan-obj/`). For local data-race debugging on a scratch
  datadir; race reports go to stderr.

`t-tsan` and `tsan-ci` both read `tools/tsan.supp` via
`TSAN_OPTIONS=suppressions=...`. Every active entry there must be confirmed
benign with a written justification — never suppress an untriaged report. Its
only active entries are two for vendored Tor's thread pool, whose mutex is a
semaphore by design: project code ships with no suppressions. Fix a real race
in code, never hide it behind a suppression.

`tools/tsan.supp` contains the documented suppressions; a full-suite TSan
pass and a scratch-datadir `dev-tsan` boot require their own evidence.

Both runners wrap the harness in `setarch -R` (ASLR off): TSan reserves
fixed shadow address ranges and the default-ASLR PIE/mmap placement
intermittently collides at startup (`FATAL: ThreadSanitizer: unexpected
memory mapping`). These are opt-in triage binaries, never release artifacts,
so no-ASLR is an acceptable trade.

## Prerequisites

`make doctor` is the authority: it probes the host against
`tools/scripts/vendor_prereqs.tsv` and prints one install line for exactly what
is missing. That table is machine-checked against every `need <tool>` call in
`tools/scripts/build_vendor.sh`, so a new vendor prerequisite cannot appear
without the doctor learning about it. Prose here can only describe it.

- **Node build:** LLVM Clang **exactly 23.1.6**, GNU make and Git. Put Clang 23.1.6 first on `PATH` and check `clang --version`. Export `ZCL_BOOTSTRAP_CC=clang VENDOR_CC=clang HOSTCC=clang` and pass `CC=clang` to make. For a versioned driver, use `clang-23` in the commands and exports. A C23 probe alone does not identify the compiler.
- **`make vendor`:** `ar`, `nm`, `sha256sum`, `tar`, `unzip`, `patch`, `perl`
  (OpenSSL's `Configure` is a perl program), and `curl` **or** `wget`.
- **No Rust toolchain or library.** Sapling send and receive are native C23,
  including Spend and Output proof creation, binding signatures, consensus
  verification, note encryption, and outgoing recovery. Fixed vectors derived
  from historical implementations remain inert test data; there is no in-tree
  path that fetches, builds, or links Rust.
- **A C++ compiler is needed only for test/dev differential oracles.** The
  shipped `z23` node is compiled as C23, reads legacy LevelDB through the
  in-tree C23 reader, and does not link `libleveldb` or `libstdc++`. A focused
  `make z23` therefore needs no C++ compiler. The full test/dev build
  still builds pinned LevelDB with the matching Clang++ 23.1.6 driver (`CXX=clang++`) so the native reader can be
  checked byte-for-byte against the upstream implementation.
- **Not needed:** `autoconf`. The zlib and libevent tarballs ship a generated
  `./configure`; `make vendor` runs it and never regenerates it.
- A first `make vendor` may need network access for pinned sources. Offline
  builds require the needed verified sources and tools to be present; use
  `ZCL_VENDOR_OFFLINE=1` to refuse network acquisition.
- Embedded Tor onion service: the default build (`ZCL_TOR=full`) links the
  pinned embedded Tor and establishes its archives before anything links.
  `make tor-full` is the explicit way to prepare or check them. It
  initializes the pinned `vendor/tor` submodule, configures a self-contained
  embedding profile without optional host-library integrations, and
  incrementally produces the four archives the node links. `ZCL_TOR=stub`
  selects the in-tree `libtor_stub.a` that `make vendor` builds from
  `vendor/tor_stub.c`; it is development-only, must be requested by name, and
  cannot reach the onion network.
- The four archives are not trusted on sight. `make tor-full`
  (`tools/scripts/build_tor_full.sh`) writes `vendor/tor/.provenance`
  alongside them: the `vendor/tor` commit, the compiler identity that
  actually built `libtor.a`, the sha256 of the configure flags used, and the
  sha256 of each archive. `tools/tor_provenance.c`
  (`build/bin/z23-tor-provenance`) is the one place that writes or checks
  this manifest. Three sites verify it before treating the archives as
  ready: `tools/scripts/tor_archives_ready.sh` (every plain `make`, and the
  fast sibling-checkout copy path, which carries the source's manifest
  alongside the bytes rather than writing a fresh one), `tools/ship.sh`'s
  checkout preflight, and the `check-tor-provenance` lint gate (folded into
  `check-vendor-provenance`). A byte-flipped archive, a stale build from a
  different compiler, or an unrelated `vendor/tor` commit all refuse the
  same way existence alone never could. Plain `make` and `make lint` rebuild
  Tor and rewrite this manifest whenever the archives are present but the
  manifest is simply absent (an honest gap, safe to close); a manifest that
  is present and does not match the archives on disk still fails instead of
  being silently re-attested.
- Tor carries one local patch,
  `vendor/patches/tor-dynhost-stream-shutdown.patch`, recorded with its
  digest in `vendor/provenance/tor.manifest`. When the dynhost subsystem
  shuts down it fires the terminal event for every pending and active
  stream and refuses later opens, so a node stop never waits out an onion
  dial. `make tor-full` applies it to the clean export a cross build
  compiles, and to `vendor/tor` only for the host compile, reverting it
  afterwards so the submodule keeps its pinned bytes. The manifest's
  `source_patch` line is written only when `libtor.a` defines
  `dynhost_stream_init`, and every check requires it; archives from before
  the patch are an older complete record, so plain `make` rebuilds them.

### macOS build-and-check host

Measured on Apple Silicon, macOS 26, 10 cores, Homebrew, no sudo.

1. Install GNU `make` (`gmake`), `coreutils`, `findutils`, `grep` and `gnu-sed` with Homebrew. Put their `gnubin` directories first on `PATH`. Select an installed LLVM Clang 23.1.6 on `PATH`.
2. For the separate libclang manifest sensor, set `CLANG_MANIFEST_LLVM_DIR`
   to the absolute prefix of an installed LLVM 20.1.8 containing libclang.
   This sensor dependency is separate from the Clang 23.1.6 build driver.
3. Run `gmake install-hooks` once per checkout.
4. Use bash 5.2 first on `PATH`. Homebrew bash 5.3.15 and 5.3.20 segfault
   intermittently on `x="$(VAR=value command)"` (22 failures in 300 fresh
   shells, against 0 in 300 for 5.2.37), which makes the build-epoch,
   release-install and fix-admit gates fail at random. Build it without root:
   `./configure --prefix=$HOME/.local/opt/bash-5.2 --without-bash-malloc &&
   make -j8 && make install`, then put `$HOME/.local/opt/bash-5.2/bin` first.
5. Run `gmake -j8 lint`.

Linux package confinement uses Landlock and seccomp. The separate package
verifier has a macOS Seatbelt path; this does not imply Linux resident-node
confinement on macOS. `check-shell-host-assumptions` reports fix-admit cases
that require the Linux path as `UNOBSERVED`.

## Vendored archives

`make vendor` produces every archive below. **Source class** is either
*in-tree* (a source file already in the repo) or *fetched* (pulled from the
pinned URL, verified against the pinned SHA256 in
`tools/scripts/build_vendor.sh`, then built static). `build/bin/dep_audit`
(`make audit`, source `tools/dep_audit.c`) re-detects versions from the built archives and checks each
against its minimum-safe version.

| Archive | Upstream | Version | Source class | Origin |
|---|---|---|---|---|
| `libsecp256k1.a` *(committed)* | Bitcoin Core secp256k1 | fork | in git | https://github.com/bitcoin-core/secp256k1 |
| `libtor_stub.a` | Tor stub (`vendor/tor_stub.c`) | — | in-tree (built) | https://github.com/RhettCreighton/tor |
| `libcrypto.a`, `libssl.a` | OpenSSL | 3.0.16 | fetched + built | https://github.com/openssl/openssl |
| `libevent.a`, `libevent_openssl.a`, `libevent_pthreads.a` | libevent | 2.1.12 | fetched + built | https://github.com/libevent/libevent |
| `libleveldb.a` | LevelDB | 1.23 | fetched + built | https://github.com/google/leveldb |
| `libsqlite3.a` | SQLite (amalgamation) | 3.51.3 | fetched + built | https://www.sqlite.org/ |
| `libz.a` | zlib | 1.3.1 | fetched + built | https://github.com/madler/zlib |

That is 10 archives: nine source builds plus the committed
`libsecp256k1.a`.

Notes:
- **OpenSSL pinned to 3.0.16** — the project's minimum-safe floor (the older
  vendored 3.0.13 was below it). `make audit` reports the version.
- **libevent 2.1.12** carries the pinned, digest-bound
  `vendor/patches/libevent-2.1.12-secure-rng-abi.patch`. It preserves the
  public `evutil_secure_rng_add_bytes` symbol required by embedded Tor on
  newer glibc systems where libevent otherwise omits it; the vendor builder
  asserts the symbol before installing the archive.
- **LevelDB 1.23** is built for the differential oracle using the direct
  C++11 recipe in `tools/scripts/build_vendor.sh`. The tracked 1.18 headers
  provide its stable C API. The shipped node uses the C23 reader.
- **One toolchain follows the named compiler (Linux).** Name the C compiler explicitly with
  `make CC=clang`; add `CXX=clang++` for the test/dev oracles. The build derives the archiver from the C
  compiler and builds `vendor/lib` with the selected toolchain. A value the caller gives explicitly for `CXX`, `AR`,
  `RANLIB`, `VENDOR_CC`, `VENDOR_AR` or `VENDOR_RANLIB` always wins. The
  vendor sub-makes are started with the parent make's command line cleared,
  so `make CC=clang CXX=clang++ vendor` records in `libcrypto.a` the compiler this
  build selected, not the path it was named by. A tree that already holds
  archives from another compiler refuses them with the mismatch named:
  `make vendor` rebuilds the nine, and after switching compilers run
  `make tor-full` too, because Tor's archives are refused rather than
  rebuilt. A Clang link on Linux adds `-fuse-ld=lld` when `ld.lld` is found
  beside the compiler or on `PATH` (the LLVM release ships no `LLVMgold.so`
  for GNU ld), and `-static-libgcc`, so the node still depends on the C
  runtime alone.
- **SQLite 3.51.3** amalgamation; `make vendor` also refreshes
  `vendor/include/sqlite3.h` and `vendor/sqlite3.c` so the rest of the build <!-- doc-path-ok: untracked build output; make vendor installs the amalgamation there, so it resolves only in a primed tree -->
  (e.g. `tools/sqlq.c`) stays in sync. The amalgamation is untracked build
  output: a fresh clone has it only after `make vendor`.
  <!-- claim: symbol-present vendor/sqlite3.c .gitignore # the amalgamation is untracked build output on purpose -->
- **Historical external reference vectors are inert data.** They retain their
  source attribution for auditability, but no historical prover is fetched,
  built, or linked by Z23. Wallet proving and consensus verification
  stay in C23.
- Downloads are cached under `vendor/.cache/` (gitignored); build trees live in
  `vendor/.build/` (removed on a clean full run). To bump a version, edit the
  pinned version + SHA256 in `tools/scripts/build_vendor.sh`.
- **X11 compile-time headers are vendored, not a system dependency.** The
  presentation layer (`contexts/explorer/modules/presentation`) compiles the vendored RGFW single
  header, which `#include`s `<X11/…>` on Linux even though X11 itself is
  loaded at *runtime* by the vendored XDL layer (`-ldl`, no link-time
  `libX11`). The exact 17-header closure those includes need is committed
  under `vendor/x11/` (X.Org MIT license, verbatim upstream, SHA256-pinned and
  checked by `make check-vendor-provenance`), and the build adds
  `-Ivendor/x11/include`. A headless host with **zero** X11 `-dev` packages
  therefore builds the full binary; only the runtime `libX11.so` matters, and
  only when a window is actually opened. The Sky Combat game (`make game`)
  uses the same recipe: its RGFW 2.0 backend compiles with `RGFW_USE_XDL`
  against the vendored X11/GL closure in `vendor/x11/` plus `vendor/xdl/`,
  and links only `-ldl`.
<!-- claim: file-present vendor/x11/SHA256SUMS # vendored X11 header pin -->
<!-- claim: symbol-present vendor/x11/include Makefile # the include wiring -->
- **raylib is vendored source, not an archive `make vendor` builds.** The Sky
  Combat game (`apps/skycombat`, see [GAME.md](../commons/GAME.md)) renders with raylib,
  and raylib is committed as trimmed C source under `vendor/raylib/`: 20
  upstream files — the five renderer modules the game calls, their headers,
  the RGFW desktop backend and the eight single-file dependencies those
  include — against ~306,000 lines
  upstream. Audio, model/mesh file loading and the GLFW/SDL backends are not
  imported. raylib keeps its own licence (zlib, `vendor/raylib/LICENSE`); the
  origin commit and the local-patch record live in `vendor/raylib/SOURCE` and
  `vendor/raylib/README.md`, and the file digests are pinned in
  `vendor/raylib/SHA256SUMS`. The shared recipe in
  `apps/skycombat/skycombat.mk` builds `build/lib/libz23raylib.a` only
  under the opt-in `make game` / `make game-check` targets, so the node build,
  `build-only`, the push proof and every lint gate are untouched by it.
  Vendored raylib compiles with warnings reported but not fatal;
  `apps/skycombat` — our own code — stays `-std=c23 -Werror -pedantic`.
<!-- claim: file-present vendor/raylib/SHA256SUMS # vendored raylib digest pin -->
<!-- claim: file-present vendor/raylib/LICENSE # raylib keeps its zlib licence -->
<!-- claim: symbol-present libz23raylib apps/skycombat/skycombat.mk # the opt-in raylib archive -->

### Native instruments and deterministic text

Presentation is separate from node and wallet authority. Discover the current
`app presentation` and `app qr` inputs through the native command registry;
the text output provides a non-windowed route. See [GAME.md](../commons/GAME.md)
for the presentation and game build context.

### C23 node and the C++ differential oracle

`libleveldb.a` remains only as a test/dev oracle. Nothing in the shipped node
uses LevelDB's C++ implementation; legacy bootstrap reads route through the
`ldbr_*` C23 API, while live state and block-index status durability use the
SQLite/event-sourced stores.

The replacement is in the tree and proven: **`engine/modules/storage/src/ldb_reader_*.c`
is a read-only LevelDB reader written in C23** against stock `cc` and libc,
with no new dependency. It reads the real format — CURRENT, the MANIFEST
VersionEdit log, `.log` write-ahead logs, and `.ldb`/`.sst` tables — and
resolves sequence numbers and tombstones the way LevelDB does. Its contract,
including what it deliberately refuses, is documented in
`engine/modules/storage/include/storage/ldb_reader.h`.

Byte identity is the acceptance bar, and it is checked differentially rather
than asserted:

```bash
make ldb_verify_c23
# both directories must be COPIES: the C++ open MUTATES its target
build/bin/ldb_verify_c23 /path/to/copy-a /path/to/copy-b
```

`tools/ldb_verify_c23.c` links **both** implementations, walks the entire
ordered keyspace comparing every key and value byte for byte, then sweeps
point reads (present and absent keys) and seek positions. It is the tool to
re-run against any datadir before trusting the reader on it. The in-suite
regression is `make -j"$(getconf _NPROCESSORS_ONLN)" t-fast ONLY=ldb_reader`, which builds its own fixture with
overwrites, tombstones and unflushed log writes, compares it against
`libleveldb.a`, and then damages five different ways to confirm each is
refused by name rather than answered wrongly.

The release link runs `tools/scripts/check_c23_node_binary.sh` before atomic
publication. The gate rejects GTK/WebKit, `libstdc++`, C++ ABI symbols, and any
other unexpected dynamic dependency. On Linux the published executable may
use only the glibc runtime family and the ELF loader: libc/libm, plus the
separate libpthread/libdl DSOs required before those interfaces merged into
libc in glibc 2.34. All project dependencies are pinned static archives. It
also rejects any required symbol newer than
`GLIBC_2.38`, so building on a newer developer workstation cannot silently
produce an artifact that fails on supported deployment hosts. Build releases
with the oldest supported toolchain/sysroot; never raise the ceiling merely to
make a red build green. `tools/ldb_verify_c23.c` deliberately keeps linking
both readers: an independent oracle you delete cannot catch a native-reader
regression.

The release-artifact ceiling is 100,000,000 bytes. This is a capacity limit,
not a pinned current-size claim; query `tools/dev/binary_size.c` for the
artifact actually built. Functionality and verifiable static dependencies take
priority below that ceiling.

The canonical x86-64 portable build supplies that old userspace boundary even
on a newer workstation. The short operator command and its explicit alias are
identical:

```bash
make portable                 # recommended: build + old-loader runtime proof
make c23-portable-release     # same target, explicit name for automation
# or install the same four audited products
make c23-portable-install PREFIX="$HOME/.local"
```

It checksum-verifies three pinned Debian packages (the glibc 2.31 pair comes
from an immutable Debian snapshot), extracts the sysroot under ignored
`build/toolchains/`, rebuilds every
static archive linked by the node through the ordinary host C23 compiler, and
then builds and audits the node, RPC client, offline package signer, and
confined package verifier. The gate caps every product at GLIBC 2.31 and runs
the node's typed command discovery through that exact old loader and libc. It
also repeats that proof on QEMU's baseline `qemu64` CPU when `qemu-x86_64` is
already installed; QEMU is optional and reported rather than downloaded. It
needs no container, root, Zig, or
alternate-language compiler. Unlike the faster default developer build, this
release front door forces the original x86-64/SSE2 CPU baseline with generic
tuning; AVX2, FMA, BMI2, and host-specific instructions are not installation
requirements. The portable release carries real Tor: it rebuilds Tor through
the same portable compiler wrapper against the supported sysroot before source
identity is captured and the products link, and it refuses to finish unless the
linked node reports real Tor. Other CPU architectures require their
own pinned sysroot and independently reproduced artifact; this target does not
mislabel an x86-64 executable as architecture-neutral.

Warm production boots also avoid rescanning the entire rebuildable
`progress.kv` projection store. A successful projection WAL checkpoint and
close writes a single-use `progress.kv.clean` receipt bound to the exact inode,
size, timestamps, SQLite header counters, and a SHA3-256 digest of every byte
of the file. An unchanged WAL-free reopen consumes that receipt and skips the
O(file-size) `quick_check`. The close during a node stop bounds that digest:
once 32 MiB are hashed it projects the whole digest from the measured rate,
and when the projection exceeds 2 s it stops hashing, publishes no receipt,
and logs `[projection_store] clean-close receipt skipped: hashed … of … bytes
in … ms`. A 4 GB store whose first 32 MiB hash slower than 2 GB/s therefore
stops cleanly without a receipt. That close, a crash, non-empty WAL, malformed
receipt, replaced file, or any in-place write leaves the integrity check owed:
a node boot runs it as the paced background scan after READY
([RUNBOOK](../RUNBOOK.md#boot-on-a-slow-disk-integrity-is-checked-but-never-on-the-boot-thread)),
a plain open runs it before returning, and a finding takes the existing
quarantine/rederive path. Never copy the receipt independently of its
database; a mismatch is intentionally treated as a dirty boot.

### Verify

```bash
make audit          # build/bin/dep_audit (tools/dep_audit.c) — versions vs minimum-safe CVE floors
make -j"$(getconf _NPROCESSORS_ONLN)" build-only  # compile every .o (no link) — should be clean
make -j"$(getconf _NPROCESSORS_ONLN)" dev-bin     # fast non-LTO local node binary: build/bin/z23-dev
make vendor         # build the vendored archives from source
make z23     # full link
```

## Build, test, deploy

```bash
make -j"$(getconf _NPROCESSORS_ONLN)" z23  # public node only (the default goal)
make -j"$(getconf _NPROCESSORS_ONLN)" all  # test harness + node + auxiliary tools
make -j"$(getconf _NPROCESSORS_ONLN)" dev-bin  # fast local node executable, not for deploy/release
make -j"$(getconf _NPROCESSORS_ONLN)" test     # full parallel suite via the cached per-TU test_parallel
make -j"$(getconf _NPROCESSORS_ONLN)" test_parallel_wpo  # whole-program LTO test binary (debug per-TU/LTO divergence)
make lint           # every defensive-coding gate; it prints the list it ran
make ci             # local gate: lint + tests + MVP slices (runs locally, not on GitHub Actions)
make deploy         # rebuild + restart; verify exact source ID and running executable SHA-256
make deploy DEPLOY_VERIFY_STAGE=challenger  # owner-only: activate exact bytes without claiming stable health
```

For deployment and landing, use the current [maintainer workflow](DEVELOPING.md)
and [node service guide](../node/NODE_SERVICE.md). A build does not authorize
a service restart or state change.

`make ship` refuses detected persistent-schema changes by default. Explicit
`ZCL_SHIP_ACCEPT_ONE_WAY_SCHEMA=1` permits a forward-only rollout and disarms
automatic rollback; for local deployment it passes `ZCL_DEPLOY_ONE_WAY=1`.
A failed qualification under that acceptance stops and reports instead of
reverting to an older binary against a migrated datadir. An `UNVERIFIED`
candidate still running without qualification is not a failed activation and
is not automatically rolled back.

A host named by `ZCL_SHIP_PROOF_SERVER` is skipped unless explicitly included
with `ZCL_SHIP_ALLOW_PROOF_SERVER=1`. The native `dev ship` route produces a
plan; a ready non-dry-run request is `BLOCKED`, not a deployment. Inspect the
actual plan and current ship implementation before an authorized rollout.

The default developer x86-64 target is `-march=x86-64-v3`; `ZCL_NATIVE=1`
targets the build host. Use `c23-portable-release` for the original x86-64
CPU and older userspace boundary described above.

## Reproducible / signed releases

`tools/dev/release_containment.c` does not build, package, sign, or publish anything. It
accepts exactly one invocation — `--verify <archive.tar.gz>` —
which checks an *already existing* signed archive: it requires a sibling
`.sha3` manifest and a detached `.sha3.sig`, recomputes the archive's SHA3-256
and compares it to the manifest, verifies the GPG signature over the manifest,
confirms the tar structure is readable, and then prints
`legacy_local_artifact_verification=PASS`, `stable_release_verification=NOT_IMPLEMENTED`,
`publishable=false`. Every other invocation — including any attempt to produce
an artifact — prints a REFUSING message and exits 2, before touching the
workspace.

That refusal is the current release posture, not a missing feature. Stable
release publication stays contained until exact-candidate evidence, two
independently provisioned byte-identical builds, complete manifests/SBOM/
provenance, and the required offline signatures are all enforced. For a local
binary, use the ordinary build targets above. See
`docs/node/SECURITY_AND_INTEGRITY.md` for the integrity model.
