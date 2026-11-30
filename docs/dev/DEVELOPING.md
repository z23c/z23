<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Developing Z23

Use this procedure to inspect existing code, make an owned change, check its
behavior, and prepare an exact, receipt-gated integration checkpoint. Start
with a checkout whose existing work you have identified and preserved. The
first-hour section checks the toolchain and builds the development binaries;
shared hosts also require their installed build scheduler.

C23 is the C language standard used by this project. A receipt records a
bound observation; it grants only the authority its receiving policy allows.
An action identifies work with exact inputs; a candidate identifies the
proposed source. The durable mission and authority
contract are in [`../AGENTS.md`](../../AGENTS.md); current priorities are in
[`work/FORWARD_PLAN.md`](../work/FORWARD_PLAN.md). Current state of the
maintainer's hosted node belongs only in [`HANDOFF.md`](../agent/HANDOFF.md).

Z23 is first a public ZClassic full node and second an optional
decentralized C23 software commons. Consensus, custody, synchronization, peer
health, and public-node reliability always outrank package computation and
development convenience.

## Fleet entry and policy ownership

On a managed fleet, begin with the host's installed operations, storage and worker policy and
inspect the assigned lane.
Use the existing remote `devon` route from a coordination-only laptop.
Do not build there or materialize another worker copy. Reuse a sanctioned
worktree, preserve native claims, and run heavy commands through
`devbuild --wait`. Admission reserves come from the installed storage
contract, not an old benchmark or a copied constant in a runbook.

[`work/AGENT_FLEET.md`](../work/AGENT_FLEET.md#consolidated-operating-model)
owns the fleet operating model and capability limits. This document owns the
development sequence. The native command catalog owns implemented schemas;
the shared wiki explains approved procedures and links evidence. Neither wiki
text nor a cached status row grants execution, deployment, or cleanup authority.

## Managed source baseline

The owner authorized a single-commit source baseline on 2026-10-12, including
retirement of prior branch/tag history and obsolete documentation. The prior
remote main was `181b8f3591a538e28c56d22858b5c9b2284908cd`. Its complete remote history is
preserved in a verified offline Git bundle. This one-time maintenance exception
does not authorize future history rewriting or claim acceptance of unpublished
work. Existing unpublished changes retain separate recovery custody.

This baseline removes 171 unreferenced pre-October dated documents. The
production source, build definitions, tests and submodule identities are unchanged
from that prior remote main. Current contracts and referenced evidence remain.
A fresh checkout starts from the new main; do not merge an old checkout's
unrelated history back into it. Recover a needed change as a bounded, reviewed
patch against the current baseline.

### Historical retrieval evidence in a fresh clone

The retrieval lint gate checks pinned commits from before the source baseline.
Standalone `make worktree-prime` imports either missing pinned commit from
`origin`, then verifies the exact object before running proof setup. Once the
objects are present, priming is offline. If either object cannot be fetched,
priming fails immediately and names the commit.

When bypassing standalone priming, or when its origin lacks the objects, use
this manual recovery if a check reports `benchmark lineage is unavailable` or
`driver commit is unavailable`; it fetches without fetching old submodules:

```sh
git fetch --no-recurse-submodules origin fff77e30c30157113c7dced2f0179c92980f6481
git fetch --no-recurse-submodules origin 25fe3e353288d2f52e7f5fc07b7b722b27e71f1a
devbuild --wait make -j4 check-retrieval-historical-evidence
```

Use the scheduler prefix on maintainer hosts; elsewhere run the `make` command
directly. These fetches supply evidence without changing the checked-out source.
Do not merge the historical commits. If either object is unavailable, retain the
failure for the reviewer; the check still requires the exact evidence.

<!-- claim: symbol-present ZCL_RETRIEVAL_HISTORICAL_COMMITS Makefile # standalone priming imports pinned historical evidence -->
<!-- claim: symbol-present lineage_commit tools/dev/retrieval-gold-corpus-check.sh # pinned historical corpus lineage -->
<!-- claim: symbol-present driver tools/dev/retrieval-gold-identifier-graph-receipt-check.sh # pinned historical benchmark driver -->


## Maintainer hosts

This section holds the maintainer-host and fleet-coordination material that
`AGENTS.md` routes here. Volunteers run `make` directly and can skip it.

### First session on a maintainer host

The `devon` and `devbuild` tools and the installed host policy documents
exist only on maintainer hosts. Read the operations, storage and worker policy,
then inspect the assigned lane. Their reserves
supersede historical floors. Managed development runs remotely through `devon`
routes; the laptop coordinates and reviews, without builds or worker copies.
New to a fleet: [`agent/FLEET_GUIDE.md`](../agent/FLEET_GUIDE.md).

Reuse a sanctioned worktree and preserve owned dirty work. Route heavy builds,
proofs, benchmarks and matrices through `devbuild --wait`, preserving job
counts and native locks; the installed scheduler sets each host's job and
concurrency limits. Do not launch services, watchers or workers
automatically. Apply the installed host job limit to the generic
`-j"$(getconf _NPROCESSORS_ONLN)"` examples:

```bash
devbuild --wait make -j"$(getconf _NPROCESSORS_ONLN)" z23
devbuild --wait make -j"$(getconf _NPROCESSORS_ONLN)" t-fast-exact ONLY=<exact-group>
devbuild --wait make -j"$(getconf _NPROCESSORS_ONLN)" test-parallel TEST_PARALLEL_ARGS=--no-cache
```

Run every group named by the selector in one lane gate: pass the single
comma-separated `ONLY=` list returned by `dev proof select` to one
`t-fast-exact` invocation. One gate at a time per worktree means no second
waiter for that worktree in the queue, not one group per gate; use one group
per gate only for a red-first run or the single rerun of a load-flaky group.
Each admission waits in the scheduler queue, so a per-group loop pays that
wait once per group while one gate pays it once.

Run `devbuild` from inside the worktree, not from `$HOME`: outside a checkout it
is classified `exclusive` and queues behind shared z23 jobs. Its admission line,
`devbuild: z23 class normal lane N`, can follow a `devbuild: note:` line.

On Linux, cached native `build-only` jobs can reuse LTO objects across Makefile
edits. A scheduler that allocates a disposable `TMPDIR` sets
`DEVBUILD_Z23_JOB_TMPDIR` to that exact path for its Z23 jobs. The object
compiler then uses the worktree's private `build/zcc-compiler-tmp` directory.
The compile epoch binds its physical path. The scheduler continues to manage
job scratch. Supplying your own `TMPDIR` keeps that directory in use.
Remove worktree compiler scratch only after its jobs finish.

Inspect before editing: `pwd`, `git status --short --branch`,
`git fetch origin main`, `git rev-parse HEAD origin/main`. On a fresh clone,
`make setup` (under `devbuild --wait`) arms dependencies and hooks. Descend the
command catalog through `discover help <path>`, search with
`discover search <query>`, inspect inputs with `discover schema <leaf>`. A
command in a plan is a target until the selected binary lists it.

[`HANDOFF.md`](../agent/HANDOFF.md) is read only for an explicit maintainer-host
assignment; verify it against the running node with `build/bin/z23 status` and
`build/bin/z23 dumpstate reducer_frontier`. Do not copy live height, soak or
deployment status into durable entry documents.

### Build queue in the product binary

`z23 ops host build -- COMMAND [ARGS...]` is the native replacement for
`devbuild --wait COMMAND`. It queues behind the host's build lanes (waiting
is the default; `--no-wait` refuses with status 75 when busy), refuses below
the free-space reserve, runs the command in a systemd user scope under
`development.slice` with a CPU quota, 24G of memory and no swap, and gives it
a disposable `TMPDIR` that is released after success and retained after a
failure. The command's stdio and exit status pass through; `--plan` prints
the limits. `z23 ops host jobs` lists the running and queued jobs as JSON.

State follows `XDG_STATE_HOME` and `XDG_CACHE_HOME`, falling back to `$HOME`.
The queue files use the `devbuild` wrapper's z23 format, so both can serve
one host during the switch. Settings: `DEVBUILD_Z23_LANES` (1 to 4, default
4), `DEVBUILD_RESERVE_GIB` or `--reserve-gib` (default 30 GiB, the floor the
installed `devbuild` admits with; `DEVBUILD_RESERVE_GIB=0` disables it),
`DEVBUILD_PRIORITY=land`, `DEVBUILD_KEEP_SCRATCH=1`. Not yet native: the checkout fingerprint and
repeat-run note, and peak-memory accounting in `devbuild.jobs.jsonl`.

### Where a gate runs

`devbuild --wait make lint` and `devbuild --wait make agent-verify`, run from a
clean worktree root with only `-j` and `ONLY=` added, go to `zgate`. It picks
the less loaded build host and tests the committed tree only, so commit first;
tracked edits are refused. `r2gate` runs the gate on the second host. Its own
queue check can hand the job back to `zgate`, which sets `R2GATE_FORCE=1` to
skip that check.

For an offloaded `agent-verify ONLY=@changed`, the r1 sender checks the
receiver comparison base against the main advertised by the sender checkout's
origin before bundling or starting a remote build. The request pins that base
through test selection. The sender checks the archived selection and observes
main again before reporting a current-main pass. If the receiver checkout is
behind, supply the current base from the clean sender checkout explicitly:

```sh
set -e
git fetch origin main
git rev-parse HEAD
base=$(git rev-parse --verify refs/remotes/origin/main)
git merge-base --is-ancestor "$base" HEAD
R2GATE_CURRENT_MAIN=1 R2GATE_FORCE=1 "$HOME/.local/lib/z23/tools/r2gate" "$PWD" \
  agent-verify 'ONLY=@changed' "AGENT_VERIFY_BASE=$base"
```

Check the archived `source-identity.txt` for the candidate commit and the
`agent-verify: selection` line in `job.log` for the intended base and group
count. The preflight and final observations are in the sender custody directory. An
explicit `AGENT_VERIFY_BASE` without `R2GATE_CURRENT_MAIN=1` requests
verification of that historical range. For local `@changed` and `@route`,
the explicit pin is checked before the build and static gates, then resolved
and checked again immediately before selection. If a symbolic pin moves, the
run refuses and reports both commit IDs in `build/scratch/agent-verify.rc`.
The land queue checks its own exact commit and base before publication.

`devbuild` keeps the gate local for a dirty tree, a subdirectory, `ZCL_` or
`Z23_` environment variables, other targets, flags or variables, a nested
slice, or `--plan`. The off switch is `DEVBUILD_NO_OFFLOAD=1` or the file
`~/.config/dev-workers/no-offload`. Each decision is appended to
`~/.local/state/development/placement.tsv`. Lane gates export
`ZCC_PORTABLE_ENV=1`, so the compile cache is shared across lanes. The land
queue still proves on the primary host; an offloaded gate is feedback only.

### Priority order and evidence

Owner-adopted reset of 2026-10-16, recorded on board ref
fleet-priorities-20261016. It supersedes earlier session rulings. The
numbered owner rulings (R1, R2, ...) live on the fleet wiki page
`fleet-rules`, read with `z23-dev fleet.wiki.read --slug=fleet-rules`; when
an older doc or note conflicts with that ledger, the ledger wins. Cite
rulings by number.

1. **P0 (always first):** consensus, wallet/custody and public-node
   correctness, and canonical node health. The blockchain wins resource
   and authority contention. Builds, telemetry, package traffic and AI
   workers may not delay chain advancement, block processing, transaction
   relay, synchronization, peer health or wallet custody.
2. **The fleet A+ scorecard** ([FLEET_SCORECARD.md](../work/FLEET_SCORECARD.md))
   orders all other work. Fleet tooling is first-class product.
   - Tier 1, the unblockers: G9 landing throughput, G13 agent
     productivity and review, G7 MCP harness, G4 wiki.
   - Tier 2, the sovereign fleet core: G11 zero spend, G1 post-quantum
     tunnel, G3 remote shell, G5 plugins and binary swarm, G6 seamless updates.
   - Tier 3: G2 post-quantum release signing, G8 telemetry, G12 Mac parity.
   Within a tier, the work closest to its A+ bar goes first; independent work
   may proceed in parallel. Public-node V1 acceptance under
   [MVP.md](../quality/MVP.md) C1-C8 and the product priorities in
   [FORWARD_PLAN.md](../work/FORWARD_PLAN.md) remain acceptance context.
3. **Zero spend.** No fleet feature may require ZCL, an anchored ZID or a fee.
   Work that needs a spend (such as the minimal-payment rerun for criterion 4) waits for an
   explicit owner authorization.

Every unit, including core, crypto, consensus and custody, needs one reviewer
who is not its author, of any model. The land proof runs full `make lint` on
the exact candidate before publication. Before `dev land submit`, run the
focused checks and applicable preflight described in section 4; any lead may
submit and drive its own reviewed work. Commits are signed and authored by the repository owner; a
commit an AI model wrote ends with its `Co-Authored-By:` trailer naming that
model (owner ruling R12).

Every change should improve reuse, intent-to-working-software time, size,
speed, safety, customization, exact reproduction or preservation.

### Distributed production principles

Treat participating machines as one distributed C23 production computer.
Before computing, ask whether receiver-verified peer work can satisfy the
exact request. Derive action roots early, attach duplicate requests to existing
work, and distribute independent missing actions to qualified peers. Serialize
dependencies, conflicting writes and protected resources, not unrelated work.
Measure duplicate CPU, bytes, hashes, copies, queue waits and tool launches.
Optimize complete accepted-task cost, including failed attempts, repair and
review. Preserve unknown costs and conflicting evidence.

Use existing CAS, action, receipt, queue and transport authorities. Keep
verified components warm; transfer only missing content. Qualification precedes
replacing old computation or artifacts. Downloaded C is inert: fetch/store,
build/test, install/link and execute/deploy are separate authority
transitions, and none grants canonical-datadir, wallet or consensus authority.
A unit test cannot replace acceptance of a real consensus or custody
invariant. Distinguish source review, fixtures, runtime observations, platform
qualification and production acceptance.

### Fleet coordination and access

- Fleet agents coordinate through native tasks, candidates, actions and
  receipts, never GitHub Issues or pull requests; committed `origin/main` is
  the integration blackboard. Public volunteers send one commit on
  `origin/main` with `dev land send` and `fleet bundle offer`, and do not
  push a branch (see [CONTRIBUTING.md](../../.github/CONTRIBUTING.md)).
  Issues are for user-visible defects only.
- Claim disjoint scopes through native tools. Keep one primary writer per
  component and respect live leases; silence alone does not establish an
  orphan. Obtain required independent review and persist handoffs so
  coordination survives replacement of any worker.
- Use typed native commands for a running node. Git, compilers, make and
  bounded shell remain repository tools. New native commands need a recurring
  operator or product need; reuse existing command families.

Fleet access is a prerequisite for distributed work. Before dispatch verify
authenticated access, a bounded command and exact-object transfer in both
directions between each participating pair. Ping, stale status and board
delivery do not qualify a route. Repair authorized routes directly rather than
using the human as a message relay. Reuse existing SSH, tunnels and native
transport; keep credentials and endpoints out of public messages.

Each receiver controls workspace, commands, concurrency, access lifetime and
revocation. Record readiness and missing access in native task, action and
receipt evidence with aliases and object roots. Transport does not expand
execution, production or custody authority. Recurring transport, access
control and job execution belong in C23 node services; shell stays
bootstrap/build/test glue. Protected native execution, hardware virtualization
and emulated guests keep their qualification boundaries under
[AGENT_FLEET.md](../work/AGENT_FLEET.md). Lanes and trains:
[agent/TRAIN_PROTOCOL.md](../agent/TRAIN_PROTOCOL.md) and
[agent/LANE_QUICKSTART.md](../agent/LANE_QUICKSTART.md).

### Platform baseline and completion

Linux and arm64 macOS have native build paths; macOS needs no Linux VM. An
arm64 Mac16,10 (macOS 26.0.1, Apple Clang 17) built the node and passed the
dependency audit and isolated platform tests on 2026-08-26; that is not
current-candidate chain-sync acceptance. Intel macOS is unverified. Details:
[NATIVE_MACOS_RUNBOOK.md](NATIVE_MACOS_RUNBOOK.md#historical-platform-baseline).
Linux tests do not qualify macOS.

A coherent slice needs green focused acceptance, current generated files,
required lint, independent review where required and no unrelated changes.
Independently fetch and verify the exact remote SHA. Evidence applies only to
its source, commit/base pair and policy; reconcile an unknown push before
retrying. A status report does not suspend work. Remove obsolete code or
instructions only after verifying ownership, callers and replacement
acceptance; update the owning document in the same slice, regenerate derived
references through canonical targets, and preserve historical evidence and
active work.

Source baseline: the one-time history baseline of 2026-10-12 grants no future
rewrite authority (see [Managed source baseline](#managed-source-baseline)).
Start from current main and recover old work as bounded reviewed patches.
Recovery is copy-first under [TENACITY.md](../TENACITY.md); custody remains
owner-gated, while reviewed, landed builds may be deployed and restarted.

## The normal loop

1. Orient in the current checkout and mission.
2. Inspect the exact source and runtime context.
3. Edit the smallest owned surface.
4. Receive fast local feedback and continue working.
5. Consume action-changing RED (failed-check) evidence when it arrives.
6. Run the focused proof selected by source impact.
7. Fetch and integrate current `origin/main`.
8. Run the integration gates and push a coherent slice.
9. Continue the mission while deeper proof runs asynchronously.

When you know WHAT you want to do and have forgotten HOW, do not re-read this
document: [`COOKBOOK.md`](COOKBOOK.md) is the lookup table — one question, one
answer, and every recipe in it is executed by `make check-cookbook`, so a
recipe that stopped working fails the build instead of costing you an hour.
This document is the ORDER; the cookbook is the incantations.

A push is a checkpoint, not completion. Remote proof must not block the
developer's ability to continue editing. Acceptance remains a local policy
decision over exact canonical task, candidate, action, and receipt objects.

## 0. First hour on a clean machine

Everything below is the whole path from `git clone` to an edit-build-test
turn. It is the path a new developer walks, in order, and nothing later in
this document works until it has been walked once. Every command here was run
against a cold checkout before it was written down; the wall times are from
that run, on a 28-CPU build slot.

```bash
git clone --recurse-submodules https://github.com/z23c/z23.git
cd z23
make doctor-env                        # toolchain: is this host capable at all
make doctor                            # packages: tools/scripts/vendor_prereqs.tsv
make setup                             # arm the clone: hooks, archives, compile db
make -j"$(nproc)" z23                  # the node binary      -> build/bin/z23
make -j"$(nproc)" z23-dev              # the developer binary -> build/bin/z23-dev
```

Measured on a cold checkout, 28 CPUs: `setup` 3m07, `z23` 1m46, `z23-dev`
1m38. `make doctor` and `make doctor-env` are seconds. For another fresh-clone
measurement, `make first-build-timing` times vendor preparation, setup, the
default build and the test suite; `make timings` reads that result. It does
not rerun the doctor checks or the separate `z23-dev` build above.

Those are the numbers with the host to yourself. Walked again on 2026-09-19
from an empty directory on the same 28-CPU slot while three other lanes were
building on the same machine: clone 12s, `doctor` 14s, `doctor-env` 5s,
`setup` 3m15, `z23` 5m42, `z23-dev` 3m54 — **13m23 to a working dev loop**,
and 17m30 including the first green test group and a full `make lint` (212
gates, 3m23). The compile steps are what stretches; `setup` and the doctors do
not. Budget for that before concluding a build has hung.

**Use `--recurse-submodules` to initialize `vendor/tor`.** A plain
`git clone` leaves that submodule empty. `make setup` does not establish the
Tor archives; the default `make z23` path establishes them before linking.
In an empty checkout, `make doctor-env` and `make doctor` both exit 0 and print
the same line: `ACTION vendor/tor  empty (not initialized; the build fetches it
and links real Tor) | make z23 (initializes vendor/tor on the first build)`. The
build fetches the submodule itself, so `--recurse-submodules` only saves that
fetch; without network the fetch fails, so clone with it when online. If you
already cloned without it:

```bash
git submodule update --init vendor/tor
make tor-full                          # or `make tor-ready` beside a sibling checkout
```

**`make z23-dev` is a separate line on purpose.** `all` — what plain `make`
builds — is `test_zcl zclassic23 zcl-rpc z23-package-verify` plus the
POSIX-only binaries (for the portable Unix interface) and the adapter
runner. `z23-dev` is not in it and never
has been. Every development command in this document is spelled
`build/bin/z23-dev ...`, so a developer who ran plain `make` and then reached
section 5 gets "No such file or directory" from a tree that built perfectly.
Build it explicitly, once, here.

`make setup` already armed this clone's Git hooks — it calls `install-hooks`
itself (`Makefile:15296`), and the hooks are what refuse an unproven push. Ask
what you ended up with, which is read-only and never writes config:

```bash
make hooks-status
```

It prints the effective `core.hooksPath`, the config file that set it, the
`pre-push` hook it resolves to, and what that hook actually runs. On a single
checkout that is the end of it. If you later add worktrees, run
`make install-hooks` again in each one — it writes that worktree's own config
scope and nobody else's. The second trap below says why the new worktree needs
it at all.

Now you can take a turn. The inner loop is three commands:

```bash
make -j"$(nproc)" dev                  # compiler-speed rebuild -> build/bin/z23.dev
make t-fast ONLY=<group>               # one test group
make lint-fast                         # fast gate subset + precheck of the rest
```

`make -s print-CFLAGS` and `print-DEV-CFLAGS` show the two flag sets if you
want to know what those two builds differ by.

### On a managed build host: `devbuild`

On a managed host, every heavy build, proof, benchmark and test matrix must
use `devbuild --wait`, even when only one developer is active. The direct
`make` examples elsewhere in this document describe unmanaged machines;
installed host policy takes precedence on fleet development hosts.

Read the installed operations, storage and worker policy
before work. Inspect the assigned lane and installed admission profile:

```bash
devbuild --plan
```

Run the prescribed command as `devbuild --wait COMMAND ARGS...`, retaining
the host's prescribed job count, memory limits and native locks. Shell
substitutions in arguments run before admission: `-j"$(nproc)"` at the
calling shell measures that shell's CPU view, not the allocation subsequently
granted to the job. Do not infer an admitted job count from it.

`devbuild` is a host program, not installed by repository targets. Installed
policy owns free-space reserves, concurrent lane limits, scratch retention
and resource accounting. Do not copy historical defaults from this repository
over the host configuration, lower a reserve to admit a job, or bypass
admission for a single-user session. Reuse sanctioned lanes and preserve
unique source, evidence and live leases when retiring generated output.

[The deployment guide](../../platform/deploy/README.md) describes versioned
reference implementations and their tests. Their presence does not establish
which implementation or profile a host currently runs. Inspect the installed
program and its plan before diagnosing admission. Development on the
maintainer's laptop is limited to coordination and review; use the existing
`devon` routes for project builds.

### Five things that will look like bugs and are not

These are the traps a newcomer hits in the first day. Each one is a real,
current behavior of this tree, not a defect waiting to be fixed.

**Plain `make` does not build `build/bin/z23-dev`.** Covered above. `make
z23-dev`, `make dev-bin` and `make zclassic23-dev` are the same target.

**A worktree you just added is not armed, and nothing says so.**
`core.hooksPath` is per-worktree configuration. `git worktree add` copies the
spawning checkout's `config.worktree` into the new worktree, so the new one
starts out naming `build/githooks` — a relative path Git resolves against
whichever worktree runs the hook, which is the new one, whose `build/` does
not exist yet. Git treats a missing hook file as "no hook" rather than an
error, so a push from there is silently equivalent to `--no-verify` until you
arm it:

```bash
cd ../my-new-worktree
make install-hooks                     # or make setup
make hooks-status                      # the path, and the config file that set it
```

Hook-path writes and unsets are `--worktree` scoped. If needed, the installer
first announces and enables the shared `extensions.worktreeConfig` setting
once. Measured on 2026-09-19 in a
three-worktree repository, installing in each of the three in turn: all three
stayed armed on their own `build/githooks`, `check-git-hooks-installed` was
clean in all three after every step, and the shared `.git/config` was never
written. Hiding one worktree's `build/githooks` stopped that worktree's hooks
and no other's, which is what "relative, per worktree" means in practice.

`ZCL_GIT_HOOK_ROOT` names the checkout to arm. Run `install-hooks` in each
worktree rather than following older instructions to arm only the main one.

`make hooks-status` is the read-only question and never writes config.

Standalone `make git-hook`, `make git-hook-selftest`, and `make install-hooks`
do not bootstrap unrelated vendor or Tor archives. The hook links in-tree C23
and system libraries only. Mixed requests such as `make install-hooks z23`
still establish the node's required archives before building it.

**`make t`, `t-fast`, `t-fast-exact` and `test-parallel` build the tools
their selected groups exec.** A few groups exec a binary no default test
prerequisite builds: the fleet gateway shards need
`build/bin/z23-fleet-gateway` and the node by its alias
`build/bin/zclassic23`, the CLI groups need that alias, `freebsd_sh` needs
`build/bin/fbsh`, and the semantic sensor groups need the libclang tool
`build/bin/z23-clang-manifest`. Each is declared once, as a BUILD need, in
`tools/dev/test_group_host_needs.def`. Before the run, the recipe asks the
runner for exactly its own selection with `--list-build-needs`, which prints
nothing for an ordinary selection, and starts a separate background
`make <target>` for each line. The recipe joins all builders before tests
start; a target that cannot be built or leaves its required output absent
stops the run with
`FAIL test_need_unbuildable_<target>`. A landing proof builds the same rows
in its generation, except the ones it already provides (the admitted node,
the prefork-built `fbsh`). Running the runner binary directly builds
nothing, so a fleet gateway shard started that way without its binaries
fails with `missing binary <path>`.

```bash
make t-fast ONLY=fleet_gateway_shard_01   # builds fleet-gateway and zclassic23 first
```

**An installed `z23-dev` on PATH is a content-addressed link, not your
build.** `~/.local/bin/z23-dev` is a symlink into
`~/.local/lib/z23/<sha256>/`, so its name stays put while its target names
the exact bytes that produced it. Its modification time tells you when the
link was repointed and nothing about which source it came from. To learn what
source it actually is:

1. Capture this checkout's source identity.
2. Ask the installed binary for its identity.
3. Compare their `source_id_sha256` values.

```bash
tools/dev/source-identity.sh capture-record
z23-dev agentbuild        # compare its source_id_sha256 to the captured one
```

Never conclude "it is current" from `ls -l`.

For an installed developer binary, select an approved checkout for the AI
session with `ZCL_DEV_SOURCE_ROOT` set to its absolute path:

```sh
export ZCL_DEV_SOURCE_ROOT=/absolute/path/to/approved/checkout
```
The selected checkout identifies the repository authority for registered
worktrees and job logs; a command `cwd` is only a candidate in that
repository. An invalid explicit root is refused. MCP
uses its verified `--checkout` context; without a configured checkout, source
commands remain unavailable.
<!-- claim: symbol-present zcl_dev_job_source_root tools/command/native_dev_job.c # explicit job checkout binding -->

**Commits on `main` must be signed.** The push path refuses an unsigned
commit, and the check is not a warning:

```bash
git log --format='%G?' origin/main..HEAD   # every line must read G
```

`N` means unsigned. Configure signing before your first commit rather than
discovering it at push time.

### The names: `z23`, `zclassic23`, and `~/.local/state/zclassic23`

The product and every binary are **`z23`**. You will still see `zclassic23`
in a few places, and all of them are aliases or history, not a second thing:

- the `zclassic23` make target is a one-line alias for `z23`
  (`Makefile:6913`), and `Z23_BIN` points at `build/bin/z23`; the old
  `ZCLASSIC23_*` make variables remain as `= $(Z23_*)` aliases;
- `build/bin/zclassic23` and `build/bin/zclassic23-dev` are migration
  symlinks to `build/bin/z23` and `build/bin/z23-dev`;
- the helper binaries are `z23-*` (`z23-acme`, `z23-package-verify`,
  `z23-package-verify-dev`, `z23-package-sign`, `z23-chaos`,
  `z23-engine-unit`, `z23-zcode-adapter-runner`,
  `z23-zcode-app-server-benchmark`, `z23-market-acceptance-helper`); the old
  `zclassic23-*` names are migration symlinks created by the same make rule
  (and by `make install`), and the old make target names still work. Release
  tarballs, `SHA256SUMS`, `tools/ship.sh` fleet directories and
  `tools/scripts/install_z23.sh` still carry the old member names, so the
  package-verifier lookups accept both names;
- the maintainer's host keeps state under `~/.local/state/zclassic23/` and
  the canonical checkout under a `zclassic23` path, both predating the rename.

Nothing is broken by this and nothing needs renaming to work. The state and
datadir paths, the unit filenames under `platform/deploy/`, the installed
units on every host already running them, and the P2P user agent are a
separate coordinated change: it would touch every tracked unit filename, the
state and datadir paths those units name, the installed units on every host
already running them, and the `docs/` pages that cite those paths — so it is
one coordinated change or it is a broken fleet, never a lane's side errand.

## 1. Orient

On a new Linux, macOS, or Windows machine, run `make doctor-env` before
`make doctor`: of these two goals, only `doctor-env` skips the Makefile's
C23 toolchain gate. It compiles the check with `cc -std=c2x`:

```bash
make doctor-env
```

It reports the compiler (`-std=c23` capability, not a version parse), git,
`vendor/tor` submodule state, make, mingw/ccache/zcc, the stack soft limit,
CPU count, and free disk. MinGW is optional for an ordinary host `make z23`,
which is why doctor labels its absence optional, but it is required before
`make pre-push-ci`: that gate performs non-vacuous Windows compile/link
acceptance on Linux and macOS. Each failing required check prints the exact
fix command for this platform. `make doctor` remains the separate
package-prerequisite doctor (`tools/scripts/vendor_prereqs.tsv`).

Then identify the checkout and preserve existing work:

```bash
pwd
git status --short --branch
git fetch origin main
git rev-parse HEAD origin/main
```

Follow the assigned task. If unassigned, run `build/bin/z23-dev fleet objectives brief`
and consult the [current work order](../work/FORWARD_PLAN.md#now). For context, consult:
<!-- claim: symbol-present zcl_native_handle_fleet_objectives_brief tools/command/native_fleet_objectives_brief.c # native work-card brief -->

- [`HOW_THE_NODE_WORKS.md`](../node/HOW_THE_NODE_WORKS.md) for the state-machine mental
  model;
- [`CODEBASE_MAP.md`](CODEBASE_MAP.md) for source ownership and extension
  recipes;
- [`AGENT_TRAPS.md`](../agent/AGENT_TRAPS.md) before re-solving an intentional or
  completed behavior;
- [`SECURITY_AND_INTEGRITY.md`](../node/SECURITY_AND_INTEGRITY.md) and
  [`CONSENSUS_PARITY_DOCTRINE.md`](../CONSENSUS_PARITY_DOCTRINE.md) near security,
  custody, or consensus boundaries;
- [`HANDOFF.md`](../agent/HANDOFF.md) only when operating the maintainer's hosted node.

Do not infer a permanent coordinator or special agent role from a local
worktree layout. Maintain one primary writer per component, preserve unrelated
dirty work, and use committed identities on `origin/main` as the shared
integration blackboard.

For fleet optimization, follow the
[fleet speed north star](../work/AGENT_FLEET.md#consolidated-operating-model).
Record the exact action inputs and receiving policy before spending CPU.
Check qualified peer work and in-flight duplicates first; compare the measured
cost of discovery, missing-byte transfer, verification, and binding with local
execution. Dispatch independent missing actions to authorized idle peers.
Keep fine-grained action identities separate from transfer packs and mappings.
Report duplicate CPU, bytes, hashes, copies, queue waits, and
compiler/linker/test launches, together with critical-path time. An unavailable
reuse qualifier
requires the existing cold path; it is a measured missing rail, not permission
to admit unsigned verdicts or bypass a gate. Capsules, distributed ThinLTO,
and QEDC-native emission are experiments until their exact receiving contracts
and real behavior qualify.

### Release your own file claims

When the owned work is preserved for handoff, run this from its checkout:

```bash
build/bin/z23-dev dev agent claim --input='{"release":true}'
```

For release, `story` and `files` may each be omitted. If supplied, `story`
must be a nonempty string and `files` must be an array. The legacy form with
both fields remains accepted. Release removes all claims belonging to the
current worktree; `files` does not select individual claims or release another
worktree's claims.

<!-- claim: symbol-present dvc_validate tools/command/native_devagent_claim.c # release input validation -->
<!-- claim: symbol-present dvc_release tools/command/native_devagent_claim.c # current-worktree claim release -->

### Recover a verified orphaned file claim

Use `dev agent claim` to acquire or renew a bounded file scope. A silent
worker is not an orphan: preserve its live lease and check worktree ownership
before taking over. A legacy claim without a lease can be retired only when
its exact checkout path is absent and Git no longer registers that worktree:

```bash
build/bin/z23-dev dev agent claim --input='{"story":"Retire the verified orphaned checkout","files":[],"retire_worktree":"/absolute/path/to/absent-checkout"}'
```

The native command refuses an existing path, a symlink, a registered worktree,
any lease field, ambiguous records, or uncertain filesystem/registry evidence.
It saves the exact retired row and returns its evidence path and SHA-256
before replacing the ledger; every other ledger byte is preserved. Keep that
evidence. Do not delete the ledger, prune live worktrees, or treat retirement
as a claim: acquire a fresh scope afterward. A persistence failure can report
`mutated:true`; inspect the returned evidence before deciding what to do next.

## 2. Inspect exact context

**Before you build any capability, ask whether this tree already has it.**
`code find` searches symbol NAMES; `code have` searches what code *does*, by
stemming the query and matching it against symbol names, doc comments, file
purposes, paths, and groups. Run it first — it is the cheapest step in the
loop and the one that prevents the most expensive mistake:

```bash
build/bin/z23 code have --input='{"text":"validation"}'
```

Illustrative shape, abridged (warm: tens of milliseconds; exact counts rot as
the tree grows, so this is not a pinned fixture — re-run the command above to
see today's numbers):

```json
{"verdict":"ALREADY EXISTS","capabilities":[
 {"what":"validation (<n> matching symbols)",
  "header":"core/params/include/consensus/validation.h",
  "symbol_count":<n>,"used_by_files":<n>,
  "count_basis":"callers-of-matched-symbols"},
 {"what":"activerecord (<n> matching symbols)",
  "header":"engine/models/include/models/activerecord.h",
  "symbol_count":<n>,"used_by_files":<n>,
  "example_caller":"engine/controllers/src/store_controller.c"}]}
```

`used_by_files` is the field to read: it counts files holding a recorded CALL
SITE, so it separates a live capability from code somebody left behind. A
comment that merely names a symbol is not a use. `verdict` is derived from
those same numbers and is one of `ALREADY EXISTS` / `PARTIAL` / `NOT FOUND`;
`NOT FOUND` means the recorded names, docs and purposes do not say so — the
`searched` block reports exactly what was looked at. Usage through function
pointers or `dlopen` is not a recorded call site, so the count undercounts
those and never overcounts.

Then use the rest of the in-tree source navigator before broad text search:

```bash
build/bin/z23 code map
build/bin/z23 code sym --input='{"name":"<symbol>"}'
build/bin/z23 code refs --input='{"name":"<symbol>"}'
build/bin/z23 code capsule --input='{"name":"<symbol>"}'
build/bin/z23 code find --input='{"text":"<needle>","limit":20}'
```

`code capsule` combines identity, definition, direct callers/callees, includes,
and command routes within a bounded response. `code file` and `code group`
show a file or directory surface. Ask `discover schema <leaf>` for exact input
keys rather than guessing — and if you guess wrong anyway, the refusal names
the keys the leaf accepts, so a wrong key costs one call, not a source dive.

The first such query in a fresh worktree seeds its code index from the nearest
checkout registered in the same git worktree set instead of rescanning the
tree, rescanning only the files that differ and printing which — `index: seeded
from the main checkout (2 files refreshed, 1676 ms)` — while any donor it
cannot verify against this checkout's own source Merkle falls back to the full
`index: rebuilt` build.

Before creating a reusable helper or importing a library, search the generated
capability census in `build/gen/CAPABILITY_INVENTORY.jsonl` (untracked build output; `make docs-capability-inventory` writes it).
It includes package public headers that the interactive code index does not,
and records exposed symbols, verified direct-use file counts, registered-test
reachability, ranked normalized duplicate bodies, and untested declared header
invariants. Header prose and alpha-shape matches are explicitly `UNPROVEN`;
definition, use, and registered-test call edges are path-bound, and every
macro-generated or platform-ambiguous test root is emitted as a named
`test_root_gap` with the evidence needed to resolve it.
Regenerate the entire report from source with:

```bash
make docs-capability-inventory
```

Commit regenerated docs in the commit whose change caused them (`git commit
--amend`), never as a separate "Regenerate ..." commit. The lander never
regenerates, amends or merges a generated document: a stale one fails the
proof as `proof_generated_docs_stale:<file> (make <target>)`, and a rebase
conflict on one is refused naming the same target. Run the target, commit the
result and resubmit; the tip lands exactly as you signed it.

When the navigator cannot answer a prose or non-symbol question, use `git grep`
or `git ls-files`; never recursively scan the repository root. Scratch
datadirs, test debris, and untracked worktrees can contain full duplicate trees.

For editor support, `make compdb` regenerates the gitignored
`compile_commands.json`. The root `.clangd` supplies C23 fallbacks for files
outside the compilation database.

Inspect and operate a running node through typed native commands:

```bash
build/bin/z23 status
build/bin/z23 ops state --subsystem=<name>
build/bin/z23 ops logs --pattern='<regex>'
build/bin/z23 core storage query --sql='SELECT ...'
build/bin/z23 discover help
build/bin/z23 discover search <query>
```

Normal source-development tools—Git, compiler, linker, `make`, and bounded
shell scripts—remain appropriate for repository work. Never Python: no `.py`
files, no `python3` invocations, no Python fallbacks. Flat JSON fields use
grep/sed/awk; nested documents use `build/bin/jsonq`; SQLite files use
`build/bin/sqlq`. Add a native command
only for a recurring operator or agent product need, not for every one-off
development inspection. Command registry extension details live in
[`CODEBASE_MAP.md`](CODEBASE_MAP.md) and
[`NATIVE_COMMAND_INTERFACE.md`](NATIVE_COMMAND_INTERFACE.md).

## 3. Edit within ownership boundaries

The physical source tree is the ownership contract:

- `core/` owns sealed consensus, math, cryptography, primitives, and proofs;
- `engine/` owns composition and generic execution;
- `engine/reducer/` is the sole authoritative chain-state advancement room;
- `contexts/<feature>/` keeps each product's controllers, services, models,
  jobs, views, domains, and reusable modules together;
- `cognition/` owns stories, ontology, predicates, focus, heuristics, evidence,
  and experience machinery;
- `platform/ports/` states outside-world needs and `platform/adapters/`
  implements them;
- reusable modules live under the authority that owns them in `modules/`.

Within an engine, cognition, or product room, `controllers/` parse and
authorize, `services/` orchestrate use cases, `models/` own persisted reads and
writes, `jobs/` run background work, `supervisors/` own liveness,
`conditions/` implement detect/remedy/witness loops, and `views/` render public
surfaces. `make check-architecture-tree` rejects an unknown room, legacy root,
duplicate module owner, module-manifest mismatch, or reducer-owned path outside
`engine/reducer/`.

The consensus core cannot be edited casually. `make lint` rejects drift from
`core/MANIFEST.sha3`; an authorized change uses:

```bash
make core-unseal REASON="<owner-reviewed reason>"
make core-seal
```

Read [`../../core/UNSEAL.md`](../../core/UNSEAL.md) first. A bounded validity change
requires full-history parity evidence against the real chain, not only a
comparison with reference source text.

Mandatory C rules are detailed in [`DEFENSIVE_CODING.md`](../DEFENSIVE_CODING.md):
application writes use the ActiveRecord save lifecycle; allocations are
checked; error returns log context; native command failures set an explanatory
body; and custody-bearing models retain save hooks.

### Canonical naming

Version suffixes name wire/format compatibility ladders only
(`benchmark_result.v2`, `creation_claim.v2`); internal package or source
families carry no version
suffix (`zcode_commons`, never a numbered sibling) — extract shared helpers
instead of spawning a numbered copy. See the naming law in
[`DEFENSIVE_CODING.md`](../DEFENSIVE_CODING.md#naming--role-based-not-birth-order).

Recovery changes are copy-proven on isolated datadirs before any
production action. A successful boot is not liveness evidence; recovery
acceptance observes H* climb and parity. See [`TENACITY.md`](../TENACITY.md).

## 4. Receive fast local feedback

The resident reflex loop is mature factory infrastructure. It classifies a
source edit, emits resumable events, and runs an exact affected proof without
making the developer wait for deeper work.

```bash
z23-dev dev begin
z23-dev dev loop events --after=<cursor> --format=jsonl
z23-dev dev status
```

Humans may use the bounded `dev drive` or `dev loop wait` command returned by
`dev begin`. Event-stream consumers should attach once and continue working.
`IMPACT_READY`, compile events, story events, and heartbeats are projections of
the exact source/action facts, not another development state authority.

A green story binds the candidate/source epoch, affected component,
action/proof inputs, and focused-evidence root before later proof receipts
arrive. A newer relevant edit cancels obsolete bounded process groups; stale
epochs do not publish verdicts. Never edit cache, cycle, failure, or receipt
files to influence a verdict.

An agent's per-save reflex is the rung under all of this:
`z23-dev dev agent hot --path=<file>` runs exactly the saved file's owning
group — hot against a resident loop's module when one owns the checkout,
rebuilt otherwise — and its rebuild self-admits through the host launcher's
light class when the calling process is not already inside a development
slice, so the answer costs seconds of work and no build-lane queue.

`STORY_RED` contains a bounded diagnostic capsule. The current cycle's
`failure_id` is authoritative; inspect it with:

```bash
z23-dev dev diagnose show <failure_id>
```

Use `--view=full` only when the bounded capsule is insufficient. A changed
input, toolchain epoch, flags set, phase, or mutation token forces execution;
only an exact deterministic compiler diagnostic may be coalesced.

Do not expand HOT_FORK, hot-swap, or reflex machinery merely to improve
coverage or benchmark numbers. It changes only when a current public-node or
C23 Commons acceptance requires it. Architecture and measured evidence live in
[`dev/REFLEX_REACTOR.md`](REFLEX_REACTOR.md) and
[`dev/C23_DEV_LOOP_PERFORMANCE.md`](C23_DEV_LOOP_PERFORMANCE.md).

### Check an unsubmitted tip against the next projected landing

Before an expensive build, a lane author can check whether the committed
tip merges with the tree the lander expects to build next. On the land
host, run `z23-dev dev land speculate --train_width="$width"` with the
driver's actual width. Use a reply with `data.speculative_pair.status` equal
to `pair`. Record the in-flight sequence, attempt, local and base, and the
projected `pair.base` and `pair.tree`. Use `pair.local` to access the
unsigned projection in the shared Git object store.

From the author's worktree in that repository, set `local`, `base` and
`tree` to those three full pair IDs. This example uses GNU `timeout`:

```sh
tip=$(git rev-parse --verify 'HEAD^{commit}') &&
observed=$(git --no-replace-objects rev-parse --verify "$local^{tree}") &&
test "$observed" = "$tree" &&
git --no-replace-objects merge-base --is-ancestor "$base" "$local" &&
timeout 30 git --no-replace-objects merge-tree --write-tree --name-only "$local" "$tip"
```

Interpret only the final command's status, after every identity check
succeeds. Exit 0 means the endpoint trees merge cleanly. Exit 1 with a
result tree and listed unmerged paths identifies an endpoint conflict.
A missing pair, failed identity check, timeout, or incomplete diagnostic
leaves the result unknown. Run speculation again before acting. Discard
the observation if the in-flight identity or projected base/tree changed.
The lander still replays individual commits where applicable, runs its
exact proof and checks the expected base before publication.

For example, the projection for row 4598 had tree
`52151b43ee35aecf14155058904ca264733fd6c1`. Against that tree, the
author of row 4602 could already see a conflict in
`tests/harness/src/test_transaction_v6_inspect.c`. Checking against the
original row 4598 tip returned a clean endpoint merge.

## 5. Build and focused proof

For a small real-binary CLI test, specify the behavior, registered group, test
file, isolated HOME/datadir, expected exit code and diagnostic output before
editing. Follow `tests/harness/src/test_cli_auth_robust.c`: its POSIX
`car_run_bounded` reuses `zcl_devloop_process_run_env` with an exact child
environment and deadline. Windows retains its existing capture helper; this
deadline regression is POSIX-only. Preserve binary freshness and identity
checks. Missing observations, truncated output, cancellation and unexpected
timeouts cannot count as success.

Build the real binary once for the selected source, then run fresh focused
acceptance through the scheduler and canonical runner:

```sh
devbuild --wait make t-fast-exact ONLY=cli_auth_robust T_FAST_EXACT_ARGS=--no-cache
```

This target builds its required binaries and runs the exact group without
cached verdicts. Measure the complete command, including admission wait,
build and execution; distinguish those costs when evidence permits. Keep
unmeasured model, token and retry costs unknown. Require a failing regression
before the fix and a fresh passing observation afterward.

The build profiles keep iteration separate from release proof. LTO means
link-time optimization. A translation unit (TU) is a source file compiled
with its included headers; a build epoch identifies one input generation:

| Profile | Purpose |
| --- | --- |
| `DEV_LIVE` | Explicitly allowlisted read-only island |
| `DEV_RESTART` | Incremental isolated development executable |
| `INTEGRATION` | Static non-LTO combined proof |
| `RELEASE` | Clean whole-program LTO and reproducibility path |

`make check-dev-loop-profiles` inspects the enforced profile boundary. Source
records bind exact bytes, toolchain, flags, and mutation state. Never fabricate
or pass `BUILD_SOURCE_RECORD` or `ZCL_FAST_BUILD_SOURCE_RECORD`; the owning
build process captures and verifies them.

Every profile links the real embedded Tor. A build that would link a node
establishes the four `vendor/tor/` archives first — copied, with independent
inodes (a reflink where the filesystem allows), from the checkout your
worktree was created from when that one already has them (milliseconds),
compiled from the pinned submodule otherwise (about two minutes, once per
box). `make tor-ready` is that front door on its own and
`make tor-full` forces the rebuild. Tor-routed dialing and the onion service
are then ON at runtime with no flag; `-no-tor` opts out and is refused on a
canonical, soak or standby operator lane.

`make ZCL_TOR=stub …` is the dev-only escape: it links the offline stub,
prints one loud line, stamps `tor: stub` into `z23 -version`, and
produces a binary that refuses `-tor`, the onion flags and onion-node mode
and that no ship or install step will package. Reach for it only when a box
genuinely cannot build Tor; `check-tor-full-default` is what keeps the
default honest.

`make check-tor-provenance` binds the four `vendor/tor/` archives to the
commit, configure flags, and *compiler* that produced them
(`tools/tor_provenance.c`, `<tor tree>/.provenance`). The compiler is
identified by its bytes alone — the resolved binary's own sha256, its
`--version` first line, and its target triple
(`tools/dev/build-epoch-key.sh compiler-bytes-id`, shared by the writer and
every reader via `zcl_tor_compiler_identity_for_cc` in
`tools/scripts/tor_provenance_lib.sh`) — deliberately not the ambient
environment (CPATH, LD_LIBRARY_PATH, COMPILER_PATH, CCACHE_*/SCCACHE_*, ...)
`build-epoch-key.sh compiler-id` binds for cached-object epochs elsewhere:
those vary between an interactive shell and a systemd unit running the exact
same toolchain, which used to make the gate disagree with itself for no
real reason.

A manifest written before this scheme has a `compiler_id` line with no
`sha256:` prefix. `make check-tor-provenance` on such a box fails with
`compiler_id MISMATCH manifest predates bytes-based compiler identity: run
make tor-full`. **You do not need to rebuild Tor to fix this** — the
archives themselves have not changed, only how the compiler is named. Run,
once, per box/worktree that hits it:

```
build/bin/z23-tor-provenance rewrite-compiler-id vendor/tor \
    "$(. tools/scripts/tor_provenance_lib.sh; \
       zcl_tor_compiler_identity_for_cc "$PWD" "$(zcl_tor_effective_cc "$PWD/vendor/tor" "")")"
```

This refuses (leaves the manifest untouched) unless every recorded
`archive_sha256` still matches the archive bytes on disk — if it refuses,
the archives are suspect and the real fix is `make tor-full`, not a
relabel.

### Fast dev builds

The compiler-speed loop is `make dev` or `ZCL_PROFILE=dev make`. It writes
`build/bin/z23.dev` — a name `make ship` and `make deploy` refuse — into its
own epoch under `build/dev-obj/`. Release objects stay in `build/node-obj/`
with `-flto` unchanged. The hyphenated `build/bin/z23-dev` remains a
watch-loop alias of that unsippable file, installed as a regular hard link —
never a symlink: the dev proof executor opens `z23-dev` with `O_NOFOLLOW`,
which refuses a symlinked proof executable with `ELOOP`.

On this host (32 cores, GCC 14.2, existing `~/.cache/zcc`, `make -j8`):

| Target | Kind | Wall | CPU (user+sys) | Compile | Link | zcc keyed hit rate |
|---|---|---:|---:|---:|---:|---:|
| `z23` (release, LTO) | cold objects | 66.4 s | 582 s | ~40 s | ~20–49 s | 10.2% (216/2123) |
| `z23` | warm, one `.c` touch | 44.6 s | 362 s | cache hit | ~45 s LTO | 2 hits / 2 misses (link miss) |
| `z23` | link only | 48.7 s | 371 s | none | ~49 s LTO | 0% (link is uncached LTO) |
| `dev` (non-LTO, gold) | warm, one real `.c` edit | 30–38 s | ~23 s | 1 TU (~18 s is identity, see below) | ~11 s incl. publish | 1 keyed miss (the edit) |
| `dev` | republish only (alias deleted) | 22.3 s | 21 s | none | none (candidate reused) | 0 |
| `t-fast ONLY=hex_codec` | cold harness, before `-MT` fix | 167.2 s | 980 s | ~164 s | ~3 s | **0.0%** (2/5385) |
| `t-fast ONLY=hex_codec` | warm, one test-file touch | 39.9–42.3 s | 49–51 s | 1 TU + identity | full harness | 12.5% (1/8) |
| `t-fast ONLY=build_profile` | new epoch after `-MT` fix | 77.4 s | 95 s | cache copy | ~3 s + identity | **99.8%** (5372/5383) |

What the numbers say:

- The release one-file edit is an LTO link, not a compile. `-g` vs `-g3` is
  not that link. The 78 MiB `.debug` sidecar is split off the 30 MiB
  stripped `z23`; debug info is not the warm path.
- The test-fast profile is already non-LTO, so its cold 167 s was 3239 TUs
  missing the compile cache. The top miss cause was `-MT` carrying the
  compile-epoch hash: a new epoch (Makefile/toolchain/flag change) invalidated
  every object even though `-ffile-prefix-map` already normalised cwd for
  non-LTO compiles. After the cache rewrites the depfile target, a comment-only
  Makefile epoch is a 99.8% hit. Remaining misses are identity
  (`clientversion.o`),
  the epoch-stamped `test_parallel.o`, links, and toolchain probes. Generated
  headers that rewrite identical bytes are already guarded by
  `templates-no-touch-selftest`.
- `make t-fast ONLY=<group>` still links the full harness (node sources plus
  121 `tools/command/*.c` objects). A per-group link set is not cheap: the
  runner includes the command registry. Module mode (`make t-hotswap`) is the
  existing skip-the-relink path; this lane does not own that loop.
- The dev link is selected by `tools/dev/dev-linker-select.sh`, which
  re-probes `cc -fuse-ld=<name>` with a tiny link on every parse (mold, lld,
  gold order). A cached selection once outlived an uninstalled mold and broke
  every dev link with `collect2: cannot find 'ld'`; the probe cannot go
  stale. On this host only gold is present.
- The remaining dev-loop wall time is not the compiler: a measured real
  one-`.c` edit spends ~18 s in three full-tree source hashes
  (`source-identity.sh capture-record` once at Makefile parse plus
  `verify-record` in the mutation and identity stamps, ~6 s each) before
  the epoch session even opens; compile + non-LTO link + publish is
  ~11 s. Collapsing the triple hash is the next compiler-side win, but it
  is identity-machinery surgery (this lane extends, never bypasses, the
  epoch identity contract) and is left open.

Use `make -s print-CFLAGS` / `print-DEV-CFLAGS` / `print-build-flags` to
inspect the two flag sets. `make t-fast ONLY=build_profile` pins that release
still has `-flto` and that the dev artifact cannot be shipped.

Ask the node for this loop; do not remember it:

```bash
z23 code guide
z23 code impact <file.c>
z23 code tests <file.c>
```

Use the narrowest honest loop:

```bash
make -j"$(nproc)" dev
make -j"$(nproc)" t-fast ONLY=<substring from code tests>
make lint-fast
```

`t-fast` resolves the substring against registered groups and refuses a missing
or unknown selector. `lint-fast` is the inner lint's fast gate subset.
Never run `test_zcl` directly. Do not run full `make lint` on an ordinary
slice.

For ordinary native fleet slices, the land queue runs the required candidate
proof.
<!-- claim: symbol-present dl_producer_reproof_log tools/command/native_dev_land.c # native land reproof -->
Run focused tests, `lint-fast` and the applicable preflight before submission;
focused tests are not exhaustive proof. An additional
`make -j8 agent-verify ONLY=@changed` (the groups the land proof selects for
your committed changes; or `ONLY=<group,group>`) is optional for that workflow.
Run it when an explicit task or another applicable workflow requires it. It runs
`check-cyclomatic-complexity`, `t-fast-exact` on the named groups,
`check-capability-closure`, `proof-lint-prebuild` (the proof's production-flag prefork build), `docs-capability-inventory`, `check-kpi-floor` and `lint-fast`, each in its own sub-make with a log
under `build/scratch/`. Complexity fails fast before selector setup; later failures are collected.
It prints one
`agent-verify: <step> rc=<n> secs=<s>` line per step (the `@changed` and
`@route` forms also print `agent-verify: dev-proof-producer rc=0 secs=<s>` and end the
selection line with `select_secs=<s>`), so the log says where the minutes went,
then `agent-verify: total secs=<total>` and the verdict line, `agent-verify: OK` or
`agent-verify: FAILED (...)` (the verdict lines carry no timing, so the land rail reads them unchanged), and writes the same lines to
`build/scratch/agent-verify.rc`. For `ONLY=@changed` on an offloaded gate,
use the [sender-pinned recipe](#where-a-gate-runs). For a local run, use
`DEVBUILD_NO_OFFLOAD=1 devbuild --wait make -j8 agent-verify ONLY=@changed`.
Select the normal resource class using the host's supported syntax. For named
groups, use `ONLY=<group,group>`: `devbuild --wait make -j8 agent-verify ONLY=<group,group>`
from a clean committed worktree is placed by the broker on the less loaded host,
so do not set `DEVBUILD_NO_OFFLOAD`. `ONLY=@changed` is also placed, but the
receiver refuses it with `REMOTE_MAIN_STALE` while the receiver's `main` is behind
origin; then use the sender-pinned recipe, or the local form above. `-j8` is a
lane's share: `devbuild` caps a job at the host quota, not per lane, and
exports no make width, so `-j"$(getconf _NPROCESSORS_ONLN)"` from two or three
lanes oversubscribes the host (load 42-68 on 32 cores); widen only on an idle host. Full
`make lint` and the wide group list remain the landing step's job.
The selector bootstrap and exact test step both use `ZCL_TEST_WERROR=1`.
This aligns their strict test-compile policy.
An exact `groups=0` response is valid when the proof selects no runtime test
groups. The wrapper then prints `agent-verify: exact groups=0 selects no runtime tests; static gates still run`,
omits only `t-fast-exact`, and runs every remaining static gate. Its final `OK`
is not a runtime-test pass. Empty universal and malformed replies still fail.
<!-- claim: symbol-present agent-verify Makefile # exact zero-group selection is distinct from runtime test execution -->
<!-- claim: symbol-present dp_worker_dimensions tools/dev/dev_proof.c # proof test work is conditional on a nonzero selected count -->

The last line of `build/scratch/agent-verify.rc` is `agent-verify: OK` or
`agent-verify: FAILED (<steps>)`, directly after the total line. A file without that last line is an
interrupted run and is not a pass, whatever its `rc=` lines say.

Before candidate lint, inspect `git status --short` and stage each intended
new source path you own with `git add -- <owned-path> ...`. Some gates,
including the fortify declaration check, enumerate Git-indexed paths and read
their working-tree bytes; their PASS does not cover an untracked new file.
Keep unrelated work out of the staged change.
<!-- claim: symbol-present fmd_scan_index tools/lint/lintc/gate_fortify_masked_decls.c # fortify whole-tree scan enumerates index paths -->

A change under `tools/command/*.c`, `engine/composition/**/*.def`,
`contexts/**/*.def`, or a new `.c` file routinely passes `lint-fast` and then
fails only in the full `make lint`, because the gates that catch that class of
change (capability closure, API-reference drift, the wallclock and POSIX-ERE
ratchets) are not in `lint-fast`'s subset. Use the combined target below
on that kind of change before submitting; it includes those gates and capability-inventory
freshness from the full lint umbrella.

When a change needs both fast lint and preflight, run
`DEVBUILD_CLASS=normal devbuild --wait make -j"$(getconf _NPROCESSORS_ONLN)" lint-fast-preflight`.
This target combines their gate lists and retains the fast differential
precheck.
<!-- claim: symbol-present lint-fast-preflight Makefile # combined fast and preflight target -->

`lint-fast` also checks generated capability-inventory freshness and package
registry roots, including dependency pins. Both remain full-lint gates.

`lint-fast` also runs `z23-lint precheck` (every gate outside its fixed subset,
reporting only `NEW <gate>` failures against the merge-base worktree, cached
under `$ZCL_PRECHECK_CACHE`). The whole-tree compile and sweep gates marked
`LINT_PRECHECK_HEAVY` in `tools/lint/lintc/gates.def` are skipped by the
fast loop's `precheck --skip-heavy`; full lint and explicit qualification
targets retain them. `lint-preflight` runs its own selected list.
`ZCL_LINT_FAST_PRECHECK=0` skips the precheck leg. When the merge-base tree is unavailable (no `origin/main`, shallow clone, cache failure) it prints `lint-fast: precheck skipped: <why>` and passes; the base tree is cached per clone.

<!-- claim: symbol-present LINT_PRECHECK_HEAVY tools/lint/lintc/gates.def # native heavy precheck classification -->

### Module mode — run a test group without relinking

Changing one file and running one group still recompiles that translation unit
and relinks the whole test harness. The link, not the compile, is the cost: the
harness is one binary over thousands of objects, and it is paid again for every
one-line edit.

For a translation unit on `engine/composition/hotswap_swappable.def`,
module mode skips the relink. It compiles that TU, or its declared island,
into a module `.so`
and loads it into the
already-linked harness through the hot-swap loader, then runs the real group:

```bash
make t-hotswap ONLY=<group> FILE=<path/to/tu.c>
make t-hotswap ONLY=<group> HANDLER=<leaf>      # same thing, addressed by leaf
```

The first run in a checkout needs a harness to load into, so build one once
with `make t-fast ONLY=<group>`; after that every edit to a swappable TU is a
module build only. `make hotswap-test-so FILE=<tu.c>` builds the module without
running anything and prints its path.

This is not a test-only shortcut. The module is loaded by
`hotswap_activate_local()` — the same function the development node runs for
`ZCL_HOTSWAP_PRELOAD`, with the same publish hooks — so a module that would be
refused in production is refused here, and the harness then exits rather than
quietly testing the resident code. Every gate applies: path confinement,
application binary interface (ABI)
version, the swappable allowlist, leaf uniqueness, the module self-test,
probe-before-publish against the leaf's declared output schema, and the
all-or-nothing registry batch that re-checks READY plus read-only per leaf.

Two things keep a module run from being mistaken for a real one:

- the module is compiled with the harness's exact flags and published under the
  harness's compile-epoch directory. A `.so` from any other epoch is refused by
  name, so "same source, same flags" is mechanical rather than a convention;
- the run is never served from the test cache and never stores one, and the
  mode is stamped on the banner, on the `SUITE VERDICT` line
  (`hotswap_module=<sha12> hotswap_source=<tu>`), and on the headline
  (`ALL TESTS PASSED (HOTSWAP MODULE <sha12>)`).

**Module mode is an edit loop, not a gate.** It re-points command leaves in the
registry, so it changes behavior only for what a group dispatches *through the
registry*; a group that calls the TU's functions directly still runs the linked
copy. Before you treat any verdict as proof, re-run `make t-fast ONLY=<group>`
(or `make t`) against the linked binary.

What it cannot cover, and why:

- **Anything not on `engine/composition/hotswap_swappable.def`.** That
  allowlist is
  restricted to controller/view/condition shape leaves; reducers, consensus,
  validation, storage, networking, wallet state and supervisors can never be
  swapped, so groups covering them are always a rebuild.
- **Leaves whose probe needs a running node.** Probe-before-publish dispatches
  the TU's declared probe leaf and requires a schema-valid reply. A leaf that is
  an RPC front door cannot answer inside a hermetic harness, so module mode
  refuses it at `stage=probe`. That refusal is the gate working; the fix is a
  swappable TU whose probe leaf is computable in-process, not a weaker probe.
- **Header and cross-TU changes.** A module is one translation unit. Editing a
  header, or anything that changes another TU, is a rebuild.

Every compile here goes through the in-tree compile cache (`tools/zcc.c`),
which the Makefile builds and wires in front of `$(CC)` by itself — there is
nothing to install and nothing to enable. `make cc-cache-stats` shows whether
you are getting hits; `ZCC_LOG=/tmp/zcc.log make …` says HIT, MISS or BYPASS
for each compile when a rebuild is slower than it should be. See
[`BUILD.md`](./BUILD.md#the-compile-cache-is-in-the-repository) for how a hit
is kept honest and how to clear or audit the cache.

### Measuring whether a group would NOTICE — mutation testing

Green tells you the tests pass. It does not tell you the tests would go red if
the code were wrong, and those are different facts. An audit of one 12,474-line
module found ~80 defects in code that compiled under
`-Wall -Wextra -Werror -pedantic` and whose suite was green — including a
declared validator whose body was `return true;`, a signature check that hashed
bytes nobody had written, and an index that silently held exactly 32 keys.
Nothing was wrong with those tests' assertions. Nothing in the suite ever
inserted a 33rd key.

`mutation-campaign` measures the second fact. It enumerates every realistic
one-token defect in a source file, compiles each one, runs ONLY the group that
covers it, and reports the fraction the group killed.

```bash
make mutation-campaign
build/bin/mutation-campaign --file=contexts/commons/modules/metaverse/src/node_character.c \
                            --group=test_node_character
build/bin/mutation-campaign --file=<any .c> --list   # enumerate only; no build
```

### Reading fleet truth

Run `z23 dev fleet truth` from any checkout to see `origin/main` and every
locally known `origin/agent/*` lane in one result. It reports exact remote
heads,
attached worktrees, each lane's remote/unpublished/dirty file union, and red
lint checks from current `.cache/agent-receipts` evidence. A missing receipt is
`unobserved`; a valid receipt for another HEAD or tree fingerprint is `stale`.
Neither is green. Core-seal and repository-hook failures are marked
`owner_only` so a worker does not waste a cycle attempting an owner ritual.

This command intentionally does not fetch. Run `git fetch origin` first when
you need newer remote-tracking refs. It reads Git metadata and self-sealed lint
receipt/log pairs only; it never opens a node datadir or contacts a live node.
The permanent acceptance is `make t-fast-exact ONLY=dev_fleet`, which constructs an
isolated origin with three worktrees and no node.

Run `z23 dev fleet start` when the question is not "what is one lane doing"
but "what is the whole fleet doing, and what do I do first". It answers in a
single packet whose size you set with `budget_bytes`: whether this checkout is
behind `origin/main`, the mission document pointers, every linked worktree
sharing this git common dir with its ahead, behind, dirty and modification
time newest first, the running executor units, each fleet host's last posted
offer, the board needs and problems no later claim or result answered,
`origin/main`'s head and this checkout's red lint gates, and the ordered next
actions as `{action, reason, command}`. Every section reports `state`, `count`,
`total` and `truncated`, so a section the budget cut says so and names how many
rows it had; nothing is dropped silently. Pass the `cursor` it returns back as
`since` to get only what changed. Like `truth`, it never fetches and never
reads a node or datadir.

`z23 code tests <file.c>` names the group that covers a file, which is the
`--group=` argument. `--limit=N` takes a sample instead of the whole file, and
`--target=` points the plan at a build other than `test_parallel`. A
`tests/harness/src/` file routes from its own `test_<group>.c`/`spec_<group>.c`
name or its row in the Windows-acceptance sources table rather than a
per-file rule, and a `tools/` file also picks up any harness or lint-gate
file that names it inside a string literal as a secondary `test_groups`
candidate.

**The survivors are the product, not the score.** Each survivor is a specific
line the group's assertions cannot see, printed as `file:line:col` with the
exact change. A score with no survivor list is a number nobody can act on.

Five buckets, and only two of them are the suite's business:

| bucket | meaning | in the score |
|---|---|---|
| `KILLED` | the group went red | yes (numerator) |
| `SURVIVED` | different machine code, group still green | yes (denominator) |
| `STILLBORN` | the mutant did not compile | **no** — `-Werror` caught it, not a test |
| `EQUIVALENT` | byte-identical object file | **no** — provably unkillable |
| `ERROR` | no usable `SUITE VERDICT`, or `groups_ran=0` | **no** — never silently a survivor |

`score = KILLED / (KILLED + SURVIVED)`.

Equivalent mutants are undecidable in general and this does not pretend
otherwise. Byte-identical object code is the cheap SOUND half: what it flags is
certainly equivalent (an ignored array bound in a parameter, an enum constant
that really is `0`). A semantically equivalent mutant whose machine code
differs still lands in `SURVIVED`, where it depresses the score. That is
another reason to read the list rather than the number.

**It never edits your checkout.** The mutant is compiled from a scratch copy
carrying a `#line` directive back to the real path, so `__FILE__` and `__LINE__`
are unchanged and the target file is never opened for writing on any path.
There is no restore step to get wrong: interrupt it at any moment and the file
is byte-identical. The report prints the source's SHA3-256 before and after so
that is checkable rather than promised. `dev.agent.mutate`, which edits in
place, is the single-mutation interactive tool; this is the campaign.

Cost, measured on this tree: about **5–8s per mutant** (one TU compile, one
link of the harness, one group run of ~70ms). `make` is deliberately not in the
loop — it runs once per campaign as `make -n -W <src> <target>` to learn the
exact compile and link argv — because `make`'s no-op dependency scan alone is
13s and a one-file incremental rebuild is 26s.

**This is a reporting tool. It is not on the default test path, not in
`make lint`, and not in the push gate.** A mutation-score threshold imposed
before the tree has measured scores would block everyone. Run it on the file
you are changing.

What mutation testing does NOT catch is in
[`tools/dev/mutation_harness.h`](../../tools/dev/mutation_harness.h); read it
before treating any score as a quality claim.

### Measuring what the semantic facts plan saves — z23-sem-replay

`dev.change.plan` can narrow its compile and test-group sets with semantic
facts. `z23-sem-replay` measures that narrowing on real commits. For each
commit it checks out the parent and the commit in a dedicated worktree,
builds the test-fast objects with the real Makefile, reads the depfiles to
see which TUs make recompiled, and runs `dev.change.plan` twice, once plain
and once with the facts. It then counts TU compiles for make, for the objects
whose bytes changed, for the plain plan and for the facts plan, and test
groups for the plain and facts plans. `report` prints a headline, per-commit
rows and totals.

`report` refuses a result table with embedded NUL bytes, extra records,
unequal header and row widths, or more than 128 columns. It checks the header
width in each run against the first accepted header. A complete final row
without LF is accepted. Runs with an absent `result.tsv` are skipped; other
result read failures return exit 1 before report output.

A step exits 3 when an object make rebuilt has changed code and the facts
plan left it out: a code false negative. That object would have been stale if
the plan had been trusted. The step writes the TU to `MISSES.tsv` and stops
the run.

```bash
make sem-replay-bin clang-manifest dev-bin
build/bin/z23-sem-replay run --repo <dedicated worktree> --state build/sem-replay \
    --sensor build/bin/z23-clang-manifest --planner build/bin/z23-dev \
    --commits <file of SHAs, oldest first>
build/bin/z23-sem-replay report --state build/sem-replay
make t-fast ONLY=sem_replay        # the tool's own self-test
```

`run` replays one step per commit and resumes after the last finished one.
`--devbuild <path>` runs each step through that host scheduler command, and
`--jobs N` (at most 8) bounds each build. The worktree named by `--repo` is
checked out and rebuilt, so it must hold no other work.

**This is a reporting tool. No replay runs in `make ff`, `t-fast`,
`t-fast-exact`, the land path or the proof path, and nothing there reads its
output or depends on its exit code.** The test build only compiles the binary,
so that the `sem_replay` group, an ordinary test group, can run it. That
group proves the tool on a throwaway three-commit git repository with
stand-in sensor and planner programs. It checks that a facts reply that
leaves out the changed TU exits 3 and names the TU in `MISSES.tsv`, and that
a correct narrowing produces the exact hand-computed counts. The method and
its limits are in
[the replay method](../work/SEMANTIC_MANIFEST.md#replay-on-real-history).

### Proving a permissionless cold join

One claim gets asserted often enough in prose that it earned a single command:
that someone with no account, no domain name and no certificate authority can
install this node and have it start validating.

```bash
make prove-cold-join
```

It runs one test group, hermetically — no peer is dialled, no name is resolved,
no parameter file is read, and the datadir it starts from is wiped — so it
answers the same on an airgapped box as on a connected one. Read its two result
lines: `COLD_JOIN_VERDICT=JOINED` (every proposition asserted there holds),
`SLOW` (they all hold and this machine is slow), or `BROKEN` (a proposition is
false — the only red). Elapsed time never decides the exit status.

Read the `UNPROVEN` lines too. They are neither passes nor failures, and they
are the reason the target prints propositions instead of a checkmark: the
narrow, true form of each claim is asserted, and where the flattering form does
not hold the transcript says so instead of asserting it away. The propositions,
and which are narrower than the story, are enumerated at the top of
[the cold-join fixture](../../tests/harness/src/test_cold_join_sovereign.c).

For an exact push checkpoint, commit first. The notification hook makes a
best-effort detached request to the checkout's development service and returns;
it does not wait for or confirm durable enqueue. Inspect or wait for the
commit/base receipt with:

```bash
build/bin/z23-dev dev proof status
build/bin/z23-dev dev proof wait
```

The compatibility status `running` includes unclaimed requests. Its
`execution_state` is `queued` for a matching unclaimed request, `executing`
when the proof reader establishes a live worker, and `unknown` otherwise.
Queued replies include `request_age_s`; they do not establish worker activity.
The existing `eta_ms` is a timeout budget, not a predicted completion time.
An executing worker's budget decreases with elapsed time; an unclaimed request
reports the configured ceiling without predicting when it will be admitted.

<!-- claim: symbol-present proof_execution_state tools/command/native_dev_proof_command.c -->

For a fresh worktree or a one-off agent session, use the foreground step —
the same bounded worker and signed
receipt lifecycle, run synchronously for one exact pair:

```bash
devbuild --wait build/bin/z23-dev dev proof step --local_commit=$(git rev-parse HEAD) \
    --remote_base=$(git rev-parse origin/main)
```

It takes several minutes (the full lint gate set plus the impacted test
groups inside one generation worktree); a push before its `passed` receipt
exists is refused by the pre-push hook. Two operational rules, both learned
from real failures: do not run other `make` builds in the same checkout
while a proof is in flight (a superseded source build invalidates the
attempt), and if the attempt fails on `check-git-hooks-installed` after a
hook rebuild, refresh the armed copy with `make install-hooks` in the lane
itself — it writes that worktree's own config scope only — then `dev proof
retry` and `dev proof step` again.

`dev.proof.ensure` is an explicit operator path that can arm a resident proof
watcher. A persistent `<root>/.cache/zcl-dev-watch.lock` file alone does not
establish a live owner or operator intent. The installed notification hook
requests `require_existing_watcher=true`: the controller verifies the existing
kernel lock, session and root before enqueueing work. With no qualified owner,
it refuses with `PROOF_EXISTING_WATCHER_REQUIRED` and leaves watcher state
unchanged; use the foreground step above. The hook does not activate a watcher.
Preserve live owners and use native status and stop commands for lifecycle work.
CAS means content-addressed store: objects are identified by their bytes.
The proof binds the local commit and advertised
remote base to exact source/CAS and mutation roots, changed-set and impact
policy, compiler/flags/environment/build graph, and complete generated,
compile, lint, and test accounting. A missing, stale, incomplete, skipped, or
tampered dimension cannot be admitted. `make pre-push-ci` remains an explicit
legacy parity oracle; it is not called by the installed push hook.

`make lint-ready` prepares a lane worktree for lint in one step. It runs
`make install-hooks` only when `check-git-hooks-installed` would fail, runs
the two tracked-document targets (`fix-doc-counts`, `docs-executor-routing`;
the capability inventory and API reference are build output under
`build/gen`), and prints `git status --short`. It exits non-zero while
untracked non-ignored files exist, because some lint gates scan indexed paths
only. Inspect the listed files, stage only intended owned paths, and reconcile
unrelated untracked work without discarding it. Rerun `make lint-ready`, review
and commit its intended generated changes, then run `make lint`. It never
commits; neither does the lander.

Every publishable proof runs the whole lint gate set, `make lint` plus
`check-windows-acceptance`, including inventory-only changes. A scratch
directory's location or `queue.lock` cannot narrow publication evidence.
Policy 5 additionally requires the producer's compiler-injected complete source
identity to match the sealed candidate before planning, selection, or reuse.
It rejects older receipts as `receipt_schema_old`; missing mandatory lint
remains `receipt_lint_required`. The worker
clears inherited Make execution overrides and lint cache diagnostics, and
forces fresh lint using each gate's declared policy before building a
generation.
The test dimension is cold the same way: the runner starts with `--no-cache`,
the worker clears `ZCL_TEST_CACHE`, `ZCL_TEST_CACHE_DUMP` and
`ZCL_TESTCACHE_STORE_ROOT`, the checkout's `.zvcs/objects` verdict store is
never copied into the generation, and a log reporting any `groups_cached` is
refused, so the receipt's test dimension always records `reused=0`. Those PASS
records are unsigned and writable by the uid the candidate runs as; reuse
comes back only when a separate-uid verifier qualifies. `phases.txt` records
`test_reuse_admit=test-reuse: unqualified(no_verifier_account)` and an
`advisory` `test_preflight` probe count that admits nothing
([`dev/test-result-cache.md`](test-result-cache.md)).
Automatic proof-worker per-group collection is deferred until every mandatory
input closure qualifies. The default exact cold whole-cycle proof and its signed
pair receipt remain the admission gate. Explicit runner diagnostics use
`--cold-audit --emit-observations` for strict complete-set emission, or
`--cold-audit --collect-observations` for narrowly partial collection. Only
already reviewed external-input denylisted groups report `UNQUALIFIED` with
missing coverage; other closure, execution, signing, serialization, CAS or
admission errors remain fatal. `OBSERVATION COVERAGE` reports eligible, emitted,
unqualified, refused and complete counts. Authenticated partial leaves do not
replace complete admission. Explicit callers keep unsigned verdict scratch
separate from durable signed observation CAS; fixture regressions cover cleanup,
retained bytes and interrupted retries. The output-store path is a control,
not part of the test input key.
The vendor builder retains `vendor/.build.lock` as a regular-file kernel lock
across runs; its inherited lock descriptor coordinates builders until process
exit. Preserve this inode. The root-anchored tracked ignore treats this
generated control as output, while unrelated untracked source still refuses
proof admission.

`make lint-fast` remains available for feedback while editing. The generation
is handed the built artifacts the
full gate set reads (the confined package verifier, `build/bin/z23-dev`,
and the `build/bin/zclassic23` alias) through the same content-checked
admission the test dimension uses, so it judges the same artifacts the
submitting checkout's own `make lint` judges. The measured lint wall time
lands in the receipt's phases file as `lint_wall_ms`, beside the
`lint_targets` line naming what ran.

The lint runtime itself (`build/bin/z23-lint`) is syntax-checked with clang
on every build when clang is on PATH, so Apple Clang's stricter diagnostics
(e.g. `-Wunused-but-set-variable`) are caught on Linux instead of only
surfacing on a macOS build; when clang is absent the build says the check
was unobserved rather than staying silent.

Both dimensions run inside one generation worktree, so everything either of
them builds or is handed happens once, before they start: the admitted
executables, the test runner, the depfile tree, then a single `make` that
builds the helper executables and -- for a landing -- `proof-lint-prebuild`,
which names the lint umbrella's own built prerequisites and links every
standalone tool the `check-standalone-tools-link` gate covers. After that
step the lint dimension's make has nothing left to link and the test
dimension runs no `make` at all, so neither can relink a binary the other is
reading. It has a `step=prefork` line of its own in the phases file, with
its budget and exit, and its log is `logs/prefork.log` in the attempt
directory. Without it a landing proof's lint-gate shard could exec a
build/bin/z23-lint that the lint dimension was relinking, and fail with
"No such file or directory".

The impact plan behind that policy can hit a capacity bound: a change whose
reverse-caller closure or reverse-include set reaches more test groups than the
plan can enumerate. That is not missing evidence, so it is not a refusal — the
plan reports `"closure_universal":true`, the bounded dimension is `complete`
with reason `closure-universal`, and the proof runs the entire test group
catalog instead of a group list. A changed set whose own paths name more groups
than the plan holds (a sweep over hundreds of test files) is the same capacity
fact: the plan reports `"path_universal":true`, the `opaque` dimension is
`complete` with reason `path-group-cap`, and the proof's
`test-selection.log` says `reason=path-group-cap`. Only a dimension the index
could not answer at all — no code index, no include graph, a query error —
stays `unavailable` and still makes `proof_admissible` false.

A universal selection subtracts exactly one thing: a group whose declared
**host need** the proof generation cannot meet. The needs are data, declared
once in `tools/dev/test_group_host_needs.def` — a `ZCL_HOST_NEED_FILE` row
names a path that must exist in the tree the runner execs in, a
`ZCL_HOST_NEED_ENV` row names an environment variable that must be set — and
`tools/dev/test_group_host_need.c` resolves them against that generation, never
against your own checkout. A need row naming an unregistered group, an unknown
need kind, or an empty value is a refusal, not a skipped row. This exists
because a proof generation deliberately builds no node runtime binaries and
carries no operator fixture, so `test_onion_pair_watch_live` can only report
`UNOBSERVED` (`PAIR_PROBE=ENV_MISSING_BINARY`) and
`test_self_folded_anchor_heavy`
can only `SKIP` there — verdicts the suite accounting refuses, which used to
fail every universal-closure proof with `test_accounting_incomplete` even when
zero groups failed. An omitted group is counted by the runner as gated and is
named in the attempt's `logs/*.test-selection.log`, which now carries a second
line, `host_gated=<group>:<kind>:<value>,…` (or `host_gated=-`), so nothing is
dropped quietly. Nothing else changes: the groups still run everywhere their
input exists — a dev box with `build/bin/z23`, an operator who exported
`ZCL_SELF_FOLD_ANCHOR_FIXTURE` — an exact impact plan that names one still
selects it, and a `SKIP` or `UNOBSERVED` from a selected group still refuses
the proof.

A `ZCL_TEST_GROUP_BUILD_NEED(group, path, target)` row declares the other
shape: an optional tool no default target builds, which the proof builds
itself. The live semantic-sensor groups (`test_semantic_sensor`,
`test_semantic_facts_live`, `test_semantic_consumer_live`) exec
`build/bin/z23-clang-manifest`, so a proof whose selection carries any of them
runs `make clang-manifest` in its generation (after removing any copy a warm
generation seeded), from the candidate's own
sources, before the fork (step `test-needs`, log `test-needs.log`), and folds
the built bytes into the test receipt's helper digest. A build that fails, or
exits 0 without producing the path, fails the proof as
`test_need_unbuildable_clang-manifest`; the group never self-skips. A BUILD
need never gates a group out of a universal selection, and a proof that
selects no such group runs no extra step.

The optional tunnel source export uses the C23 build helper
`build/bin/native-tunnel-export`, built only for `export-native-tunnel`.
Run it through `devbuild --wait make export-native-tunnel` with
`TUNNEL_EXPORT_DIR` naming an absent absolute directory in task scratch.
The helper binds its compiled table to `tools/native_tunnel_sources.def`,
checks bounded source and copied-byte hashes through retained handles, and
preserves the canonical map, checksum manifests, package metadata and observed
HEAD provenance. It neither executes exported code nor signs, publishes,
installs or reads device secrets. HEAD is a caller observation; exported byte
hashes establish the snapshot identity.

The registered `native_tunnel_export` group imports the same helper body with
a small fixed public fixture table. Stage faults model partial copy and
completion-barrier failure; they do not qualify provider power-loss behavior.
Failures preserve partial output. After marker removal, completion may be
unconfirmed even when the marker is absent, so never infer acceptance or retry
authority from marker absence. Actual platform/export equivalence needs its
own receipts; Linux evidence does not qualify other platforms.

On Linux x86_64, `make clang-manifest` recognizes root-controlled
`/usr/include/clang-c`, `/usr/lib/libclang.so.22.1`, and
`/usr/lib/clang/22/include` when no LLVM prefix or Debian libclang 18 was
selected. The sensor supplies that resource directory to libclang's parse
unless the caller supplied a resource directory. Its manifest names and hashes
the headers actually read. The proof worker checks the system paths and binds
the selected libclang and libLLVM bytes into the helper digest; an unknown or
writable runtime path refuses before proof execution.

Windows installs the same receipt policy as native PE hooks in an
immutable content-addressed generation. Admission launches no console window;
its bounded Git children use the parent Git-for-Windows image and a
kill-on-close Job Object. Updating `core.hooksPath` publishes a new generation
without replacing a possibly locked executable.

Current limitation: proof requests, running markers, leases, failures, and
receipts remain under each checkout's `.cache/zcl-dev-proof`. The resident
watcher still forks one worker per claimed commit/base pair, and that worker
initially checks the mutable submitting checkout before using its private proof
generation. The legacy chainlog lander is removed; the native `dev land`
queue (`tools/command/native_dev_land.c`) is the only lander. The proof
request files above and that queue are transitional lifecycle formats and
neither is product evidence authority. Do not translate between them or claim
that either is the unfinished signed-commit promoter.

Full `make lint` is the umbrella (every gate, including whole-node tool links).
A landing proof runs it for you inside its own generation, so main cannot go
red on a gate the fast subset excludes. Run it by hand when an impact rule
names such a gate, or at a sub-wave / release boundary. An uncached full
suite is:

```bash
make -j"$(getconf _NPROCESSORS_ONLN)" test-parallel TEST_PARALLEL_ARGS=--no-cache
```

An uncached suite is distinguished by its `SUITE VERDICT mode=cold` record and
nonzero executed-group count. Do not accept a cached summary as an uncached
proof. `tools/scripts/gate-and-report.sh <lintlog> <testlog>` verifies the
canonical verdict tokens when a mission requires the combined report.

For the installed desktop app flow, use
[Installed app journey qualification](APP_JOURNEY_QUALIFICATION.md) to bind
actual MCP edits, explicit Preview/Keep, signed-file receipt, and an independent
recipient reopen to the exact installed release. Keep that acceptance separate
from the Commons demonstration below.

The product front door is one command, and it is how you check that the whole
Commons journey still holds end to end — a person asks for behavior, the node
reuses C23 from a peer, creates only what is missing, a second node reproduces
the exact bytes, tampering is refused by name, the person accepts, and the
accepted application runs. The last step runs the same journey again against a
package that already existed and was written by somebody else, and measures the
behavior it was asked to change before and after:

```bash
make commons-demo        # three isolated datadirs; A is killed; C still fetches from B
make readme-svg-check    # the README figures still match what this binary prints
```

`commons-demo` is deliberately outside `make ci`: it spawns three real
regtest daemons, mines a regtest chain and runs confined package builds. The
README's
demo, proof and topology figures are rendered from a recording that same run
writes — `ZCL_COMMONS_DEMO_RECORD=1 make commons-demo` refreshes
`docs/assets/z23-commons-demo.{strip,facts}`, and `make readme-svg` redraws the
SVGs from it. Never hand-edit either file: the gate exists so a figure cannot
outlive the journey it describes.

Focused and deep proof receipts describe only their bound observations. A
passing compiler/test/reproduction receipt does not grant runtime publication
or establish general code safety.

## 6. Integrate and push a coherent slice

### Landing a stack of commits

Put the ready commits on one lane branch, or submit several lanes. The land
queue (`z23-dev dev land submit --worktree=$PWD --note=STABLE_TRAIN_NAME`, then
`dev land status`) rebases each row onto current `origin/main` and proves the
tip it assembled. Replace the placeholder with one unique train name and reuse
it across retries so landing latency and attempt metrics identify that train.
With `ZCL_LAND_TRAIN_WIDTH` set it stacks up to that many queued rows, at most
`DL_TRAIN_MAX` (16), behind one exact proof. A red lint-land on the stacked
tip halves the stack, keeping its leading rows; the rows left out stay queued.
After a train push the remote is observed once in a fresh object store, and
each member's receipt records that observation. A row reconciled by a new
process observes the remote for itself.
<!-- claim: symbol-present dl_observation_take tools/command/native_dev_land_observation.c # bounded reuse of a fresh independent observation -->
The steps below and the native
queue notes after them give the details. No manual stack or refresh script
exists. The capability inventory and API reference are build output under
`build/gen` and are never committed. Registry projections and dependency pins
are tracked and checked by the zcode-packages lint gate, so after changing
package sources run `devbuild --wait make docs-zcode-package-registry` and
commit its result.

Before committing:

1. Review `git status`, `git diff`, and `git diff --check`.
2. Confirm every changed file is owned by the slice.
3. Run focused acceptance and required generated-document checks.
4. Fetch current `origin/main` and integrate without discarding upstream or
   unrelated local work.
5. Rerun the minimum gates affected by that integration.
6. Commit one coherent change with an evidence-backed message.
   For direct local proof, build the candidate-owned `z23-dev` producer after
   the final signed commit under `devbuild --wait`. A tool built before
   committing can identify a different working state; its build pass is not
   exact proof qualification. For queue submission, submit the signed source;
   the queue builds its own producer from the prepared candidate for the exact
   commit/base proof. Submission does not require building a lane producer.
   <!-- claim: symbol-present dl_submit tools/command/native_dev_land.c # queue submits the source tip -->
   <!-- claim: symbol-present dl_producer_reproof_log tools/command/native_dev_land.c # queue builds its own proof producer -->
7. On Linux and macOS, require `dev proof status` to report `passed` for the
   exact commit/base under current policy before publication. The native
   pre-push hook reads only the exact sealed receipt, and it admits a main
   push only from a land-queue checkout (a worktree under the native
   `<state root>/land` directory); a push from any other worktree is refused
   with `main-push-outside-land-queue`, so `dev land` is the one publication
   route. This location check is a discipline guard, not a security
   boundary: the hook derives the land directory from `XDG_STATE_HOME`/`HOME`,
   which the pusher controls, and `git push --no-verify` skips it. The
   exact-receipt requirement is unchanged; server-side protection is separate.
   A `dev land fence_replace` checkout must live under `<land>/` (for example
   `git worktree add <land>/fence-<seq> <tip>`), or the hook would refuse its
   push.
   Windows installs the same receipt-only native admission hook. Its native
   proof producer is not implemented yet, so a missing receipt refuses
   immediately; run the explicit `make windows-acceptance` parity gate while
   developing, but do not mistake that gate for an admissible receipt.
8. For shared worker publication, submit the exact candidate through native
   `dev land` tools under `devbuild --wait`. Their receipt gate and persisted
   outcome support replacement workers; no permanent lead approval is needed.
   Never `git push` main from a lane worktree; submit with
   `build/bin/z23-dev dev land submit --worktree=$PWD --note=STABLE_TRAIN_NAME`,
   reusing the same train name on any resubmission.
   Do not create a GitHub Issue or pull request for coordination.
9. Verify with `dev land status --seq=N` (N from submit; compact by default,
   lists your row first and says `mine.where`; `--json` returns every outcome
   row in full) that the row landed, then confirm local
   HEAD, `origin/main`, and the remote branch SHA agree.

When closing a receiver whose owned patch is already in the verified landed
commit, preserve the patch and explicit owned-path list first. Stop writers
and builds in that checkout, inspect status, and require no staged changes;
do not unstage unexplained work. Verify that HEAD is an ancestor of the exact
landed commit and that every selected tracked file has the same content and
Git mode as that commit. Stage only those verified owned paths with an
explicit path list, then fast-forward to that exact commit with
`git merge --ff-only`. This avoids reversing and reapplying already-matching
files. Record and compare their inode and modification time before and after
the operation; preserved timestamps alone do not establish a compile-time gain.
On any mismatch or refusal, preserve the state for inspection. Do not reset,
clean, force checkout, stage unrelated paths, or retry automatically.
Verify HEAD, status and the owned files afterwards, preserve the evidence,
then [release this worktree's claims](#release-your-own-file-claims).

A resident loop lands the same way through the native async queue
(`build/bin/z23-dev dev land submit|status|step|drive|cancel`, nested leaves under the `dev land` branch;
`tools/command/native_dev_land.c`; `z23 dev land --help` lists every verb):
one driver steps that queue at a time, since `step` holds a per-queue lock for
its whole run and a second driver that finds it held gets `STEP_BUSY`
(retryable) and steps again shortly rather than racing the first driver's
rebase and lint against the shared landing worktree.
`hold` and `release` do not take that lock: they rewrite the row's
`publication_hold` atomically under the queue file lock, so a hold is admissible
while a step runs, and the step re-reads it before its push checkpoint.
The picker starts an unheld queued row before a held one; a held queued row
can start only when no unheld row is pickable, is proven alone, and never joins
a train. It cannot be sealed or published until released; an already in-flight
train head can be held.
When a driven held row's exact proof passes, it is parked as `held_green`
and skipped while other rows proceed. Release returns it to `rebase` in queue
order: the existing proof is reused if main is unchanged, otherwise the row
is rebased and proven again.
A train head with recorded members is not parked and holds the in-flight slot
until released or cancelled.
<!-- claim: symbol-present dlhg_park tools/command/native_dev_land_held_green.c # park a held row after its exact proof passes -->
The steer object names the row the next step would pick in that same order.
Hold changes are reflected in the next status, subject to in-flight precedence.
The queued precheck walk follows the same order, replaying held rows after
unheld due rows reached in the same beat. Its order is fixed when the beat
starts and persists if holds change during that beat; the next beat reflects
the changed holds.

The queue codec reserves a strict, exact predecessor tuple and an internal
classifier distinguishes pending anchors from divergence. Submit and scheduler
waiting are not enabled yet; independent rows retain their existing lifecycle.

Before it starts an exact proof, a landing step runs `make lint-land` in the
landing worktree: `LINT_FAST_GATES` plus `LINT_LAND_EXTRA_GATES`, the cheap
(p50 at or under ~2.5 s) gates that historically failed only in the proof's
full lint. A doomed candidate therefore fails in seconds instead of after a
~7-minute proof. `lint-fast` itself is unchanged for the edit loop.

When a landing step queues an exact proof in an unarmed checkout, `dev land
status` exposes `in_flight.proof_step` with the exact `root`, `local_commit`
and `remote_base` inputs for `dev proof step`. Its short row detail names the
pair and points to that structured action, so even a long worktree path does
not truncate the handoff. Any worker with access to that checkout can run
the foreground step through `devbuild --wait`; the next landing step consumes
its signed receipt. Landing does not start a resident proof watcher by
default. An operator who explicitly wants the prior watcher path can set
`ZCL_LAND_START_PROOF_WATCHER=1` for that landing step. To skip the hand
copy entirely, run `dev land drive` with `prove` (see "Driving proofs without
a human" below).

`dev land` refuses a malformed or legacy queue record by record number on
status, submit and step. It preserves the queue bytes until an operator
repairs that record; a later valid row cannot make an earlier one disappear
through a rewrite. Status likewise names a malformed terminal outcome.

`dev land drive` runs a bounded foreground integrator session. It persists the
candidate commit, current base, prepared tree and exact proof intent before
proof execution, then tries publication immediately after a PASS. Proof holds
a shared step guard while using the landing worktree, so another step cannot
prepare that worktree until the proof settles; status remains available. A
changed main is reconciled on the next step. Another authorized driver can
resume the persisted pair after a worker stops. A changed `origin/main` creates
a successor from the original submitted tip. It retains the submission time
and claim priority across successor sequence changes. Each drive call is
bounded if main keeps moving. The prior receipt remains evidence only for its
original commit and base; the new pair requires its own full proof. A failed
exact pair is logged before a successor is prepared. A bounded drive session
can stop with the row still queued; rerun `dev land drive` to continue it.
A competing integrator receives `STEP_BUSY` during the short
publication slot and must inspect status before another attempt.

After focused checks, a signed checkpoint and non-author review, submit the
lane and drive its land proof. The `dev land` leaves run in the
development build of a checkout (`make dev-bin`); `z23 dev land ...` hands them to `z23-dev` only when it sits in the same build
directory as `z23` (owned by you or root); otherwise the product build answers
`COMMAND_COMPAT_ONLY` naming the exact `z23-dev` command to run (`make z23-dev` in a
checkout). `ZCL_NO_DEV_HANDOFF=1` pins that refusal.

For ordinary submit, select the `normal` admission class using the interface
supported by the installed launcher. Use one of these forms:

```bash
# Launcher with --class support:
devbuild --wait --class normal build/bin/z23-dev dev land submit --worktree=<path>
```

```bash
# Launcher with DEVBUILD_CLASS support:
DEVBUILD_CLASS=normal devbuild --wait build/bin/z23-dev dev land submit --worktree=<path>
```

Choose the admission class for `drive` and `--qualify` separately under the
installed host policy:

```bash
devbuild --wait build/bin/z23-dev dev land drive --seq=N
```

Before queuing, `dev land submit` and `dev land send` run a cheap local
precheck of the lane: file size ceiling, cyclomatic complexity, core seal,
KPI floor, describe budget, hardening ratchet, the shell line budget
(`check-no-new-bash`) and capability closure (`check-capability-closure`, which
needs the lane's compiled objects and is otherwise reported under
`precheck_skipped` with the command to run). Each refusal names the gate and the
command that reproduces it.
The land proof performs the full lint and affected tests before publication.
Do not add `--qualify` to the ordinary focused-checks workflow: it repeats
full lint and affected tests in the lane before the land proof runs them.
See [the current work order](../work/FORWARD_PLAN.md#now) for the measured
cost of duplicate pre-submit proof.

The optional `submit --qualify` mode runs the pre-submit gates in the lane's worktree, then
queues the tip they qualified (the worktree's `HEAD`; `--tip` is refused with
`--qualify`). In order:

1. The tracked tree must be clean (`QUALIFY_DIRTY_TREE`, with the paths).
2. `git fetch origin`, then a signed rebase onto `origin/main` when the lane
   is behind it. A conflict aborts the rebase and refuses with
   `QUALIFY_REBASE_CONFLICT` naming the unmerged paths; a rebase that fails
   without a conflict (for example a missing signing key) refuses with
   `QUALIFY_REBASE_FAILED`.
3. Every commit the lane adds is signed (`QUALIFY_UNSIGNED_TIP`).
4. `make docs-capability-inventory`, `make dev-bin`, `make install-hooks`,
   `make lint-ready`; a failing step refuses with `QUALIFY_STEP_FAILED`
   naming it. Nothing is folded into the tip (see step 7).
5. `VENDOR_CC=gcc make lint` must print `LINT: all checks passed`
   (`QUALIFY_LINT_FAILED`).
6. Every affected test group runs in one `make t-fast-exact` invocation, so
   the harness workers run the groups in parallel. The affected groups are
   the routes `z23 code tests` reports for each path the lane changes
   relative to `origin/main`. A group passes on a PASS header and no line of
   its section that begins with `FAIL at` (a line that merely contains the
   text, such as the net group's `PARSE FAIL at`, is not a verdict). A
   selection that lost groups (a path routing to more groups than the router
   holds, or a truncated path list) refuses with `QUALIFY_GROUP_SELECTION`
   instead of running short. A group with no verdict in the output fails. A
   failing group refuses with `QUALIFY_GROUP_FAILED`, naming the group and
   its section log.
7. A gate that left any other tracked file changed refuses with
   `QUALIFY_TREE_CHANGED` and the paths. For a generated document the reply
   detail names its make target (`make fix-doc-counts`,
   `make docs-executor-routing`): run it, commit and resubmit. The tip is
   never amended.

The reply lists the groups it ran as `groups` (`[]` when none were routed).
Logs are kept in the worktree as `build/scratch/qualify-<step>.log`, one per
step and one per group. Nothing is queued when a gate refuses. Measured on
one host for four groups, one `t-fast-exact` invocation took 12.5 s and four
serial `t-fast` calls took 132 s: each serial call pays the checkout lock,
admission and build check again.

`z23 dev land drive --seq=N` takes one submitted row to a terminal outcome
without a wrapper script. Each round is one bounded drive session; when a
proven pair asks for its signed publication intent, the drive seals it with
the same checks as `z23 dev land attach --seq=N` and continues. At most six
rounds run. The reply carries `outcome`, one of:

- `landed`: the row published; `tip_pushed` names the commit main received after the queue rebased it. Find your row by seq or by `tip` (the submitted commit), never by `tip_pushed`.
- `proof_failed`: the exact proof settled as failed; `failed_path` names the
  pair's `.failed` record. Error code `DRIVE_PROOF_FAILED`.
- `refused`: a typed `reason` (the row's own refusal, `unknown_seq_N`, or a
  step refusal such as `STEP_BUSY`). Error code `DRIVE_REFUSED`. A producer
  that cannot be rebuilt in the landing worktree adds the operator command:
  `make dev-bin && z23 dev land drive --seq=N`.
- `stopped`: six rounds ended with the row still live. Error code
  `DRIVE_STOPPED`, retryable; `rounds` says how many ran.

The proof child inherits the caller's environment, so the public fixture
locators that the exact proof reads (`ZCL_TEST_PUBLIC_GUEST_IMAGE_KERNEL`,
`ZCL_TEST_FREEBSD_PORT_FIXTURE_KERNEL`, `ZCL_TEST_GELI_FIXTURE_PACKET`) are
whatever the operator exported. A drive without `--seq` stays a single
bounded session over the queue head.

**Driving proofs without a human.**

Nothing claims a queued exact proof unless a resident watcher was armed, so a
row sits in `phase=prove` showing `in_flight.proof_step` and the idle note
"no worker has claimed the queued request". `dev land drive` cannot run that
proof in its own process: the proof refuses any producer not built from the
candidate's source, and the drive's binary is not the candidate's. The
`prove` mode runs the manual recipe itself, bounded:

```bash
devbuild --wait z23 dev land drive --prove --max_rows=3
```

For each of up to `max_rows` rows (1 to 16, default 1), oldest first, it
steps the row to its proof pair, builds `dev-bin` in the landing worktree with
`make`, queues the pair again if its last attempt failed, runs
`build/bin/z23-dev dev proof step` there, and requires the signed receipt
before the drive may publish. Then it seals the intent and publishes as
`drive --seq` does, and moves to the next row. Output: `outcome` (`landed`, or
`idle` when the queue was empty), `rows_landed`, and `rows`, one entry per row
tried with `seq`, `base`, `head`, `proof_ms` (producer build plus proof),
`proof` (`ran`, or `receipt_present` when a receipt already existed) and
`outcome`.

- One drive at a time, proving or not: a second one refuses `DRIVE_BUSY` (retryable) while
  `drive.lock` in the land directory is held. The lock dies with its process.
- The first row that does not land stops the drive. A proof that left no
  receipt refuses `PROOF_RECEIPT_MISSING`; a producer that cannot be built
  refuses `PROOF_PRODUCER_UNAVAILABLE`. Each names `gate=...` and `log=`
  (`logs/prove-<local>-<base>.log` holds the build and proof output), and a
  `.failed` record when one exists. The failing row's entry is in `rows`.
- Resumable: a killed drive leaves the row in flight. The next drive resumes
  it, and a pair whose receipt is already on disk is published without any
  rebuild.
- The build and proof children run under `env -u` for every `ZCL_LAND_*`
  variable (stubs, the unsigned bypass) and the dev-loop test switch; PATH,
  HOME, the scheduler variables and `ZCC_*` pass through.
- `seq` and `prove`/`max_rows` are exclusive (`BAD_INPUT`). Plain `drive` and
  `drive --seq` are unchanged.

Use ordinary scheduler admission unless the job actually needs more than
24 GiB. Do not wrap a polling driver in an exclusive reservation or add a
nested CPU/memory scope that strands capacity. Preserve an already-running
driver and inspect its persisted state before replacement. An unknown push
outcome requires reconciliation: do not dispatch a different pair or push by
hand. The landing step reconciles it itself. When a fresh fetch shows main
still at the signed base, the head is absent and the earlier dispatch did not
apply, so the step sends the identical compare-and-swap again, once per
remaining attempt; when main has moved without the head it cuts a successor.

The proof producer must be built from the exact sealed candidate source before
selection, reuse, or dimensions run. `proof_producer_source_mismatch` refuses
before those stages. `dev land drive` recovers from it without help: it queues
the pair again, builds `dev-bin` in the landing worktree, and proves the pair
with that binary as a child. `dev land step` runs the same recovery, whether
the refusal reads as a failed or a no-verdict proof, once per row until main
moves (the mark is its own row field, independent of the `host_load` retry):
a second refusal, or a failed rebuild, settles the row failed with
`proof_producer_source_mismatch` instead of leaving it pending. Outside a
landing, use the candidate-owned producer
and its structured foreground recovery action. A proof step started outside a
user-manager scope that delegates the memory controller refuses at once with
`proof_host_memory_scope_unqualified`; run it through the build scheduler.
Policy 5 rejects old proof receipts. Preserve an
older receipt as evidence for its original policy instead of silently replacing
it or claiming that publication alone establishes current qualification.

Queued exact proofs take the same lock shared before claiming a request
and hold it until verification finishes. Requests created by checkout hooks
therefore remain queued while the landing step prepares the tree. A busy
preparation lock leaves the request bytes intact and creates no failed proof
observation. Before requesting proof, the landing step reruns the native
restart-plan target after lint and dependency preparation, so an existing
plan cannot retain an earlier source generation.

Proof worker crash semantics are qualified by acceptance, not assumed. All
pair state lives under `.cache/zcl-dev-proof/`: a request is claimed under
`queue.lock` into a per-attempt directory (`attempts/<pair>.XXXXXX`), a
lease (`leases/<pair>.lease`, carrying the attempt token, worker pid and
start time) gates every pair-state write, one `execution.lock` flock gives a
single worker execution authority, and a shared hold on the landing
`step.lock` defers landing preparation for the worker's whole lifetime.
Requester cancellation settles the bounded worker; requester hard death
leaves the guards owned by the surviving worker. Hard death of the
guard-owning worker itself is covered by the `impact_composition` acceptance
"proof step: worker SIGKILL frees guards, preserves evidence, admits no
completion", which kills the exact lease-named worker mid-execution and then
proves: the kernel releases both guards; no receipt and no `.failed` marker
appear, so no false PASS and no stale completion; the pair reads MISSING
with its consumed request bytes preserved inside the dead attempt; `dev
proof retry` refuses (`proof_retry_requires_settled_failure`) until a
failure settles; an unrelated queued request survives untouched; a held
execution guard still defers another consumer with `proof_execution_busy`;
and `dev proof ensure` requeues the pair so any eligible worker drains it
and the unrelated request to a settled failure under the same lease rules,
after which explicit retry is admitted again. Containment of descendants a
killed worker may have escaped remains a separate, unclaimed boundary.

Each attempt the queue steps proves against its own proof generation, a
private copy of the tree rooted at `<ram_root>/z23p/<tag>` when RAM scratch is
reserved or `<dirname(landing_worktree)>/.z23p/<tag>` on disk otherwise
(`tools/dev/dev_proof.c`). A generation is disposable: the leaf removes it
once its attempt lands, fails, or is superseded, keeping only generations
that are still in flight, and it also sweeps any generation left over from a
prior run at the next submit or step so a resident leaf never accumulates
finished generations across restarts. What a generation keeps past its own
lifetime is warm-start's own donor set of immutable build outputs, reaped
under the same existing newest-donor policy, not proof state. Whatever
outlives a killed leaf is the hourly host sweep's job: the `z23p` category of
`tools/scripts/host_gc.sh` reaps dead generations from the disk pool and from
the tmpfs twin alike.

Vendored dependencies a generation needs are materialized into it as private
copies, never as hard links to the submitting checkout, so no generation can
observe or corrupt another attempt's tree through a shared inode. Before an
attempt proceeds, `dl_wt_proof_deps_ensure` in `tools/command/native_dev_land.c`
scans the landing worktree for any dependency file whose link count exceeds
one and demands a full accounting of every extra name: a name that resolves
inside the leaf's own generation roots (either `z23p` parent) is a leftover
from an earlier generation's donor linking, not an external hazard, so the
leaf repairs it in place — materializing a private copy over that name and
verifying it now has a link count of exactly one before continuing. Any
extra name that does not resolve inside those roots is left alone and the
attempt refuses by the exact unexplained path
(`proof_generation_dependency_unexplained_links:<relative>`) rather than
guessing at its origin.

Every changed C path must map to focused proof through the repository's impact
rules. Unmapped or incomplete closure refuses receipt publication. A proof
covers a whole landing batch, so its changed set is heap-resident and holds
thousands of paths; a set past that ceiling, or a capture that could not be
read whole, refuses with a typed reason naming the observed count rather than
planning against a silently shortened list. On POSIX,
the native receipt hook never builds, tests, lints, waits, invokes a shell, or
fetches; a missing or
running receipt refuses within the bounded read path and prints the exact
`z23-dev dev proof wait` command for that commit/base pair. A normal
non-fast-forward race also refuses without deleting reusable child evidence.

A receipt is keyed by the toolchain that produced it, not by where the
checkout happened to sit. Its compiler root is the toolchain capsule — the
content of the compiler driver and backend, the assembler version, the
sysroot and ABI aggregates, and the target probe — the same value
`z23-dev zcode work toolchain` prints. Its flag and build-graph roots come
from the build plan with the checkout's absolute location written out of it,
using the constant the build already tells the compiler to record in its
place, and with the epoch name of the object directories reduced to a token,
because that name is derived from a compiler fingerprint that spells the
checkout out loud. Its environment root binds the variables that reach the
compiler without passing through a flag, and no longer binds the search path,
which resolves nothing this build compiles with. Two boxes with the same
capsule over the same tree therefore produce the same four roots and can
compare receipts; the same tree in two worktrees on one box does too. What a
receipt is keyed by is versioned apart from its layout, so a receipt written
under the previous meaning is refused by name (`receipt_schema_old`) rather
than compared against roots derived a different way — re-prove it.

A receipt is signed, not merely sealed. Each box keeps one Ed25519 keypair
under its owner-private development state root, created on first use by
whichever proof seals the first receipt and never by a verifier; the receipt
carries that public key and a signature over its whole sealed body, and
sealing fails by name rather than fall back to an unsigned record. Admission
verifies the signature and then asks whether it trusts the signer: this box's
own key is always trusted, and any other box's key is trusted only when its 64
hex characters appear on their own line in `signers.allow` beside the key
(`#` comments and blank lines are fine, malformed lines are counted and
skipped). To let another operator admit receipts proved here, run
`z23-dev dev proof signer`, which prints this box's public key, both paths and
the current trust counts, and paste the printed key into their `signers.allow`.
The refusals are named: `receipt_unsigned` (a record from before receipts were
signed — re-prove), `signature_invalid` (the record was edited after signing),
`signer_unknown` (a real signature from a box this one does not trust), and
`signer_key_unreadable` (this box has a key file that is not a private 32-byte
seed).

The source-identity capture that seals a proof's evidence
(`zcl_dev_source_cas_capture` / `zcl_dev_source_identity_capture` in
`tools/dev/dev_source_identity.c`) runs
under real host load and can legitimately take longer than one fixed budget.
Its evidence tokens name the exact failure rather than folding every case into
one undifferentiated string: `source_identity_timeout` (the capture exceeded
its budget), `source_identity_signal_<n>` (the capture child was killed by
signal `n`), `source_identity_runner_setup_failed` (the runner itself —
`zcl_devloop_process_run`'s forked child — failed before exec: `setsid`, the
ready-pipe write, `chdir`, or `dup2`; exit code
`ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED`, 126), `source_identity_exit_<n>`
(the capture tool itself exited nonzero for any other code — 127 stays "exec
failed"), `source_identity_output_truncated` (the captured record was cut
short), and `source_identity_output_invalid` (the tool completed and produced
output, but that output did not parse as a source record). Only the first
four are retried automatically: `zcl_dev_source_identity_capture` re-attempts
the capture up to three times with a growing timeout (30s / 90s / 180s)
before giving up, since those are the failure shapes host load can plausibly
cause — including the runner failing to even get the child started. A
nonzero exit from the capture tool or an unparsable record is a deterministic
tool or content defect a retry cannot fix, so those fail immediately with
their specific token. This retry lives inside the capture itself, so both the
pre-test identity seal and the mid-proof checkpoint capture benefit from it
without ever re-running the tests those captures gate.

Canonical deployment takes a reviewed, landed build through `make deploy`
with `ZCL_DEPLOY_ALLOW_CANONICAL=1`. Development generation activation is
an explicit plan/commit transaction with source, resident-CAS, process, probe,
and rollback verification. A source identity or environment variable alone
grants no activation authority. See [`RUNBOOK.md`](../RUNBOOK.md) and the current
command schema before any authorized deployment work.

For remote immutable shipping, `tools/ship.sh --targets=remote` binds the
remote transaction to `z23-node.service` by default. Set `ZCL_SHIP_NODE_UNIT`
to `zclassic23.service` only when that is the existing canonical service.
These are the two accepted names. Before release transfer, every target must
have the selected service loaded and active with a running executable, and
the other service must be absent, inactive or failed. An unresolved or active
second service is refused. The binding remains fixed through observation,
activation, rollback and cleanup; shipping does not rename a service or
supply new node arguments. Existing schema, source, artifact and process
qualification still apply. This option does not change local `make deploy`
or qualify a native planner's dry-run as an activation proof.
<!-- claim: symbol-present ZCL_SHIP_NODE_UNIT tools/ship.sh # explicit remote service binding -->

### Submit from another machine

A host with no worktree on the queue host (a Mac or Windows machine) never
pushes to `origin/main`; it sends a bundle of its unlanded commits and the
queue host queues them like any other lane. The tip must carry a good
signature from a signer the queue host trusts. An unsigned tip returns
`TIP_UNSIGNED`. If Git verifies the signature but reports unknown trust
(`%G?` is `U`), the reply is `TIP_SIGNER_UNTRUSTED`. The queue operator can
inspect the exact commit with `git verify-commit <tip>` on that host.

```
z23-dev dev land send --host=<queue-host> --lane=NAME [--note=TEXT] \
    --remote_checkout=<queue-checkout>
z23-dev dev land receive --bundle=PATH --lane=NAME [--note=TEXT] \
    [--checkout=<queue-checkout>]   # on <queue-host>
```

`send` refuses a dirty tracked tree (`SEND_DIRTY_TREE`) and a HEAD with nothing
ahead of `origin/main` (`SEND_NOTHING_AHEAD`), copies the bundle with `scp` and
runs `receive` over `ssh`, relaying its JSON reply as `data.remote`. `receive`
fetches the single head into `refs/heads/remote/NAME`, readies the detached
worktree `land-remote/NAME` under the state root, and returns submit's reply.
`receive` finds the queue checkout above its current directory; over `ssh` that is
the remote home, so `send` forwards `--remote_checkout` (an absolute path) as
`--checkout` and `receive` refuses `RECEIVE_BAD_CHECKOUT` when it is not a
checkout.
A lane worktree with tracked changes refuses `RECEIVE_WORKTREE_DIRTY` and is
never reset. Both leaves are local-operator only.

To send one commit instead of the whole tip, pass `--commit=<sha or ref>`. The
bundle is built from the object store, so a dirty working tree is allowed with
it. `origin/main..<commit>` must be exactly that commit; a stack refuses
`SEND_NOT_SINGLE`, whose message gives the command that makes it single
(`git switch -c send/NAME origin/main && git cherry-pick -S <commit>`, then send
the new commit). An already-landed commit refuses `SEND_NOTHING_AHEAD`.

A machine with no ssh to the queue host passes `--bundle_out=<absolute path>`
instead. `send` writes the bundle there (refusing `SEND_BUNDLE_EXISTS` when the
path exists), runs no `ssh` or `scp`, needs no `--host`, and returns
`data.bundle`, `data.bundle_sha256`, `data.commit` and `data.lane`, a
`data.ready` line `READY <lane> <commit> bundle_sha256=<hex>` that names no local path,
and `data.next_action`. The `ready` line alone is not enough for `dev land
intake`: it must also carry `root=` and `size=`, which come from `z23 fleet
bundle offer --file=<bundle_out>` (post `READY sha256=<hex> root=<root>
size=<bytes>` in room fleet; intake reads `bundle_sha256=` as `sha256=`). A
post without them is refused `no_bundle`, and its `operator_step` names the
three tokens. Or carry the file to the queue host and run
`dev land receive --bundle=PATH --lane=NAME` there.

`dev land intake` reads the board page by page (up to 1000 posts) and takes at
most 32 READY posts per run. When it read more than it took, or the board had
older pages left, the reply carries `data.truncated=true`, `data.skipped` and a
`data.next_step` (rerun with `id=` for one post, or `since=` for newer ones). A
board read that fails refuses with the board's own code and next step (for
example `BOARD_PAGE_METADATA_MISSING`: upgrade the node), never `NO_POSTS`, which
is only an unreadable `posts_file`. A refusal from `dev land receive` (for
example `RECEIVE_RECEIPTS_REQUIRED`) is kept as `queue_error` on the verdict row
and in the result reply text. A READY post that already has an `intake` result
reply (signed by the intake operator's own key, `ref=` its id) or whose tip is
already on origin/main is reported `ANSWERED` and gets no second reply;
`id=<post id>` asks for the answer again. A result reply counts only when its
host is the key named by a `result_author=<this node's 64 lowercase hex board
host key>` line in the allow file, which must also list that key as an author.
A commit run refuses (`RESULT_AUTHOR_REQUIRED`) without that line, and a plan
run names it in `next_step`. More than 256 matching result
replies on the board set `data.truncated` and say so in `data.next_step`.

No ssh between the machines, or a contributor with no access? Hand the bundle
over onion instead: `z23 fleet bundle offer` then `fleet bundle fetch` (see
"Hand a commit over onion" in docs/agent/FLEET_BOARD.md), then `receive --bundle`.

## 7. Continue while deep proof runs

After a push, fetch current upstream and continue to the next unfinished item.
Deep decentralized proof consumes immutable candidate/action objects and emits
signed receipts later. The originating developer does not wait on peer work,
and no peer becomes a central scheduler or permanent coordinator.

The canonical ontology is one chain: task and candidate; candidate source root
and source-manifest identity; action input, action root, and work context;
REQUESTED build-proof event and durable action lease; work receipt and
proof-set root; PROVEN lane receipt and accepted-work root; then a versioned
publication job and its immutable outcome receipt. A Git commit is provenance
and user intent, never a source root, action root, or proof identity.

Reuse those existing CAS, package, task, candidate, action, lease, worker,
receipt, lane, and publication objects. Lifecycle labels such as requested,
running, ready-for-acceptance, or published are derived projections, never a
second source of truth. `zcl.dev_acceptance_receipt.v1` may remain a
fixed-width hook admission envelope, but it must derive from canonical proof
facts rather than become another proof ledger.

## Mission capsules

Use compact mission capsules for handoff and management:

```text
NORTH STAR
USER OUTCOME
CURRENT BASELINE
OWNED SURFACE
INVARIANTS
ACCEPTANCE
CONTINUATION QUEUE
ESCALATE ONLY IF
```

The capsule says what changes now; [`../AGENTS.md`](../../AGENTS.md) supplies the
durable repository contract. Do not paste a vendor-specific fleet doctrine or
another full copy of the project rules into each prompt.

Escalation is appropriate for consensus or custody risk, destructive
production action, irreconcilable authority ambiguity, a missing human product
decision, an assertion that would need weakening, or genuine completion of the
mission. Otherwise continue through the ordered queue.

### Briefing a Haiku implementer

The shared agent `z23-unit-haiku` in [`../.claude/agents/`](../../.claude/agents/z23-unit-haiku.md)
takes well-specified work: a C23 patch with a named focused test, a small port
from shell to C23, a test written from a spec, a doc or measurement update, a
mechanical rename, or a gate fix. Give it no open design questions; use a
stronger implementer for those. Keep each brief short. Start every brief with
the same standing-rules text, so the prompt cache can reuse that shared start.
Put the worktree, the contract and the gates after it.

## The KPI scoreboard

`build/bin/z23 code kpi` is the one scoreboard. Each metric is reported with
its previous value, delta, direction, verdict and the command that shows the
rows behind it, in three groups:

- `cmd` — `cmd.leaves`, `cmd.ready_pct` (ready leaves with a handler),
  `cmd.help_pct` (leaves with a summary and an example) and `cmd.tested`
  (ready leaves named inside a string literal under `tests/harness/src`).
  `*_pct` values are hundredths of a percent.
- `code` — `code.shell_scripts`, `code.size_debt`, `determinism_debt`,
  `lint_gates`, `test_groups`, `capabilities`, `duplicate_candidates`,
  `untested_invariants`, `territories`, `files_owned`.
- `docs` — `docs.orphans`.

`--group=cmd|code|docs|all` limits the rows shown. The default is read-only: it
compares against the newest frame in `.codeindex/kpi.chainlog` and appends
nothing. `--record=true` appends one frame holding every metric. A metric that
cannot be measured is `unavailable`, never 0.

`tools/lint/kpi_floor.txt` pins a floor for every quality metric that needs no node;
command, lint-gate and test-group counts are neutral, tracked but never floored, so
consolidation can shrink them.
The `check-kpi-floor` lint gate fails when a metric is worse than its floor and
prints the metric, floor, current value and the command that shows the rows.
The floor only tightens: raise it in the same commit that improves the metric.

### Ironwood replay

Run `devbuild --wait make ironwood-replay` for the source-bound Ironwood
rehearsal. It builds the node, runs the exact signal, migration, fixed-rule and two restart
checks without test-result caching, and prints a unique evidence directory.
That directory contains `readiness.json`, the build log, and a separate log
for each check. A failed or unobserved stage leaves its log and returns a
nonzero status. The report records the source identities and binary hashes
observed for that invocation; it does not attest to production deployment.
The funded Sapling stage rejects deposits after activation, confirms withdrawals
and repeats a withdrawal after restart on a disposable node. Its fixture passes
`-paramsdir=$HOME/.zcash-params` to the node; that directory must contain the
local Sapling spend and output proving parameters. The withdrawal-domain stage
checks component authorization for pinned v6 withdrawals under their expected
and opposite synthetic branch IDs. Chain admission and wallet ownership are
separate checks. Wallet-created Ironwood payments, recipient note recovery and
spend-back require a separate end-to-end rehearsal.
