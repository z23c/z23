<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Z23 agent contract

Shared by every coding agent (Claude Code, Codex, others). `CLAUDE.md` imports this file.

Z23 is a free, Apache 2.0 toolkit in ISO C23 for building peer-to-peer 3D games and apps, with a full ZClassic node and Personal Compute Network built into one self-contained C23 binary. The node validates the chain bit-for-bit like `zclassicd`, joins P2P, holds transparent and shielded wallet state, and can serve over embedded Tor.
An optional C23 Commons publishes, fetches, builds, reproduces and serves content-addressed packages without a central registry.
North Star: a self-reproducing, zero-dependency C23 software organism uniting
sovereign shielded money, P2P AI-driven software production and reproduction,
and a native Linux, macOS and Windows GUI: owned by everyone and controlled
by no one. Target quantum hardening is `HASH_PQ_ONLY`: FIPS 205 SLH-DSA + SHA3,
zero new ECC, zero lattice in new verification mechanisms; existing chain
consensus is unchanged. This is the architectural ambition, not a completed-system
claim. See [VISION.md](docs/agent/VISION.md) for evidence and gaps.

For a one-file experiment, run `z23 lab run <file.c>` in the confined lab. For an independently accepted package, start with `z23 zcode guide`. To change a trusted checkout, run `z23 code guide <path>`.

Volunteers and the agents they drive: start at [`.github/CONTRIBUTING.md`](.github/CONTRIBUTING.md). This file is for maintainers.

**Start here (every agent, every restart):** `build/bin/z23-dev lab brief` is the one orient read: checkout (branch, head, behind/ahead, dirty), node, land queue, the plan's Now items, fleet scorecard with its failing goals, the one unclaimed work card, agents, deadlines, the last 24 h of landing throughput and the one command to run next, in 3 KiB with every section naming its leaf. Then read the restart card, `build/bin/z23-dev dev agent orient --input='{"topic":"orient"}'`, and `dev agent start` for the rules that apply to this checkout. Nothing else is needed before `code guide <paths>`.

Use [THE_Z23_WAY.md](docs/THE_Z23_WAY.md) for the development loop. Consult the relevant section of [DEVELOPING.md](docs/dev/DEVELOPING.md) for the task. Operator machines and operations: [FLEET.md](docs/agent/FLEET.md). Join, mail, and wiki: [FLEET_GUIDE.md](docs/agent/FLEET_GUIDE.md). FLEET.md is not the agent start guide.

## Layout

- `core/` sealed consensus truth (`core/MANIFEST.sha3`); no nested guide, the seal gate rejects extra files. Edit only through [`core/UNSEAL.md`](core/UNSEAL.md).
- `engine/` composes and runs the node; `engine/reducer/` alone advances chain state.
- `contexts/<feature>/` feature rooms: wallet (custody-bearing; run `make custody-check`), explorer, naming, messaging, market, commons. No nested guide: the tree gate reads any file directly under `contexts/` as an unknown room. `contexts/commons/corpus/` is generated evidence.
- `cognition/` code intelligence, ontology, science, agent-development machinery.
- `platform/` portable base, `platform/ports/` and `platform/adapters/` for outside systems, packaging, deploy.
- `apps/` separate C23 programs that link neither `core/` nor `engine/`.
- `tools/` native commands, lint gates (`tools/lint/`), dev tooling, scripts.
- `tests/` harness and fixtures. `docs/` manuals. `vendor/` pinned third-party code.
- `.claude/` skills, agents, plugins. `.github/` public contribution rules.

## Commands

```bash
make doctor                                   # toolchain check
make -j"$(getconf _NPROCESSORS_ONLN)" z23     # build/bin/z23
make dev-bin                                  # fast development binaries
make t-list ONLY=<substr>                      # matching groups; T_LIST=count for one line
make t-fast ONLY=<group>                      # focused tests; ONLY is mandatory
make -j8 agent-verify ONLY=block_index_node_db_topup  # one-trip verify for a named group
make lint-fast                                # fast lint subset
```

For `ONLY=@changed`, commit first. Use the [sender-pinned gate recipe](docs/dev/DEVELOPING.md#where-a-gate-runs) when offloading and the admitted local route in [section 4](docs/dev/DEVELOPING.md#4-receive-fast-local-feedback) for a local run.

`z23` hands `dev ...` commands to a `z23-dev` in the same build directory (owned by you or root; `ZCL_NO_DEV_HANDOFF=1` opts out); elsewhere it names the `z23-dev` command to run.

Never run `test_zcl` directly. Before submission, run focused tests, `lint-fast` and the applicable preflight in [section 4](docs/dev/DEVELOPING.md#4-receive-fast-local-feedback). When both apply, `lint-fast-preflight` runs their union once.
The native land proof runs full `make lint` on the exact candidate before publication;
do not duplicate that full run in the lane for an ordinary slice.
On a maintainer host, prefix heavy commands with `devbuild --wait` ([Maintainer hosts](docs/dev/DEVELOPING.md#maintainer-hosts)).

Before editing, `build/bin/z23 code guide <paths>` (MCP: `z23_code sub=guide`) returns one brief: nearest `AGENTS.md` rules, test groups, the orientation facts anchored to lines of those paths (move the anchor with the line; never reword the claim), wiki lessons, first commands.
For a known path, get a bounded packet with `z23 code packet --input='{"goal":"Inspect change","files":["<path>"]}'` (structured data; add `"include_markdown":true` for a `markdown` document in place of `keep_unchanged` and `packer_notes`). For an unknown path, start with `code map` or `discover help <path>`.
Search with `git grep`. Generated references are not tracked: `make docs-api-reference` writes `build/gen/API_REFERENCE.md` and `make docs-capability-inventory` writes `build/gen/CAPABILITY_INVENTORY.jsonl`; corpus evidence is excluded from search by `.ignore`. Open generated files by path.

<!-- claim: symbol-present t-fast Makefile # focused registered-test target -->
<!-- claim: symbol-present test-parallel Makefile # full registered-test target -->
<!-- claim: symbol-present discover.schema engine/composition/commands/root.def # live schema leaf -->
<!-- claim: symbol-present code.map engine/composition/commands/code.def # live source-map leaf -->
<!-- claim: symbol-present docs-api-reference Makefile # generator target for the untracked command catalog -->

## Coding contract

- **C23 only. Never use Python:** no `.py` files, Python shebangs, invocations or heredocs. Glue is native C23 or small POSIX sh; the no-new-bash ratchet applies. Flat JSON: grep/sed/awk; nested JSON: `build/bin/jsonq`; SQLite: `build/bin/sqlq`.
- Reuse existing C23 first; create only what is missing. Prefer deletion and composition over new abstractions.
- Every application write follows the ActiveRecord save lifecycle. Check allocations, log contextual errors, give command failures explanatory bodies ([DEFENSIVE_CODING.md](docs/DEFENSIVE_CODING.md)).
- Scratch for one call comes from the reply: `zcl_reply_alloc(reply, n, label)` hands out zeroed memory and `zcl_command_reply_free` collects it, so a handler writes no `free`. A loop's per-item scratch takes a mark inside the loop body (`zcl_frame_mark`, then `zcl_frame_release_to`) and is handed out again each turn. Memory that must outlive the call keeps an explicit owner (a store). The `raw-free` rule of `check-hardening-ratchet` counts every `free(` in `tools/command/` and only goes down.
- Use existing CAS, task, candidate, action, receipt, queue and signature authorities; add no competing source of truth.
- Tests use local fixtures, isolated datadirs and consenting peers. Never weaken an assertion or threshold to pass.
- Preserve unrelated dirty work; never reset, overwrite or commit it. Fetch `origin/main` before work and before every submit; never rewrite others' history.
- Check [AGENT_TRAPS.md](docs/agent/AGENT_TRAPS.md) before repairing behavior that may be intentional or complete.

## Authority and safety

Source inspection, editing, builds and isolated tests do not permit:

- consensus predicate changes or edits to the sealed `core/` (explicit unseal/reseal ritual only);
- spending funds, exporting keys or weakening custody;
- deleting, reindexing or hand-editing a canonical datadir (live database surgery);
- deploying, restarting into or promoting a build that is not reviewed and landed;
- secrets, keys or grants in logs, argv, commits or messages;
- fetched-source execution outside the bounded build/test lifecycle;
- publication, signing or acceptance on another operator's behalf.

Restarting a node and upgrading it to a reviewed, landed build are routine; `make deploy` keeps its explicit `ZCL_DEPLOY_ALLOW_CANONICAL=1` switch for the canonical lane. Deploy one host at a time and never run two deploys concurrently. Routine development, landing and reviewed deploys need no approval round.

**Verify, don't trust.** A hash identifies bytes, a signature identifies a signing key, a receipt binds an observation; none alone proves safety or correctness. Downloaded C is inert until built and tested under local policy. P0 is always consensus, custody and public-node health; builds, telemetry and agent work never delay them.
Escalate only for consensus or custody risk, a destructive production action (datadir delete or reindex), a spend, or an assertion that would need weakening; decide everything else, record the decision and continue. Read [SECURITY_AND_INTEGRITY.md](docs/node/SECURITY_AND_INTEGRITY.md) and [CONSENSUS_PARITY_DOCTRINE.md](docs/CONSENSUS_PARITY_DOCTRINE.md) before consensus or custody work.

## Review and landing

- Every unit needs one reviewer who is not its author, of any model.
- Commits are authored by the repository owner; an AI-written commit ends with a `Co-Authored-By:` trailer naming the model.
- Fleet work coordinates through native tasks and receipts, never GitHub issues or pull requests. Volunteers send one commit on `origin/main` with `dev land send` and `fleet bundle offer`, and do not push a branch ([CONTRIBUTING.md](.github/CONTRIBUTING.md)).
- After placement changes run `make check-architecture-tree`.
- Only the land queue pushes main: submit with `build/bin/z23-dev dev land submit --worktree=$PWD --note=STABLE_TRAIN_NAME` and follow `dev land status --seq=N` (N from submit; or match `tip` to your submitted commit, never `tip_pushed`, which the queue rebases). Replace the placeholder with one unique train name and reuse it across retries so landing latency and attempt metrics can identify the train. A landing is a checkpoint; fetch, integrate and continue. See [section 6](docs/dev/DEVELOPING.md#6-integrate-and-push-a-coherent-slice).

## Where detail lives
- The one standard loop (lane, brief, verify, review, land) and the boundaries: [THE_Z23_WAY.md](docs/THE_Z23_WAY.md).

- Procedure: [DEVELOPING.md](docs/dev/DEVELOPING.md); open one section, never the whole file: [1. Orient](docs/dev/DEVELOPING.md#1-orient), [3. Edit within ownership](docs/dev/DEVELOPING.md#3-edit-within-ownership-boundaries), [4. Fast feedback](docs/dev/DEVELOPING.md#4-receive-fast-local-feedback), [5. Build and proof](docs/dev/DEVELOPING.md#5-build-and-focused-proof).
- Maintainer hosts, fleet priorities, scorecard tiers, lanes and trains, source baseline: [Maintainer hosts](docs/dev/DEVELOPING.md#maintainer-hosts), [AGENT_FLEET.md](docs/work/AGENT_FLEET.md), [FLEET_GUIDE.md](docs/agent/FLEET_GUIDE.md).
- Ownership map: [CODEBASE_MAP.md](docs/dev/CODEBASE_MAP.md). Current work order: [FORWARD_PLAN.md#now](docs/work/FORWARD_PLAN.md#now); with no assigned task, run `build/bin/z23-dev fleet objectives brief`, take the card it returns and name the lane after it. Docs index: [docs/README.md](docs/README.md).
- Nested `AGENTS.md` files in `engine/`, `cognition/`, `platform/`, `apps/`, `tools/`, `tests/`, `docs/` and `vendor/` add area rules.

## Z23 helpers and review

The lead is the reviewer: it reads every unit it lands against its base,
with the gates as evidence, and decides. Use `gpt-6.2-sol` for bounded delegation. Do
not infer one from older notes. Delegate only work that shortens elapsed
time when a helper is already available, with disjoint files and a concise
acceptance bar. Keep one writer per component. If a requested model is
unavailable, disclose that rather than switching silently.

The native task, claim, receipt and landing workflow remains required.
Report the effective model when observable and use existing receipts for
tokens, elapsed time, retries and landed outcomes. Treat missing
measurements as unknown; do not claim savings without supporting evidence.
