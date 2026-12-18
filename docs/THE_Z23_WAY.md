<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# The Z23 way

One standard for Claude, Codex and humans. If this page and a deep document
disagree, the deep document wins and this page is the bug. Authority rules stay
in [AGENTS.md](../AGENTS.md).

<!-- claim: symbol-present dev.lane.new engine/composition/commands/dev.def # lane creation leaf -->
<!-- claim: symbol-present dev.land.submit engine/composition/commands/dev.def # queue a signed tip -->
<!-- claim: symbol-present dev.land.status engine/composition/commands/dev.def # read the queue -->
<!-- claim: symbol-present agent-verify Makefile # one-trip verify target -->
<!-- claim: symbol-present lint-fast Makefile # fast lint subset -->
<!-- claim: symbol-present install-hooks Makefile # native git hooks -->
<!-- claim: symbol-present custody-check Makefile # wallet custody gate -->
<!-- claim: symbol-present check-architecture-tree Makefile # placement gate -->
<!-- claim: file-present core/UNSEAL.md # unseal ritual -->
<!-- claim: file-present docs/agent/AGENT_TRAPS.md # intentional-behavior list -->
<!-- claim: file-present docs/dev/CODEBASE_MAP.md # ownership map -->
<!-- claim: symbol-present check-cyclomatic-complexity Makefile # complexity cap -->
<!-- claim: symbol-present check-file-size-ceiling Makefile # file-size limit -->
<!-- claim: symbol-present check-kpi-floor Makefile # one-way quality floors -->
<!-- claim: symbol-present check-zcc-cache Makefile # shared compile cache -->
<!-- claim: symbol-present check-no-new-bash Makefile # shell budget -->
<!-- claim: symbol-present check-silent-errors-bool Makefile # no silent failure -->
<!-- claim: file-present LICENSE # Apache-2.0 text -->

## What Z23 is

**Z23 — Your Personal Compute Network**

Connect • Share • Build • Run · Free · Open Source · C23 Native

Z23 is pre-v1. The goal is to pool and balance CPU across your PCs, Macs,
laptops, servers, mini PCs and phones for faster builds, tests and AI runs,
with your code, data and decisions under your control. The foundation is a
sovereign ZClassic full node and C23 Commons. See the project contract in
[`../AGENTS.md`](../AGENTS.md).

Develop Z23 in a loop that binds each change to its exact source and lets
someone else verify it. Get a lane, brief, verify, review and land.

## Ambition

Z23 is built to be the best it can be. State the big target, name the first
experiment that can be measured, and report the real number plainly: a good
number is good news, a bad number is the next target.

- Say "not yet" instead of "can't". A measured limit stays written down,
  followed by the next step and the number to beat.
- A horizon is a work item with a first step, not a reason to stop.
- Goal: Z23 boots on its own, a reproducible boot image with Z23 as the only
  program, later needing less and less from the OS. First step: a minimal
  image that boots in a VM, syncs, and hashes the same on two builds
  ([ADR-0003 addendum](adr/0003-os-substrate-verdict.md#addendum-2026-11-25)).
- The [Boundaries](#boundaries) do not change. Consensus, custody, datadir,
  spend, review and landing rules are what let us move fast.

## What good looks like

Z23 is beautiful, optimized, low cost, fast, secure and permissive open source.
Each quality is held by a check that lets it get better and never worse:

| Quality | Held by |
| --- | --- |
| Beautiful | Small functions and files: `check-cyclomatic-complexity` caps a function at 15 and its baseline only shrinks; `check-file-size-ceiling` holds a file under 1500 lines (target 800). |
| DRY | One way to do each thing: reuse an existing helper before writing one; `check-kpi-floor` holds the count of duplicate function bodies at or below its floor. |
| Optimized, fast | `agent-verify ONLY=@changed` runs only the test groups a change can reach; the in-tree compile cache (`check-zcc-cache`) shares objects between worktrees. |
| Low cost | One self-contained binary; glue is C23, and the shell budget only falls (`check-no-new-bash`). |
| Secure | The boundaries below; a failure is logged, never silent (`check-silent-errors-bool`); wallet work runs `custody-check`; commits are signed. |
| Permissive open source | Apache-2.0 ([LICENSE](../LICENSE)); every source file starts with its header. |

When a change improves a counter, `check-kpi-floor --tighten-baseline` lowers
its floor in the same commit, so the gain stays.

`z23` lists every command; the developer ones (`dev ...`) run in `z23-dev`. `z23` hands the
command to it unchanged only when `z23-dev` sits in the same build directory as `z23`
(`build/bin` in a checkout), is owned by you or root, is not group- or world-writable
and is not a symlink. An install keeps each binary in its own directory, so there the
reply is `COMMAND_COMPAT_ONLY` naming exactly which command to run (`z23-dev ...`;
`make z23-dev` in a checkout). `ZCL_NO_DEV_HANDOFF=1` disables the handoff; Windows and
macOS keep the refusal.

## The loop

1. **Get a lane.** On a maintainer host run `devworker prepare z23 NAME <sha>`, the
   maintainer-host wrapper, which runs `build/bin/z23-dev dev lane new` and
   gives you a private worktree at the exact base. Elsewhere run
   `build/bin/z23-dev dev lane new --path=<dir> --base=<sha>` directly. Volunteers use a plain clone and follow
   [CONTRIBUTING.md](../.github/CONTRIBUTING.md). Never edit another
   worker's checkout. Run heavy builds through `devbuild --wait` where a host
   has it; elsewhere run `make` directly. Build first with `make dev-bin`.
2. **Brief.** `build/bin/z23 code guide <paths>` returns the nearest
   `AGENTS.md` rules, test groups, the orientation facts anchored to lines
   of those paths, wiki lessons and first commands. Then
   `code map`, `code owner <path>` and `code impact <path>`; search with
   `git grep`. Check [AGENT_TRAPS.md](agent/AGENT_TRAPS.md) before repairing
   something that may be intentional.
3. **Edit** the smallest owned surface. Reuse existing C23 first; no Python;
   never weaken an assertion or threshold. Write the test first and watch it
   fail for the intended reason, then fix it.
4. **Verify.** For one just-saved file, `z23-dev dev agent hot --path=<file>`
   first runs only that file's owning test group and answers with a verdict
   and one next command; its rebuild self-admits through the host launcher's
   light lane, so a per-save reflex never queues behind build-lane work.
   <!-- claim: symbol-present dev.agent.hot engine/composition/commands/dev.def # per-save owning-group reflex -->
   During editing, `make lint-fast` gives standalone lint feedback.
   Before submitting an ordinary native fleet slice, run focused tests, `lint-fast` and the
   [applicable preflight](dev/DEVELOPING.md#4-receive-fast-local-feedback).
   When both apply, `lint-fast-preflight` runs their union once. Focused groups provide feedback, not exhaustive proof:
   the native land queue runs full lint and the affected groups on the candidate.
   <!-- claim: symbol-present dp_worker_dimensions tools/dev/dev_proof.c # native candidate proof dimensions -->
   An additional `make -j8 agent-verify ONLY=@changed` is optional for this
   workflow; run it when an explicit task or another applicable workflow requires it.
   Run `make check-architecture-tree` after moving files.
   A cached or zero-test run is not a pass.
5. **Review.** One reviewer who is not the author, of any model, reads the
   exact commit. Commits are signed; an AI-written commit ends with a
   `Co-Authored-By:` trailer naming the model.
6. **Land.** `build/bin/z23-dev dev land submit --worktree=$PWD --note=STABLE_TRAIN_NAME`,
   replacing the placeholder with one unique train name reused across retries,
   then `build/bin/z23-dev dev land status`. The land queue proves the tip (full
   lint once, every affected group) and publishes it. Nobody pushes `main` by
   hand; `make install-hooks` installs the native hook that guards it. A
   refusal names its reason: fix the cause, do not route around it.

A push is a checkpoint, not completion: fetch `origin/main`, integrate,
continue. Fleet work coordinates through native tasks, claims and receipts,
never GitHub issues. Volunteers send one commit on `origin/main` with
`dev land send --offer` for an existing private fleet connection, or the public
`contrib` flow, and do not push a branch
([CONTRIBUTING.md](../.github/CONTRIBUTING.md)).
The command offers the bundle and posts a signed READY without SSH. Read back
any returned `post_id`; a missing id means uncertain delivery, and a post is not
receiver acknowledgment or landing. The contributor guide owns the full recipe.
<!-- claim: symbol-present dlr_send_offer_mode tools/command/native_dev_land_remote.c # composed private fleet READY handoff -->

## Boundaries

Source access, builds and isolated tests never permit:

- **Consensus and `core/`.** No predicate changes; `core/` is sealed
  (`core/MANIFEST.sha3`) and changes only through [core/UNSEAL.md](../core/UNSEAL.md).
- **Custody.** No spending funds, exporting keys or weakening custody; run
  `make custody-check` for wallet work.
- **Canonical datadirs.** No delete, reindex or hand edit of a live datadir.
- **Spends and unreviewed production.** No deploy or promotion of a build that
  is not reviewed and landed; one host at a time, never two deploys at once.
- **Secrets.** No keys, grants or tokens in logs, argv, commits or messages.

Escalate only for consensus or custody risk, a destructive production action
(datadir delete or reindex), a spend, or an assertion that would need weakening
(see [AGENTS.md](../AGENTS.md), Authority and safety). Decide everything else,
record it and continue. Verify, do not trust: a hash identifies bytes, a signature identifies
a key, a receipt binds an observation; none alone proves correctness. P0 is
always consensus, custody and public-node health.

## Where deep detail lives

Open one section, never the whole file.

| Need | Read |
| --- | --- |
| Fresh machine | [DEVELOPING.md section 0](dev/DEVELOPING.md#0-first-hour-on-a-clean-machine) |
| Order of work | [The normal loop](dev/DEVELOPING.md#the-normal-loop) |
| Find code | [1. Orient](dev/DEVELOPING.md#1-orient), [2. Inspect](dev/DEVELOPING.md#2-inspect-exact-context) |
| Edit and ownership | [3. Edit](dev/DEVELOPING.md#3-edit-within-ownership-boundaries) |
| Feedback and proof | [4. Feedback](dev/DEVELOPING.md#4-receive-fast-local-feedback), [5. Proof](dev/DEVELOPING.md#5-build-and-focused-proof) |
| Landing | [6. Integrate](dev/DEVELOPING.md#6-integrate-and-push-a-coherent-slice) |
| Hosts and build scheduler | [Maintainer hosts](dev/DEVELOPING.md#maintainer-hosts) |
| Exact incantations | [COOKBOOK.md](dev/COOKBOOK.md) |
| Who owns what | [CODEBASE_MAP.md](dev/CODEBASE_MAP.md) |
| Intentional behavior | [AGENT_TRAPS.md](agent/AGENT_TRAPS.md) |
| Current work order | [FORWARD_PLAN.md](work/FORWARD_PLAN.md#now) |
| Joining a fleet, mail, wiki, gateway | [FLEET_GUIDE.md](agent/FLEET_GUIDE.md) |
| Defensive coding and claim markers | [DEFENSIVE_CODING.md](DEFENSIVE_CODING.md) |
| Consensus or custody work | [SECURITY_AND_INTEGRITY.md](node/SECURITY_AND_INTEGRITY.md), [CONSENSUS_PARITY_DOCTRINE.md](CONSENSUS_PARITY_DOCTRINE.md) |
