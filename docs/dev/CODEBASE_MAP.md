<!-- Copyright 2026 Rhett Creighton - Apache License 2.0 -->

# CODEBASE_MAP.md — where things live + how to do each thing

Copyright 2026 Rhett Creighton. Licensed under the Apache License, Version 2.0.

Fast reference for a fresh agent. Plain and technical. For the *why* (laws,
shapes, doctrine) read `docs/commons/FRAMEWORK.md`; for the concrete feature-slice
contract (REST resources, ActiveRecord, validations, relationships, database
schema, services, native commands) read `docs/agent/AGENT_ARCHITECTURE.md`; for *current
live state* read `docs/agent/HANDOFF.md`; for *coding rules* read
`docs/DEFENSIVE_CODING.md`. For the one-page mental model read
`docs/node/HOW_THE_NODE_WORKS.md`.

**Never hand-write a file count into this page.** They drift 5-15% a week and a
wrong count reads as authority. Derive one when you need it:
`z23 code map` (per-authority and per-shape counts, straight from the
navigator), or `git ls-files 'engine/jobs/**/*.c' | wc -l` for one folder. The
only pinned counts live in the machine-checked `DOC-COUNTS` block below.

Use `build/bin/z23 code owner <path>` and `build/bin/z23 code guide <path>`
for current ownership and verification routes.

---

## 1. Where things live

### Feature-first rooms

Product code is physically grouped by authority and feature. The same small
shape vocabulary repeats where it is useful: engine code under `engine/`,
software-understanding code under `cognition/`, and product behavior under
`contexts/<feature>/`. Filename and include-direction gates still enforce the
role; there is no global shape root.

| Shape | Path | Role | Exemplar |
|-------|------|------|----------|
| Controllers | `engine/controllers/` or a feature room | parse → authorize → call ONE service → return; no business logic, no raw storage | `engine/controllers/src/diagnostics_registry.c` |
| Services | `engine/services/` or a feature room | orchestrate a workflow; return `zcl_result` (typed code + message) | `contexts/wallet/services/src/wallet_scan_service.c` |
| Models | `engine/models/` or a feature room | ActiveRecord rows; own all reads (Law 5); save via `AR_*_SAVE` | `engine/models/src/block.c` |
| Jobs | `engine/jobs/` or a feature room | cursor-stamped idempotent background stages | `engine/jobs/src/header_admit_stage.c` |
| Supervisors | `engine/supervisors/` | liveness tree; children with `last_tick_age_us`, `progress_marker`, `deadline`, and a declared `progress_policy` (armed/exempt/undeclared) | `engine/supervisors/src/staged_sync_supervisor.c` |
| Conditions | `engine/conditions/` | (detect, remedy, witness) healers; poll/backoff/page-on-exhaustion | `engine/conditions/src/block_failed_mask_at_tip.c` |
| Views | `contexts/explorer/views/` | read-only explorer templates; no persistence writes; served over HTTPS + onion | `contexts/explorer/views/src/explorer_dashboard_view.c` |

### Command rooms — derived across the physical tree

Use an exact public command branch with `code room` to join the catalog subtree
to its registered handlers, physical source groups, focused proof routes, and
commands outside the branch that share those handler files:

| Feature | Derived room |
|---------|--------------|
| Wallet | `z23 code room core.wallet` |
| Naming | `z23 code room app.names` |
| Market | `z23 code room app.market` |
| Messaging | `z23 code room app.messaging` |
| C23 Commons | `z23 code room zcode.commons` |
| Agent development | `z23 code room zcode.package.dev` |

This is a read-only join over the command catalog, handler index, code index,
and shared impact rules—not a feature manifest or a new authority. Its
`implementation_scope` states the evidence boundary: registered handler
definitions are exact; indirect and unregistered dependencies remain
`UNKNOWN`. Descend from a returned handler with `code capsule <symbol>` and
check a candidate edit with `code impact <file>` before changing it.

The whole-tree counterpart is `z23 code context-map`. It derives one primary
bounded context and one architectural shape for every indexed production file,
then reports all unclassified paths, every multiple-context overlap (bounded
examples plus an exact count), and the strongest observed cross-context include
edges from compiler depfiles. The eleven-context target is deliberately small:

| Context | Product meaning |
|---------|-----------------|
| `wallet` | keys, custody, balances, transaction creation, wallet workflows |
| `explorer` | read-only presentation, dashboards, and browsing surfaces |
| `naming` | names and service-directory behavior |
| `messaging` | ZMSG and message workflows |
| `market` | exchange, shop, yard-sale, ZSLP, and ZSwap behavior |
| `commons` | C23 packages, CAS, source distribution, ZVCS, and preservation |
| `clips` | short-video records, manifests and content-rating decisions |
| `cognition` | code intelligence, ontology, science, retrieval, and agent-development evidence |
| `engine` | event/reducer/application orchestration and runtime machinery |
| `core` | node, chain, validation, cryptography, policy, and consensus-adjacent behavior |
| `platform` | portable base, encoding, OS seams, generic tools, and composition support |

This taxonomy is derived from the physical roots by `cognition/modules/codeindex`.
`code context-map` gives the exact map digest
and completeness totals; `code room <file>` gives that file's `context`,
`shape`, classification basis, and every competing match. An overlap is a
navigation/refactor candidate, not proof of a bug. Include coupling is observed
build evidence, not a claim that every edge is architecturally allowed. Use
`code file <path>` for its concrete include set and `code impact <path>` for
the measured reverse blast radius before moving anything.

### Sealed consensus core — `core/`

`core/{consensus,chainparams,params,math}` — every consensus predicate and
parameter table. `z23 code map` reports it as *"sealed consensus core
(params, chainparams, math...)"*. This is where block/tx validity lives:
`core/consensus/src/{check_block,tx_structural,sapling_structural,sigops,
upgrades,checkpoints}.c`, `core/chainparams/src/{chainparams,checkpoints,
pow,equihash,subsidy}.c`, `core/params/src/{params,upgrades}.c`,
`core/math/include/core/{uint256,hash,serialize}.h`.

**Every byte is sealed.** `core/MANIFEST.sha3` pins the tree and the
`check-core-seal` gate fails `make lint` on any drift — *after* you have
already written the edit. The unlock is the explicit unseal ritual:

```bash
make core-unseal REASON="why this consensus change is parity-safe"   # mints .core-unseal-token, one commit
#   … edit core/ …
make core-seal                                                        # re-freeze MANIFEST.sha3
```

Read [`core/UNSEAL.md`](../../core/UNSEAL.md) and
[`docs/adr/0002-sealed-consensus-core.md`](../adr/0002-sealed-consensus-core.md)
before touching anything under `core/`. Include paths were preserved across the
move, so `#include "domain/consensus/…"` inside `core/` is correct and is *not*
a stale path (`-Icore/consensus/include`); a `domain/consensus/…` path in a
**doc** is stale. `check-core-include-boundary` holds the four pure
contexts `core/{consensus,params,math,chainparams}` to a HARD prefix rule, and
holds all of `core/` to a barrier RATCHET: an include that resolves outside
`core/` needs `tools/lint/core_barrier_allow.txt` or a row of
`tools/lint/core_barrier_baseline.txt`. The byte seal is broader and currently covers every tracked
path below `core/` except `core/MANIFEST.sha3` itself. The ordering-layer
pathspecs repeated in `CORE_SEAL_PATHS` are already inside that tree and do not
enlarge the set.

### Pure domains

`platform/domain/encoding` and `contexts/wallet/domain` hold base58/bech32 and
key-derivation/mnemonic primitives beside their owning authority.
**No clock, no RNG, no IO** (lint: `z23-lint check-no-raw-clock-outside-platform`,
`z23-lint check-domain-purity`). Replayable from a 64-bit seed. Never put IO here.
The consensus modules that used to live here are under `core/` (above).

### Reusable modules — owned by an authority

Modules live under `core/modules/`, `engine/modules/`, `cognition/modules/`,
`platform/modules/`, or a product context's `modules/` room. Framework,
platform (the ONLY clock/RNG source: `time_compat.h`,
`random.h`), `storage/` (`event_log.c` + `*_projection.c`), `net`, `crypto`,
`validation`, `chain`, `consensus`, `keys`, `metrics`, `health`, JSON, kernel
utils. Boot stage enum: `platform/modules/util/include/util/boot_phase.h`.

`contexts/commons/modules/vcs/` owns ZVCS plus the `content.v2` package-manifest and source swarm.
Read [`ZVCS.md`](../commons/ZVCS.md) for internal source/version identity and
[`P2P_SOURCE_HOSTING.md`](../commons/P2P_SOURCE_HOSTING.md) for the source-hosting trust
boundary and the remaining CAS work. Three files with three different reaches;
check which one a claim is about before believing it:

- `package_swarm.c` — pure wire codec. No socket, no filesystem, no clock.
- `package_swarm_node.c` — scheduler/serving engine. Also has **no socket**,
  but it is not "pure" either: it takes a mutex and writes the package store
  on disk.
- `engine/composition/src/boot_zcode_swarm.c` — boots the swarm engine, gated behind
  `-packagehost=1` (default off). The frame send itself lives in
  `engine/composition/src/boot_zcode_dht.c` / `boot_zcode_swarm_membership.c`, carrying
  frames under the `zpkgswm` tag via `p2p_node_begin_message`
  (slice 12, `833d7f398`).

So the subsystem IS socket-wired while both `contexts/commons/modules/vcs` halves are not. It still
has no install, execution, wallet, or publication authority.
<!-- claim: symbol-absent socket contexts/commons/modules/vcs/src/package_swarm_node.c # the engine half has no socket either -->
<!-- claim: symbol-present p2p_node_begin_message engine/composition/src/boot_zcode_dht.c # the swarm IS socket-wired -->
<!-- claim: symbol-absent socket contexts/commons/modules/vcs/src/package_swarm.c # the codec half stays pure -->

The C23 Commons build/proof ontology is also owned here and by the build-fabric
service; it is one chain, not a family of interchangeable queue formats:

```text
task + candidate
  -> candidate source root + source-manifest identity
  -> action input + action root + work context
  -> build-proof REQUESTED event + durable action lease
  -> work receipt + proof-set root
  -> PROVEN lane receipt + accepted-work root
  -> versioned publication job + immutable target outcome
```

Canonical wire/root types live in `contexts/commons/modules/vcs/include/vcs/zcode_dev.h`,
`zcode_action_input.h`, `build_action.h`, `zcode_work_context.h`,
`zcode_lane.h`, `zcode_accepted_work.h`, and `vcs_devloop.h`. Durable lifecycle
and policy live in `engine/models/include/models/build_fabric.h` and
`engine/services/include/services/build_fabric_*.h`. A Git object ID records
provenance and intent; it is not a source closure, action, receipt, proof set,
or acceptance identity. `.cache/zcl-dev-proof` and the native `dev land` queue are current
developer-factory mechanisms and must not become parallel product authority.

`contexts/commons/modules/metaverse/` owns the sovereign-property vocabulary: the `property_id`
(`<kind>:<64-hex root>`), the closed action bitmask, the view type with its
evidence grade, and one read-only adapter per property kind. It is a
**projection, never a truth** — every view is rebuilt from the kind's own
authoritative model at call time and thrown away, and adapters take a
*directory*, not a store handle, because `vcs_package_store_open()` runs a
mutating recovery sweep and `metaverse property list` is a read command. The
service that walks the adapter registry is
`engine/services/src/property_catalog_service.c`; the leaves are in
`engine/composition/commands/metaverse.def`.
<!-- claim: file-present contexts/commons/modules/metaverse/include/metaverse/property_id.h # the property vocabulary -->
<!-- claim: symbol-present metaverse_adapter_for contexts/commons/modules/metaverse/src/adapter_registry.c # the single dispatch point -->
<!-- claim: symbol-absent vcs_package_store_open contexts/commons/modules/metaverse/src/adapter_content.c # the read path opens no store -->
<!-- claim: symbol-present mv_cas_path contexts/commons/modules/metaverse/src/manifest_read.c # CAS byte verification without a store handle -->

`cognition/modules/fingerprint/` derives a *behavioral* fingerprint for a function: it
judges (fail-closed) whether a definition is pure and synthesisable, generates
a call harness from the signature alone, runs it over a corpus seeded from the
canonical signature SHAPE rather than from the function, and hashes the
observed outputs. Two functions with the same fingerprint are a **candidate**
semantic duplicate — name-, comment- and spelling-blind — never a proof. The
driver is `make fingerprint-scan`; `--select-only` prints just the coverage
breakdown. Read the LIMITS block at the top of
`cognition/modules/fingerprint/include/fingerprint/fingerprint.h` before quoting any number
it prints: only a small, honestly-measured slice of the tree is fingerprintable
at all, and a match on a corpus that never reached a validator's accepting set
means nothing (which is why the tool refuses to report a function whose output
never varied).
<!-- claim: file-present cognition/modules/fingerprint/include/fingerprint/fingerprint.h # the fingerprint contract and its limits -->
<!-- claim: symbol-present fp_index_select cognition/modules/fingerprint/src/fp_select.c # the fail-closed candidate filter -->
<!-- claim: symbol-absent system cognition/modules/fingerprint/src/fp_index.c # the scanner spawns nothing -->

### Reusable C23 packages — `contexts/commons/packages/`

The Commons packages (`zhex`, `zbuf`, `zjson`, …), one directory per
component: `zcode-package.json` manifest, `LICENSE`, `README.md`, one
namespaced public header `include/<pkg>/<pkg>.h`, primary TU `src/<pkg>.c`,
`tests/`. They are NOT compiled into the node by the Makefile (only the
Arena shelf and the `jsonq` helpers are); they are built, published,
fetched, and reproduced through the Commons machinery itself
(`tools/package_factory.c`, the swarm tests). The format discipline is
normative in [`spec/c23-package-format.md`](../spec/c23-package-format.md) and
enforced by `make check-package-anatomy`.
<!-- claim: gate-passes check-package-anatomy # contexts/commons/packages/ format discipline -->
<!-- claim: file-present tools/package_factory.c # packages are built through the commons machinery -->

### Hexagonal seam — `platform/ports/` + `platform/adapters/`

Outbound-only by design: 14 port interfaces in `platform/ports/include/ports/*_port.h`
+ 14 sqlite/file write impls in `platform/adapters/outbound/persistence/{src,include}/`.
Reads are owned by Models (Law 5), so inbound repository ports are
reserved-empty. Both counts are pinned by the `DOC-COUNTS` block below —
`z23-lint check-doc-counts` fails if either directory changes shape without this
page changing with it.

<!-- DOC-COUNTS-BEGIN -->
<!-- Canonical code-derived counts (machine-checked by z23-lint check-doc-counts). -->
<!-- Update BOTH this block AND any prose that cites these numbers when the code moves. -->
<!--   port_interfaces      = platform/ports/include/ports/*.h                                -->
<!--   persistence_adapters = platform/adapters/outbound/persistence/src/*.c                  -->
<!--   condition_registrations = condition_register() calls in engine/conditions/src    -->
<!--   command_bundles      = engine/composition/commands/*.def + engine/composition/commands/*/*.def       -->
<!--   command_roots        = ZCL_COMMAND_BRANCH rows with an empty parent           -->
<!--   dumpstate_subsystems = DIAG_* rows in diagnostics_dumpers.def                 -->
<!--   app_shape_folders    = directories directly under app/                        -->
<!-- Fix a mismatch with `make fix-doc-counts`, never by hand.                      -->
<!-- The test-group count is not declared here (every new group bumped it); it is  -->
<!-- printed by `build/bin/test-group-list --count`, and `make t-list` lists them.  -->

port_interfaces: 14
persistence_adapters: 14
condition_registrations: 55
command_bundles: 39
command_roots: 16
dumpstate_subsystems: 169
app_shape_folders: 7
<!-- DOC-COUNTS-END -->

### Composition root — `engine/composition/src/`

Boot orchestration. `boot.c` (main orchestrator) + fragments
(`boot_services.c` legacy lifecycle, `boot_refold_staged.c` staged consensus
job chain, plus `address_backfill`, `bg_workers`, `bg_verification`,
`block_file_scan`, etc.).

### Agent + dev tooling — `tools/`

`tools/command/` owns native command dispatch; `tools/lint/` owns lint
gates; `tools/dev/` owns development tooling. See [BUILD.md](BUILD.md) and
[HOTSWAP.md](HOTSWAP.md) for their operational contracts.

---

## 2. "I want to X → go here"

### Add a REST-backed feature/resource

Not a second procedure. The contract is [`../../AGENTS.md`](../../AGENTS.md).
The one loop is [`../THE_Z23_WAY.md`](../THE_Z23_WAY.md): lane, brief,
verify, review, land. The feature-slice checklist is
[`../agent/AGENT_ARCHITECTURE.md`](../agent/AGENT_ARCHITECTURE.md).

### Add a model
1. Struct in `engine/models/include/models/X.h`. <!-- doc-path-ok: X is a placeholder for your resource name -->
2. `DEFINE_MODEL_CALLBACKS` + `db_X_save`/`validate`/`find`/`delete` in
   `engine/models/src/X.c`. Use `AR_*_SAVE` macros — raw `sqlite3_step()` is <!-- doc-path-ok: X is a placeholder -->
   lint-rejected in app code (text-scan gate `check-raw-sqlite`).
3. Add a migration in `engine/models/src/database_migrate.c` (per-feature tables
   in `database_migrate_features.c`; schema `database_schema.c`; validators
   `database_validators.c`). Migrations auto-run at `BOOT_STAGE_DB_OPEN`; no
   rollback.
4. Wire the applicable before and after save hooks; see [DEFENSIVE_CODING.md](../DEFENSIVE_CODING.md) for the enforced lifecycle.

### Add a healer (condition)
1. `engine/conditions/src/name.c` with static `detect`/`remedy`/`witness` + <!-- doc-path-ok: name is a placeholder -->
   `struct condition` (set `poll_secs`, `backoff_secs`, `max_attempts`).
2. `condition_register()` at module scope.
3. Forward-decl `void register_name()` and call it in
   `engine/conditions/src/condition_registry.c`. Framework handles poll/backoff/
   witness/paging.

### Add a native command
1. Declare the command in the matching `engine/composition/commands/*.def` bundle.
   `engine/composition/commands/catalog.def` lists the command rooms in canonical
   order, including nested telemetry rooms. The DOC-COUNTS `command_bundles`
   field counts `.def` files, including that manifest; it is not a room count.
   Use the manifest instead of a remembered list. Docs said "eight" for months
   after `vault` and `zcode` landed, and the flat glob alone silently stopped
   being the whole catalog once the telemetry bundles moved into
   `engine/composition/commands/telemetry/`.

   Adding a bundle means adding it in **two** places: once in
   `engine/composition/commands/catalog.def`, which the spec table and the
   handler table in `engine/composition/src/command_catalog.c` and the
   describe-budget helper all expand, and once in `tools/gen_api_reference.c`.
   Miss the second and the commands work but never appear in
   the generated command reference (`build/gen/API_REFERENCE.md`); `check-catalog-rooms` fails on that mismatch by name.
   Give it a name, transports (`ZCL_COMMAND_TRANSPORT_NATIVE`), and a handler
   symbol.
2. Implement the handler in the matching
   `engine/controllers/src/*_native_handlers.c`. Must set an error body on
   failure (never bare `return -1`).
3. The command registry loads every `.def` bundle at startup; there is no
   central per-command registry file to edit.
4. `tools/lint/lintc/gate_tree_walk.c` HARD-fails any leaf whose
   `semantics` argument is empty. Write a real one-line semantics string or
   `make lint` rejects the command.

   Worked example of a plan/commit mutating leaf plus its read leaf, with
   the probe half split into a second TU to keep each near the file-size target:
   `app shop init` / `app shop status` — leaf rows in
   `engine/composition/commands/store.def` (branch row in `app_features.def`),
   handlers in `contexts/market/controllers/src/shop_native_handler.c`, datadir-local
   probes in `contexts/market/controllers/src/shop_native_probes.c`. The slice-C
   evidence readout `app shop reputation` (provable facts only over
   `<datadir>/zcode`; absent evidence reads `no_record`, never a zero)
   lives in `contexts/market/controllers/src/shop_native_reputation.c`. The slice-D
   buyer demand board `app shop want post|list|status|cancel|review`
   (signed shop_want.v1 ads — declared terms, never escrow; the
   `shop_wants` projection from schema v66; moderation visibility
   identical to moderated market offers) lives in
   `contexts/market/controllers/src/shop_native_want.c` with the codec + AR model in
   `contexts/market/models/src/shop_want.c`.

### Add a reducer stage (Job)
1. `engine/jobs/src/STAGE_stage.c` with `stage_exec()` returning <!-- doc-path-ok: STAGE is a placeholder -->
   `ADVANCED`/`BLOCKED`/`IDLE`/`FATAL`.
2. Persist the cursor in `consensus.db` keyed by stage name (re-run at same
   cursor = no-op).
3. Wire into the pipeline in `engine/composition/src/boot_refold_staged.c` (or `boot.c`).
4. E5 gate (`check-typed-blocker`) enforces advance-or-block.

Stage order and per-stage contract: see
[HOW_THE_NODE_WORKS.md](../node/HOW_THE_NODE_WORKS.md) and
[CHAIN_AUTHORITY.md](../node/CHAIN_AUTHORITY.md) for chain-state authority.

### Change a reducer stage
1. Locate `engine/jobs/src/STAGE_stage.c`; edit the advance path or the <!-- doc-path-ok: STAGE is a placeholder -->
   `blocker_set()` path.
2. If touching validation rules, verify against the `core/consensus/`
   predicates — and note that `core/` is byte-sealed (§1): an edit there needs
   `make core-unseal REASON="…"` before `make lint` will pass.
3. Run `make lint` (`check-consensus-parity`) + the `test_reducer_*` suite
   (`tests/harness/src/test_reducer_*.c`) before shipping.
4. Consensus parity is inviolable — never ship a consensus change to
   z23 first.

### Add a lint gate
Gates live in **two** directories and neither is deprecated:
`tools/lint/check_*.sh` and `tools/scripts/check_*.sh` (roughly half each).
Rule of thumb: put it in `tools/lint/` if it sources `tools/lint/gate_lib.sh`;
put it in `tools/scripts/` if it is also runnable standalone as an operator
tool (`check_consensus_parity.sh` lives there). Native gates such as
`z23-lint check-domain-purity` live in `tools/lint/lintc/`. Either way,
add it as a dependency of the `lint` target in the `Makefile`.

RATCHET gates compare against a baseline file (e.g.
`honest_witness_baseline.txt`, `no_raw_sqlite_in_controllers_baseline.txt`).

**Every new gate needs a fail-loud floor.** A gate whose scan set goes empty
(directory renamed, glob stops matching) reports CLEAN and nobody notices —
the former shell domain-purity scan was one `find domain …` away from exactly that. Call
`gate_require_scanned <n> <min> <gate-name> "<what was empty>"` from
`tools/lint/gate_lib.sh`, as `z23-lint check-command-contract` does.

---

## 3. The agent surface

Discover registry-backed commands with `build/bin/z23-dev discover help`,
`build/bin/z23-dev discover search <query>`, and `build/bin/z23-dev discover schema
<leaf>`. The [native command interface](NATIVE_COMMAND_INTERFACE.md) describes
the contracts; [AGENT_API.md](../agent/AGENT_API.md) also covers legacy flat
commands and the local MCP adapter. Check the target and the command's actual
write authority before acting.

### Enumerate before you guess

Use `make t-list` for registered tests and `build/bin/z23 code guide <path>`
for ownership and focused-test suggestions. The diagnostic descriptors live in
`engine/controllers/include/controllers/diagnostics_dumpers_*.def`.

### Start here

Use [DEVELOPING.md](DEVELOPING.md) for the maintainer loop and
[AGENT_ARCHITECTURE.md](../agent/AGENT_ARCHITECTURE.md) for feature architecture.
Use the registry and schemas for current commands instead of copying a catalog.

### Catalog and primitives (prefer these over a new bespoke command)

Find the current diagnostic and command surfaces through native discovery and
[AGENT_API.md](../agent/AGENT_API.md), including legacy compatibility routes.

### Escape hatch

Consult the legacy interfaces in [AGENT_API.md](../agent/AGENT_API.md) when a
registry-backed leaf does not cover a task.

### REST API versioning

`/api/v1` is the versioned REST base; `/api` is a compatibility base. Route
metadata lives in `engine/controllers/src/api_controller_routes.c`; service
operation bindings live in `engine/controllers/src/api_controller_service_operations.c`.
Keep route and OpenAPI contracts consistent with their C-owned definitions and
cover changes in `tests/harness/src/test_api.c`. Service-operation member routes
are read-only metadata unless a separately authenticated write surface is added
and tested. Application reads use chain-derived projections; writes must not
bypass consensus or custody authority. Served-height reporting uses
`api_served_tip_height()` rather than an endpoint-specific cursor.

### Node target gotcha

Confirm the selected binary, datadir and RPC target before issuing an operator
command. The development and canonical lanes have different authority.

### Add state introspection (no new command needed)

Implement the subsystem's dump function and add its descriptor to the relevant
`engine/controllers/include/controllers/diagnostics_dumpers_*.def` domain file;
`diagnostics_dumpers.def` aggregates them. The registry builds its table from
those descriptors. Follow the existing descriptor macros and cover the new
surface with its focused test.
<!-- claim: symbol-present DIAG_LOCAL engine/controllers/include/controllers/diagnostics_dumpers_sync.def -->
<!-- claim: symbol-present DIAG_SERVICE engine/controllers/include/controllers/diagnostics_dumpers_sync.def -->
<!-- claim: symbol-absent DIAG_LOCAL engine/controllers/include/controllers/diagnostics_dumpers.def -->

---

## 4. Build / test / deploy

### Reading a test result

Use `make t-list` to find registered groups and `make t-fast-exact ONLY=<group>`
for one exact focused group. Never run `test_zcl` directly. Check the suite's
`groups_ran`, `groups_cached`, `groups_failed`, and `self_skips`; a cached
success with no groups run is not fresh execution evidence. Use the admitted
host and proof routes in [DEVELOPING.md](DEVELOPING.md), and the build and
platform details in [BUILD.md](BUILD.md).

### Boot stages (`platform/modules/util/include/util/boot_phase.h`)

Boot phase definitions live in the named header; the composition root wires the
runtime stages.

### Recovery / deploy doctrine

Use an isolated fixture or copy for recovery proof; preserve canonical datadirs
and custody. A successful boot is not evidence that H* advances. Follow
[SYNC.md](../node/SYNC.md) for recovery and [RUNBOOK.md](../RUNBOOK.md) for
operator procedures. Consensus validation is against the chain and the sealed
consensus contract.

### Frozen vs replaceable

The ownership and safety boundaries are defined by [AGENTS.md](../../AGENTS.md)
and the [framework](../commons/FRAMEWORK.md). Changes to sealed consensus
require the explicit unseal procedure.
