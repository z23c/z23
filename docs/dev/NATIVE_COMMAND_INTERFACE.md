<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Z23 native command interface

This page defines interface contracts. The running binary owns command
availability, inputs and schemas; use discovery for the implemented surface.

## 1. Discover the current interface

```sh
z23 discover help
z23 discover search sync
z23 discover describe core.sync.diagnose
z23 discover schema core.sync.diagnose
```

Read only the branch needed for the current task. The generated catalog is
build output: `make docs-api-reference` writes `build/gen/API_REFERENCE.md`.

## 2. Authority boundaries

Core owns consensus, custody and chain mutation. Apps consume capabilities.
The public App ABI exposes no consensus mutation, raw SQL, filesystem, socket,
private-key, peer-state, boot or process capability.

## 3. Command grammar

The canonical form is:

```text
z23 [global-options] <branch> [sub-branch ...] [leaf-options]
```

Use `discover describe` and `discover schema` for the selected leaf.

Normative behavior:

- Invoking a branch returns only that branch and its immediate children.
- Invoking a leaf executes it.
- `help [path]` describes one branch or leaf.
- `search <text>` returns at most five ranked paths.
- Stable machine IDs use dots, for example `core.chain.block.get`; CLI paths
  use spaces. A dotted first token (`z23 core.chain.block.get ...`) is
  accepted as the same invocation — the dispatcher splits it into path
  segments before resolution.
- The parser resolves the longest registered command path. Leaf arguments
  cannot be mistaken for command names.
- Named options are preferred. Positional arguments are reserved for a single
  obvious identifier such as an app ID and remain documented in the schema.
- Every leaf normalizes its arguments to one JSON object. Complex arguments use
  `--input='<object>'` or `--input=-` for stdin; convenient typed flags compile
  to the same object. Unknown keys and out-of-range values are rejected before
  side effects. A handler never parses shell syntax.
- Every leaf also accepts `--help` (or `-h`), which prints the leaf's
  `discover.describe` and input `discover.schema` documents and exits 0, and
  `--input-file=<absolute path>`, which reads the same object as `--input`
  from a caller-owned, non-symlink regular file under the same size budget as
  `--input=-`. `--input` and `--input-file` are mutually exclusive.
- A flag value is always joined with `=`: `--name=value`. A bare `--name`
  followed by another word, where `name` is a declared value-carrying input
  key, is refused with `BAD_FLAG` and the hint `use --name=value`; switches
  such as `--help` are unaffected.
- The client target flags `-datadir=DIR` and `-rpcport=N` are also accepted as
  `--datadir=DIR` and `--rpcport=N` on every leaf, with the same meaning. A
  leaf that declares an input of the same name also receives the value.
- Unknown branches fail with nearby valid paths and one executable next
  action; they never fall through to an unrelated RPC method.

Within CLI words and flag names, `-` and `_` are equivalent: `check-offer`
resolves to `check_offer`, and `--dry-run` names `dry_run`. Exact spelling
wins; replies name the canonical path. Dots and word breaks remain exact.
The registry rejects paths, aliases or keys that collide under this folding.
Keys inside `--input` JSON, MCP and RPC payloads remain exact.

Standard response controls are `--view=summary|normal|full`,
`--max-items=<n>`, `--cursor=<opaque>`, and `--budget-bytes=<n>`. Truncation is
always explicit and returns a cursor plus a structured retrieval command.

Stable process exit codes are:

| Code | Meaning |
|---:|---|
| 0 | Passed or accepted |
| 1 | Executed and failed |
| 2 | Invalid input or unknown command |
| 3 | Blocked by a named precondition |
| 4 | Authentication or capability denied |
| 5 | Transiently unavailable |
| 6 | Internal contract failure |

## 4. Command families

Inspect one family at a time:

```sh
z23 discover help core
z23 discover help app
z23 discover help dev
z23 discover help ops
```

Registry declarations own canonical IDs, aliases, policy and schemas. Do not
copy a static command tree into a prompt. Check each leaf for availability
before using it. [The source map](CODEBASE_MAP.md) covers adding a command.

### Rails-like App layout

App manifests and the conventional models, controllers, services, events,
jobs, projections, views and simulation layout are described in
[the source map](CODEBASE_MAP.md). Generated scaffolds are ordinary C.

## 8. Progressive-disclosure responses

### Branch menu

Schema: `zcl.command_menu.v1`. Menus contain immediate children only. They omit argument schemas, aliases,
examples, and transport mappings until a leaf is described.

### Leaf description

Before calling anything you can read its exact contract - inputs, output schema,
risk, cost and time budget:

![z23 discover describe - the typed contract for one command](../assets/z23-term-contract.svg)

Schema: `zcl.command_spec.v1`

Required fields:

- stable path and one-line summary;
- availability: `ready`, `compat`, or `planned`;
- input JSON Schema;
- output schema ID;
- risk, authority, lane scope, mutation, idempotency, and confirmation policy;
- warm latency class;
- one canonical example;
- required Core/App capabilities.

### Execution result

Schema: `zcl.result.v1`. The envelope binds the command, request ID, status,
data schema and bounded data; `next` carries structured follow-up commands.

`status` is one of `passed`, `accepted`, `blocked`, or `failed`. `accepted`
returns a job ID. `blocked` names an external or safety precondition. `failed`
means the command attempted work and failed. `ok` reports whether the requested
operation succeeded; it cannot be true merely because valid JSON was produced.

#### Compact envelope (opt-in)

`Z23_OUTPUT=compact` in the environment of the process that executes a command
leaves `schema`, `command`, `ok`, `status`, `request_id`, `data_schema` and
`data`. It omits `elapsed_us`, `budget_ms`, `elapsed_ms` and `budget_exceeded`,
the `authority` block of an exempt local operator (a bounded agent session
keeps its block, which carries the spend debit), an empty `next`, and the
`reason` of each `next` item (`command` and `input` remain). Any other value
leaves the envelope byte-identical. The Claude plugin sets it on its
`z23 mcp serve` launch. Two places strip it so a parent that parses a child
reply always reads the default shape: the capture spawn helper
(`zcl_spawn_capture*` and the evidence capture in `util/spawn.h`; the detached
and pty spawn paths still inherit it) and the environment the land
self-upgrade trial builds for its `dev land drive` child
(`dl_su_environment`, whose parser requires a reason on every `next` item).
The `windows-acceptance` make recipe runs the Windows binary from the make
shell, so there the variable is controlled by whoever invokes make; the helper
does not protect it.

### Error result

Schema: `zcl.result.v1` with `ok=false` and an `error` object

Errors contain:

- stable code;
- short message;
- bounded evidence;
- whether anything mutated;
- retryability, phase, blockers, and a durable failure artifact ID;
- one primary structured, executable next command and at most two alternatives.

No error returns a prose-only recovery essay or a silent nonzero exit.

Authority metadata must be complete before an envelope is successful. An
allocation failure while preparing or copying required authority fields is a
serialization failure, even when the JSON helper returns a partial value.
When the handler reports `mutated=true`, serialization failure preserves that
marker and requires inspection of preserved artifacts; it never grants
permission to repeat the operation. A response that cannot fit still returns
a nonzero exit.

For the resolved `fleet.steer.wiki-write` leaf only, trusted handler states
`committed`, `committed_receipt_unavailable`, `retained_replay`,
`retained_replay_receipt_unavailable`, and `outcome_unknown` survive both
ordinary errors and allocation-free serialization fallback. `effect_outcome`
distinguishes committed history, retained replay without a new append, and
unknown outcome. The legacy `mutated` field means a possible new effect for
unknown outcomes; it does not establish a commit. Reconcile the same
`request_key` rather than issue a new key. Caller JSON and markers from other
leaves cannot acquire these recovery semantics. This preserves handler
observations under existing RPC trust, not independently pinned signer identity.

## 9. Token and payload budgets

Default compact JSON budgets are part of the interface contract:

| Response | Maximum default payload |
|---|---:|
| Root menu | 1,200 bytes |
| Branch menu | 1,600 bytes |
| Leaf specification | 2,400 bytes |
| Status | 2,048 bytes |
| Error or blocker | 2,048 bytes |
| Ordinary result | 4,096 bytes |
| List page | 8,192 bytes or 20 items |
| Search | 5 matches |

Large results remain bounded with `--view=full`; follow the returned cursor to
continue. The singular `--field=...` selects fields from the current returned
page and cannot recover fields omitted from that page.
<!-- claim: symbol-present nc_project_fields_data_budget tools/command/native_command_bridge.c # bounded field projection -->
<!-- claim: symbol-present nc_main_apply_field_selection tools/command/native_command.c # selection of returned fields -->
Legacy RPCs that return a top-level array are normalized as
`data.items` plus a typed `data._page`; empty arrays remain valid results.
Default responses omit nulls, defaults, redundant aliases, repeated
descriptions, and transport metadata.

`loop events` and jobs emit JSON Lines. A heartbeat is small and periodic; unchanged
state is not re-emitted.

### Input budgets

Input is bounded per key, not globally. `zcl_command_registry_input_str_max()`
(`engine/modules/kernel/src/command_registry.c`) is the single source of truth: a string
key nobody has ruled on may carry 4,096 characters, and a key that carries a
hex-encoded wire object gets twice that wire's own maximum, so the two can
never disagree.

| Input key | Maximum characters | Derived from |
|---|---:|---|
| `manifest_hex` | 2,097,152 | `2 × VCS_PACKAGE_MANIFEST_MAX_WIRE_BYTES` |
| `recipe_hex` | 524,288 | `2 × VCS_PACKAGE_RECIPE_MAX_WIRE_BYTES` |
| `release_hex` | 2 × the release envelope maximum | `VCS_PACKAGE_RELEASE_MAX_WIRE_BYTES` |
| any other string key | 4,096 | the default — no key is unbounded |

The whole `--input` document is read against
`zcl_command_registry_input_budget_bytes()`, which sums the leaf's own
declared keys and never drops below 16,384 bytes. A leaf that declares only
short keys therefore keeps the small frame it has always had. Over-limit input
is refused before any side effect: `INVALID_INPUT` naming the key, its length,
and its limit for a single oversized value, `BAD_INPUT` naming the leaf's byte
budget for an oversized document.

Linux caps one argv string at 128 KiB, so a document past that size must be
piped in as `--input=-` rather than passed as `--input='{…}'`.

## 10. Output modes

- Non-TTY default: compact JSON.
- TTY default: small tree or readable table.
- `--format=json`: compact JSON regardless of TTY.
- `--format=pretty`: indented JSON.
- `--format=tree`: human tree for menus.
- `--format=jsonl`: streams only.
- `--quiet`: data only when a stable leaf payload makes that unambiguous.

Machine status and errors go to stdout as one valid JSON value. Diagnostic
process logs go to bounded artifacts and are referenced, not dumped into the
LLM context.

## 11. Search and context focus

`search` uses registry-owned names, summaries, aliases, tags, synonyms,
capabilities, error codes, and keywords. It is local and deterministic; it does
not call a model or the network. Results are ranked and include the bounded
reason each path matched.

Search results contain only path, one-line match reason, risk, and latency.
An LLM then asks `help <path>` for the selected leaf. This preserves context
focus and makes command discovery reproducible.

Each major branch has its own declarative C definition under
`engine/composition/commands/`. Menus and command specifications carry a registry digest. An LLM may cache a
branch and skip rediscovery while that digest is unchanged.

## 12. Registry as the single source of truth

Every command is declared once. Registry metadata is typed, not free-form:
canonical ID and version, aliases, summary, tags/synonyms, input/output schema
IDs, layer, effect, authority, availability and reason, handler, allowed lanes,
required capabilities, deterministic/reversible/idempotent flags,
confirmation policy, sync/job/stream mode, latency class, cost/rate class,
transport bindings, and deprecation replacement.

Effect and cost are independent: a read-only SQL query or replay can be
expensive, while a local App-state write may be cheap.

The registry generates or validates:

- native CLI dispatch;
- shallow menus and search;
- leaf input schemas;
- human help;
- REST/OpenAPI bindings where permitted;
- compatibility aliases;
- documentation and contract tests.

Business logic never lives in a CLI or REST adapter. Both call
the same typed C handler.

## 13. Risk and authority

Every leaf declares:

- risk: `read`, `app-write`, `wallet`, `core-recovery`, `destructive`, or
  `dev-mutation`;
- scope: `local`, `node`, `dev-lane`, or `offline-copy` — `offline-copy`
  leaves take an explicit `--datadir=<path>` and open that datadir's SQLite
  stores directly (no node contact, no RPC), so they answer for a STOPPED
  or COPIED datadir: `core.storage.query.offline` (a SELECT-only query
  against `--datadir`'s `node.db`) and `core.sync.frontier.offline` (H* —
  the L0 reducer frontier fold — against `--datadir`'s consensus.db/
  progress.kv). Both are implemented in
  `tools/command/native_offline_query.c`;
- authority: `public`, `operator`, or `owner`;
- allowed lanes;
- whether it is idempotent;
- whether it supports dry-run;
- confirmation policy.

Externally visible mutations require an idempotency key. Reusing the same key
and normalized input returns the original result; reusing it with different
input is a conflict. High-risk commands use a plan/commit handshake: the plan
returns an expiring intent ID and effect digest bound to the exact target,
arguments, generation, lane, and optimistic preconditions such as tip hash or
state version. Commit requires both values. A changed target invalidates the
intent. There is no generic `--force` or English `yes` confirmation.

Successful mutations return an effect ID and, when reversible, a rollback ID.

### Agent spend grants (`ZCL_AGENT_SESSION`)

An operator can mint a bounded spend grant (`vault.session.create`) and hand it
to an agent, which presents it per-invocation as `ZCL_AGENT_SESSION`. Every
dispatch then carries an `authority` block naming `policy: bounded | exempt`,
the redacted grant, and what it debited. While a grant is presented the
dispatch gates **default-deny the money surface**: the leaves the policy
understands are capped (per-tx, rolling window, recipient allowlist) and
everything else touching the wallet capability — key export, wallet backup, key
import, and the grant surface itself — is refused outright. Full contract:
[`docs/work/agent-spend-policy-design.md`](../work/agent-spend-policy-design.md).

**This is a bound, not a sandbox.** The grant lives in the agent's own
environment, so the same agent can run with it unset and be the unbounded local
operator; and it holds the datadir, so it can call `sendtoaddress` over
JSON-RPC below the kernel entirely. Confining an agent is an OS-level job — a
separate uid without read access to the RPC cookie, or a wrapper binary that
injects the grant and refuses to exec anything else. What this layer gives you
is the bound a cooperating agent runs under, plus an auditable record of what it
did.

Local development commands are never registered as node RPC or REST
methods. Remote input cannot gain authority over a checkout, compiler, test
runner, generation loader, or service manager.

## 14. Jobs and long-running work

Work expected to exceed roughly 500 ms, or unable to satisfy its declared
foreground latency class, supports asynchronous execution and returns
`accepted` with a job ID. It is managed through:

```text
ops jobs list
ops jobs status <id>
ops jobs wait <id>
ops jobs events <id>
ops jobs log <id>
ops jobs cancel <id>
```

Jobs persist source/build identity, seed, arguments, lane, progress marker,
failure capsule, and next action. Polling a job never restarts it.

Streams are NDJSON only: an initial hello names schema, cursor, and heartbeat;
ordered events carry sequence and kind; a terminal event closes the stream.
`--after=<seq>` resumes. Lost history emits an explicit gap event. Backpressure
is bounded, and compiler/test logs never mix with protocol stdout.

## 15. Agent transport

The typed native command registry is the sole local agent and operator
interface. REST remains a read-only public view for web clients.

## 16. Compatibility

Existing native commands and RPC methods become aliases pointing
to registry command IDs. They do not retain duplicate handlers or schemas.

Compatibility responses include a bounded `canonical_path` and deprecation
phase. Aliases remain until callers and docs migrate, then are removed in a
versioned release. Consensus and wallet semantics never change as a side effect
of interface migration.

## 17. Development procedure

Follow [Developing](DEVELOPING.md) for ownership, focused proof, review and
native landing. Runtime activation has its own explicit authority boundary;
a watcher, source edit, background proof or environment switch does not grant
publication authority. See [hot swap](HOTSWAP.md) for the eligible runtime
surface and [Forward plan](../work/FORWARD_PLAN.md#now) for current context.

## 23. CLI UX contract (implemented, frozen surface)

This section defines the implemented CLI output contract.

**Brief line.** `z23 core status brief` prints exactly ONE line, <=200 bytes,
stable `key=value` pairs separated by single spaces, no JSON braces:

```
hstar=3176325 gap=0 peer_best=3176325 sync=synced blocker=none blocker_age=unknown conditions=0 peers=8 rss_mb=512 swap_mb=0
```

Fields (frozen names, always present, `unknown` when the underlying RPC
didn't answer — never a fabricated zero): `hstar` (the provable tip, same
value `getblockcount` serves), `gap` (validated header tip minus `hstar`),
`peer_best` (max peer-advertised height, untrusted hint), `sync` (the sync
state machine's state), `blocker` (the headline blocker/gate id — may be a
posture gate that outranks the registry, `none` when nothing is blocked),
`blocker_age` (seconds, suffixed `s`), `conditions` (active self-heal
condition count), `peers` (connected peer count), `rss_mb` (node RSS),
`swap_mb` (node swap, the swapped-out MiB `rss_mb` alone hides). All
ten are read from ONE flat JSON body (`core.status.brief` /
`zcl_native_status_brief_body`) — the field selector below reads the same
body; there is no second data path.

Two further fields appear **when the node exports the typed-blocker-registry
summary** (omitted, never zero-fabricated, on older nodes): `blockers` (count
of active typed blockers) and `blocker_head` (the registry's dominant blocker
id). Both come from the **same authority** as `z23 dumpstate blocker`
(`blocker_snapshot_all` + `blocker_select_dominant`), so the compact brief and
`dumpstate blocker` can never name disjoint blockers even when the headline
`blocker=` is a higher-priority posture gate.

Four more fields surface the node's **trust tier** — the operational-vs-
sovereign split (`controllers/sovereignty_controller.h`) — again omitted
(never fabricated) on a node that predates them: `tier` (`bare` |
`release_assisted` | `sovereign`), `install_height` (the snapshot/checkpoint
height the node started from, if any), `verified_height` (how far the
background full-history validation walk has independently confirmed forward
from `install_height`), and `capabilities_locked` (a comma-joined subset of
`mint`, `wallet_spend`, `export_bundle` currently denied by that tier — empty
when nothing is locked). These come from the `agent` RPC's OPTIONAL
`trust_tier` sub-object (schema `zcl.trust_tier.v1`) and `security_posture`'s
own heights, so `z23 status` and `z23 dumpstate sovereignty`
can never disagree on the trust posture.

**Field selector.** `z23 status field=<k1,k2,...>` and
`z23 dumpstate <subsystem> field=<k1,k2,...>` print ONLY the named
fields, one `key=value` line each, in the order requested:

```
$ z23 status field=gap,primary_blocker
gap=0
primary_blocker=none

$ z23 dumpstate reducer_frontier field=hstar,served_floor
hstar=3176325
served_floor=3176325
```

`status field=...` selects out of the same flat real-money journey body as its
one-line render (including `node_healthy`, `synced`, `wallet_ready`,
`can_receive`, `can_send`, `spendable_zat`, `pending_zat`, `reserved_zat`,
`error_code`, and `next_action`). `core status brief field=...` selects the
chain-only fields (`hstar`, `header_height`, `gap`, `peer_best`, `sync_state`,
`serving`, `healthy`, `peer_count`, `primary_blocker`, `blocker_age_s`,
`active_conditions`, `rss_mb`, `swap_mb`, `tip_advance_age_seconds`).
`dumpstate <subsystem> field=...` selects out of
that subsystem's own `.state` object (whatever top-level keys that subsystem
publishes — see `dumpstate <subsystem>` with no `field=` to see them all).
An unknown field name is a typed error (below) naming the bad field and up
to 12 known field names; nothing is printed on partial failure. `field=` also
works as a normal dashed flag (`--field=a,b`) on any native registry leaf.

**Bare `key=value` words.** Besides `field=`, a bare word `ident=value` is a
named input exactly like `--ident=value` (same typing, duplicate and range
checks) when the resolved leaf declares `ident` and either every positional
slot is already filled or the next unfilled slot is `ident` itself, for
example `z23 plugin call name=hello stdin=abc`. Any other word stays
positional, so `z23 ops logs level=error` still searches for that text; the
one literal that changes meaning begins with its own slot name and `=`, and is
written `--K=K=value`.

**Terse by construction.** `status` always uses the bounded money-journey
body. Its default one-line render is at most 320 bytes and ends with the exact
`next_action`; control whitespace is collapsed so an action cannot inject a
second output line. An unexpectedly oversized action is never rendered as a
partial command; the line directs the operator to `z23 status --format=json`
instead. `--format=json` returns the same fields in `zcl.result.v1`.
When a typed node blocker owns the verdict, `next_action` is
`z23 core sync blockers` — inspect the named blocker. It does not send the
agent into snapshot surgery. The transient `review_required_progress_store_busy`
blocker instead sets `retryable` and directs a read-only `z23 status --format=json`
retry. All `review_required_*` postures set
`owner_review_required` so agents do not treat inspection as permission to
mutate the live datadir. `z23 ops snapshot` remains the composite diagnostic
when an operator asked for it.
The strict chain-only
brief is `z23 core status brief`; the large diagnostic document is explicit as
`z23 core status --format=json`.
`ZCL_BRIEF=1` remains only as a compatibility formatting option for raw
`dumpstate` output.

**No-arg entry point.** Bare `z23` (zero arguments — the real node
service never invokes the binary this way; `platform/deploy/z23-node.service`
always passes `-datadir=`/`-rpcport=`/etc.) prints the brief line plus one
suggested next command, never a wall of text:

```
$ z23
node=healthy synced=yes wallet=ready receive=yes send=no spendable_zat=0 pending_zat=0 reserved_zat=0 blocker=NO_SPENDABLE_BALANCE
next: z23 core wallet address new
```

The suggested action comes from the current status journey; inspect the
actual response rather than relying on a copied decision tree.

**Unknown-command diagnostic.** An unrecognized top-level command (confirmed
by the RPC layer, not a version-skew symptom) prints one typed error line
plus up to 3 "did you mean" suggestions from the existing command-search
index (`discover search`'s own scoring — no new fuzzy matcher) when the
index has a hit:

```
$ z23 statuss
error=UNKNOWN_COMMAND detail=no such command 'statuss' try=z23 discover search statuss
did you mean: core.status core.status.brief ops.state
```

The same failure also arrives as the standard `zcl.result.v1` envelope, so an
agent handles it like every other failure. Top-level typos print it on stdout
after the stderr lines above (which are unchanged); a wrong word under a valid
group (`z23 ops ls`, `z23 core wallet lst`) prints the envelope alone. The exit
code is `2`. `next[]` is computed from the registry (`native_command_suggest.c`,
no network, no new index): up to 3 real leaf commands whose segment is the same
word, a common verb synonym (`ls`->`list`, `rm`/`delete`->`drop`/`revoke`/
`remove`, `get`/`read`->`show`, `new`/`init`->`create`), a prefix, or one edit
away, ranked nearest first; then `discover.search` for the wrong word; then
`discover.help` with the valid group's `path` (or no path for the root) to list
the group's commands. A word with no near match gets only the last two. Only
leaves the registry marks read-only (effect and risk READ) are suggested as
commands; a near match that mutates, spends, signs or destroys appears only as
a `discover.describe` pointer with its path, never as a runnable `next[]`
command or the human `run:` line.

**Error contract.** Every error line this contract introduces follows:

```
error=<ID> detail=<human-readable reason> try=<a concrete next command>
```

`UNKNOWN_COMMAND` (unrecognized top-level command), `UNKNOWN_FIELD`
(`field=` named a key that doesn't exist), `CONNECT_REFUSED`/`CONNECT_TIMEOUT`/
`CONNECT_FAILED`/`RESPONSE_TIMEOUT`/`AUTH_REJECTED` (§25, the raw-RPC
connection taxonomy), and `BAD_FLAG`/`UNKNOWN_PATH` (the pre-existing
registry JSON error envelope, unchanged) are the codes in use. Exit codes
follow the existing contract (§13/`enum zcl_command_exit`): `0` ok, `1`
failed, `2` invalid input (unknown command/field), `3` blocked
(`CONNECT_REFUSED` — nothing listening / no cookie), `4` denied
(`AUTH_REJECTED` — wrong cookie for that port), `5` transient
(`CONNECT_TIMEOUT`/`RESPONSE_TIMEOUT` — node busy).

Implementation: `zcl_native_status_brief_render`,
`zcl_native_status_brief_next_command`, `zcl_native_render_field_selection`,
and `zcl_native_render_unknown_command` (`tools/command/native_command.c`) —
one implementation each, called from both the native registry path
(`status`, `--field=`) and the raw-RPC CLI path (`dumpstate ...
field=`, the no-arg entry point, unrecognized commands in `engine/entry/main.c`).

## 25. Auth auto-discovery + connection error taxonomy (E4)

`-datadir=` and `-rpcport=` each default independently (`~/.zclassic-c23`
and `18232`). Passing `-rpcport=<N>` alone without cookie auto-discovery is
ambiguous: the CLI would read the cookie from the *default* datadir and
send it to whatever is actually listening on `<N>` — either nothing
(`Cannot connect`) or a different node (an indistinguishable
`Error: Unauthorized`), with no way for a script to tell those two outages
apart.

**Cookie auto-discovery.** Every node records its bound RPC port next to
its cookie at `<datadir>/.rpcport` (`rpc_http_start`,
`engine/modules/rpc/src/httpserver.c`). When `-rpcport=<N>` is given WITHOUT
`-datadir=`, the CLI scans `<HOME>/.zclassic-c23*` (client-side only, no
network change) for the one sibling datadir whose recorded port is `<N>`
and a readable `.cookie`, uses that datadir, and names it on one loud
stderr line:

```
$ z23 -rpcport=39072 dumpstate reducer_frontier
z23: -rpcport=39072 given without -datadir — auto-discovered datadir /home/op/.zclassic-c23-work (pass -datadir=DIR to target a different instance)
```

An explicit `-datadir=` always wins — auto-discovery only runs when the
operator did not name one.

**Connection error taxonomy.** The raw-RPC CLI path (`dumpstate`,
`getblockcount`, any pass-through method) distinguishes three failure
shapes, each on its own `error=<ID> detail=... try=...` line (§ above) and
its own exit code, rather than one generic message:

| Shape | error ID | exit | Meaning / remedy |
|---|---|---:|---|
| nothing listens at the port (or no `.cookie` at all) | `CONNECT_REFUSED` | 3 | node not running at PORT — start it or point at the right one |
| TCP connects but the node never answers within 10s | `CONNECT_TIMEOUT` / `RESPONSE_TIMEOUT` | 5 | node busy — retry, or check `ops state --subsystem=supervisor` |
| TCP connects, HTTP 401 | `AUTH_REJECTED` | 4 | auth cookie mismatch — pass `-datadir=DIR` for the node actually on that port |

**`status` with no live default node.** The bare `z23 status`
command, with no `-datadir=` and no cookie at the resolved default datadir,
prints a `zcl.cli_local_instances.v1` JSON document listing every sibling
`~/.zclassic-c23*` instance this scan found (datadir, recorded port, and a
bounded TCP probe) instead of a bare failure — one command answers
"what nodes exist on this host", with exit code `5` (transient — the
*default* target has nothing running, but this is not a dead end). `alive_count` counts distinct reachable ports. A reachable port recorded by multiple directories has `state` `ambiguous` for each: the probe cannot identify which directory owns it. Identify the node independently and pass its explicit `-datadir`; port auto-discovery refuses ambiguous matches.

## 26. Terminal human presentation layer (wf/terminal-ux)

Canonical JSON is computed first; the renderer in `tools/command/cli_render.c`
may present it to a human. TTY output uses human rendering unless overridden;
`ZCL_HUMAN=1` forces it, `ZCL_HUMAN=0` or `--format=json` selects JSON.
`NO_COLOR` or `TERM=dumb` suppresses ANSI. Forced human output can include
ANSI on a pipe. Unrecognized schemas fall back to canonical JSON.

The renderer supports command menus, search, descriptions, schemas, state
catalogs, errors, and the allowed state/log trees. Tables cap at 24 rows;
width is bounded to 40–240 columns, and omissions are explicit. Error `run:`
suggestions come from its descriptor table or the envelope’s `next[0]`;
`UNKNOWN_COMMAND` prefers that next action. The one-line status keeps its
bytes apart from optional TTY accents.

Package publication composition uses an explicit local wire entry for internally
derived release, manifest and recipe bytes. It runs the same canonical parsers,
signature, root, chunk, replay and policy checks as native publication commit;
it does not forward to a resident node or confer install or execution authority.
The optional policy day is passed explicitly. `dev.publish.commit` continues to
accept its own signed bundle inputs, without artifact-file selectors. The
forwarding create, use and presentation confirmation leaves accept the existing
mutually exclusive manifest/recipe hex or file+SHA3 representations. Resident
forwarding remains owned by the ordinary publication command adapter.

## Android package preparation

`dev.android.plan` checks a clean registered worktree and inputs for an
unsigned Android package. `dev.android.prepare` starts the same operation using
the native job runner and a unique output directory; `dev.android.status` takes
its job ID and reports progress or observed artifact hashes. Source, node and
selected tool, vendor archive and parameter hashes are observations before and after the build,
not a proof of every intermediate state or of the node source. Status calls the
result `artifact_observed`: APK package identity, alignment and embedded node
bytes still require independent verification. Transfer it and run `aapt dump
badging`, `zipalign -c -P 16 4`, and `unzip -p ... lib/arm64-v8a/libz23node.so |
sha256sum`; compare that digest with `node_sha256` before signing locally with
the existing application key. No signing or installation occurs remotely.

A sequential repeat of the same running Android preparation attaches to its
existing job, including after a lost start response. As with generic native job
deduplication, simultaneous starts are not atomic; this is not an exactly-once
guarantee. `next_action` in the response carries the command and full resolved
input; standard `next` is also emitted when its smaller input field can hold it.

## Peer latency samples

`core.network.peers.latency` and `GET /api/latency` report the most recently
completed ping, its minimum and its moving average in milliseconds. A field is
`null` until that measurement exists; it is not a zero-latency observation.
The separate `pingpeer` RPC retains its existing response contract.
