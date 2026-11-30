<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Fleet operation and measured development

Status: implementation contract with partial fixture evidence; complete fleet,
cost and model-quality qualification remains **NOTRUN**.
This document supplies detail for [FORWARD_PLAN.md](FORWARD_PLAN.md), without
changing its priority order or granting execution or publication authority.

## Consolidated operating model

One receiver policy governs each machine's storage, accepted work, execution
and transport. Reuse native task, candidate, action, lease, receipt, CAS and
fleet authorities. A CLI, JSON client, agent or wiki page is an interface to
those authorities, not another scheduler or ownership ledger.

| Subject | Authority |
|---|---|
| Product priorities and permitted scope | `AGENTS.md` and `FORWARD_PLAN.md` |
| Development sequence and exact publication gates | `DEVELOPING.md` |
| Host routes, working-set limits, admission reserves and output lifetime | Installed host operations, storage and worker policy |
| Ownership, current work and accepted evidence | Native task, action, lease, candidate and receipt objects |
| Implemented commands and input contracts | The selected binary's `discover` catalog |
| Human operating explanations | Repository runbooks and the native fleet wiki, with source/evidence references |
| Current resource state | Timestamped native observations with coverage and explicit unknowns |

Host policy remains local. Repository examples do not lower an installed
reserve. Never count a cached remote observation as a current admission check.

### Disk and development lifetime

Before admitting work, identify the actual development filesystem, its
available bytes, configured reserve, expected temporary growth and already
admitted work. Node datadir headroom does not establish development headroom
when those paths use different filesystems. Recheck at admission, including
after a queue wait. Preserve the public node's CPU, memory and I/O priority.

Reuse a sanctioned worktree and one writer per component. Bind each task to
its exact source, editable paths, acceptance, CPU/memory/disk budget and scratch
lifetime. Retain unique source and compact qualification evidence. Retire
completed generated output only after checking active processes, leases,
replacement evidence and the installed archive/restore policy. Measure
reclaimed capacity with filesystem free blocks, not summed directory sizes.
Keep useful toolchains and current artifacts warm. Function/island capsules,
native binding, distributed ThinLTO and QEDC emission remain bounded
experiments until measured.

The installed `devbuild --wait` is the current host admission entry. It is
not proof that Z23 already implements unified storage reservations. Extending
native admission must preserve that policy and prove concurrent admission,
queue-time rechecking, exhausted-reserve refusal, cancellation and recovery
before replacing the existing entry.

### Execution and connection choices

| Choice | Purpose | Qualification boundary |
|---|---|---|
| Confined native process | Avoid CPU emulation for permitted host workloads | Exact artifact, filesystem scope, child-process policy, network capability, limits and cancellation |
| Hardware-virtualized guest | Guest kernel isolation on compatible hosts | Actual host support, guest image, device policy and recovery |
| Emulated RISC-V guest | Explicit guest environment across supported host architectures | Exact kernel/disk inputs, entropy, device byte route, limits and restart evidence |
| Direct authenticated peer route | Reach an explicitly authorized receiver | Pinned peer identity, scoped grant, freshness, revocation and exact-object transfer |
| SSH tunnel | Carry authorized traffic through an SSH connection | Negotiated algorithms, pinned identities, permitted forwarding target and reconnect behavior |
| Embedded Tor route | Reach a receiver through the node's onion transport | Persistent onion identity, descriptor publication, reachable stream and the same application authorization |

These are composable policy choices, not claims that every combination is
implemented. Select a qualified protected execution path; never fall back to
unprotected execution. A network route grants neither shell execution nor
wallet, consensus or deployment access. A Tor route must not silently fall
back to clearnet when policy requires onion transport.

Reuse `ops.mesh.terminal` for native terminal access. Its existing worker
launches the granted FreeBSD shell on a PTY, with Linux Landlock/seccomp,
filesystem scope, byte/lifetime/idle limits and process-group cleanup.
The terminal profile permits bounded fork/exec but denies sockets. It is
not an OpenSSH server and does not provide arbitrary networked development.
macOS is refused by that worker. The Windows unconfined opt-in is not a
qualified protected path and must not be used under this fleet contract.

The separate `app.run.confined` package runner denies child processes and
networking; keep its policy unchanged. Reuse the terminal owner and platform
sandbox interfaces for new qualified execution options. Native OpenSSH
integration, wider development capabilities and protected macOS terminal
execution need their own acceptance. The emulated guest remains distinct;
host terminal access cannot substitute for guest-route acceptance.

Post-quantum key exchange can operate in native or guest OpenSSH. Record the
negotiated algorithm and reject forbidden downgrade. Key agreement,
authentication, endpoint confinement and guest identity protection are
separate claims. Compare native and guest startup, command latency, transfer
throughput, CPU, memory and complete accepted-task cost under matched policies
before claiming a measured performance advantage.

### Keyboard-controlled fleet terminal

The primary interactive fleet console is a live terminal dashboard backed by
native Z23 APIs. A browser console may reuse those APIs later. This is an
implementation contract, not a delivered interface. Do not add a second
scheduler, SSH polling daemon, task database or per-project dashboard.

The same fleet view covers Z23, QEDC and gate_computer. Native task and lease
objects own work; the dashboard groups those objects by project, machine and
component without moving source or changing ownership merely to organize rows.

Discover membership through the native admitted roster and authenticated peer
observations. Do not hard-code hostnames, machine counts, addresses, capacities
or platform capabilities. A newly paired Windows node must appear through the
same paginated discovery path; show pending admission separately from usable
capacity. Read versioned capability and resource observations with provenance
and expiry. Enable only operations the receiver actually advertises and
authorizes; the OS name alone never qualifies execution or transport.

| View | Information and permitted interaction |
|---|---|
| Fleet | Admitted machines, connection state, last observation, exact running source/artifact identity and platform |
| Connections | Z23-native, host SSH or guest route; peer identity, negotiated key exchange, primary/backup paths, refusal and recovery evidence |
| Development | Project, task, owner, leased paths, exact base, phase, admission hold, candidate, review and acceptance references |
| Storage | Filesystem and path scope, available bytes, local reserve, admitted growth, active output and proposed retirement with restoration evidence |
| Evidence | Selected action, receipt, bounded logs, missing observations and the relevant wiki procedure |

Keep a persistent footer with refresh state, observation age, selected machine
and help. Use arrows or j/k to move, Tab/Shift-Tab to switch panes, 1–5 to
switch views, Enter for detail, Esc to return, / to filter, r to request a
bounded refresh, ? for help and q to quit. These bindings are acceptance
targets, not commands supported by the current binary. Selection remains bound
to stable identity when sorting or updates move a row. Closing the dashboard
does not stop fleet services, workers or the user's task.

Render the first available snapshot immediately. Refresh work asynchronously
with bounded outstanding requests, timeouts and backoff; failed peers must not
block input or healthy peers. Consume the existing resumable telemetry feed
where applicable. Preserve cursor, epoch, gap, dropped-record and coverage
fields; resnapshot after a gap or epoch change. An unchanged feed is not a
fresh remote observation. Distinguish fresh, stale, unreachable, unavailable
and unpaired; never replace missing measurements with zero or healthy.

Target local key-to-render latency below 100 ms and observation-to-display
latency below 2 seconds on the measured reference fleet. Record actual sampling
and network delay separately; these are unmeasured targets. Show pagination
and omitted machines rather than silently presenting a partial fleet as whole.

Treat remote labels, errors and log excerpts as untrusted display data.
Escape terminal control sequences and bound text before rendering so a peer
cannot forge prompts, selection or status. An explicitly attached shell uses
its own terminal protocol and is not rendered as dashboard text.

Actions use existing receiver-owned plan/commit, task, action and receipt
interfaces. Render exact target identities, scope, preconditions and expected
effects before commit. Recheck authority and generations at the receiver.
Repeated keys and lost acknowledgements reconcile one action identity; they do
not dispatch duplicate work. Opening or refreshing a view never starts a
worker, installs a service, deploys a binary or deletes output. Cleanup retains
the storage contract and a verified restoration path.

#### Z23-owned connections on Windows

The normal setup is install Z23, pair the machine, then connect through Z23.
It must not require users to install or configure host OpenSSH, sshd,
~/.ssh/config, platform tunnel scripts or a separate monitoring agent.
Installation may still need explicit OS networking permissions. Keep
credentials local, grants revocable and route policy receiver-controlled.

Reuse the C23 zssh engine, mesh transport and platform adapters. Its hybrid
ML-KEM-768 plus X25519 engine is not a deployed service: production session
ownership, guest integration and persistent reconnect/rekey remain separate
work. An existing native mesh tunnel is not evidence of negotiated SSH or
post-quantum protection. Host OpenSSH remains visibly identified as a bootstrap
fallback until the native path qualifies. Never silently weaken required
post-quantum key exchange or onion-only routing to keep a row green.

Transport and execution are independent choices. A connection grants no host
shell; protected native, virtualized and emulated execution need their own
acceptance. Qualify real Windows operation as well as Linux and macOS; a
cross-compile is not runtime evidence.

#### Delivery and acceptance

1. Bind the five views to existing paginated observations and canonical work
   objects. Add missing development-volume scope or coverage through existing
   native telemetry owners. Keep unavailable fields visible.
2. Implement the C23 terminal client with shared platform input, resize and
   terminal-restoration adapters. Qualify navigation, filtering, stable
   selection, cancellation, Ctrl-C, small terminals and restoration on exit.
3. Qualify Z23-owned connection setup and identity prerequisites; demonstrate
   exact-object transfer in both directions without host SSH configuration,
   wrong-key and downgrade refusal, revocation, restart and independently
   interrupted backup routes. Guest and Tor paths retain separate receipts.
4. Enable transactional controls only as their existing native service
   acceptance passes. Test stale grants, concurrent changes, duplicate keys
   and lost acknowledgements before exposing an operation as available.
5. Measure the live UI under delayed/offline peers, feed gaps, node restart,
   pagination and disk pressure on each supported platform. Retain exact
   source/platform/policy receipts and measured latency; do not infer
   completion from a static layout or fixture-only result.

This is a dependency sequence within the forward plan's visibility and
transactional-operation work, not an alternative mission queue. The initial
source inventory and unmeasured acceptance are recorded in
[the terminal contract evidence](https://github.com/z23c/z23/blob/75b6366834ef81efc79215da8607e754160266d2/docs/experiments/FLEET_TERMINAL_CONTRACT.md).

### Native JSON monitoring and wiki

The commands and the table of existing monitoring interfaces, with what each
establishes and does not establish, are in the
[fleet operator guide](../agent/FLEET.md#health-and-vitals).

An instant fleet answer is a bounded local projection. Each host row must
identify observation time, age, source, filesystem scope, policy identity,
coverage and missing data. Stale, unreachable and unavailable remain distinct;
none becomes zero usage. Traverse pagination and expose omitted rows.

The remaining integration acceptance is fresh collection and replication for
every admitted host, verified mapping to development filesystems and reserves,
and bounded read latency under missing peers. Exercise full disk, stale
replica, disconnected peer, duplicate delivery and restarted collector cases.
A passing command schema or local sample does not qualify that fleet path.

Keep wiki procedures short and link the owning contract, exact command schema
and retained evidence. Publish no private credentials or endpoints. Record
implementation limits rather than teaching a workaround that weakens them.
The wiki is a learning aid; live observations and native receipts remain the
source of operational truth.

## Mission capsule

| Field | Contract |
|---|---|
| NORTH STAR | Minimize total cost per accepted development task while preserving receiver authority and public-node priority. |
| USER OUTCOME | Explain each task's measured consumption and choose a qualified, less expensive complete workflow. |
| CURRENT BASELINE | Source inspection at `b32824a5616c96e40e4bb66398a032b1973e37fa`; no cost, accuracy, route or fleet runtime qualification. |
| OWNED SURFACE | Existing engine receipts, usage importer, worker executor, Codex recovery contract, canonical task model policy and their projections. |
| INVARIANTS | Unknown is not zero; an acknowledgment is not acceptance; uncertain effects are reconciled; no authority comes from a projection. |
| ACCEPTANCE | Accounting conservation, production-caller crash tests, paired accuracy qualification, complete workflow efficiency and twenty three-host lifecycle cycles. |
| CONTINUATION QUEUE | Passive accounting; reconciliation and shadow routing; executor fixtures; budgeted model and cache qualification; granted publication. |
| ESCALATE ONLY IF | Required host admission or receiver authority is unavailable, a spend budget is missing, or a repository escalation boundary is reached. |

Initial operation observes explicitly mapped, already-authorized Codex sessions.
It does not set goals, send turns, launch sessions, purchase credits or publish.
No dollar cap, model entitlement, server readiness or savings is assumed.
Automatic execution requires finite budget and deadline policies and completed
qualification.

## Source baseline and ownership

Inspect the selected candidate and live command schemas before implementation. Reuse existing task, action, lease, receipt, CAS and provider authorities. Imported transcripts remain inert and private; shared objects carry only bounded metadata and authorized evidence references. Historical source observations are retained in [the earlier plan](https://github.com/z23c/z23/blob/901fb265fd4b7b3b86d91dd3537f7bb9238614d3/docs/work/AGENT_FLEET.md#source-baseline-and-ownership).

## Cost-driven implementation architecture

Extend the existing ActiveRecord models and native services. Use command and
external tool responses as views and thin controllers; a browser MVC framework is not a
prerequisite. The boundaries below are implementation requirements, not claims
that task-cost accounting is complete.

| Boundary | Responsibility | Acceptance |
|---|---|---|
| ActiveRecord models | Typed observations, immutable evidence references, checked units and valid field combinations | Unknown counters remain unknown; invalid records fail without partial writes. |
| Services | Attribution, budget admission, routing, dispatch, reconciliation and settlement | Transactions and conditional writes enforce ownership and conservation under concurrent callers. |
| Provider adapters | Runtime capabilities, raw usage and external-effect acknowledgments | Duplicate and reordered fixtures preserve identity; uncertain effects are not retried blindly. |
| CLI and external tools | Bounded projections, refusal reasons, evidence and the next permitted action | Responses expose coverage and freshness without copying transcripts or inventing authority. |

Model validation cannot prevent a concurrent lease renewal or duplicate dispatch.
Test those invariants through real service callers, database reopen and
deterministic interleavings. Distinguish a prevented duplicate launch from
measured monetary savings.

Prioritize complete workflow attribution and demonstrated waste before adding
more workers or orchestration features. A fixed cohort includes rejected and
abandoned work in its numerator and accepted tasks in its denominator. Include
all attempts and independent reviewers exactly once. Compare configurations only
under the same acceptance policy and a declared accounting interpretation;
report unresolved expenditure separately and do not qualify cheaper routing
from incomplete coverage. Cache-hit percentage and worker utilization are
diagnostics, not the optimization objective.

### Template-driven production and distributed storage

Recurring C23 task types use a selected procedure, exact source exemplars,
required inputs and a registered acceptance contract.
Select current work through the native objective brief and task ownership.
Compile executable procedures through `engine/composition/prompt_templates.def`;
dispatch only the selected kind instead of copying the entire catalog into
every prompt. Template identity, model configuration and acceptance policy
must remain attributable when comparing outcomes.

The durable shared store must survive replacement of a worker or coordinator.
Reuse content-addressed task, candidate, action, template and receipt objects
and existing authenticated peer transport. Local SQL tables and dashboards are
indexes and projections; they must not become the only copy of shared evidence.
Immutable-object replication is separate from authority over leases or mutable
state. A transferred hash, signature or self-signed receipt alone establishes
neither qualified computation nor global ownership. Preserve conflicting
evidence and enforce receiver policy under partitions.

Selected template serialization and local CAS readback are an implementation
step, not full swarm durability. Complete the peer-transfer closure, bind it to
task/model policy, and verify replica presence and recovery independently.
Acceptance must cover loss of the originating host, unavailable replicas,
corrupt objects, concurrent claims, stale-owner writes and recovery after a
partition. No global consistency or replica count is established by local tests.

The task-facing view should offer one sequence: choose a type, preview the
selected procedure and required evidence, run under the existing authority,
then inspect the exact result and total attributable cost. Unknown cost or
accuracy remains visible. Controllers validate inputs and render service
results; models enforce valid records; services own effects and reconciliation.

## Versioned evidence and accounting

### Native work-map dashboard telemetry

The candidate implementation extends `zcode.work.map` without introducing a
second progress store. A supplied map root identifies one bounded canonical
milestone, feature and loop definition; it does not prove coverage of the
entire forward plan. Traverse `next_offset` until `-1` to inspect every row.

| Output | Meaning |
| --- | --- |
| `definition_counts` | Milestones, features, loops, explicit dependencies and parent edges across the complete admitted map |
| `task_coverage` | Verified, unobserved and expired verified task objects in the returned page, recomputed after byte-budget trimming |
| `text` | ASCII rendering of returned rows only; task-object verification does not change acceptance from `UNKNOWN` |
| `selected_evidence.lifecycle` | Recorded local action state, attempt count, claim/start/finish/update times, heartbeat and expiry |
| `forecast.missing_evidence` | Explicit missing workflow history, cost attribution and whole-map acceptance; no completion date is inferred |

Lifecycle timestamps are recorded Unix values, with zero meaning unreported.
They are neither an atomic fleet snapshot nor proof of current execution.
Selected-action proof or accepted-work qualification retains its existing
scope; neither accepted children nor one selected action qualify a parent's
integration acceptance. The command remains read-only, resolves task objects
only for the requested page, and retains the 4096-byte response-data bound.

The next measurement requirement is to bind every forward-plan feature to its
canonical task and acceptance roots, then retain comparable end-to-end task
durations, review/repair history, account-capacity holds and complete costs.
Until that history and scope are qualified, report unknown forecasts with
their missing evidence. Recorded proof runtime alone cannot predict delivery.

Introduce referenced, versioned objects without changing the interpretation of
old receipt bytes. Each observation binds the following fields, with explicit
presence indicators for unavailable values:

- Task and parent-task roots, attempt identity, host and executor identities.
- Account namespace, provider, session/thread, turn and provider-request identity.
- Requested and effective model, effort and tier; runtime version and exact
  configuration root. Requested values never fill missing effective values.
- Raw counters, counter semantics, reporting scope, source cursor, source
  generation, observation and event timestamps, coverage and evidence roots.
- Candidate, action and acceptance references when they exist.

Allocate attempt identity before external dispatch using the existing canonical
identity facilities with host/issuer namespace and collision-resistant entropy.
Neither wall-clock seconds nor a turn ID identifies every provider invocation.
Do not reinterpret historical v1 unit IDs as globally unique attempts.

An explicit mapping binds authorized account/session and source generation to a
task/attempt and configuration. A directory name, prompt text or account usage
delta cannot establish task attribution. Unmapped expenditure stays unallocated.
Child-task and reviewer usage belongs in workflow totals exactly once; parent
rollups reference child observations instead of copying their charges.

Separate incremental request observations from cumulative snapshots. A snapshot
is never added to its increments. Derive a delta only within the same namespace,
generation, counter semantics and continuous reporting interval. A reset, fork,
missing predecessor or conflicting snapshot creates a coverage gap; it does not
justify subtraction across epochs or a fabricated zero. Late events may refine
a projection without changing immutable source evidence.

Deduplicate by provider/account/session/generation/request identity and counter
scope. Exact repeats are idempotent. Conflicting bytes under the same identity
are preserved as conflicts and cannot qualify a route. Where an upstream format
lacks a stable request identity, expose a non-additive observation and the gap.
Do not count repeated last-call usage on multi-call turns as new requests.

Persist evidence references, deduplication state and source checkpoint in one
ActiveRecord transaction. A crash before commit replays safely; after commit it
resumes after the committed cursor. Bind cursors to verified source generations,
not pathname and byte offset alone. Never advance over an incomplete physical
record; reject NUL, invalid UTF-8, malformed framing and out-of-range counters
before aggregation. Bound record sizes, scan work, retained rows and responses;
return coverage and continuation information when a bound is reached.

Keep four monetary interpretations separate:

| Interpretation | Required provenance |
|---|---|
| Provider-reported charge | Exact provider record, units, currency and billing scope. |
| Invoice-reconciled charge | Invoice revision and explicit allocation references. |
| Rate-card estimate | Immutable rate revision, effective interval, model/tier and counter semantics. |
| Subscription allocation | Explicit owner-configured allocation rule and accounting period. |

Use checked integer fixed-point amounts with declared units and deterministic
rounding. Detect multiplication, addition and conversion overflow before a
projection is published. Allocation totals plus the unallocated remainder must
equal the account expenditure for each currency/unit and period. Never silently
mix credits, dollars, included subscription usage and purchased-credit charges.
Pricing adapters independently describe cache-read and cache-write treatment;
an absent rate or counter leaves that estimate unknown. Rates and model access
are versioned inputs, not constants inferred from a model name.

The [Codex app-server documentation](https://learn.chatgpt.com/docs/app-server)
is the protocol reference. Qualify the installed runtime and observed schemas;
discovery alone establishes neither account access nor billing completeness.
Retain source evidence for each adapter revision. Do not assume that account
summary fields provide per-task billing.

## Projection API changes

Extend `dev.agent.outcomes`, `fleet.usage` and `steer_brief` additively after
checking their live schemas. Names here are target behavior, not implemented
input keys. Filters select task, parent cohort, model/configuration, host and
observation interval. Responses identify schema, source generation, receiving
policy, coverage, observation age, conflicts, unresolved expenditure and evidence
references. Unsupported control versions refuse explicitly.

Report all attempts, failures, cancellations, repairs, reviews and escalations.
Task cost and cohort cost per accepted task have separate denominators. The
cohort numerator includes all work, including unsuccessful tasks; a cohort with
no accepted tasks has an undefined ratio, not zero cost. Unknown expenditure
prevents a cheaper-route qualification.

Expose uncached input, cache reads, output, compaction and missing counters.
Keep queue, model, tool, build, proof, review and publication durations distinct;
overlapping intervals cannot be summed as end-to-end wall time. Measure host
CPU, peak memory and transfer bytes separately from model charges. Each latency
summary declares sample count, interval, workload and cold/warm state.

## Durable execution and budgets

The authority remains [the canonical lifecycle](../node/CANONICAL_LIFECYCLE.md):

```text
NEED → JOB → CANDIDATE → PROOF_SET → PUBLICATION → REMOTE_RECEIPT
```

Attempt state is a projection of durable action events:

```text
eligible → reserved → dispatch-intent → running → observed → validating
                                ↘ uncertain → reconcile
validating → accepted | repair | refused | failed | canceled
```

| Boundary | Required behavior |
|---|---|
| Reserve | Verify current task, owner epoch, lease, policy, deadline, receiver grant and finite remaining budget. |
| Dispatch | Persist immutable attempt and intent before any external effect; fence against stale owners. |
| Lost acknowledgment | Preserve uncertainty and reconcile exact request/session readback; never relaunch merely because an acknowledgment is absent. |
| Observe | Persist raw evidence; terminal, quiescent and accepted remain independent facts. |
| Validate | Run existing acceptance on the exact candidate; provider completion cannot mark PASS. |
| Settle | Release only demonstrably unspent allocation; retain unresolved possible expenditure across crashes and expired leases. |
| Publish | Require one non-author review, independent reproduction, expected-base publication and exact remote receipt. |

Each budget has one authoritative issuer. Its nonoverlapping allocations bind
amount, units, task, recipient, permitted stages, expiry and freshness policy.
Partitions admit only still-valid existing allocations under the receiver's
grant. A worker lease expiring does not recover money that may have been spent.
Admission checks finite deadlines, attempt limits and repair limits as well as
funds. Budget enforcement belongs at the executor boundary. If a provider cannot
enforce a strict bound, report the limitation and refuse a policy requiring it.
Disabling admission or revoking a grant preserves observation and recovery while
blocking subsequent unauthorized stages.

Warm sessions require exclusive ownership keyed by account, project,
model/configuration, tool permissions and compatible context. Verify executable
identity, confinement and task scope before admission. Capability-check the
installed protocol; unsupported goal or cache controls stay unavailable.

Before distributed dispatch, qualify bounded authenticated commands and exact
object transfers in both directions for each participating host pair. Qualification covers each participating platform and directed route, including qualified tunnels.
Record peer aliases and object roots, keeping
credentials and private endpoints local. Use existing transport and host
admission; all heavy work runs through `devbuild --wait` and native locks.

## Routing and context qualification
Select models and helpers under the current [agent contract](../../AGENTS.md). Requested and effective model and effort are separate evidence; verify them on each start and resume. Automatic routing remains a hypothesis until qualified.

Keep each handoff packet at most 2 KiB: exact task/ref/base; owner and editable
files; evidence references; acceptance commands; invariants and authority limits;
budget and deadline; escalation conditions. Preserve one writer per worktree and
component, and use existing task/action/receipt authorities. Measure total
accepted-task cost, including unusable packets, repair, review and failed
attempts; unknown cost remains unknown. Report measured savings only with the
supporting complete-workflow evidence.

Automatic routing starts with shadow recommendations only. For a qualified
routine class, allow one bounded attempt then escalation, with at most two repair
cycles across the workflow and all work inside its budget. Sensitive consensus, custody,
authorization and recovery changes follow the current owner gates and independent review. Model agreement and confidence cannot substitute for acceptance.

Freeze identical tasks for paired complete-workflow comparison against a declared baseline, with tuning tasks separate from held-out qualification. Predeclare the
paired confidence procedure and sample plan. Each admitted task class needs a
one-sided 95% lower confidence bound on routed-minus-baseline success of at least
−0.02. Insufficient evidence leaves it unqualified; all mandatory safety and code
gates must pass independently. Include escalation and review in both quality
outcomes and cost. Choose the least expected complete-workflow cost only among
qualified profiles that meet the task deadline and policy.

Extend the existing adapter benchmark to measure three independent reuse layers:
provider prompt reuse, exact source-bound context reuse, and receiver-qualified
build/proof reuse. Place stable instructions and tools before changing task
details. Measure history growth and compaction; neither a common prefix, resumed
session nor model switch proves cache reuse. Report cold/warm p50/p95 latency,
sample sizes, full configuration and accounting coverage. Promote only measured
cost improvements that retain quality and deadlines, not cache-hit percentage.

## Implementation specification for subsequent agents

Recheck source seams and live schemas against the selected candidate. Historical source observations and handoff details are retained in [the earlier plan](https://github.com/z23c/z23/blob/901fb265fd4b7b3b86d91dd3537f7bb9238614d3/docs/work/AGENT_FLEET.md#implementation-specification-for-subsequent-agents).

### Provider and configuration contract

A versioned adapter exposes discovery, capability qualification, passive
observation, bounded submit, readback, cancellation and reconciliation. Each
operation returns supported, unsupported or an explicit failure; an absent
capability is never synthesized. Cancellation acknowledgment does not establish
quiescence or final billing. A provider without request-id readback may leave an
attempt uncertain indefinitely; resolution then needs evidence or an owner
disposition, not an automatic replacement request.

The immutable configuration root covers provider and adapter revision, requested
model, effort, tier, runtime executable identity, account namespace, tool schemas
and permissions, instruction/context roots, sandbox policy, output limits,
compaction policy, pricing revision and capability evidence. Keep secrets outside
these objects. Record actual effective configuration per call, including reroutes;
do not silently merge it into the requested profile's qualification cohort.

Admit additional vendors or local models through this same contract. Local
inference reports measured host resources and any explicitly configured resource
allocation; it does not invent a provider bill. The operator selects the primary
optimization unit for a cohort: attributable money, credits or subscription
allocation. Report other units alongside it without silently converting them.

Current official references are [Codex pricing](https://learn.chatgpt.com/docs/pricing),
[app-server events](https://learn.chatgpt.com/docs/app-server), and
[API prompt caching](https://developers.openai.com/api/docs/guides/prompt-caching).
Codex credit billing has no separate cache-write charge; included subscription
usage cannot be calculated from credit prices alone. The app-server documents
thread usage updates and model reroutes; qualify the installed schema and scope
before treating either as request-level accounting.

### Accounting and state-machine invariants

For each accounting interpretation and frozen cohort:

```text
workflow_cost = sum(unique attributable observations for all workflow attempts)
cost_per_accepted_task = sum(all cohort workflow costs) / accepted_task_count
account_expenditure = allocated_expenditure + unallocated_expenditure
budget_total = available + reserved + settled + unresolved
```

Budget categories are mutually exclusive in the authoritative issuer's unit.
Moving an uncertain reservation to unresolved does not restore available budget.
Unknown amounts carry coverage separately and cannot enter arithmetic as zero.
Report model-only cost first; an explicitly configured resource valuation can
add a separate total-cost view. Avoid charging a nested child or reviewer twice.

Each transition binds event version, predecessor root, task/action/attempt,
owner epoch, lease, policy/configuration, allocation, evidence and outcome.
The owning transaction verifies the expected predecessor and authority, stores
the transition and its outward-effect intent, then commits before dispatch.
Consumers deduplicate by immutable event identity. A conflicting predecessor or
payload is retained as a conflict and blocks affected admission.

After restart, reconstruct state from durable evidence before taking work.
Reconcile every persisted intent that might have reached a provider. At-least-once
transport plus deduplication is required; exactly-once external effects are not
claimed without provider support. A replacement owner cannot spend the same
allocation or inherit a warm session without fencing the old owner. A partition
may sacrifice availability to preserve expenditure and receiver authority.

Repair creates a new attempt linked to the failed candidate; escalation creates
a new attempt with the selected configuration. Neither overwrites failure
history. Validation acceptance and financial settlement advance independently:
a candidate may pass while late expenditure remains unresolved. Such incomplete
accounting does not qualify the route as cheaper.

### Swarm scheduling and latency

Use admitted capacity as a ceiling, not a utilization objective. Represent
work as existing task/action dependencies with disjoint write scopes. Allocate
ready work only after source, receiver grant, budget, deadline, provider capacity,
host capacity and downstream proof/review capacity pass admission. P0 contention
always wins. Reserve capacity for review and recovery rather than filling every
seat with proposal generation.

Select among qualified profiles using complete-workflow expected cost, including
failure, escalation, repair, review and context reconstruction. Unknown estimates
retain the baseline or remain shadow-only. Warm-session affinity is a tie-breaker
only when its measured savings exceed queue delay and it preserves the deadline.
No fixed Luna/Sol seat split is assumed. Respect account-wide subscription pacing
across all hosts; adding machines does not multiply the subscription allowance.

Use existing asynchronous notifications and bounded backpressure. Record queue
age and admission refusal reasons. When the proof backlog reaches its configured
limit, stop generating new candidates and drain verification. Never release a
lease on silence alone. Prevent starvation with a bounded waiting policy within
the receiver's priority classes.

Task policy declares an end-to-end deadline and stage allowances before dispatch.
Measure time-to-first-useful-result and completion p50/p95 alongside acceptance
rate and throughput. Compute local intervals with monotonic clocks; preserve UTC
timestamps for correlation, and mark cross-host clock uncertainty rather than
subtracting unsynchronized timestamps. The existing 100 ms query and one-second
telemetry targets do not establish a model-completion SLA.

### Cache experiments and quality gate

Extend the existing benchmark with a frozen experiment manifest: source/tasks,
adapter/runtime, profile, context strategy, permissions, randomization seed,
accounting interpretation and deadline. Compare cold and warm samples separately.
Interleave matched arms to limit time-of-day and provider-load confounding;
separate warm sessions to avoid accidental cross-arm history contamination.

Experiment factors are full/index/hybrid context, stable versus changing prefix,
new versus exclusively resumed session, bounded excerpt size, compaction policy,
and host-local versus peer-supplied exact objects. Change one factor first, then
test interactions that show promise. Record provider cache-read counters,
uncached input, output, reported cache writes, compaction, context transfer,
verification CPU, acceptance and latency. Prompt bytes shared are only a proxy.

For supported API adapters, qualify explicit cache breakpoints and retention
against the selected model. A matching textual prefix alone does not guarantee
cache reuse; tool schemas, effort and compaction can change the rendered prefix.
Codex adapters expose only controls their installed runtime actually supports.
Never pad with irrelevant text to manufacture cache-hit ratios. Promote a strategy
only when complete workflow cost improves and quality and deadlines still pass.

Predeclare paired success as accepted exact output within the task deadline and
all mandatory gates. Timeouts, cancellations and exhausted repairs count as
failures; exclude only predeclared invalid-task conditions symmetrically. An
independent reviewer receives the task/candidate evidence without routing labels.
Model judgment alone does not certify source correctness.

A conservative reproducible initial statistical procedure is a paired
multinomial bound: count routed-only successes and baseline-only successes over
all frozen pairs. Compute a one-sided 97.5% Clopper–Pearson lower bound for the
first proportion and upper bound for the second; subtract the latter from the
former. Bonferroni gives at least 95% coverage for this difference bound. Require
the result to be at least −0.02 separately for each task class. Predeclare sample
size and one final analysis; repeated peeking cannot justify early promotion.
Unit-test the C23 calculation against independently verified exact binomial
fixtures. More efficient paired methods require their own reviewed contract.

### Ordered implementation handoff

Use the acceptance matrix below and the current [forward plan](FORWARD_PLAN.md) to select work. Each slice records exact source and ownership, configuration and evidence roots, focused checks, limitations and next action. Rollback disables new admission while preserving observation and reconciliation. Fixture success alone does not qualify model, fleet or publication behavior.

## Delivery and acceptance matrix

All rows below remain unqualified until exact candidate evidence is recorded.

| Slice | Production-boundary acceptance | Initial status |
|---|---|---|
| Passive accounting | Mapped-session fixtures cover duplicate/reordered/late events, cumulative snapshots, missing values, resets, forks, resumes, same-second attempts, cross-account collisions, child tasks, multi-call turns and cancellations. No session control occurs. | NOTRUN |
| Reconciliation and shadow routing | Checked overflow, immutable rate revisions, subscription conservation, unallocated expenditure, stale coverage and conflicting evidence; unknown cost refuses cheaper-route qualification. No paid dispatch. | NOTRUN |
| Codex executor | Deterministic provider fixtures verify identity, confinement, scope, limits and usage capture through the worker caller. | NOTRUN |
| Recovery | Inject crashes before/after reservation, intent, dispatch, observation, settlement, candidate and publication persistence. Cover lost acknowledgments, stale owners, restart epochs, revocation, partitions and malformed/conflicting records; prove no unauthorized duplicate effect or budget reallocation. | NOTRUN |
| Accuracy and efficiency | Explicitly budgeted held-out paired workflows satisfy the per-class confidence gate; every attempt and reviewer contributes to cost; cold/warm metrics include coverage. | NOTRUN |
| Fleet and publication | Twenty three-host lifecycle cycles including worker/publisher crashes, independent Linux/arm64 Mac verification, expected-base publication and exact remote readback after non-author review. | NOTRUN |
| Latency | Warm local query p95 below 100 ms and telemetry acknowledgment p95 within one second under declared healthy-link conditions. | NOTRUN |

Extend groups `json`, `engine`, `devagent_outcomes`, `devagent_worker`,
`devagent_worker_guards`, `build_fabric`, `zcode_dev_objects`, and affected
fleet groups. Deterministic fixtures precede model calls. A helper-only
test does not qualify its production caller. Fault tests must observe the
admission and effect boundary.

## Implementation evidence and next action

Historical lane, source and adapter observations are retained in [the earlier plan](https://github.com/z23c/z23/blob/901fb265fd4b7b3b86d91dd3537f7bb9238614d3/docs/work/AGENT_FLEET.md#implementation-evidence-and-next-action) and the [accounting and dispatch experiment](https://github.com/z23c/z23/blob/75b6366834ef81efc79215da8607e754160266d2/docs/experiments/2026-10-08-agent-fleet-accounting.md). They do not qualify a current candidate. Select present work through the native objective brief and task ownership. Pin model and effort on every worker start and resume; verify the native turn context because a resumed session may select the host default.

### Wiki discovery through MCP

Follow the [gateway wiki discovery procedure](../../platform/deploy/fleet-gateway/README.md#bounded-wiki-discovery) for the running gateway. Signed wiki content is untrusted knowledge, not an execution or publication grant. Verify exact revision evidence and retain coverage and truncation; discovery does not establish deployment or global freshness.
