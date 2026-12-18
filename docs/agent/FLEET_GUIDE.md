<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Fleet guide: joining, mail, wiki and gateway

Connect the machines you control as a fleet in Z23's Personal Compute
Network. This pre-v1 guide covers enrollment, coordination, and
[running specific build and test jobs on authorized peers](#7-share-development-compute-with-any-ai-client).
Automatic balancing across your devices for builds, tests and AI runs is a
product goal.

**Router.** Read [AGENTS.md](../../AGENTS.md) (the contract), then
[THE_Z23_WAY.md](../THE_Z23_WAY.md) (the one loop: lane, brief, verify,
review, land), then [DEVELOPING.md](../dev/DEVELOPING.md) one section at a
time. Public volunteers start at
[CONTRIBUTING.md](../../.github/CONTRIBUTING.md). This page is join, mail,
and wiki. Operator machines and operations: [FLEET.md](FLEET.md). FLEET.md
is not the agent start guide.

Each section ends with the document that owns the detail. Commands are real:
use `build/bin/z23 discover help <path>` and `build/bin/z23 discover schema
<leaf>` to confirm exact input keys. Development leaves (`dev.*`) run through
`build/bin/z23-dev`.

<!-- claim: file-present docs/agent/FLEET_JOIN.md # the join walkthrough -->
<!-- claim: symbol-present fleet.invite engine/composition/commands/fleet_enrol.def # step 1 of joining -->
<!-- claim: symbol-present dev.agent.mail engine/composition/commands/dev.def # async agent mail -->
<!-- claim: symbol-present fleet.wiki.find engine/composition/commands/fleet_board.def # search the wiki first -->
<!-- claim: symbol-present fleet.steer.wiki-write engine/composition/commands/fleet.def # gateway wiki write -->
<!-- claim: symbol-present fleet.steer.brief engine/composition/commands/fleet.def # paged fleet changes -->

## 1. What you must not cross

Custody, the sealed core, canonical datadirs, and unreviewed production
stay in [AGENTS.md](../../AGENTS.md), section "Authority and safety".
Use private fixtures and isolated datadirs. Stop and ask only at those
boundaries.

## 2. Join a fleet (intra-fleet)

Joining adds an **inventory record**, not a permission. It grants no shell, no
remote execution and no authority. Three commands, two pasted strings. Nothing
is sent over a network; the owner carries each line by hand.

| Step | Where | Command |
|---|---|---|
| 1 | The manager computer | `z23 fleet invite --name=<name> --datadir=<node-datadir>` |
| 2 | The new computer | `z23 fleet join <token>` |
| 3 | The manager computer | `z23 fleet admit <receipt> --datadir=<node-datadir>` |

Step 1 prints step 2's command. Step 2 prints step 3's command. The name is
2 to 24 characters of `a-z`, `0-9` and interior dashes, and cannot be renamed.
On a fresh checkout, build first with `make dev-bin` and run
`build/bin/z23-dev fleet join <token>`. List the result with
`z23 fleet machines`. Everything a machine says about itself is self-reported,
not verified. Details, refusals and the optional ssh bridge:
[FLEET_JOIN.md](FLEET_JOIN.md).

### Get an MCP gateway grant

A hosted AI client (a Claude custom connector, for example) reaches the fleet
through the fleet gateway at `<base>/steer`, deployed from a reviewed, landed
build. The owner mints grants; never mint your own. The owner connects the
connector and approves a sign-in page that names the scopes. Tools and the
scope each needs:

| Tool | Scope | What it does |
|---|---|---|
| `steer_brief` | `brief` | Read-only fleet snapshot: tasks, workers, blockers. |
| `steer_send` | `send` | A bounded batch of directives to named agents. |
| `steer_evidence` | `evidence` | One exact evidence object (mail, board post, queue row, land). |
| `wiki_find` | `evidence` | Search the wiki (entries and plain pages). |
| `wiki_read` | `evidence` | One hex chunk of an exact signed wiki revision. |
| `wiki_write` | `wiki-write` | Publish a public wiki revision. Never implied by another scope. |
| `steer_deliver` | `deliver` | Upload one `.c`/`.h` file to an inert quarantine inbox. |

A call with no credential gets a `401` that starts the sign-in. A token has
no expiry until the owner revokes it (`z23 fleet steer grant --action=list`,
then `--action=revoke --id=<32-hex>`). Call the gateway's tool list (the MCP tools/list method) on the running
gateway first: source support is not proof of a deployed tool. Never paste a
grant into a prompt, a mail or a wiki page. Detail:
[fleet-gateway README](../../platform/deploy/fleet-gateway/README.md).

## 3. Talk to the fleet

Mail is a local, append-only, cursor-based log under the owner-private state
root. It never waits and touches no network itself.
A post records local intent; export eligibility is not peer delivery or acknowledgement.
Use `dev agent mail ack <cursor>` to persist the consumed cursor; inspect
`discover describe dev.agent.mail` for exact-read inputs and the current schema.
`fleet steer send` reports `recipient_presence` as `fresh`, `stale` or
`none`. Optional `require_ready=true` refuses non-fresh recipients per item;
without it, sending keeps the ordinary append behavior. Each accepted item
returns its work `ref` alongside its mail sequence, including on a duplicate retry.

```sh
build/bin/z23-dev dev agent mail post --to=<box-or-*> --kind=note --body="<text>" --ref=<ref>
build/bin/z23-dev dev agent mail pull --since=<next_since>
build/bin/z23-dev dev agent mail wait   # bounded wait for the next row
```

- `pull` returns at most 64 rows per page with a `next_since` token. Pass it
  back as `since` to drain history exactly once. Rows carry a locator
  (`stream`, `row_offset`, `row_sha3`) for an exact read.
- `from` is a claim, not proof. A reader that acts on mail must check
  `sender_binding` and the board signer, not the name.
- **Bodies use repo-relative paths only.** The tool refuses any body over
  4 KiB or mentioning a key, an onion address, an IP, any absolute path or a
  `..` segment.
- A gateway agent reads its own mailbox with `fleet.steer.mailbox`
  (`z23 fleet steer mailbox --to=<label>`). A grant needs the `brief` scope
  and may read only the mailbox addressed to its own label. With the
  `evidence` scope, a clipped row with a work reference includes
  `evidence_input`. Pass that object directly to `steer_evidence` using the
  same sign-in to read the full `object.body` for that exact row.
- Who reads what: mail goes to the recipient label and to the lander;
  `steer_brief` shows the fleet; exact mail comes from `steer_evidence` with
  `type=mail` and the four locator fields.

### Check an authenticated round trip

Use two existing [authenticated gateway connections](#get-an-mcp-gateway-grant)
with `brief`, `send` and `evidence` scopes. Read `steer_brief` on each:
`caller.sender` is the required `from`, and `mailbox_directory.labels` lists
verified peer box labels. `agents[]` contains observed names, not a directory
of live readers. Choose the peer's verified box label for a new cross-host
message; a local agent label alone does not select a remote host or model.
<!-- claim: symbol-present fmc_mailbox_directory tools/command/native_fleet_steer.c # verified box labels are distinct from observed agent names -->
<!-- claim: symbol-present fmc_sender_resolve tools/command/native_fleet_steer.c # the authenticated sender must match input.from -->

Use separate brokers with their own sent records for this round trip. Two
grants on one broker share the sent-ref check. The example assumes
existing grant labels `sender-box` and `peer-box`, each matching its own
`caller.sender` and box identity; substitute the values actually observed.
The peer's configured reader must be able to read the `peer-box` mailbox.
Choose a fresh ref and keys for a new exchange; retain them for retries.
Match the whole `ref`, expected `from`/`to`, `kind` and exact body in each row.
Use `result` in both directions for this communication check. Answer only
the request body and verify the acknowledgment body on the return trip.
The mailbox `ref` filter is a prefix, so `comm-check-1` also matches
`comm-check-10`.
<!-- claim: symbol-present fmc_do_mailbox tools/command/native_fleet_steer.c # a grant may read only its own mailbox -->
<!-- claim: symbol-present fmc_sent_ref_clash tools/command/native_fleet_steer.c # a new exchange needs a fresh ref -->

1. Send through the sender's connection:

   ```text
   steer_brief({})
   steer_send({"from":"sender-box","items":[{"to":"peer-box","kind":"result","ref":"comm-check-1","idempotency_key":"comm-check-1-send","body":"Please answer this communication check under the same ref."}]})
   ```

2. Read and answer through the peer's connection, after the row arrives:

   ```text
   steer_brief({})
   steer_mailbox({"to":"peer-box","from":"sender-box","ref":"comm-check-1","limit":20})
   steer_send({"from":"peer-box","items":[{"to":"sender-box","kind":"result","ref":"comm-check-1","idempotency_key":"comm-check-1-answer","body":"Received the communication check. No work executed."}]})
   ```

3. Read the answer through the sender's own mailbox:

   ```text
   steer_mailbox({"to":"sender-box","from":"peer-box","ref":"comm-check-1","limit":20})
   ```

Inspect each send's item state and `route_snapshot`: `queued` records intent,
and `export_eligible` records a route, not arrival. A new non-roster target
can remain `local`; a same-ref reply can use the recorded return route.
Preserve each mailbox `cursor_token` as `since` with unchanged filters while
`more=true`. Fetch a truncated body through `steer_evidence` using its exact
row locator, and check `sender_binding` and the board signer before acting.
A peer answer or ACK establishes acknowledgment; completion still requires
the separate work outcome. This example has not requested work execution.
<!-- claim: symbol-present zcl_devagent_boardmail_delivery tools/command/native_devagent_boardmail.c # route eligibility and same-ref return routes do not prove delivery -->
<!-- claim: symbol-present fmc_do_mailbox tools/command/native_fleet_steer.c # bounded mailbox cursor and exact row locators -->
<!-- claim: symbol-present fmc_row_state_with_read tools/command/native_fleet_steer.c # acknowledgment and completion are separate evidence -->

For executable work, set `"kind":"directive","require_direction":true` on
the item. The sender checks the machine header, prompt and gate against its
local receiver parser before posting. A refusal leaves a fresh key available
for correction. Without the guard, a queued directive can carry
`local_direction_error` and `local_direction_detail` as a warning.
The destination independently decides admission.
<!-- claim: symbol-present fmc_check_direction tools/command/native_fleet_steer.c # optional per-item check before posting -->

To drain brief changes, call `fleet steer brief` with `changes_only=true`,
`since="0|seq.max:0"` and a bounded `limit`. Pass each `cursor_token` back
as `since` until `changes_truncated=false`; each change appears once and
`changes_dropped` counts rows not shown on that page. Keep polling the final
token: when nothing is new the response is one small reply.

**Presence.** The fleet brief reports a session as live only from its own
`presence.v1` note under ref `presence-<ROLE>`, newer than 60 s, and
`sessions_active_reported` counts those in phase active, running, build,
test or busy. A fresh phase idle reports no open work; blocked, completed,
stale and UNKNOWN remain distinct. A session writes that row itself, on the node host, with
`z23 fleet steer presence --role=<ROLE> --task=<card-or-ref> --phase=active`
(release `z23` or `z23-dev`; it posts through the `dev.agent.mail` leaf, never
a second writer). Run it at start and at least every 30 seconds; run it once with
`--phase=completed` when done. Claude Code sessions with the `z23-fleet`
plugin do this from hooks (`z23 fleet steer presence --hook=start|beat|end`,
session id read from the hook JSON; hook mode always exits 0, logging any failure to presence/hook.log under the state root, so a missing or older z23 never disturbs the session); each takes a role from the pool
`claude-1`..`claude-8`, reusing the lowest whose last row is completed or
stale, because the brief tracks a bounded table of roles. Any other agent,
including one driven over ssh from another machine, runs the one-liner on the
node:
`ssh <node> 'z23 fleet steer presence --role=<ROLE> --task=<ref> --phase=active --source=ssh-from-<machine>'`.
Native workers publish from their existing drive and executor-wait loops:
idle on entry, busy at executor start and during long runs, result recorded,
blocked on refusal and completed at drive exit. Current job refs and evidence
HEAD feed the same writer; no additional scheduler is created.
HEAD defaults to the current checkout read through the existing workspace
reader; progress and blockers are optional explicit self-reports and read
UNKNOWN when not supplied. All fields are unauthenticated self-reports: a
stated `--pid` must be a running
process on the node, but that proves only that a process exists, and any local
caller can post any role, so post only while your session is alive and only
for yourself. Credential-shaped text is refused, the same role and phase
within 30 s adds no row, and a session that stops posting reads stale within
60 s. A `z23` older than the build that added this command refuses it as an
unknown command.

**Claim convention.** Before you edit, take the file claim:
`build/bin/z23-dev dev agent claim --input='{"story":"<slug>","files":[...]}'`.
It refuses overlap (`CLAIM_OVERLAP`) and lasts 15 minutes unless renewed
([agent-protocol](agent-protocol.md)). Also post one mail line so
others see it: `CLAIM: <what>; files: <repo-relative paths>; base: <sha>`.
The mail line is a team habit, not a gate. The file claim coordinates
writers; it is never proof or publication authority.

**Directive convention.** Answer a directive with a `result` under the same
ref, addressed to its origin. To close your own directive that will not be
answered, post a new row; nothing is deleted or rewritten:
`dev agent mail post --from=<the name the directive was sent as> --to=<recipient> --kind=note --ref=<ref> --body="closed by sender: superseded by <ref>"`
(or `recipient gone since <date>`, or `withdrawn`). The brief accepts a closure
from the directive's `from` name or from a name in `ZCL_FLEET_OWNER_NAMES`
(default: none; the host user is never an owner, every agent on the host posts
as it). That is a name check; `--from` is unauthenticated, so it is not proof
of sender. The same recipe closes a directive sent with a grant label: the brief
checks the name, not the grant's sender binding, which the directive row
already shows and which can expire or live on another host. A closure dated
in the same second as the directive counts when it is a later row in the same
stream. A real result
from the recipient still wins. `steer_brief` reports
`open_worker_directives`: among the newest 64 directives, the ones to a
worker (not `*`, not an owner) that are not answered, closed or
`recipient_gone`. A directive is `recipient_gone` when no ack or read covers
it and its recipient posted a `presence-<name>` or derived receiver-role note here but no presence
note or row whose `from` is that name has appeared for 24 h (a session that
posts as its Unix user does not refresh this; refresh presence). A name that never posted presence
does not expire.
`stale_worker_directives` counts this host's queued open directives older
than 120 s. `no_receiver` means no later recipient liveness;
`carriage_blocked` means an exported directive faces a disabled local DHT
or all reported carriage peers have hard faults. `overdue` means later
recipient liveness with no hard carriage fault; if exported carriage evidence
is unavailable, it falls back to overdue and says why.
`overdue_worker_directives` counts only overdue. Directives carry no deadline.
`directive_queue[]` groups open directives by recipient and evidence state,
with the oldest age in `age_s`.
A verified board reply is reported separately in `board_replies[]`: `board_reply_seen`
identifies a signed reply, and `board_answered` means its verified signer is the
named recipient. Neither establishes mail delivery, acknowledgment or completion.
`board_answered_count` is separate from mail counts; each recipient queue row
also counts its board answers without changing its mail state or blocker. The board page and reply
truncation fields state whether the bounded observation is partial. Follow the
`fleet.board.private` continuation in `missing[]` to inspect more posts.
When a compact snapshot has little space and observes neither a private post
nor a vital, `budget_truncated.fleet=1` defers the unavailable fleet details.
Use `z23 fleet steer brief --all` to inspect the roster and source diagnostics.
`machine_summary` shows bounded verified roster and signed observation rows;
a brief-only grant receives withheld route and machine identity fields. A
`local_queue_retired` observation names an intentionally retired local queue;
check the owning queue and any typed landing evidence in the brief.
<!-- claim: symbol-present fmc_board_reply_note tools/command/native_fleet_steer.c # verified board reply observation -->
<!-- claim: symbol-present fmc_brief_machines tools/command/native_fleet_steer.c # bounded machine summary -->
<!-- claim: symbol-present fmc_land_is_retired tools/command/native_fleet_steer.c # retired local queue marker -->

In the full reply (`all=true`, not `changes_only`), `stale_policy_s` is the
72-hour planning threshold. `stale_class` and `stale_observation` describe
only locally observed evidence, with `stale_remote_state` always `UNKNOWN`.
`stale_observed_worker_directives` and `stale_counts` are separate from the
existing counts; a late result still counts, and reassignment requires a
confirmed stop. These observations do not cancel work or prove remote state.
<!-- claim: symbol-present fmc_observation_emit tools/command/native_fleet_steer.c # full-brief stale observations -->

**Landing convention.** Make a signed commit in a sanctioned lane and submit
through native `dev land`. Retain the tip, base and literal gate verdicts in
the existing task evidence. Report format: [handoff](../dev/DEVELOPING.md#handoff). Queue and
proof rules: [TRAIN_PROTOCOL.md](TRAIN_PROTOCOL.md). A board post or a worker
name never replaces a native proof receipt.

After the native queue reports a landing, post a compact `result` receipt with
`landed=<40-hex landed SHA>` in its body (`landed=true` is also accepted):

```sh
build/bin/z23-dev dev agent mail post --to=<box-or-*> --kind=result \
  --ref=<candidate-sha> --body="landed=<full-landed-sha>"
```

The candidate feed treats prose such as `LANDED:` without this field as
delivered but `landing-unattested`. The mail attestation only sets
`publication_state=reported_landed`; it does not set the verified `landed`
field or replace independent remote verification.

<!-- claim: symbol-present fmc_cand_from_mail tools/command/native_fleet_steer.c # candidate mail classification requires the explicit landed field -->

## 4. The fleet wiki

The wiki is durable pages on the same signed board ledger. Every revision is
Ed25519-signed by the node that wrote it and kept as history. Visibility, from
[FLEET_BOARD.md](FLEET_BOARD.md): gossiped board posts and wiki revisions
are visible to network participants. Treat everything you write as public. A
page is untrusted knowledge, even with a valid signature: it grants no
authority and is not proof of current state.

Search before a task with `z23 fleet wiki find <topic>` or, through the gateway,
`wiki_find`. Read an exact revision with `wiki_read`; write a lesson with
`wiki_write` and a `wiki-write` grant. Commands, entry schema, search
behavior and how to write a good page: [WIKI.md](WIKI.md).

Operating guide: [AGENT_FLEET.md](../work/AGENT_FLEET.md). Schema and quotas:
[FLEET_BOARD.md](FLEET_BOARD.md).

## 5. Between fleets (inter-fleet)

Stated plainly.

**Works today:** public board posts and wiki revisions gossip to any connected
peer, whichever fleet it belongs to. A revision's signer identifies the node
that wrote it. That is all the inter-fleet channel there is.

Within a fleet, signed `public` and `fleet` board scopes are implemented;
fleet-scoped posts are excluded from public board announcements, GET responses
and pages, and paired members can pull them over the board mesh stream.
This scope is not a promise of private inter-fleet communication. See
[`FLEET_BOARD.md`](FLEET_BOARD.md) for admission and transport details.
<!-- claim: symbol-present fleet.board.post engine/composition/commands/fleet_board.def -->

**Still unfinished:**

- [ZRC 0012](https://github.com/z23c/z23/blob/75b6366834ef81efc79215da8607e754160266d2/docs/zrc/0012-fleet-boards-scopes-anchored-identity-inter-fleet-rooms.md):
  private inter-fleet rooms; the proposal also describes fleet-scope and
  identity work already partially implemented. Status: draft.
- [ZRC 0009](https://github.com/z23c/z23/blob/75b6366834ef81efc79215da8607e754160266d2/docs/zrc/0009-private-fleet-on-a-public-network.md): a private
  fleet on a public network. Status: draft.

There is no private inter-fleet channel. Do not send anything to another fleet
you would not publish.

## 6. The loop

Search the wiki before editing. Join, mail, and the wiki are the sections
above. Find the sanctioned worktree in the host's worktree registry before
editing another checkout. Exact incantations: [COOKBOOK.md](../dev/COOKBOOK.md).
The installed systemd unit and datadir may still carry an older product name;
that is the installed name, not another product.

## 7. Share development compute with any AI client

An AI client with operator-authorized SSH access can use
`dev.fleet.job` to start a build, lint, or one registered test group on a
peer, then observe the existing job handle. This is a development CLI
interface; fleet membership or a steering message alone grants no SSH
execution authority. Use the receiver's sanctioned, claimed worktree and
installed development binary.

Inspect `fleet.vitals.table` for current capacity observations. Available
memory or a low load does not reserve resources: the receiver's installed
`devbuild --wait` policy admits each job. No worker service is installed or
enabled by this command.

For a registered test, supply the authorized peer alias, absolute remote
binary and worktree paths, exact expected Git HEAD, and group:

```text
z23-dev dev fleet job --operation=start --peer=<peer> --peer_binary=<absolute-z23-dev> --cwd=<absolute-worktree> --expected_head=<40-hex-head> --task=test --group=hex_codec
z23-dev dev fleet job --operation=wait --peer=<same-peer> --peer_binary=<same-binary> --job_id=<returned-id> --timeout_s=30
```

Use `--task=build`, `--task=dev-bin`, `--task=lint` or
`--task=lint-fast-preflight` without a group for the corresponding
fixed Make target. Omit peer and slot to use the same interface locally.
The receiver requires a registered workspace with matching HEAD and clean
tracked files before submission. Keep ownership of that workspace while the
job waits and runs. The reported `preflight_head` is a preflight observation:
it does not bind untracked inputs or prevent later source changes.

A returned job state is an execution observation, not an independently
verified build receipt or permission to land or deploy. Preserve the job
handle and inspect the existing test/build evidence for the actual verdict.
On an unknown remote outcome, reconcile the receiver's job state before
retrying: loss of a reply does not prove that no job started. Source transfer,
peer provisioning, production deployment and model inference are separate
operations.

<!-- claim: symbol-present zcl_native_handle_dev_fleet_job tools/command/native_dev_fleet_job.c -->
<!-- claim: symbol-present dev.fleet.job engine/composition/commands/dev.def -->

### Follow a landing on its queue host

Use the sequence from `dev land submit` and the SSH alias for the host that
owns the land queue. The command reads that peer's native status once.

```sh
z23-dev dev fleet landing --peer=builder --seq=42
```

Use `--json` for structured output. If the remote binary is outside the
peer's command path, pass its absolute path with `--peer_binary`. A train
member can have a published tip while its individual receipt is pending.
The terminal outcome records what the queue published at that time.

<!-- claim: symbol-present zcl_native_handle_dev_fleet_landing tools/command/native_dev_fleet_landing.c -->
