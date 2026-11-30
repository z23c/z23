<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Agent document index

Read [AGENTS.md](../../AGENTS.md) (the contract), then
[THE_Z23_WAY.md](../THE_Z23_WAY.md) (the one loop: lane, brief, verify,
review, land), then [DEVELOPING.md](../dev/DEVELOPING.md) one section at a
time. Public volunteers use [CONTRIBUTING.md](../../.github/CONTRIBUTING.md).
Current work order: [FORWARD_PLAN.md](../work/FORWARD_PLAN.md).

Operator machines and operations: [FLEET.md](FLEET.md). Join, mail, and wiki:
[FLEET_GUIDE.md](FLEET_GUIDE.md). FLEET.md is not the agent start guide.
These adapters do not reorder that work. Host policy is not part of the
repository.

## Choose the adapter

| Need | Document |
|---|---|
| Establish ownership and resume a lane | [Parallel worker protocol](agent-protocol.md) |
| Assign disjoint work to another worker | [Lane launch](LANE_LAUNCH.md) |
| Start a bounded source slice | [Lane quickstart](LANE_QUICKSTART.md) |
| Report an exact checkpoint and evidence | [Lane report](LANE_REPORT.md) |
| Integrate through native receipt gates | [Train protocol](TRAIN_PROTOCOL.md) |
| Distinguish evidence from acceptance | [Evidence ladder](EVIDENCE_LADDER.md) |
| Inspect historical observations | [Lessons](LESSONS.md) |
| Inspect fleet transport boundaries | [Native channel](NATIVE_CHANNEL.md), [Fleet join](FLEET_JOIN.md) |
| Design and prove a regression fixture | [Representative fixtures](REPRESENTATIVE_FIXTURES.md) |
| Admit validation jobs on a small disk | [Small-disk qualification](SMALL_DISK_QUALIFICATION.md) |
| Install the Claude Code plugin | [Z23 plugin for Claude Code](../../.claude/plugin/README.md), opt-in fleet gateway: [fleet plugin](../../.claude/plugin-fleet/README.md) |
| Inspect experimental unit contracts | [Flash unit](FLASH_UNIT.md), [Executor heuristics](EXECUTOR_HEURISTICS.md) |
| See where the development system is going | [Development system vision](VISION.md) |
| Operator machines: roster, tunnel, shells, roles | [FLEET.md](FLEET.md) |
| Join, mail, wiki, gateway grants | [FLEET_GUIDE.md](FLEET_GUIDE.md) |
| Post to or read the fleet board | [Fleet board](FLEET_BOARD.md) |
| Read the fleet ledger and its refusals | [Fleet ledger](FLEET_LEDGER.md) |
| Check the closed trigger registry | [Fleet triggers](FLEET_TRIGGERS.md) |
| Search or write fleet wiki pages | [Wiki](WIKI.md) |
| Read or claim owner-signed work cards | [Work cards](WORK_CARDS.md) |
| Add a feature slice | [Agent architecture](AGENT_ARCHITECTURE.md) |
| Check intentional behavior before repairing it | [Agent traps](AGENT_TRAPS.md) |
| Separate claims from evidence | [AI safety gates](AI_SAFETY_GATES.md) |
| Measure the development system | [Development MVP](DEVELOPMENT_MVP.md) |

Use the built binary's `discover` catalog and code navigator to establish
available commands and exact input keys. Source declarations and plans are not
proof that a command is available in an older binary.

## Working rules

The contract, the one loop, and the procedure own these rules:
[AGENTS.md](../../AGENTS.md), [THE_Z23_WAY.md](../THE_Z23_WAY.md),
[DEVELOPING.md](../dev/DEVELOPING.md). A coordination message is not an
independent proof or a new authority.

## Also in this directory

- [`AGENT_API.md`](./AGENT_API.md): AGENT_API.md — native API for AI coding operators
- [`HANDOFF.md`](./HANDOFF.md): HANDOFF — current state
