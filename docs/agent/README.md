<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Agent document index

Start with **[AGENT_SURFACE.md](AGENT_SURFACE.md)**, the single consolidated
map of the four agent interfaces, three startup commands, and proof route.
Use the detailed pages below after that map.

Read [AGENTS.md](../../AGENTS.md), then [THE_Z23_WAY.md](../THE_Z23_WAY.md)
for the lane, brief, verify, review and land loop, then one relevant section of
[DEVELOPING.md](../dev/DEVELOPING.md). [FORWARD_PLAN.md](../work/FORWARD_PLAN.md)
supplies current work context. Public volunteers use
[CONTRIBUTING.md](../../.github/CONTRIBUTING.md).

## Choose the adapter

| Need | Document |
|---|---|
| Start with one map of every agent interface | [Consolidated Agent Surface](AGENT_SURFACE.md) |
| Connect Grok, Claude Code or Codex to this checkout | [Local MCP adapter](AGENT_API.md#local-mcp-adapter) |
| Establish ownership and resume a lane | [Parallel worker protocol](agent-protocol.md) |
| Assign work and report evidence | [Mission capsule and handoff](../dev/DEVELOPING.md#mission-capsules) |
| Integrate through native receipt gates | [Train protocol](TRAIN_PROTOCOL.md) |
| Distinguish evidence from acceptance; design regression fixtures | [Evidence and safety gates](AI_SAFETY_GATES.md), [regression fixtures](AI_SAFETY_GATES.md#evidence-scope-and-regression-fixtures) |
| Inspect historical observations | [Lessons](LESSONS.md) |
| Inspect fleet transport boundaries | [Fleet mail](FLEET_GUIDE.md#3-talk-to-the-fleet), [Fleet join](FLEET_JOIN.md) |
| Admit validation jobs on a small disk | [Maintainer hosts](../dev/DEVELOPING.md#first-session-on-a-maintainer-host) |
| Install the Claude Code plugin | [Z23 plugin for Claude Code](../../.claude/plugin/README.md), opt-in fleet gateway: [fleet plugin](../../.claude/plugin-fleet/README.md) |
| Inspect unit dispatch and executor observations | [Worker protocol](agent-protocol.md#bounded-unit-dispatch), [Executor heuristics](EXECUTOR_HEURISTICS.md) |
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
| Measure the development system | [Development MVP](DEVELOPMENT_MVP.md) |

Use the built binary's `discover` catalog and code navigator to establish
available commands and exact input keys. Source declarations and plans are not
proof that a command is available in an older binary.

## Also in this directory

- [`AGENT_API.md`](./AGENT_API.md): AGENT_API.md — native API for AI coding operators
- [`HANDOFF.md`](./HANDOFF.md): host status verification guidance
