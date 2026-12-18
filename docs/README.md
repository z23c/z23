<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Z23 documentation map

**Z23 is a free, Apache 2.0 toolkit in ISO C23 for building peer-to-peer 3D games — with a full ZClassic node built in.**

Use it to build zero-GC native C23 games and modular packages, verify the chain
with your own ZClassic full node and embedded Tor, pool idle CPU across
machines you control, or run one-file C23 experiments in a confined lab. See
the [project README](../README.md) for what is available in pre-v1 and what is
still being built.

<a id="for-volunteers"></a>

## Start here

| I want to… | Read |
|---|---|
| Build a native 3D game | [Game engine quickstart](commons/GAME_ENGINE.md) · Run a match, test movement and capture a frame |
| Connect another device | [Join a fleet](agent/FLEET_JOIN.md) and [check pairing and vitals](agent/FLEET.md) |
| Pool compute for builds and tests | [Share development compute with your AI client](agent/FLEET_GUIDE.md#7-share-development-compute-with-any-ai-client) |
| Try, change or share an app | [Install for apps](node/INSTALL_APPS.md), then [the app guide](commons/PLUGIN_APPS.md#try-change-and-share-an-app) |
| Run a one-file C23 experiment | [C23 lab](dev/LAB.md) |
| Build and run a node | [Getting started](node/GETTING_STARTED.md) |
| Separate wallet.db from node.db | [Wallet database separation](node/WALLET_DB_SEPARATION.md) |
| Diagnose a node problem | [Operator runbook](RUNBOOK.md) or [sync guide](node/SYNC.md) |
| Publish or reproduce a C23 package | [Commons quickstart](commons/C23_COMMONS_QUICKSTART.md) |
| Contribute a change | [Contributing](../.github/CONTRIBUTING.md) |
| Leave a machine contributing | [Volunteer autopilot & live telemetry](agent/VOLUNTEER_AUTOPILOT.md) |
| Understand the node | [How the node works](node/HOW_THE_NODE_WORKS.md) |
| Develop on another platform | [Windows](node/WINDOWS.md), [macOS apps](node/MACOS_GUI_QUICKSTART.md), [Android](dev/ANDROID.md) |

<!-- claim: file-present docs/node/GETTING_STARTED.md # node quickstart -->

[Ironwood](work/IRONWOOD_TESTNET.md) is experimental. Its current rehearsals
are private. A public trial has not been qualified.

## Read through the CLI

From a built checkout:

```sh
build/bin/z23 wiki                            # documentation topics
build/bin/z23 wiki node                       # one topic's pages
build/bin/z23 discover docs "wallet recovery" # find documentation
build/bin/z23 discover read node/GETTING_STARTED.md --bytes=4096
build/bin/z23 discover help                   # command menu
build/bin/z23 discover search sync            # find a command
build/bin/z23 discover help core.sync         # inspect a command family
```

`discover read` returns `next_offset`. Pass it as `--offset=N` to continue.
Use `wiki code` to browse source directories. Before editing, run
`build/bin/z23 code guide <paths>` for area rules, mapped tests and wiki lessons.

The **docs browser** (`wiki`) reads this documentation tree. The **fleet wiki**
(`fleet wiki`) holds signed lessons. Search it with
`build/bin/z23 fleet wiki find <query>` and read a result with
`build/bin/z23 fleet wiki read <slug>`. Lessons need verification against current
source and receipts. See [the wiki guide](agent/WIKI.md) for writing and review.

Commands: `discover.help`, `discover.search`, `discover.docs`, `discover.wiki`, `discover.read`
<!-- claim: symbol-present discover.search engine/composition/commands/root.def # command search -->
<!-- claim: symbol-present discover.docs engine/composition/commands/root.def # current documentation search -->
<!-- claim: symbol-present discover.help engine/composition/commands/root.def # command menu -->
<!-- claim: symbol-present discover.wiki engine/composition/commands/root.def # docs topic browser -->
<!-- claim: symbol-present discover.read engine/composition/commands/root.def # bounded page reader -->
<!-- claim: symbol-present code.guide engine/composition/commands/code.def # scoped editing brief -->

## Maintainers and AI agents

Read [AGENTS.md](../AGENTS.md) for authority and repository rules, then
[the Z23 way](THE_Z23_WAY.md) for the development loop. Open only the relevant
section of [Developing](dev/DEVELOPING.md). Use the
[source map](dev/CODEBASE_MAP.md) to locate an area and the native task system
for current ownership. [Forward plan](work/FORWARD_PLAN.md#now) supplies context.

Fleet operations: [machines and roles](agent/FLEET.md),
[joining, mail and wiki](agent/FLEET_GUIDE.md). The one local MCP server
for Grok, Claude Code and Codex is
[`z23 mcp serve`](agent/AGENT_API.md#local-mcp-adapter).

Product goals live in [Vision](agent/VISION.md). Detailed acceptance and design
material belongs in the topic indexes below, away from the newcomer route.

## Core doctrines and top-level manuals

| Document | Scope |
|---|---|
| [The Z23 way](THE_Z23_WAY.md) | Standard development loop (lane, brief, verify, review, land) |
| [Defensive coding](DEFENSIVE_CODING.md) | C23 safety, allocation discipline, error bodies, and claim markers |
| [Consensus parity doctrine](CONSENSUS_PARITY_DOCTRINE.md) | Bit-for-bit ZClassic consensus parity rules and unseal policy |
| [Boot invariants](BOOT_INVARIANTS.md) | Startup order, authority checks, and fail-closed node boot rules |
| [Operator runbook](RUNBOOK.md) | Diagnosing and recovering a live node |
| [Chain parameters](PARAMS.md) · [Crypto perf](CRYPTO_PERF.md) | Consensus parameters and cryptographic performance benchmarks |
| [On-chain messaging](ZMSG_ONCHAIN.md) · [Explorer hosting](BLOCK_EXPLORER_HOSTING.md) | Shielded messaging and self-hosted block explorer setup |
| [Tenacity](TENACITY.md) · [ROM delivery](ROM_DELIVERY.md) | Reliability principles and self-contained delivery model |

## Reference by topic

| Topic | Contents |
|---|---|
| [Game engine & Commons](commons/README.md) | [Game engine hub](commons/GAME_ENGINE.md), C23 packages, apps, source identity, and architecture |
| [Node](node/README.md) | Boot, sync, networking, custody, Windows/macOS setup, and recovery |
| [Development](dev/README.md) | Builds, tests, codebase navigation, lab, and extension points |
| [Cookbook](cookbook/README.md) | Focused step-by-step recipes for individual tasks |
| [Quality](quality/README.md) · [Validation](validation/README.md) | Acceptance, MVP status, simulators, chaos, validation, and benchmarks |
| [Specifications](spec/README.md) | Normative wire formats, schemas, and protocols |
| [Agents](agent/README.md) · [Fleet dev](fleet-dev/README.md) | Maintainer fleet, MCP/REST API ([Agent REST API](agent/AGENT_REST_API.md)), lessons, and work cards |
| [Examples](examples/README.md) · [Experiments](experiments/README.md) | Worked examples and isolated engineering experiments |
| [Work](work/README.md) | Scoped forward plans, volunteer cards, and retained rationale |
| [Decisions](adr/README.md) and [proposals](zrc/README.md) | Architecture decision records and the ZRC proposal process |

For consensus or custody work, follow the prerequisites in [AGENTS.md](../AGENTS.md).
Historical records and signed lessons do not establish current behavior or
grant execution authority.

Generated references are build output. `make docs-api-reference` writes
`build/gen/API_REFERENCE.md`. `make docs-capability-inventory` writes
`build/gen/CAPABILITY_INVENTORY.jsonl`. Edit their sources, not the output.

Attribution: [credits](ATTRIBUTIONS.md), [upstream notices](../NOTICE),
[license](../LICENSE).
