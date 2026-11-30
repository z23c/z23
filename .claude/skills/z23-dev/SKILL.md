---
name: z23-dev
description: Use when developing Z23 as a maintainer or fleet member, understanding its architecture, or making a source change. Points to the canonical contract and the section of the developer manual to read, instead of importing it.
---

Public volunteers use `.github/CONTRIBUTING.md` and the `z23-work` skill, not
this one.

Read [`AGENTS.md`](../../../AGENTS.md). Use [`docs/THE_Z23_WAY.md`](../../../docs/THE_Z23_WAY.md) for the development loop and consult the relevant section of [`docs/dev/DEVELOPING.md`](../../../docs/dev/DEVELOPING.md) for the task. Find the section with `grep -n '^## ' docs/dev/DEVELOPING.md`:

| Step | Section |
| --- | --- |
| Fresh machine | `0. First hour on a clean machine` |
| Find the right code | `1. Orient`, `2. Inspect exact context` |
| Edit | `3. Edit within ownership boundaries` |
| Feedback and tests | `4. Receive fast local feedback`, `5. Build and focused proof` |
| Integrate and push | `6. Integrate and push a coherent slice` |
| Fleet policy, hosts, priorities | `Maintainer hosts`, `Fleet entry and policy ownership`, `The normal loop` |

From Claude Code, call the `z23` MCP server's `z23_code` with `sub` set to
`guide` for the paths you will edit: it returns owner rules, test groups and
matching wiki lessons. `z23_search` with `scope` set to `wiki` searches the
lessons. Tools: [`docs/agent/AGENT_API.md`](../../../docs/agent/AGENT_API.md),
section `Local MCP adapter`. Reading and writing lessons:
[`docs/agent/WIKI.md`](../../../docs/agent/WIKI.md).

This compatibility skill holds no project doctrine; edit the canonical
documents instead.
