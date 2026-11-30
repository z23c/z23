<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# docs/

Manuals and plans. Index: [README.md](README.md). First reading: [../AGENTS.md](../AGENTS.md) (the contract), then [THE_Z23_WAY.md](THE_Z23_WAY.md) (the one loop: lane, brief, verify, review, land), then [dev/DEVELOPING.md](dev/DEVELOPING.md) (one section). Ownership map: [dev/CODEBASE_MAP.md](dev/CODEBASE_MAP.md). Operator machines: [agent/FLEET.md](agent/FLEET.md). Join, mail, and wiki: [agent/FLEET_GUIDE.md](agent/FLEET_GUIDE.md). FLEET.md is not the agent start guide. Fleet priorities: [work/AGENT_FLEET.md](work/AGENT_FLEET.md). Current work order: [work/FORWARD_PLAN.md](work/FORWARD_PLAN.md).

Generated, never hand-edit (regenerate with the canonical target):
- `API_REFERENCE.md` from `API_REFERENCE.md.in` and the command `.def` files: `make docs-api-reference` writes `build/gen/API_REFERENCE.md`; it is not tracked.
- `CAPABILITY_INVENTORY.jsonl`: `make docs-capability-inventory` writes `build/gen/CAPABILITY_INVENTORY.jsonl`; it is not tracked.
Both are build output under `build/gen`; open them by path.

Rules:
- A prose assertion about code carries a claim marker (syntax in `docs/DEFENSIVE_CODING.md`); `z23-lint check-doc-claims` fails when it stops holding. Move the marker with the text.
- Relative links must resolve (`check-markdown-links`); inline code paths must exist (`check_doc_inline_paths`).
- Entry documents avoid positive-reliance phrasing; keep wording factual and current.
- No private host names, home paths, ssh aliases or ledgers.

Check: `make lint-fast`.
