<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Edit Z23 documentation

Find the guide for your task in the [documentation map](README.md). For current priorities, open the [forward plan](work/FORWARD_PLAN.md#now).

Rules:
- Write short steps. Start with a verb. Link to the existing procedure.
- Keep instructions factual. Keep private host names, home paths, SSH aliases and ledgers out of public docs.
- Mark each prose claim about code with a [claim marker](DEFENSIVE_CODING.md). Move the marker with the text. Check relative links and inline paths.
- Regenerate the command reference with `make docs-api-reference` and the capability inventory with `make docs-capability-inventory`. Edit the inputs. Both commands write generated files to `build/gen/`.
- Run `make lint-fast`.

## Repair a stale instruction

1. Check the current source and generated command reference before editing.
   Run `build/bin/z23-lint check-doc-claims --list` and search its output for
   the changed path, then check each matching marker. The inventory lists
   complete annotated lines; it only finds literal path mentions.
   Run `z23-dev fleet wiki find --scope=fleet --applies_to=PATH` to find signed
   lessons for that exact path. Follow continuations when results are incomplete.
2. Update the existing guide and its claim markers. Run `build/bin/z23-lint check-doc-claims --doc=PATH` for each changed page.
3. Verify matching lessons against current source and receipts. Update an existing stale lesson using its exact parent revision. Follow [the wiki guide](agent/WIKI.md#from-an-agent-harness).
