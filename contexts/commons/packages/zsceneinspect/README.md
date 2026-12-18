# zsceneinspect

Caller-owned, read-only scene summaries, filtered pages, detailed node records,
structural diffs, and deterministic JSON summaries in strict C23. The package
uses the pinned `zscene`, `zcollision`, and `zcontract` interfaces and performs
no hidden storage acquisition.

## Operations

- `zsi_summarize` counts nodes, roots, properties, depth, branches, name
  prefixes, and distinct string values of the `kind` property. It also computes
  world-position point bounds. A short tag array retains the first distinct
  values encountered in ascending node-slot order. The retained tags are then
  sorted in ASCII order. The distinct total and retained tag counts stay exact.
- `zsi_query` walks canonical slot order with a cursor, page limit, maximum
  depth, name prefix, property key, inclusive point box, and inclusive sphere.
  Filters compose with logical AND. `zsi_query_defaults` supplies a 64-row
  limit and unrestricted depth.
- `zsi_inspect_node` returns local and world TRS, typed properties in canonical
  key order, and immediate children. Property and child capacities are checked
  before any output is written.
- `zsi_diff` matches generational handles and reports added, removed,
  reparented, locally transformed, and property-changed records. Retained rows
  are bounded; totals, per-kind counts, and the FNV-1a digest cover the full
  diff. Float and integer digest fields use explicit little-endian encoding.
- `zsi_format_summary` emits deterministic JSON with locale-independent,
  nine-significant-digit floats. A short nonempty destination receives the
  first `capacity - 1` bytes followed by a NUL and the full required byte
  length excluding the NUL. The byte boundary can split a JSON token, an
  escape sequence, or a multibyte character.

Every output buffer and array belongs to the caller and must be disjoint from
scene storage and other outputs. Null required inputs, unknown flags,
non-finite or inverted spatial bounds, stale handles, zero required capacities,
and overlapping outputs are rejected before mutation. Structural validation
also rejects broken hierarchy and property links. Query and diff bounds control
retained output, not the exact totals.

`src/zsi_internal.h` mirrors the private node and property record layout of
the pinned `zscene` dependency. Check those mirrors against the upstream
storage layout and requalify the adapter whenever the `zscene` pin changes.

World bounds describe node origins, not mesh geometry. Root depth is zero, and
branch size includes the branch node itself. Transform diffing compares local
TRS so a parent move does not create an entry for every descendant.

## Acceptance scenario

The app and test share a 24-node neighborhood with two houses, rooms, doors,
props, a street, two cars, trees, and a bush. The test checks exact summary
bounds and counts, five-row pagination, spatial and prefix filters, detailed
node reads, a four-entry edit diff, bounded formatting, and fail-closed inputs.
The pinned FNV-1a-64 digests are `c67736920ed8436a` for the diff and
`ba63db700a46346d` for the full JSON summary.

Run the package capsule check, package registry check, and cyclomatic complexity
gate from the repository root to verify the acceptance scenario and pinned digest.

Apache-2.0. See [LICENSE](LICENSE).
