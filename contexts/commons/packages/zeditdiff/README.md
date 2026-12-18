# zeditdiff

Deterministic, caller-owned world snapshot differences, reversible patches, and
human or JSON presentation in ISO C23.

## Model

A world is a view of a caller-provided entity array. An entity contains a nonzero
ID, parent ID, kind, bounded UTF-8 name, asset ID, local transform, material ID,
bounds, flags, and at most 16 typed properties. Transform rotation is stored as
`w,x,y,z`. A zero parent ID denotes a root.

All arrays, operation storage, destination worlds, and text buffers belong to
the caller. The library performs no dynamic allocation and does not retain
pointers beyond a call.

## Computing a difference

Initialize `struct zed_diff` with an operation array and its capacity, then call
`zed_compute_diff` with two snapshots and finite, nonnegative position, rotation,
and scale epsilons.

The operation stream is ordered by `(entity_id, op_kind, prop_key)`, independent
of entity and property array order. It supports entity addition and removal,
reparenting, transforms with old and new values, material changes, property
addition or replacement, and property removal. Transform changes at or below the
corresponding component epsilon do not produce an operation.

`total_ops` counts the complete stream. `returned_ops` counts the stored prefix,
and `truncated` records whether capacity omitted operations. Summary counters
and the FNV-1a-64 digest always cover the complete stream, including omitted
operations. The digest hashes a canonical numeric and UTF-8 encoding rather than
native structure bytes.

Name, kind, asset ID, bounds, and flags are immutable for an entity that exists
in both snapshots. A difference in one of these fields is rejected as
unsupported because no requested patch operation can represent it.

## Apply and revert

`zed_apply_diff` requires a complete, internally consistent operation stream.
It checks every old transform, old parent, old material, old property, and whole
removed entity before writing anything. A stale precondition returns
`ZCONTRACT_OUT_OF_RANGE`; malformed patches, short destination capacity, invalid
hierarchies, and aliased storage are also rejected without destination mutation.

Successful application emits entities by ascending ID and properties by key.
The destination is therefore canonical regardless of input array order. With
canonically ordered snapshots and no discarded sub-epsilon differences, the
result is byte-identical to the edited snapshot. `zed_world_equal` provides
order-independent comparison with explicit transform tolerances.

`zed_invert_diff` exchanges addition with removal, swaps old and new values, and
handles property absence. The inverse is canonically re-sorted and receives a
new digest. In-place inversion and short output capacity are rejected. Applying
an inverse restores every value carried by the patch; skipped sub-epsilon noise
is intentionally compared using the same epsilon policy.

## Formatting

`zed_format_human` produces a deterministic line-oriented summary with operation
details. `zed_format_json` produces the `zed.diff.v1` object, including counts,
summary, digest, and complete returned operation payloads. Floating-point output
uses explicit round-trip precision, and JSON strings preserve UTF-8 while
escaping quotes, reverse solidus characters, and controls.

Both functions report the full byte length excluding the terminating null.
Positive capacities always produce a null-terminated prefix, including when the
buffer is tiny. Truncation never splits a multibyte character or escape sequence
and does not modify bytes beyond the supplied capacity. A zero capacity performs
the length measurement without writing text.

## Validation

Null required pointers, non-finite transforms or epsilons, non-finite property
numbers or bounds, duplicate entity IDs or property keys, malformed UTF-8,
missing parents, hierarchy cycles, arithmetic overflow, and input/output aliases
fail closed. Outputs remain unchanged on every error return.

The neighborhood acceptance fixture pins digest `dd18677679ab51c6` for its nine
canonical operations and verifies permutation independence, apply/revert,
conflict non-mutation, formatting, truncation, and invalid-input handling.
