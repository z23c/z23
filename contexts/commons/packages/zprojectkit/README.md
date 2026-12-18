# zprojectkit

Caller-owned ISO C23 project scaffolding, dependency closure audits, permissive
asset provenance gates, reproducible standalone export manifests, and dual-bank
project persistence.

## Project model

Initialize `zpk_project`, obtain a preset with `zpk_template_descriptor`, adjust
its identity or explicit RAM/VRAM budgets, and pass it to `zpk_scaffold`. The
five presets cover blank, interior, neighborhood, vehicle-test, and airport
worlds. Descriptors pin the engine ABI, entry world cell, and target bitmask.

Dependencies pin a package name, SHA3-256, 64-bit content hash, and semantic
version range. Accepted ranges are `1.2.3`, `^1.2.3`, `~1.2.3`, and
`>=1.2.3 <2.0.0`. Numeric components have no leading zeroes. A dependency edge
means that its parent depends on its child. The child can be added later;
`zpk_audit` refuses an unresolved child, a cycle, a duplicate, or a conflicting
pin. Update an existing pin with `zpk_update_dependency`.

Asset records carry their origin, pinned revision, license, declared SHA3-256,
observed content SHA3-256, and 64-bit content hash. An export requires both
nonempty provenance strings, matching nonzero hashes, and one of these license
values: `APACHE_2_0`, `MIT`, `BSD_3`, `CC0_1_0`, or `CC_BY_4_0`. Unknown and
forbidden values receive distinct structured violation codes. Code modules are
content-addressed in the same ordered export plan.

## Canonical output and persistence

`zpk_export_lockfile` emits length-prefixed little-endian bytes sorted by
strict ASCII package and edge keys. `zpk_build_export_manifest` sorts code,
cooked asset, lockfile, and provenance entries by path. The returned byte range
is the canonical standalone bundle manifest. Export paths must be unique
under ASCII case folding, including the reserved metadata paths. The SHA3-256
bundle root and the non-cryptographic FNV-1a-64 digest cover every descriptor
and entry field. Insertion order and native structure padding cannot affect
either result. Supply
`ZPK_MAX_EXPORT_ENTRIES` entries and `ZPK_EXPORT_BUFFER_MAX` bytes for the
fixed-capacity upper bounds.

`zpk_save` audits the project, then commits the dependency, edge, asset,
and module records in order before committing the descriptor in slot zero.
Each slot uses its own pair of banks. Every record binds the schema, slot
position, total count, and whole-project digest. `zpk_save_slots_required`
reports the exact slot count.

An interrupted save can leave a mix of old and new records in the slots.
`zpk_load` rejects a mixed snapshot with `ZPK_ERR_CORRUPT` and leaves the
destination byte-for-byte unchanged. A failed save can require rewriting the
complete snapshot to restore loadability. Load replaces the destination only
after it reconstructs and audits a temporary project and verifies the shared
digest. The caller owns all project, entry, output, and persistence storage.
