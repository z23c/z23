# zprefabedit

Author base prefabs, variants, and nested composites in caller-owned C23
storage. A variant inherits scalar properties and child links. Each occurrence
has its own handle and can override a single key while inheriting other
properties. Repeated links to the same template have independent placements and
overrides.

Initialize a world and editor with disjoint storage. Start a draft with
`zpe_begin`, make template or instance edits, and publish with `zpe_commit`.
The commit expands nested occurrences and updates world entities in one world
transaction. New child occurrences are addressable after commit. A reparent
that would discard an explicit instance override fails. To promote an override,
use `zpe_apply_override` on the occurrence. This writes to the occurrence's
immediate template and clears the occurrence override in the same draft.
`zpe_revert_override` clears it and exposes the current inherited value.

Properties are finite binary64 scalars identified by nonzero 32-bit keys.
Three built-in position keys adjust local coordinates relative to a link or
root placement. Read other scalar fields through `zpe_get`. Use
`zpe_scene_snapshot` to materialize the current hierarchy and transforms for
a scene reader. The editor owns writes to the attached world, and editor
undo and redo advance both histories together. Handles belong to the editor
that issued them.

The library codec stores templates in authoring order, properties in ascending
key order, and child links in authored order. It uses canonical little-endian
records with checksums. Import into an empty draft and commit to publish.

The standalone example and test both construct a dining set with four chair
occurrences and exercise propagation, promotion, reversion, and cycle
rejection. The test additionally covers history, serialization, capacity,
and structural propagation.
