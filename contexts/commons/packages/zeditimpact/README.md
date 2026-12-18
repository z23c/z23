# zeditimpact

Plan local rebuilds from staged world edits and journal entries. The caller
supplies all world, asset, lighting, workspace and result storage.

Fill the asset graph with cook dependencies and the lighting index with
subject-to-tile bindings. Provide product footprints for both endpoints of
edited entities. Footprints identify exact collision cells and navigation
tiles, including both sides of a boundary crossing. Separate slices target
individual payload edits when an entity owns independently editable products.

| Edit | Products selected from the footprints |
| --- | --- |
| Texture or surface material | Surface recook, indexed lighting, live artifact |
| Decorative prop placement | Collision cells |
| Building, wall, terrain or road placement | Mesh recook, collision, navigation, indexed lighting |
| Light placement | Indexed lighting |
| Light toggle | Indexed lighting, live artifact |
| Terrain sculpt or road payload | Mesh recook, collision, navigation, indexed lighting |

Create and delete use the placement rule. Parent changes include descendants,
whose old and new world-space footprints come from the caller. Use an empty
binding for affected entities without products. Native asset binding changes
represent surface swaps. Light entity tags represent light settings.

Call `zei_plan_build` with an active transaction for preview, or select the
latest commit, undo or redo immediately after applying it. Anchor a payload
edit with an operation on its entity in the same native transaction. Retain
net payload edits and their footprints alongside that entry in the original
commit direction. The plan uses the union of old and new effects, so replay
in either direction invalidates the same products. Use zero-length slices
for absent endpoints.

Collision, navigation, lighting and live-artifact results are deduplicated
and ordered by ascending ID. Recooks use canonical topological order.
Lighting expands one bounce when the request opts in and the index contains
explicit links. Rebuild cost uses relative work units. Each recook, collision
cell, navigation tile, lighting tile and live swap costs 8, 3, 5, 13 and 1
units respectively. The digest serializes the plan fields in little-endian
order.

Call `zei_stage_hotload` with the planned stable artifact handles and
compatible candidates in plan order, then commit at the frame boundary.
Track revisions alongside the world journal. For immediate undo, the
artifact manager can restore its retained previous revision at a new frame
boundary. The application supplies historical candidates for older replays.

The example and test build a two-room building and a street. They verify
room-local texture invalidation, doorway movement across both rooms, and
preview, commit and undo parity for world and live artifact state.
