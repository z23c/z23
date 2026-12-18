# Skeletal rig editor

Inspect and edit a character's bone hierarchy, rest pose, joint limits, and
four-influence skin weights. All rig data and edit history are caller-owned.
Translations are in metres, angles are in radians, and quaternions use
`(x, y, z, w)` order.

## Editing a rig

Populate a `zrg_rig` with one rooted bone tree and optional vertex weights.
Use array indices for parent links, mirror links, skin influences, and edit
commands. Bone IDs and names are display metadata. Set the root's parent
and unpaired bones' mirror links to `ZRG_NO_BONE`. A mirror link must point
back from its partner. Parents may occur anywhere in the array.

Call `zrg_validate` for counts of hierarchy, rest transform, joint limit,
skin weight, and symmetry errors. The largest symmetry error in metres is
the Euclidean difference between reflected and actual partner offsets in
parent-local coordinates. Symmetry also compares joint limits and rotation,
including the two equivalent signs of a quaternion.

Allocate `zrg_snapshot_size(&rig)` bytes per desired history entry and pass
the buffer to `zrg_history_init`. Keep the arrays and buffer live and
disjoint, and use a single history to edit the rig. Rest and limit edits,
reparenting, mirroring, and weight repair are each reversible through
`zrg_undo` and `zrg_redo`. A new recorded edit replaces any redo entries.
If the history is full, edits that need a new entry return a capacity error.

- Reparenting retains the bone's local pose and index. It rejects a parent
  inside the bone's own subtree.
- Mirroring takes an explicit list of source bone indices, one per pair.
  Reflection across the sagittal YZ plane negates local translation X and
  maps `(x, y, z, w)` to `(x, -y, -z, w)`. The twist limits `twist_min_rad`
  and `twist_max_rad` are measured about the bone's local X axis, normal to
  that plane. The reflection preserves the signed twist angle, so both
  bounds are copied as-is.
- `zrg_normalize_weights` checks all four indices, including zero-weight
  slots, and drops weights below `ZRG_WEIGHT_EPSILON` (`1e-6`). When rescaling
  is needed, it also drops weights below `pre_sum * ZRG_WEIGHT_EPSILON`,
  where `pre_sum` is the sum after the first cutoff. It stably sorts the slots
  from greatest to least before normalization. Every surviving normalized
  weight is at least `1e-6`. A vertex with no surviving influence is assigned
  to the root. The repair report gives the number of changed vertices and
  the greatest absolute raw sum error.

## Interactive inspector

The included program opens a sample rig and accepts one command per line.
Run `normalize` to repair its sample skin weights before validating.
Use `show` to find bone indices and `help` to list commands. For example,
adjust a joint's limits, mirror onto its partner, and inspect the result.

```text
normalize
limits 1 0.5 1.0 -0.4 0.9
mirror 1
validate
undo
redo
quit
```

The program keeps edits for the current session. Its library interface can
be used with other rigs.
