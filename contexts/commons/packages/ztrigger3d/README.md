# ztrigger3d

Deterministic 3D spatial trigger volumes with enter, stay, exit and dwell
events. Use it for doors, audio zones, checkpoints, greetings, speed traps and
proximity alarms without embedding game-specific callbacks in the engine.

## Storage and lifecycle

The caller owns the system, volume table, pair table, actor array and event
array. No operation allocates or frees memory. Initialize with `ztr3_init`, add
volume descriptors with `ztr3_add`, and retain the returned generational handle
for `ztr3_set_enabled`, `ztr3_reset` and `ztr3_remove`. Stale handles are
rejected. Removal requires an empty occupancy and cooldown history; reset can
clear that history explicitly.

A volume has a stable caller-selected `volume_id`, an `actor_mask`, enabled and
one-shot flags, an exit margin, a dwell threshold and a cooldown. An actor has
a stable `actor_id`, a category mask and a point position. A volume considers
an actor only when at least one mask bit is shared. Actor identifiers must be
unique within a step, and volume identifiers must be unique within a system.

## Shapes and coordinates

All distances are in metres and all boundaries are inclusive.

- `ZTR3_BOX` uses an axis-aligned `zcol_aabb`.
- `ZTR3_SPHERE` uses a center and radius.
- `ZTR3_CYLINDER` uses a center, radius and full height along the Y axis.
- `ZTR3_CAPSULE` uses two segment endpoints and a radius.

Radii and heights may be zero but may not be negative. Box minima may not
exceed maxima. Every geometric and timing input must be finite.

An optional scene node adds its world translation to the local shape
coordinates. Update scene world transforms before stepping. Rotation and scale
are not applied; choose local geometry that represents the desired volume.
A stale scene node rejects the whole step.

## Event semantics

Call `ztr3_step` with the current actors and a finite nonnegative `dt`.
Entering uses the exact shape. Once occupied, a pair remains inside through the
margin `exit_pad_m`, and exits only beyond that expanded shape. This suppresses
boundary jitter without changing enter sensitivity.

`ZTR3_ENTER` starts a stay with zero dwell time. Subsequent occupied steps emit
`ZTR3_STAY` and advance continuous dwell time. `ZTR3_DWELL` occurs once per
stay when the threshold is reached; a zero threshold emits it with ENTER.
Disabling a volume, changing an actor mask so it no longer matches, or removing
an actor from the input produces a clean EXIT for an occupied pair.

A one-shot volume suppresses later entries after its first entry batch until
reset. Its current occupants still receive STAY, DWELL and EXIT. If several
actors enter in the same step, each receives that step's ENTER before the
volume disarms.

Cooldown is tracked per volume/actor pair after EXIT. Re-entry is suppressed
until the timer reaches zero. If the actor is inside when cooldown expires,
ENTER occurs on that step. Inactive cooldown records consume pair capacity.

Events are sorted by `(volume_id, actor_id, event_kind)` using the numeric event
enumeration. The event includes the current continuous dwell time; EXIT reports
the final dwell time of that stay.

## Failure behavior

Invalid pointers, duplicate actors, non-finite values, negative dimensions or
times, invalid shapes, stale scene nodes and stale handles fail closed. Dwell
arithmetic overflow is also rejected. If the step would exceed pair or event
capacity, the entire step is rejected. On every failure, system state, event
storage and the output count remain byte-for-byte unchanged. On success, only
the reported event prefix is meaningful.

The package provides deterministic behavior, not continuous collision
sweeps: actors are sampled at each step, so a fast actor can cross a small
volume without an observed overlap.
