# zaffordance

`zaffordance` is a fixed-capacity registry of semantic interactions for world objects. Each typed slot describes an action verb, owning entity, optional scene node, approach pose, interaction volume, actor requirements, audience, priority, occupancy, lock state, and cooldown.

## Storage and poses

All registry and reservation storage is supplied by the caller. `zaff_bytes_needed` includes alignment padding; the registry object and scene must remain outside and must not overlap that storage. No operation allocates or releases memory.

A null scene node means `approach_pos` and `approach_dir` are explicit world-space values. For node-backed slots, call `zscene_update_world_transforms` before `zaff_query`. The returned `candidate.slot.approach_pos` and `candidate.slot.approach_dir` retain the node-local pose. `candidate.approach_pos` is the world-space position after scale, rotation, and translation. `candidate.approach_dir` is the normalized world-space direction after rotation. Vertical reach is measured relative to the actor's height. The facing cone compares actor forward with the direction toward the approach position.

## Discovery and use

`zaff_query` filters by verb, enabled and lock state, requirements, cooldown, occupancy, range, reach, and facing. It returns priority-descending, distance-ascending, facing-descending candidates with affordance identifier as the final tie-breaker. On success, `*out_count` is the number of candidates written, up to `out_capacity`. A dangling node reference on a slot that passes the non-geometric filters makes the query fail closed with `ZCONTRACT_STALE_HANDLE` and leaves caller outputs untouched.

Actor capabilities use the same bits as slot requirements. Exactly one audience bit is required on an actor. For discovery and reservation, a slot with `ZAFF_REQUIRES_KEY` requires that bit on the actor even when the slot is unlocked. A locked slot is eligible only when both the slot and the actor have that bit and the remaining requirements are met.

`zaff_reserve` atomically claims one to eight distinct slots for one occupant. It validates every target before changing any slot. A zero timeout has no expiry. `zaff_step` advances positive timeouts. `zaff_release` and timeout expiry remove occupancy and start each slot's cooldown. Only time elapsed after expiry counts toward the new cooldown. `zaff_get` reports active occupant identifiers and cooldown state.

`zaff_remove_entity` removes every slot owned by an entity and invalidates associated claims. Slot and claim handles carry generations, so removed, released, expired, and reused entries reject stale handles. Generation exhaustion retires an entry instead of wrapping.

Invalid arguments, non-finite geometry or time, malformed handles, unavailable targets, and capacity exhaustion fail without modifying the registry or caller outputs.
