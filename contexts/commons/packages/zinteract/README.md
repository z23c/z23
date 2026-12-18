# zinteract

Caller-owned discovery, reservation, and execution of object affordances.
A registry binds each target to a scene node, a world point, an
axis-aligned `bounds` box, and up to four affordances. The caller owns
the registry storage, the occluder boxes, the session slots, and the
event ring. The library does not allocate.

## Affordance

Each affordance names a verb (`OPEN`, `CLOSE`, `SIT`, `PICK_UP`, `DROP`,
`ACTIVATE`, `ENTER_VEHICLE`, `INSPECT`, `USE_CONTAINER`, `TALK`, `LOCK`),
an interaction radius, a facing-cone cosine, a priority weight, a required
capability mask, a hold duration, a cooldown, and flags for exclusive
reservation and line of sight. A zero-hold session enters `EXECUTED`
immediately. To reclaim its slot, you must call `zi_cancel` or
`zi_complete`. Cancel retires the slot immediately. Complete releases
any exclusive lock immediately and enters `COOLDOWN`. Call `zi_tick`
at or after the affordance's cooldown deadline to retire the slot,
even when the cooldown duration is zero. A positive hold stays in
`HOLDING` until its accumulated tick time reaches the hold duration.

## Focus

`zi_query_focus` keeps candidates that are inside both the actor reach and
the affordance radius, inside the facing cone, matched by the capability
mask, off cooldown, and not blocked by a locked target. An exclusive
affordance that another actor already holds is still listed. `zi_begin`
on that affordance returns `ZI_ERR_OCCUPIED` until `zi_complete`,
`zi_cancel`, or an interrupt releases the lock. Line of sight is a
zero-radius sweep from `zcollision` against the registered solid boxes.
A hit along the segment rejects the candidate,
including a target that sits behind a wall but still inside reach.

The rank key is `4 * gaze + 2 * proximity + priority`, with gaze and
proximity clamped to `0..1` and stored in thousandths. Equal keys break by
ascending target index, then ascending affordance index.

## Execution

`zi_begin`, `zi_tick`, `zi_cancel`, and `zi_complete` move one session
through `IDLE`, `FOCUSED`, `HOLDING`, `EXECUTED`, and `COOLDOWN`. An
exclusive affordance reserves the whole target from begin until complete,
cancel, or interruption. A second actor receives `ZI_ERR_OCCUPIED` while
the lock is held and can begin on the next call after it is released.
Leaving reach, losing line of sight, or meeting a locked target during a
hold interrupts the session and releases the reservation. Supply every
actor's `time_s` in seconds from the same nondecreasing clock and epoch.
Execution sets the affordance's cooldown deadline to `actor.time_s +
cooldown_s`. A later begin returns `ZI_ERR_COOLDOWN` while the caller's
`time_s` is below that deadline, whichever actor executed the action.
Typed events append to a caller-owned ring.

## Acceptance

From the repository root:

```sh
./build/bin/z23-capsule check zinteract --root=.
```

Apache-2.0. See [LICENSE](LICENSE).
