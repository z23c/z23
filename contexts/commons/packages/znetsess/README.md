# znetsess

Standalone C23 runtime for authoritative multiplayer sessions, snapshot
interpolation, client prediction, bounded rollback, spatial deltas, and
deterministic digests. Runtime objects and backing arrays belong to the caller.
Lease tables, snapshot frames, and interest queries support up to 256 entities.
The package has no external dependencies.

## Authority

`znetsess_authority_init` binds an authority to a lease array. A lease joins an
entity and region to an owner, generation, state, and exclusive expiration tick.
`znetsess_lease_acquire` creates a lease or reclaims an expired or revoked one.
`znetsess_lease_handoff` rotates its generation and changes its owner. Writes
carry the complete token and match entity, region, owner, generation, and time.
Earlier tokens lose write access after handoff, revocation, expiry, or reclaim.
Generation exhaustion and expiration arithmetic overflow return false.

## Snapshots

`znetsess_snapshot_init` binds a frame array and a fixed-stride entity array.
Each frame holds at most `entities_per_frame` unique entities. Arrival order is
independent of tick order. Duplicate ticks lose to the retained frame. A full
ring accepts a newer tick by evicting the oldest frame and declines older ticks.

`znetsess_render_tick` computes `server_tick - interp_delay` with underflow
checking. `znetsess_snapshot_interpolate` selects the nearest bracketing frames
containing the requested entity. Linear mode interpolates position and velocity.
Hermite mode uses endpoint velocities in units per tick for position and linear
interpolation for velocity. Exact ticks return the stored entity. Ticks outside
the bracket return false rather than extrapolating.

## Prediction and rollback

`znetsess_step` advances one deterministic tick. Each axis adds its input movement
to velocity, then adds the new velocity to position. Input flags replace entity
flags. In-place stepping is supported.

A prediction reset supplies the state at an initial tick. Pushes use consecutive
ticks and sequence numbers, and each history frame records its predicted state.
Reconciliation pairs a server tick with its acknowledged sequence number. State
within `epsilon` on every position and velocity component, with equal flags,
leaves the latest prediction intact and discards acknowledged history.

Divergence installs the authoritative state and replays later inputs in tick
order. `rollback_ticks` is the number of replayed ticks. A correction beyond
`max_rollback_ticks` returns false without changing the prediction. Successful
corrections report replay counts and update `rollback_count` and
`last_rollback_ticks`. Full history, missing acknowledgements, arithmetic
overflow, and non-finite results return false.

## Spatial delta packets

`znetsess_delta_encode` compares an entity with an optional baseline and writes
an identity, region, field mask, and changed fields. Field order is position,
velocity, then flags. `znetsess_delta_decode` is transactional and accepts a
full record without a baseline.

`znetsess_interest_write` sorts in-radius entities by distance, entity ID, and
source index. It skips unchanged records and records that exceed remaining
space, continuing so smaller later records can fit. The byte budget includes
the 12-byte packet header and is capped at 12,300 bytes, enough for 256 full
records. Budgets below the header size produce an empty result. The output
capacity covers the requested budget. Packet assembly writes to the output
directly and uses thread-local scratch when it overlaps the items or baselines.

The header carries tick, payload length, and record count in little-endian form.
`znetsess_packet_begin` checks exact packet length. `znetsess_packet_next`
advances by complete records; a final offset equal to the packet size confirms
clean consumption.

## Session and digest

`znetsess_session_init` composes authority, snapshot, and prediction storage.
A session begins in the idle state, becomes active through
`znetsess_session_begin`, and supports suspend, resume, and close transitions.
Steps advance local prediction, ingestion updates the newest server tick, and
render uses the configured interpolation delay.

`znetsess_session_digest` serializes logical state in canonical order. Pointer
values, structure padding, ring positions, backing capacities, and packet
arrival timestamps stay outside the digest. Snapshot ticks and entities sort
canonically, making insertion order irrelevant.

Functions return false on bad arguments, exhausted storage, stale authority,
overflow, and non-finite state. Outputs stay unchanged on failure unless their
description says otherwise.

## Build and test

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Iinclude src/znetsess*.c tests/test_znetsess.c -o test_znetsess
./test_znetsess
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Iinclude src/znetsess*.c app/main.c -o znetsess
./znetsess
```

Apache-2.0. See `LICENSE`.
