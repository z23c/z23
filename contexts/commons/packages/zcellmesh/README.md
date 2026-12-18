# zcellmesh

Deterministic spatial cell sharding, ghost halos, authority leases, and
cross-border entity handoff for large open-world simulations. Pure ISO C23;
no allocation, global state, networking, or dependencies beyond libm.

## Model

- World positions map to signed integer 3D cells with `floor` semantics,
  including at negative coordinates and exact cell boundaries.
- A position within `halo_width_m` of a face, edge, or corner produces one,
  three, or seven neighboring cells for ghost replication before crossing.
  The home cell is not included. `halo_width_m` may not exceed half the cell
  size, and halo membership uses a strict distance comparison.
- `zcm_elect_authority` hashes a versioned domain, the three cell coordinates,
  and each nonzero peer ID with SHA3-256. The integer score multiplies the
  hash's high 32 bits by `capacity` and divides by `rtt_ms + 1` (saturating
  the divisor at `UINT32_MAX`). Highest score wins; the lowest peer ID breaks
  ties. Peer order therefore cannot affect the result. Zero-capacity and zero
  ID peers are ineligible.
- Leases use caller-supplied monotonic millisecond time. Renewal never
  shortens an expiry. Promotion acquires an inactive lease or replaces an
  expired one, excludes its previous holder, and increments `epoch`.
- Load advice combines independent high/low thresholds with consecutive
  sample windows. A neutral sample resets both runs, preventing oscillation.
- A handoff tracker belongs to one entity for its lifetime. `handoff_seq`
  strictly increases. Each new source must match the current owner.
  Begin prepares the target, acknowledgement means its
  ghost state is ready, and commit transfers ownership. The source remains
  authoritative in PREPARED, ACKED, and ABORTED states; only COMMITTED is
  target-owned. Duplicate or stale messages are rejected without mutation.

The caller owns transport, durable snapshots, ghost updates, retry policy, and
arrays of these fixed-capacity types. Commit only after the target has durable
entity state; abort a prepared or acknowledged transfer to retain the source.

## API

```c
#include <zcellmesh/zcellmesh.h>

zcm_config cfg = {
    .cell_size_m = 64.0, .halo_width_m = 8.0,
    .lease_duration_ms = 5000,
    .split_load = 120, .merge_load = 20, .advice_windows = 3
};
zcm_cell cell, halo[ZCM_HALO_CAPACITY];
size_t halo_count;
if (!zcm_world_to_cell(&cfg, x, y, z, &cell)) { /* invalid position */ }
if (zcm_halo_neighbors(&cfg, x, y, z, halo, ZCM_HALO_CAPACITY,
                       &halo_count) != ZCM_OK) { /* invalid input */ }

uint64_t authority;
if (!zcm_elect_authority(cell, peers, peer_count, &authority)) {
    /* no eligible peer */
}

zcm_handoff handoff = {0};
zcm_handoff_begin(&handoff, entity_id, cell, next_cell, 1);
zcm_handoff_ack(&handoff, 1);
zcm_handoff_commit(&handoff, 1);
```

All functions reject null required pointers and invalid numeric inputs. No
function allocates. A failed election leaves its output unchanged. Halo
outputs hold at most `ZCM_HALO_CAPACITY` entries; `ZCM_FULL` reports the
required count without writing a partial neighbor list.

## Standalone verification

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Icontexts/commons/packages/zcellmesh/include \
  contexts/commons/packages/zcellmesh/src/zcellmesh.c \
  contexts/commons/packages/zcellmesh/tests/test_zcellmesh.c \
  -lm -o /tmp/test_zcellmesh && /tmp/test_zcellmesh
```

## License

Apache-2.0. See LICENSE.
