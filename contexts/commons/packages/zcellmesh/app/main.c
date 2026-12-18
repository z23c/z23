#include "zcellmesh/zcellmesh.h"

#include <stdio.h>

int main(void)
{
    zcm_config cfg = {
        .cell_size_m = 64.0, .halo_width_m = 8.0,
        .lease_duration_ms = 5000, .split_load = 120,
        .merge_load = 20, .advice_windows = 3
    };
    zcm_peer peers[] = {{101, 100, 12}, {202, 240, 18}, {303, 180, 8}};
    zcm_cell cell, halo[ZCM_HALO_CAPACITY];
    size_t halo_count;
    uint64_t authority;
    if (!zcm_world_to_cell(&cfg, 63.0, 20.0, -4.0, &cell)
        || !zcm_elect_authority(cell, peers, 3, &authority))
        return 1;
    if (zcm_halo_neighbors(&cfg, 63.0, 20.0, -4.0, halo,
                           ZCM_HALO_CAPACITY, &halo_count) != ZCM_OK)
        return 1;
    zcm_handoff handoff = {0};
    zcm_cell destination = {cell.cx + 1, cell.cy, cell.cz};
    if (zcm_handoff_begin(&handoff, 1, cell, destination, 1) != ZCM_OK
        || zcm_handoff_ack(&handoff, 1) != ZCM_OK
        || zcm_handoff_commit(&handoff, 1) != ZCM_OK)
        return 1;
    printf("cell=(%lld,%lld,%lld) authority=%llu ghosts=%zu handoff=%d\n",
           (long long)cell.cx, (long long)cell.cy, (long long)cell.cz,
           (unsigned long long)authority, halo_count, (int)handoff.state);
    return 0;
}
