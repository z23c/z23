/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbakeorch/zbakeorch.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static int selftest(void)
{
    struct zbakeorch_probe_cfg cfg = {{11u, 22u, 3u}, 1u, 4u, 2u};
    struct zbakeorch_work_unit units[2];
    size_t count = 0u;
    if (!zbakeorch_partition_probes(&cfg, units, 2u, &count) || count != 2u)
        return 1;
    struct zbakeorch_admission admission;
    if (!zbakeorch_admission_init(&admission, units, 2u, &cfg.scope))
        return 1;
    if (zbakeorch_admit(&admission, &units[0]) != ZBAKEORCH_ADMIT_OK ||
        zbakeorch_admit(&admission, &units[0]) != ZBAKEORCH_ADMIT_DUPLICATE)
        return 1;
    double values[] = {1e16, 1, 2, 1, 2, 3, 1, 3, 4, 5, 6, 7};
    struct zbakeorch_shard shards[] = {
        {units[1], values + 6}, {units[0], values}
    };
    struct zbakeorch_merge_result result;
    if (!zbakeorch_merge_canonical(shards, 2u, &result) ||
        result.sample_count != 4u)
        return 1;
    uint8_t cells[16] = {0};
    struct zbakeorch_cell_grid grid = {{4u, 4u, 1u}, cells, 16u};
    struct zbakeorch_aabb dirty = {{1, 1, 0}, {2, 2, 1}}, out;
    if (!zbakeorch_invalidate_cells(&grid, &dirty, 1u,
                                    ZBAKEORCH_COVERAGE_UNCERTAIN, &out))
        return 1;
    if (out.min[0] != 0 || out.max[0] != 3 || out.max[2] != 1)
        return 1;
    printf("zbakeorch selftest ok %016" PRIx64 "\n",
           zbakeorch_merge_digest(&result));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    fprintf(stderr, "usage: zbakeorch selftest\n");
    return 1;
}
