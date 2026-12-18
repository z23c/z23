/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include <inttypes.h>
#include <stdio.h>

#include "cases_core.h"
#include "cases_morph.h"
#include "cases_ray.h"

uint64_t zbt_digest = 14695981039346656037ULL;

static void zbt_case_extent_overflow(void)
{
    /* 2^66 bricks would wrap even a 64-bit product to zero. */
    const uint32_t d = UINT32_C(1) << 24;
    uint32_t map = 0;
    uint64_t root = 0;
    const struct zbitgrid_store st = {.map = &map, .root = &root};
    zbt_refuse(&st, d, d, d, ZBITGRID_LEVELS_3, ZBITGRID_EARG);
    assert(!zbitgrid_extents_ok(d, d, d));
    assert(zbitgrid_map_cap(d, d, d) == 0);
    assert(zbitgrid_root_cap(d, d, d) == 0);
}

int main(void)
{
    zbt_check_layout();
    zbt_case_extent_overflow();
    zbt_case_roundtrip();
    zbt_case_random_ops();
    zbt_case_exhaustion();
    zbt_case_aabb();
    zbt_case_digest();
    zbt_case_guards_core();
    zbt_case_morph_basic();
    zbt_case_morph_random();
    zbt_case_morph_guards();
    zbt_case_ray_empty();
    zbt_case_ray_edges();
    zbt_case_ray_scene();
    zbt_case_ray_guards();
    printf("zbitgrid: edits, reclamation, exhaustion, bounds, digest, morphology and ray parity ok; "
           "FNV-1a-64 %016" PRIx64 "\n",
           zbt_digest);
    return 0;
}
