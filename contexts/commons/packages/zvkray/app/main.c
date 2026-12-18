/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <zvkray/zvkray.h>

int main(void)
{
    const float xyz[] = {0,0,0, 1,0,0, 0,1,0};
    const uint32_t indices[] = {0,1,2};
    struct zvkr_blas blas;
    struct zvkr_bvh_node blas_nodes[2], tlas_nodes[2];
    uint32_t primitives[1], blas_scratch[1], instances[1], tlas_scratch[1];
    assert(zvkr_blas_build(&blas, xyz, 3, indices, 1, blas_nodes, 2,
        primitives, 1, blas_scratch, 1) == ZCONTRACT_OK);
    const struct zvkr_instance instance = {.xform = {1,0,0,0, 0,1,0,0, 0,0,1,2}, .mask = 1};
    struct zvkr_instance_cache cache[1];
    struct zvkr_tlas tlas;
    assert(zvkr_tlas_build(&tlas, &blas, 1, &instance, 1, cache, 1, tlas_nodes, 2,
        instances, 1, tlas_scratch, 1) == ZCONTRACT_OK);
    const struct zvkr_ray ray = {.origin = {0.25,0.25,4}, .dir = {0,0,-1},
        .t_max = 4, .cull_mask = 1};
    struct zvkr_hit hit;
    assert(zvkr_trace_closest(&tlas, &ray, &hit) == ZCONTRACT_OK && hit.hit && hit.t == 2);

    const struct zvkr_sbt_props props = {32,32,64,4096};
    const struct zvkr_sbt_records records[] = {{1,7}, {2,0}, {3,33}, {1,9}};
    struct zvkr_sbt_layout layout;
    assert(zvkr_sbt_plan(&props, records, &layout) == ZCONTRACT_OK);
    uint64_t digest = zvkr_scene_digest(&layout);
    assert(digest == UINT64_C(0x24958d9096dc2ccf));
    printf("zvkray t=%.3f nodes=%u compacted_bytes=%zu sbt_bytes=%" PRIu64 " digest=%016" PRIx64 "\n",
        hit.t, blas.node_count, zvkr_blas_compact_bytes(&blas), layout.total_size, digest);
}
