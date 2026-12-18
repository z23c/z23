/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include "parity.h"

static void sbt_layout(void)
{
    const struct zvkr_sbt_props props = {32, 32, 64, 4096};
    const struct zvkr_sbt_records records[] = {{1,7}, {2,0}, {3,33}, {1,9}};
    const struct zvkr_sbt_layout expected = {
        .regions = {{0,64,64}, {64,32,64}, {128,96,288}, {448,64,64}}, .total_size = 512
    };
    struct zvkr_sbt_layout layout;
    assert(zvkr_sbt_plan(&props, records, &layout) == ZCONTRACT_OK);
    for (unsigned i = 0; i < ZVKR_SBT_COUNT; ++i) {
        assert(layout.regions[i].offset == expected.regions[i].offset);
        assert(layout.regions[i].stride == expected.regions[i].stride);
        assert(layout.regions[i].size == expected.regions[i].size);
    }
    assert(layout.total_size == expected.total_size);
    uint64_t digest = zvkr_scene_digest(&layout);
    assert(digest == UINT64_C(0x24958d9096dc2ccf));
    printf("sbt_bytes=%" PRIu64 " digest=%016" PRIx64 "\n", layout.total_size, digest);

    const struct zvkr_sbt_records sparse[ZVKR_SBT_COUNT] = {{1,0}, {0,0}, {1,0}, {0,0}};
    assert(zvkr_sbt_plan(&props, sparse, &layout) == ZCONTRACT_OK);
    assert(layout.regions[ZVKR_CALLABLE].offset == 0 && layout.regions[ZVKR_CALLABLE].size == 0);
    assert(layout.regions[ZVKR_HITGROUP].offset == 64 && layout.total_size == 96);
}

static void sbt_errors(void)
{
    struct zvkr_sbt_props props = {24, 24, 64, 128};
    struct zvkr_sbt_records records[] = {{1,0}, {2,20}, {0,0}, {0,0}};
    struct zvkr_sbt_layout layout;
    unsigned char before[sizeof layout];
    memset(&layout, 0x5a, sizeof layout);
    memcpy(before, &layout, sizeof layout);
    assert(zvkr_sbt_plan(&props, records, &layout) == ZCONTRACT_INVALID_ARG);
    props.handle_alignment = 8;
    records[1].inline_bytes = 105;
    assert(zvkr_sbt_plan(&props, records, &layout) == ZCONTRACT_OUT_OF_RANGE);
    records[1].inline_bytes = UINT64_MAX;
    assert(zvkr_sbt_plan(&props, records, &layout) == ZCONTRACT_OVERFLOW);
    records[1].inline_bytes = 20;
    records[1].count = UINT64_MAX;
    assert(zvkr_sbt_plan(&props, records, &layout) == ZCONTRACT_OVERFLOW);
    records[1].count = UINT64_MAX / 48;
    assert(zvkr_sbt_plan(&props, records, &layout) == ZCONTRACT_OVERFLOW);
    assert(memcmp(before, &layout, sizeof layout) == 0);

    union { struct zvkr_sbt_props props; struct zvkr_sbt_layout result; } alias = {.props = props};
    unsigned char saved[sizeof alias];
    memcpy(saved, &alias, sizeof alias);
    assert(zvkr_sbt_plan(&alias.props, records, &alias.result) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(saved, &alias, sizeof alias) == 0);
}

static void blas_errors(struct scene *s)
{
    unsigned char before[sizeof *s];
    s->xyz[VERTICES * 3 - 1] = INFINITY;
    memcpy(before, s, sizeof *s);
    assert(build_blas(s) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(before, s, sizeof *s) == 0);
    s->xyz[VERTICES * 3 - 1] = 0;
    s->indices[TRIANGLES * 3 - 1] = VERTICES;
    memcpy(before, s, sizeof *s);
    assert(build_blas(s) == ZCONTRACT_OUT_OF_RANGE);
    assert(memcmp(before, s, sizeof *s) == 0);
    s->indices[TRIANGLES * 3 - 1] = VERTICES - 2;

    memcpy(before, s, sizeof *s);
    assert(zvkr_blas_build(&s->blas, s->xyz, VERTICES, s->indices, TRIANGLES, s->blas_nodes,
        2 * TRIANGLES, s->primitives, TRIANGLES, s->primitives + 1, TRIANGLES) == ZCONTRACT_INVALID_ARG);
    assert(zvkr_blas_build(&s->blas, s->xyz, VERTICES, s->indices, TRIANGLES, s->blas_nodes,
        2 * TRIANGLES - 1, s->primitives, TRIANGLES, s->blas_scratch, TRIANGLES) == ZCONTRACT_CAPACITY);
    assert(zvkr_blas_build(&s->blas, NULL, VERTICES, s->indices, TRIANGLES, s->blas_nodes,
        2 * TRIANGLES, s->primitives, TRIANGLES, s->blas_scratch, TRIANGLES) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(before, s, sizeof *s) == 0);
}

static void refit_errors(struct scene *s)
{
    s->xyz[VERTICES * 3 - 1] = NAN;
    unsigned char before[sizeof *s];
    memcpy(before, s, sizeof *s);
    assert(zvkr_blas_refit(&s->blas) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(before, s, sizeof *s) == 0);
    s->xyz[VERTICES * 3 - 1] = 0;
}

static void tlas_errors(struct scene *s)
{
    unsigned char before[sizeof *s];
    s->instances[4].xform[10] = 0;
    memcpy(before, s, sizeof *s);
    assert(build_tlas(s) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(before, s, sizeof *s) == 0);
    s->instances[4].xform[10] = 1;
    s->instances[4].custom_index = 0x1000000;
    memcpy(before, s, sizeof *s);
    assert(build_tlas(s) == ZCONTRACT_OUT_OF_RANGE);
    assert(memcmp(before, s, sizeof *s) == 0);
    s->instances[4].custom_index = 0;
    s->instances[4].xform[3] = NAN;
    memcpy(before, s, sizeof *s);
    assert(build_tlas(s) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(before, s, sizeof *s) == 0);
    s->instances[4].xform[3] = 0;
    memcpy(before, s, sizeof *s);
    assert(zvkr_tlas_build(&s->tlas, &s->blas, 1, s->instances, INSTANCES, s->cache, INSTANCES,
        s->tlas_nodes, 2 * INSTANCES, s->primitives + 1, INSTANCES,
        s->tlas_scratch, INSTANCES) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(before, s, sizeof *s) == 0);
}

static void ray_intervals(struct scene *s)
{
    struct zvkr_ray ray = {.origin = {0.5, 0.5, 3}, .dir = {0,0,-2},
        .t_min = 1.5, .t_max = 1.5, .cull_mask = 9};
    struct zvkr_hit hit;
    assert(zvkr_trace_closest(&s->tlas, &ray, &hit) == ZCONTRACT_OK);
    assert(hit.hit && hit.instance_index == 0 && hit.primitive_index == 0);
    assert(hit.t == 1.5 && hit.u == 0.5 && hit.v == 0.5);
    ray.t_min = 0;
    ray.t_max = nextafter(1.5, 0.0);
    assert(zvkr_trace_closest(&s->tlas, &ray, &hit) == ZCONTRACT_OK && !hit.hit);
    ray.t_min = nextafter(1.5, INFINITY);
    ray.t_max = 3;
    assert(zvkr_trace_closest(&s->tlas, &ray, &hit) == ZCONTRACT_OK && !hit.hit);
    ray.t_min = 0;
    ray.flags = ZVKR_CULL_FRONT;
    assert(zvkr_trace_closest(&s->tlas, &ray, &hit) == ZCONTRACT_OK && !hit.hit);
    ray.flags = ZVKR_CULL_BACK;
    assert(zvkr_trace_closest(&s->tlas, &ray, &hit) == ZCONTRACT_OK && hit.hit);
}

static void ray_errors(struct scene *s)
{
    union { struct zvkr_ray ray; struct zvkr_hit hit; } alias = {
        .ray = {.dir = {0,0,-1}, .t_max = 10}
    };
    unsigned char before[sizeof alias];
    memcpy(before, &alias, sizeof alias);
    assert(zvkr_trace_closest(&s->tlas, &alias.ray, &alias.hit) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(before, &alias, sizeof alias) == 0);

    struct zvkr_hit hit;
    memset(&hit, 0x5a, sizeof hit);
    unsigned char saved[sizeof hit];
    memcpy(saved, &hit, sizeof hit);
    alias.ray.dir[2] = 0;
    bool any = true;
    assert(zvkr_trace_closest(&s->tlas, &alias.ray, &hit) == ZCONTRACT_INVALID_ARG);
    assert(zvkr_trace_any_hit(&s->tlas, &alias.ray, &any) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(saved, &hit, sizeof hit) == 0 && any);
}

static void transformed_endpoints(struct scene *s)
{
    s->instances[0].xform[10] = 3;
    s->instances[0].xform[11] = 1;
    assert(build_tlas(s) == ZCONTRACT_OK);
    struct zvkr_ray ray = {.origin = {0.25,0.25,7}, .dir = {0,0,-2},
        .t_min = 3, .t_max = 3, .cull_mask = 1};
    struct zvkr_hit hit;
    assert(zvkr_trace_closest(&s->tlas, &ray, &hit) == ZCONTRACT_OK && hit.hit && hit.t == 3);
    ray.origin[2] = 0x1p65;
    ray.dir[2] = -0x1p65;
    ray.t_min = ray.t_max = 1;
    assert(zvkr_trace_closest(&s->tlas, &ray, &hit) == ZCONTRACT_OK && !hit.hit);
    s->instances[0].xform[10] = 0.5f;
    s->instances[0].xform[11] = 0;
    assert(build_tlas(s) == ZCONTRACT_OK);
    ray.origin[2] = 1;
    ray.dir[2] = -DBL_MAX;
    ray.t_min = 1e-309;
    assert(zvkr_trace_closest(&s->tlas, &ray, &hit) == ZCONTRACT_OK && hit.hit);
    assert(hit.t == 1 / DBL_MAX);
    s->instances[0].xform[10] = 1;
    assert(build_tlas(s) == ZCONTRACT_OK);
    ray.origin[2] = 0;
    ray.dir[2] = DBL_MAX;
    ray.t_min = -2;
    ray.t_max = 0;
    assert(zvkr_trace_closest(&s->tlas, &ray, &hit) == ZCONTRACT_OK && hit.hit && hit.t == 0);
}

static void coincident_centroids(void)
{
    const float xyz[] = {0,0,0, 1,0,0, 0,1,0};
    uint32_t indices[15] = {0,1,2, 0,1,2, 0,1,2, 0,1,2, 0,1,2};
    struct zvkr_blas blas;
    struct zvkr_bvh_node nodes[10];
    uint32_t order[5], scratch[5];
    assert(zvkr_blas_build(&blas, xyz, 3, indices, 5, nodes, 10, order, 5, scratch, 5) == ZCONTRACT_OK);
    assert(blas.node_count == 3 && blas.leaf_count == 2 && blas.max_depth == 1);
    assert(nodes[1].count == 2 && nodes[2].count == 3 && blas.sah_cost == 6);
    for (uint32_t i = 0; i < 5; ++i)
        assert(order[i] == i);
}

static void empty_visibility(struct scene *s)
{
    for (unsigned i = 0; i < INSTANCES; ++i)
        s->instances[i].mask = 0;
    assert(build_tlas(s) == ZCONTRACT_OK && s->tlas.node_count == 0 && s->tlas.active_count == 0);
    const struct zvkr_ray ray = {.origin = {0.5,0.5,7}, .dir = {0,0,-1}, .t_max = 8, .cull_mask = 255};
    bool hit = true;
    assert(zvkr_trace_any_hit(&s->tlas, &ray, &hit) == ZCONTRACT_OK && !hit);
}

static void mixed_scale_bounds(void)
{
    const float xyz[] = {0.25f,0,0x1p65f, 0.5f,0,0x1p65f, 0.25f,1,0x1p65f};
    const uint32_t indices[] = {0,1,2};
    struct zvkr_blas blas;
    struct zvkr_bvh_node blas_nodes[2], tlas_nodes[2];
    uint32_t primitives[1], blas_scratch[1], instances[1], tlas_scratch[1];
    assert(zvkr_blas_build(&blas, xyz, 3, indices, 1, blas_nodes, 2,
        primitives, 1, blas_scratch, 1) == ZCONTRACT_OK);
    const struct zvkr_instance instance = {
        .xform = {1,0,1,-0x1p65f, 0,1,0,0, 0,0,1,-0x1p65f}, .mask = 1
    };
    struct zvkr_instance_cache cache[1];
    struct zvkr_tlas tlas;
    assert(zvkr_tlas_build(&tlas, &blas, 1, &instance, 1, cache, 1, tlas_nodes, 2,
        instances, 1, tlas_scratch, 1) == ZCONTRACT_OK);
    assert(cache[0].bounds.lo[0] == 0.25 && cache[0].bounds.hi[0] == 0.5);
    const struct zvkr_ray ray = {.origin = {0.3125,0.25,1}, .dir = {0,0,-1},
        .t_min = 1, .t_max = 1, .cull_mask = 1};
    struct zvkr_hit hit;
    assert(zvkr_trace_closest(&tlas, &ray, &hit) == ZCONTRACT_OK && hit.hit && hit.t == 1);
    assert(hit.u == 0.25 && hit.v == 0.25);
}

int main(void)
{
    struct scene s = {0};
    prepare_scene(&s);
    blas_errors(&s);
    assert(build_blas(&s) == ZCONTRACT_OK);
    assert(s.blas.node_count > 1 && s.blas.sah_cost < TRIANGLES);
    size_t compact = zvkr_blas_compact_bytes(&s.blas);
    assert(compact == s.blas.node_count * sizeof s.blas_nodes[0] + sizeof s.primitives);
    assert(compact < s.blas.build_bytes);
    printf("blas_nodes=%u leaves=%u depth=%u build_bytes=%zu compacted_bytes=%zu\n",
        s.blas.node_count, s.blas.leaf_count, s.blas.max_depth, s.blas.build_bytes, compact);
    refit_errors(&s);
    tlas_errors(&s);
    assert(build_tlas(&s) == ZCONTRACT_OK && s.tlas.active_count == 4);
    ray_intervals(&s);
    ray_errors(&s);
    transformed_endpoints(&s);
    parity(&s);
    empty_visibility(&s);
    coincident_centroids();
    mixed_scale_bounds();
    sbt_layout();
    sbt_errors();
}
