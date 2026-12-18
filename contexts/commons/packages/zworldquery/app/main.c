/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

#include <inttypes.h>
#include <stdio.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "failed at line %d\n", __LINE__); return 1; } } while (0)

static zwq_index index;
static struct zwq_entity entity_store[ENTITY_CAP];
static struct zwq_cell_link links[LINK_CAP];
static struct zwq_bucket buckets[BUCKETS], handle_buckets[BUCKETS];
static struct zwq_hit hits[ENTITY_CAP];
static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint64_t value)
{
    digest = (digest ^ value) * UINT64_C(1099511628211);
}

int main(void)
{
    struct zwq_config config = {
        .cell_size = 10.0, .entities = entity_store, .links = links,
        .buckets = buckets, .handle_buckets = handle_buckets,
        .entity_capacity = ENTITY_CAP, .link_capacity = LINK_CAP,
        .bucket_count = BUCKETS, .handle_bucket_count = BUCKETS
    };
    CHECK(zwq_init(&index, &config) == ZCONTRACT_OK);
    for (unsigned n = 0; n < ENTITIES; ++n) {
        unsigned i = n * 73u % ENTITIES;
        struct zcol_aabb b;
        uint64_t mask;
        uint32_t layers;
        entity(i, &b, &mask, &layers);
        CHECK(zwq_register(&index, handle(i), b, mask, layers, i) == ZCONTRACT_OK);
    }
    size_t count = 0;
    struct zcol_aabb area = {{-5, -1, -5}, {35, 12, 35}};
    CHECK(zwq_query_aabb(&index, area, (struct zwq_filter){0}, hits,
                         ENTITY_CAP, &count) == ZCONTRACT_OK);
    mix(count);
    for (size_t i = 0; i < count; ++i)
        mix(hits[i].handle);
    size_t nearest = 0;
    CHECK(zwq_query_nearest(&index, (struct zcol_vec3){16, 2, 16}, 35,
                            (struct zwq_filter){0}, hits, 8, &nearest) == ZCONTRACT_OK);
    for (size_t i = 0; i < nearest; ++i)
        mix(hits[i].handle);
    struct zwq_ray_hit closest, ray_hits[4];
    size_t ray_count = 0;
    struct zwq_filter ray_filter = {.required_mask = RAYABLE};
    CHECK(zwq_raycast(&index, (struct zcol_vec3){-5, 2, 5},
                      (struct zcol_vec3){50, 0, 0}, ray_filter, &closest,
                      ray_hits, 4, &ray_count) == ZCONTRACT_OK);
    CHECK(closest.handle == handle(120) && ray_count == 2);
    mix(closest.handle);
    printf("entities=%u overlaps=%zu nearest=%zu ray_t=%.6f digest=%016" PRIx64 "\n",
           zwq_entity_count(&index), count, nearest, closest.t, digest);
    return 0;
}
