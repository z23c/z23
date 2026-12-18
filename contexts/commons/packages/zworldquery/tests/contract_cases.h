/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDQUERY_CONTRACT_CASES_H
#define ZWORLDQUERY_CONTRACT_CASES_H

#include <string.h>

static int test_invalid(void)
{
    size_t count = 77;
    struct zwq_filter f = {0};
    CHECK(zwq_query_components(&index, f, actual, 0, &count) == ZCONTRACT_INVALID_ARG);
    CHECK(count == 77);
    CHECK(zwq_query_components(&index, f, (struct zwq_hit *)entity_store, 1,
                               &count) == ZCONTRACT_INVALID_ARG);
    CHECK(count == 77);
    uint32_t before = zwq_entity_count(&index);
    struct zcol_aabb bad = {{0, 0, 0}, {NAN, 1, 1}};
    CHECK(zwq_register(&index, handle(200), bad, 0, 0, 0) == ZCONTRACT_INVALID_ARG);
    bad.max.x = 2;
    bad.min.x = 3;
    CHECK(zwq_update(&index, handle(120), bad, 0, 0, 0) == ZCONTRACT_INVALID_ARG);
    CHECK(zwq_entity_count(&index) == before);
    struct zcol_sphere sphere = {{0, INFINITY, 0}, 2};
    CHECK(zwq_query_sphere(&index, sphere, f, actual, 1, &count) == ZCONTRACT_INVALID_ARG);
    struct zwq_ray_hit ray = {.handle = 12345};
    CHECK(zwq_raycast(&index, (struct zcol_vec3){0}, (struct zcol_vec3){0}, f,
                      &ray, NULL, 0, NULL) == ZCONTRACT_INVALID_ARG);
    CHECK(ray.handle == 12345);
    struct zcol_aabb box = {{80, 0, 80}, {81, 1, 81}};
    CHECK(zwq_register(&index, handle(200), box, PROP, 4, 200) == ZCONTRACT_OK);
    CHECK(zwq_register(&index, handle(200), box, PROP, 4, 200) == ZCONTRACT_DENIED);
    CHECK(zwq_remove(&index, handle(200)) == ZCONTRACT_OK);
    CHECK(zwq_remove(&index, handle(200)) == ZCONTRACT_STALE_HANDLE);
    CHECK(zwq_update(&index, handle(200), box, PROP, 4, 200) == ZCONTRACT_STALE_HANDLE);
    CHECK(zwq_entity_count(&index) == before);
    struct zwq_config config = {0};
    zwq_index fresh;
    CHECK(zwq_init(&fresh, &config) == ZCONTRACT_INVALID_ARG);
    return 0;
}

static int test_capacity_and_reuse(void)
{
    struct zwq_entity entity[1];
    struct zwq_cell_link link[1];
    struct zwq_bucket bucket[1], handle_bucket[1];
    zwq_index tiny;
    struct zwq_config config = {
        .cell_size = 10, .entities = entity, .links = link,
        .buckets = bucket, .handle_buckets = handle_bucket,
        .entity_capacity = 1, .link_capacity = 1,
        .bucket_count = 1, .handle_bucket_count = 1
    };
    struct zcol_aabb box = {{1, 1, 1}, {2, 2, 2}};
    struct zcol_aabb too_wide = {{1, 1, 1}, {12, 2, 2}};
    zcontract_handle old = handle(0), new = zcontract_handle_pack(1, 2, 1);
    CHECK(zwq_init(&tiny, &config) == ZCONTRACT_OK);
    CHECK(zwq_register(&tiny, old, box, HOUSE, 1, 7) == ZCONTRACT_OK);
    unsigned char index_bytes[sizeof tiny], entity_bytes[sizeof entity];
    unsigned char link_bytes[sizeof link], bucket_bytes[sizeof bucket];
    unsigned char handle_bytes[sizeof handle_bucket];
    memcpy(index_bytes, &tiny, sizeof tiny);
    memcpy(entity_bytes, entity, sizeof entity);
    memcpy(link_bytes, link, sizeof link);
    memcpy(bucket_bytes, bucket, sizeof bucket);
    memcpy(handle_bytes, handle_bucket, sizeof handle_bucket);

    for (unsigned trial = 0; trial < 2; ++trial) {
        enum zcontract_err result = trial == 0
            ? zwq_register(&tiny, new, box, PROP, 2, 8)
            : zwq_update(&tiny, old, too_wide, PROP, 2, 8);
        CHECK(result == ZCONTRACT_CAPACITY);
        CHECK(memcmp(index_bytes, &tiny, sizeof tiny) == 0);
        CHECK(memcmp(entity_bytes, entity, sizeof entity) == 0);
        CHECK(memcmp(link_bytes, link, sizeof link) == 0);
        CHECK(memcmp(bucket_bytes, bucket, sizeof bucket) == 0);
        CHECK(memcmp(handle_bytes, handle_bucket, sizeof handle_bucket) == 0);
    }

    CHECK(zwq_update(&tiny, old, box, PROP, 2, 8) == ZCONTRACT_OK);
    struct zwq_hit hit;
    size_t count;
    CHECK(zwq_query_components(&tiny, (struct zwq_filter){.required_mask = HOUSE},
                               &hit, 1, &count) == ZCONTRACT_OK);
    CHECK(count == 0);
    CHECK(zwq_query_components(&tiny, (struct zwq_filter){.required_mask = PROP},
                               &hit, 1, &count) == ZCONTRACT_OK);
    CHECK(count == 1 && hit.handle == old && hit.tag == 8);

    CHECK(zwq_remove(&tiny, old) == ZCONTRACT_OK);
    CHECK(zwq_register(&tiny, new, box, HOUSE, 1, 9) == ZCONTRACT_OK);
    CHECK(!zwq_contains(&tiny, old));
    CHECK(zwq_remove(&tiny, old) == ZCONTRACT_STALE_HANDLE);
    struct zwq_entity_info info;
    CHECK(zwq_describe(&tiny, new, &info) == ZCONTRACT_OK);
    CHECK(info.handle == new && info.tag == 9);
    return 0;
}

#endif
