/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCOOK_TEST_BATCH_H
#define ZCOOK_TEST_BATCH_H

#undef NDEBUG
#include <assert.h>

enum { WORLD_NODES = 16 };

static struct zcook_dag world_base, world_serial, world_workers;
static struct zcook_cache_entry world_records[32], serial_records[32];
static struct zcook_wave_plan world_plan;
static struct zcook_wave_entry world_jobs[WORLD_NODES];

static void load_world(struct zcook_dag *d, bool reverse)
{
    static const uint32_t root[] = {2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16};
    zcook_dag_init(d);
    for (uint32_t i = 0; i < WORLD_NODES; ++i) {
        uint32_t id = reverse ? WORLD_NODES - i : i + 1;
        struct zcook_hash source = hash_of((uint8_t)id);
        uint32_t material_deps[] = {id + 10, id + 4};
        uint32_t skeleton = 10 + id % 2;
        enum zcook_status status;
        if (id == 1)
            status = zcook_dag_add(d, id, ZCOOK_KIND_SCENE, &source, root, 11);
        else if (id <= 5)
            status = zcook_dag_add(d, id, ZCOOK_KIND_MATERIAL, &source, material_deps, 2);
        else if (id <= 9)
            status = zcook_dag_add(d, id, ZCOOK_KIND_MESH, &source, &skeleton, 1);
        else if (id <= 11)
            status = zcook_dag_add(d, id, ZCOOK_KIND_SKELETON, &source, nullptr, 0);
        else if (id <= 15)
            status = zcook_dag_add(d, id, ZCOOK_KIND_TEXTURE, &source, nullptr, 0);
        else
            status = zcook_dag_add(d, id, ZCOOK_KIND_AUDIO, &source, nullptr, 0);
        assert(status == ZCOOK_OK);
    }
}

static struct zcook_hash world_key(const struct zcook_dag *d, const struct zcook_node *node)
{
    struct zcook_hash deps[ZCOOK_MAX_NODE_DEPS], key;
    for (uint32_t i = 0; i < node->dep_count; ++i) {
        const struct zcook_node *dep = zcook_dag_find(d, d->edges[node->first_dep + i]);
        assert(dep && !dep->dirty);
        deps[i] = dep->cooked_hash;
    }
    assert(zcook_wave_key(node->kind, &node->source_hash, deps, node->dep_count, &key)
           == ZCOOK_OK);
    return key;
}

static bool world_predict(const struct zcook_node *node, const struct zcook_hash *key,
                          struct zcook_hash *artifact)
{
    assert(node->dirty);
    return zcook_hash_bytes(key->b, sizeof key->b, artifact) == ZCOOK_OK;
}

static bool world_import(void *ctx, const struct zcook_node *node, const struct zcook_hash *key,
                         struct zcook_cooked *out)
{
    (void)key;
    struct zcook_hash wave_key = world_key(ctx, node);
    return zcook_hash_bytes(wave_key.b, sizeof wave_key.b, &out->hash) == ZCOOK_OK;
}

static void cook_world(struct zcook_dag *d)
{
    struct zcook_cache cache;
    struct zcook_report report;
    const struct zcook_build build = {d, &cache, world_import, d, 3, 6};
    assert(zcook_cache_init(&cache, serial_records, 32, 1000, 1000) == ZCOOK_OK);
    assert(zcook_build_run(&build, &report) == ZCOOK_OK && report.cooked == WORLD_NODES);
}

static void seed_world(struct zcook_cache *cache, const struct zcook_dag *d)
{
    assert(zcook_cache_init(cache, world_records, 32, 1000, 1000) == ZCOOK_OK);
    for (uint32_t i = 0; i < d->node_count; ++i) {
        const struct zcook_node *node = &d->nodes[i];
        struct zcook_hash key = world_key(d, node);
        struct zcook_cooked cooked = {.hash = node->cooked_hash};
        assert(zcook_cache_store(cache, &key, &cooked) == ZCOOK_OK);
    }
}

/* Reverse the jobs within each wave while respecting dependency barriers. */
static void run_world_workers(const struct zcook_source_edit *edits, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        assert(zcook_dag_set_source(&world_workers, edits[i].source_id, &edits[i].source_hash,
                                    nullptr) == ZCOOK_OK);
    for (uint32_t first = 0; first < world_plan.dirty_to_cook;) {
        uint32_t end = first + 1;
        while (end < world_plan.dirty_to_cook &&
               world_jobs[end].wave_index == world_jobs[first].wave_index)
            ++end;
        for (uint32_t i = end; i-- > first;) {
            const struct zcook_wave_entry *job = &world_jobs[i];
            uint32_t at = job->node_id - 1;
            struct zcook_node *node = &world_workers.nodes[at];
            struct zcook_hash key = world_key(&world_workers, node);
            assert(node->dirty && same(&key, &job->cook_key));
            assert(world_predict(node, &key, &node->cooked_hash));
            assert(same(&node->cooked_hash, &world_plan.artifacts[at]));
            node->dirty = false;
        }
        first = end;
    }
}

static void expect_world_jobs(const uint32_t *ids, const uint32_t *waves, uint32_t count)
{
    assert(world_plan.total_nodes == WORLD_NODES && world_plan.dirty_to_cook == count);
    for (uint32_t i = 0; i < count; ++i)
        assert(world_jobs[i].node_id == ids[i] && world_jobs[i].wave_index == waves[i]);
}

static void test_single_world_edit(const struct zcook_cache *cache)
{
    struct zcook_source_edit edit = {12, hash_of(51)};
    world_workers = world_base;
    assert(zcook_plan_incremental_waves(&world_base, &edit, 1, cache, world_predict,
                                        world_jobs, WORLD_NODES, &world_plan) == ZCOOK_OK);
    assert(world_plan.clean_nodes == 13 && world_plan.cache_hits == 0 && world_plan.wave_count == 3);
    expect_world_jobs((const uint32_t[]){12, 2, 1}, (const uint32_t[]){0, 1, 2}, 3);
    run_world_workers(&edit, 1);

    assert(zcook_dag_set_source(&world_serial, edit.source_id, &edit.source_hash,
                                nullptr) == ZCOOK_OK);
    cook_world(&world_serial);
    assert(zcook_verify_dag_equivalence(&world_serial, &world_workers) == ZCOOK_OK);
    edit.source_hash = hash_of(12);
    assert(zcook_plan_incremental_waves(&world_workers, &edit, 1, cache, world_predict,
                                        nullptr, 0, &world_plan) == ZCOOK_OK);
    assert(world_plan.clean_nodes == 13 && world_plan.cache_hits == 3 &&
           world_plan.dirty_to_cook == 0 && world_plan.wave_count == 0);
    for (uint32_t i = 0; i < WORLD_NODES; ++i)
        assert(same(&world_plan.artifacts[i], &world_base.nodes[i].cooked_hash));
}

static void test_shuffled_world(const struct zcook_cache *cache)
{
    struct zcook_source_edit edits[] = {{13, hash_of(52)}, {12, hash_of(51)}};
    world_workers = world_base;
    assert(zcook_plan_incremental_waves(&world_base, edits, 2, cache, world_predict,
                                        world_jobs, WORLD_NODES, &world_plan) == ZCOOK_OK);
    assert(world_plan.clean_nodes == 11 && world_plan.cache_hits == 0 && world_plan.wave_count == 3);
    expect_world_jobs((const uint32_t[]){12, 13, 2, 3, 1}, (const uint32_t[]){0, 0, 1, 1, 2}, 5);
    assert(hex_is(&world_plan.digest,
                  "ce53b2e54d1cb13b3ef09b08f2cd2494c68896a3d20b31bd80ea6641a148e790"));
    assert(world_plan.digest_fnv1a64 == UINT64_C(0x56ba751f1f1b0e3e));
    struct zcook_wave_plan reordered;
    load_world(&world_serial, true);
    cook_world(&world_serial);
    assert(zcook_verify_dag_equivalence(&world_base, &world_serial) == ZCOOK_OK);
    const struct zcook_source_edit ascending[] = {edits[1], edits[0]};
    struct zcook_wave_entry reordered_jobs[5];
    assert(zcook_plan_incremental_waves(&world_serial, ascending, 2, cache, world_predict,
                                        reordered_jobs, 5, &reordered) == ZCOOK_OK);
    assert(same(&world_plan.digest, &reordered.digest));
    assert(world_plan.digest_fnv1a64 == reordered.digest_fnv1a64);
    run_world_workers(edits, 2);

    for (size_t i = 0; i < 2; ++i)
        assert(zcook_dag_set_source(&world_serial, edits[i].source_id, &edits[i].source_hash,
                                    nullptr) == ZCOOK_OK);
    cook_world(&world_serial);
    assert(zcook_verify_dag_equivalence(&world_serial, &world_workers) == ZCOOK_OK);
    world_workers.nodes[0].cooked_hash.b[0] ^= 1;
    assert(zcook_verify_dag_equivalence(&world_serial, &world_workers) == ZCOOK_ERR_COOK);
}

static void test_mixed_world(struct zcook_cache *cache)
{
    struct zcook_source_edit edit = {12, hash_of(51)};
    assert(zcook_plan_incremental_waves(&world_base, &edit, 1, cache, world_predict,
                                        world_jobs, WORLD_NODES, &world_plan) == ZCOOK_OK);
    struct zcook_cooked cooked = {.hash = world_plan.artifacts[11]};
    struct zcook_hash material = world_jobs[1].cook_key;
    assert(!same(&cooked.hash, &world_jobs[0].cook_key));
    assert(zcook_cache_store(cache, &world_jobs[0].cook_key, &cooked) == ZCOOK_OK);
    assert(zcook_plan_incremental_waves(&world_base, &edit, 1, cache, world_predict,
                                        world_jobs, WORLD_NODES, &world_plan) == ZCOOK_OK);
    assert(world_plan.clean_nodes == 13 && world_plan.cache_hits == 1 && world_plan.wave_count == 2);
    expect_world_jobs((const uint32_t[]){2, 1}, (const uint32_t[]){0, 1}, 2);
    assert(same(&world_plan.artifacts[11], &cooked.hash));
    assert(same(&world_jobs[0].cook_key, &material));
}

static void check_world_error(const struct zcook_dag *d, const struct zcook_source_edit *edit,
                              const struct zcook_cache *cache, size_t capacity,
                              enum zcook_status expected)
{
    unsigned char dag_before[sizeof *d];
    unsigned char cache_before[sizeof *cache];
    unsigned char records_before[sizeof world_records];
    unsigned char plan_before[sizeof world_plan], jobs_before[sizeof world_jobs];

    if (d)
        memcpy(dag_before, d, sizeof dag_before);
    if (cache)
        memcpy(cache_before, cache, sizeof cache_before);
    memset(&world_plan, 0xad, sizeof world_plan);
    memset(world_jobs, 0xf1, sizeof world_jobs);
    memcpy(plan_before, &world_plan, sizeof plan_before);
    memcpy(jobs_before, world_jobs, sizeof jobs_before);
    memcpy(records_before, world_records, sizeof records_before);
    assert(zcook_plan_incremental_waves(d, edit, 1, cache, world_predict,
                                        world_jobs, capacity, &world_plan) == expected);
    assert(!memcmp(plan_before, &world_plan, sizeof plan_before));
    assert(!memcmp(jobs_before, world_jobs, sizeof jobs_before));
    assert(!memcmp(records_before, world_records, sizeof records_before));
    assert(!d || !memcmp(dag_before, d, sizeof dag_before));
    assert(!cache || !memcmp(cache_before, cache, sizeof cache_before));
}

static void test_world_failures(const struct zcook_cache *cache)
{
    struct zcook_source_edit edit = {99, hash_of(51)};
    check_world_error(&world_base, &edit, cache, WORLD_NODES, ZCOOK_ERR_NOT_FOUND);
    edit.source_id = 12;
    check_world_error(&world_base, &edit, cache, 1, ZCOOK_ERR_FULL);
    check_world_error(nullptr, &edit, cache, WORLD_NODES, ZCOOK_ERR_ARG);
    check_world_error(&world_base, nullptr, cache, WORLD_NODES, ZCOOK_ERR_ARG);
    check_world_error(&world_base, &edit, nullptr, WORLD_NODES, ZCOOK_ERR_ARG);
    static const struct spec cycle[] = {{1, ZCOOK_KIND_SCENE, 1, {12}},
                                        {12, ZCOOK_KIND_TEXTURE, 1, {1}}};
    assert(load(&world_workers, cycle, 2, false));
    check_world_error(&world_workers, &edit, cache, WORLD_NODES, ZCOOK_ERR_CYCLE);
    assert(zcook_verify_dag_equivalence(&world_base, &world_workers) == ZCOOK_ERR_CYCLE);
    assert(zcook_verify_dag_equivalence(&world_base, nullptr) == ZCOOK_ERR_ARG);
}

static void test_world_aliases(const struct zcook_cache *cache)
{
    struct zcook_source_edit edit = {12, hash_of(51)};
    struct zcook_wave_entry *alias = (void *)&world_plan.artifacts[0];
    struct zcook_wave_plan *dag_alias = (void *)&world_base.nodes[0];
    unsigned char dag_before[sizeof world_base], plan_before[sizeof world_plan];
    memcpy(dag_before, &world_base, sizeof dag_before);
    memcpy(plan_before, &world_plan, sizeof plan_before);
    assert(zcook_plan_incremental_waves(&world_base, &edit, 1, cache, world_predict,
                                        alias, WORLD_NODES, &world_plan) == ZCOOK_ERR_ARG);
    assert(zcook_plan_incremental_waves(&world_base, &edit, 1, cache, world_predict,
                                        world_jobs, WORLD_NODES, dag_alias) == ZCOOK_ERR_ARG);
    assert(zcook_plan_incremental_waves(&world_base, &edit, 1, cache, world_predict,
                                        world_jobs, WORLD_NODES, nullptr) == ZCOOK_ERR_ARG);
    assert(zcook_plan_incremental_waves(&world_base, &edit, 1, cache, world_predict,
                                        nullptr, WORLD_NODES, &world_plan) == ZCOOK_ERR_ARG);
    assert(!memcmp(plan_before, &world_plan, sizeof plan_before));
    assert(!memcmp(dag_before, &world_base, sizeof dag_before));
}

static void test_batch(void)
{
    struct zcook_cache cache;
    load_world(&world_base, false);
    cook_world(&world_base);
    world_serial = world_base;
    seed_world(&cache, &world_base);
    unsigned char cache_before[sizeof cache];
    struct zcook_cache_entry records_before[32];
    memcpy(cache_before, &cache, sizeof cache_before);
    memcpy(records_before, world_records, sizeof records_before);
    assert(zcook_plan_incremental_waves(&world_base, nullptr, 0, &cache, nullptr,
                                        nullptr, 0, &world_plan) == ZCOOK_OK);
    assert(world_plan.clean_nodes == WORLD_NODES && world_plan.wave_count == 0);
    test_single_world_edit(&cache);
    test_shuffled_world(&cache);
    assert(!memcmp(cache_before, &cache, sizeof cache));
    assert(!memcmp(records_before, world_records, sizeof records_before));
    test_world_failures(&cache);
    test_world_aliases(&cache);
    test_mixed_world(&cache);
}

#endif
