/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zassetpipe/zassetpipe.h"
#include "../src/zap_internal.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#define TEST_NODES 10

struct fixture {
    struct zap pipe;
    struct zap_node nodes[TEST_NODES];
};

static void setup(struct fixture *f, uint64_t bytes, uint32_t jobs, uint32_t pending)
{
    memset(f, 0, sizeof *f);
    const struct zap_config config = {bytes, jobs, pending};
    assert(zap_init(&f->pipe, f->nodes, TEST_NODES, &config) == ZAP_OK);
}

static zap_id add_asset(struct fixture *f, struct zap_hash source,
                        struct zap_hash options, uint32_t kind, uint64_t bytes,
                        const zap_id *deps, uint16_t dep_count)
{
    const struct zap_asset asset = {source, options, bytes, kind, deps, dep_count};
    zap_id id = ZAP_ID_NONE;
    assert(zap_register(&f->pipe, &asset, &id) == ZAP_OK);
    return id;
}

static zap_id add64(struct fixture *f, uint64_t source, uint32_t kind,
                    uint64_t bytes, const zap_id *deps, uint16_t dep_count)
{
    return add_asset(f, zap_hash_64(source), zap_hash_64(UINT64_C(0x51f15e)),
                     kind, bytes, deps, dep_count);
}

static void finish(struct fixture *f, const struct zap_job *job, enum zap_state state)
{
    assert(zap_finish(&f->pipe, job->id, job->generation, state) == ZAP_OK);
}

static void test_dag(void)
{
    struct fixture f;
    setup(&f, 1000, 2, 8);
    zap_id a = add64(&f, 1, ZAP_KIND_TEXTURE, 10, NULL, 0);
    zap_id b = add64(&f, 2, ZAP_KIND_TEXTURE, 20, NULL, 0);
    const zap_id material_deps[] = {a, b};
    zap_id material = add64(&f, 3, ZAP_KIND_MATERIAL, 5, material_deps, 2);
    const zap_id mesh_deps[] = {material};
    zap_id mesh = add64(&f, 4, ZAP_KIND_MESH, 1, mesh_deps, 1);
    assert(zap_request(&f.pipe, mesh, 7) == ZAP_OK);
    assert(zap_pending_count(&f.pipe) == 4);
    const zap_id expected[] = {a, b, material, mesh};
    for (unsigned i = 0; i < 4; ++i) {
        struct zap_job job;
        assert(zap_dispatch(&f.pipe, &job) == ZAP_OK);
        assert(job.id == expected[i]);
        for (unsigned d = 0; d < i; ++d)
            assert(zap_asset_state(&f.pipe, expected[d]) == ZAP_STATE_READY);
        finish(&f, &job, ZAP_STATE_READY);
    }
    assert(zap_dispatch(&f.pipe, &(struct zap_job){0}) == ZAP_EMPTY);
    assert(zap_active_bytes(&f.pipe) == 0);
    assert(zap_request(&f.pipe, mesh, 99) == ZAP_READY);
}

static void test_cycle_atomicity(void)
{
    struct fixture f, before;
    setup(&f, 100, 2, 4);
    zap_id a = add64(&f, 1, ZAP_KIND_DATA, 1, NULL, 0);
    zap_id b = add64(&f, 2, ZAP_KIND_DATA, 1, NULL, 0);
    assert(zap_add_dependency(&f.pipe, a, b) == ZAP_OK);
    before = f;
    assert(zap_add_dependency(&f.pipe, b, a) == ZAP_ERR_CYCLE);
    assert(!memcmp(&f, &before, sizeof f));
    assert(zap_add_dependency(&f.pipe, a, a) == ZAP_ERR_CYCLE);
    assert(zap_add_dependency(&f.pipe, a, b) == ZAP_ERR_DUPLICATE);
    assert(!memcmp(&f, &before, sizeof f));
    const zap_id unknown[] = {9};
    const struct zap_asset bad = {zap_hash_64(3), zap_hash_64(4), 1, 0, unknown, 1};
    zap_id out = 77;
    assert(zap_register(&f.pipe, &bad, &out) == ZAP_ERR_UNKNOWN);
    assert(out == 77 && !memcmp(&f, &before, sizeof f));
}

static void test_backpressure(void)
{
    struct fixture f;
    setup(&f, 100, 2, 8);
    zap_id a = add64(&f, 1, ZAP_KIND_DATA, 60, NULL, 0);
    zap_id b = add64(&f, 2, ZAP_KIND_DATA, 40, NULL, 0);
    zap_id c = add64(&f, 3, ZAP_KIND_DATA, 50, NULL, 0);
    zap_id d = add64(&f, 4, ZAP_KIND_DATA, 10, NULL, 0);
    assert(zap_request(&f.pipe, a, 1) == ZAP_OK);
    assert(zap_request(&f.pipe, b, 9) == ZAP_OK);
    assert(zap_request(&f.pipe, c, 8) == ZAP_OK);
    assert(zap_request(&f.pipe, d, 7) == ZAP_OK);
    struct zap_job first, second, third;
    assert(zap_dispatch(&f.pipe, &first) == ZAP_OK && first.id == b);
    assert(zap_dispatch(&f.pipe, &second) == ZAP_OK && second.id == c);
    assert(zap_active_bytes(&f.pipe) == 90 && zap_inflight_jobs(&f.pipe) == 2);
    assert(zap_dispatch(&f.pipe, &third) == ZAP_BACKPRESSURE);
    finish(&f, &first, ZAP_STATE_READY);
    assert(zap_dispatch(&f.pipe, &third) == ZAP_OK && third.id == d);
    assert(zap_active_bytes(&f.pipe) == 60);
    finish(&f, &third, ZAP_STATE_READY);
    assert(zap_active_bytes(&f.pipe) == 50);
    assert(zap_dispatch(&f.pipe, &third) == ZAP_BACKPRESSURE);
    assert(zap_active_bytes(&f.pipe) <= 100);
    finish(&f, &second, ZAP_STATE_READY);
    assert(zap_dispatch(&f.pipe, &third) == ZAP_OK && third.id == a);
    assert(zap_active_bytes(&f.pipe) == 60);
    finish(&f, &third, ZAP_STATE_READY);
}

static void test_cancel_and_dedup(void)
{
    struct fixture f;
    setup(&f, 1000, 4, 8);
    zap_id leaf = add64(&f, 1, ZAP_KIND_TEXTURE, 10, NULL, 0);
    zap_id parent = add64(&f, 2, ZAP_KIND_MATERIAL, 5, &leaf, 1);
    zap_id root = add64(&f, 3, ZAP_KIND_MESH, 1, &parent, 1);
    assert(zap_request(&f.pipe, root, 3) == ZAP_OK);
    struct zap_job job;
    assert(zap_dispatch(&f.pipe, &job) == ZAP_OK && job.id == leaf);
    assert(zap_cancel(&f.pipe, root) == ZAP_OK);
    assert(zap_asset_state(&f.pipe, root) == ZAP_STATE_CANCELLED);
    assert(zap_asset_state(&f.pipe, parent) == ZAP_STATE_CANCELLED);
    assert(zap_asset_state(&f.pipe, leaf) == ZAP_STATE_CANCELLING);
    unsigned char before[sizeof f];
    memcpy(before, &f, sizeof f);
    assert(zap_request(&f.pipe, leaf, 4) == ZAP_ERR_STATE);
    assert(zap_request(&f.pipe, parent, 4) == ZAP_ERR_STATE);
    assert(memcmp(before, &f, sizeof f) == 0);
    assert(zap_request(&f.pipe, root, 4) == ZAP_ERR_STATE);
    assert(memcmp(before, &f, sizeof f) == 0);
    assert(zap_active_bytes(&f.pipe) == 10 && zap_pending_count(&f.pipe) == 0);
    assert(zap_finish(&f.pipe, leaf, job.generation, ZAP_STATE_READY) == ZAP_ERR_STATE);
    assert(zap_active_bytes(&f.pipe) == 10);
    finish(&f, &job, ZAP_STATE_CANCELLED);
    assert(zap_active_bytes(&f.pipe) == 0);
    assert(zap_request(&f.pipe, root, 3) == ZAP_OK);
    unsigned cooks = 0;
    while (zap_dispatch(&f.pipe, &job) == ZAP_OK) {
        ++cooks;
        finish(&f, &job, ZAP_STATE_READY);
    }
    assert(cooks == 3 && zap_asset_state(&f.pipe, root) == ZAP_STATE_READY);
    assert(zap_request(&f.pipe, root, 4) == ZAP_READY);
    zap_id alias = add64(&f, 3, ZAP_KIND_MESH, 1, NULL, 0);
    assert(zap_request(&f.pipe, alias, 4) == ZAP_READY);
    assert(zap_dispatch(&f.pipe, &job) == ZAP_EMPTY);
}

static void test_failure_and_active_dedup(void)
{
    struct fixture f;
    setup(&f, 100, 2, 8);
    zap_id leaf = add64(&f, 1, ZAP_KIND_DATA, 5, NULL, 0);
    zap_id parent = add64(&f, 2, ZAP_KIND_DATA, 4, &leaf, 1);
    zap_id root = add64(&f, 3, ZAP_KIND_DATA, 3, &parent, 1);
    assert(zap_request(&f.pipe, root, 1) == ZAP_OK);
    assert(zap_request(&f.pipe, root, 9) == ZAP_JOINED);
    struct zap_job job;
    assert(zap_dispatch(&f.pipe, &job) == ZAP_OK);
    assert(job.id == leaf && job.priority == 9);
    finish(&f, &job, ZAP_STATE_FAILED);
    assert(!f.nodes[root].refs && !f.nodes[parent].refs && !f.nodes[leaf].refs);
    assert(zap_valid(&f.pipe));
    assert(zap_asset_state(&f.pipe, leaf) == ZAP_STATE_FAILED);
    assert(zap_asset_state(&f.pipe, parent) == ZAP_STATE_FAILED);
    assert(zap_asset_state(&f.pipe, root) == ZAP_STATE_FAILED);
    assert(zap_pending_count(&f.pipe) == 0 && zap_active_bytes(&f.pipe) == 0);

    struct fixture d;
    setup(&d, 100, 2, 8);
    zap_id original = add64(&d, 8, ZAP_KIND_DATA, 7, NULL, 0);
    zap_id duplicate = add64(&d, 8, ZAP_KIND_DATA, 7, NULL, 0);
    assert(zap_request(&d.pipe, original, 2) == ZAP_OK);
    assert(zap_request(&d.pipe, duplicate, 2) == ZAP_OK);
    assert(zap_dispatch(&d.pipe, &job) == ZAP_OK && job.id == original);
    assert(zap_dispatch(&d.pipe, &job) == ZAP_EMPTY);
    finish(&d, &job, ZAP_STATE_READY);
    assert(zap_asset_state(&d.pipe, duplicate) == ZAP_STATE_READY);
    assert(zap_dispatch(&d.pipe, &job) == ZAP_EMPTY);
}

static void test_cache_order(void)
{
    struct fixture f;
    setup(&f, 100, 2, 8);
    zap_id original = add64(&f, 1, ZAP_KIND_DATA, 1, NULL, 0);
    zap_id dep = add64(&f, 2, ZAP_KIND_DATA, 1, NULL, 0);
    zap_id copy = add64(&f, 1, ZAP_KIND_DATA, 1, &dep, 1);
    zap_id parent = add64(&f, 3, ZAP_KIND_DATA, 1, &copy, 1);
    struct zap_job first, second, job;
    assert(zap_request(&f.pipe, original, 2) == ZAP_OK);
    assert(zap_request(&f.pipe, parent, 1) == ZAP_OK);
    assert(zap_dispatch(&f.pipe, &first) == ZAP_OK && first.id == original);
    assert(zap_dispatch(&f.pipe, &second) == ZAP_OK && second.id == dep);
    finish(&f, &first, ZAP_STATE_READY);
    assert(zap_asset_state(&f.pipe, copy) == ZAP_STATE_PENDING);
    assert(zap_request(&f.pipe, copy, 2) == ZAP_JOINED);
    assert(zap_dispatch(&f.pipe, &job) == ZAP_EMPTY);
    finish(&f, &second, ZAP_STATE_READY);
    assert(zap_asset_state(&f.pipe, copy) == ZAP_STATE_READY);
    assert(zap_dispatch(&f.pipe, &job) == ZAP_OK && job.id == parent);
    finish(&f, &job, ZAP_STATE_READY);
}

static void test_shared_cancel(void)
{
    struct fixture f;
    setup(&f, 100, 2, 8);
    zap_id leaf = add64(&f, 20, ZAP_KIND_DATA, 5, NULL, 0);
    zap_id a = add64(&f, 21, ZAP_KIND_DATA, 4, &leaf, 1);
    zap_id b = add64(&f, 22, ZAP_KIND_DATA, 3, &leaf, 1);
    assert(zap_request(&f.pipe, a, 1) == ZAP_OK);
    assert(zap_request(&f.pipe, b, 1) == ZAP_OK);
    struct zap_job job;
    assert(zap_dispatch(&f.pipe, &job) == ZAP_OK && job.id == leaf);
    assert(zap_cancel(&f.pipe, a) == ZAP_OK);
    assert(zap_request(&f.pipe, leaf, 1) == ZAP_JOINED);
    assert(zap_cancel(&f.pipe, leaf) == ZAP_OK);
    assert(!f.nodes[leaf].root_active && f.nodes[leaf].refs == 1);
    assert(zap_asset_state(&f.pipe, a) == ZAP_STATE_CANCELLED);
    assert(zap_asset_state(&f.pipe, b) == ZAP_STATE_PENDING);
    assert(zap_asset_state(&f.pipe, leaf) == ZAP_STATE_INFLIGHT);
    assert(zap_active_bytes(&f.pipe) == 5);
    finish(&f, &job, ZAP_STATE_READY);
    assert(zap_dispatch(&f.pipe, &job) == ZAP_OK && job.id == b);
    finish(&f, &job, ZAP_STATE_READY);
    assert(zap_asset_state(&f.pipe, b) == ZAP_STATE_READY);
    assert(zap_active_bytes(&f.pipe) == 0);
}

static void test_guards(void)
{
    struct fixture f, before;
    const struct zap_config config = {100, 2, 4};
    assert(zap_init(NULL, NULL, 0, NULL) == ZAP_ERR_ARG);
    assert(zap_request(NULL, 0, 0) == ZAP_ERR_ARG);
    setup(&f, 100, 2, 4);
    zap_id id = add64(&f, 1, ZAP_KIND_DATA, 10, NULL, 0);
    assert(zap_request(&f.pipe, id, 1) == ZAP_OK);
    zap_id second = add64(&f, 2, ZAP_KIND_DATA, 10, NULL, 0);
    assert(zap_request(&f.pipe, second, 1) == ZAP_OK);
    zap_id third = add64(&f, 3, ZAP_KIND_DATA, 10, NULL, 0);
    assert(zap_request(&f.pipe, third, 1) == ZAP_OK);
    zap_id fourth = add64(&f, 4, ZAP_KIND_DATA, 10, NULL, 0);
    assert(zap_request(&f.pipe, fourth, 1) == ZAP_OK);
    zap_id fifth = add64(&f, 5, ZAP_KIND_DATA, 10, NULL, 0);
    before = f;
    assert(zap_request(&f.pipe, fifth, 1) == ZAP_ERR_CAPACITY);
    assert(!memcmp(&f, &before, sizeof f));
    assert(zap_dispatch(&f.pipe, (struct zap_job *)(void *)&f.nodes[0]) == ZAP_ERR_ALIAS);
    uint64_t digest;
    assert(zap_digest(&f.pipe, (uint64_t *)(void *)&f.nodes[0]) == ZAP_ERR_ALIAS);
    assert(zap_digest(&f.pipe, NULL) == ZAP_ERR_ARG);
    assert(zap_digest(NULL, &digest) == ZAP_ERR_ARG);

    struct fixture bad;
    setup(&bad, 100, 2, 4);
    struct zap_asset invalid = {zap_hash_64(1), zap_hash_64(2), 1, 0, NULL, 0};
    invalid.source.width = 7;
    zap_id out = 55;
    before = bad;
    assert(zap_register(&bad.pipe, &invalid, &out) == ZAP_ERR_ARG);
    assert(out == 55 && !memcmp(&bad, &before, sizeof bad));
    zap_id many_deps[ZAP_MAX_DEPS + 1] = {0};
    invalid = (struct zap_asset){zap_hash_64(1), zap_hash_64(2), 1, 0,
                                 many_deps, ZAP_MAX_DEPS + 1};
    assert(zap_register(&bad.pipe, &invalid, &out) == ZAP_ERR_CAPACITY);

    union { struct zap pipe; struct zap_node nodes[2]; } alias;
    const struct zap_config alias_config = {100, 2, 2};
    assert(zap_init(&alias.pipe, alias.nodes, 2, &alias_config) == ZAP_ERR_ALIAS);
    struct zap_node too_many[ZAP_MAX_NODES + 1];
    struct zap plain;
    assert(zap_init(&plain, too_many, ZAP_MAX_NODES + 1, &config) == ZAP_ERR_CAPACITY);
}

static void test_overflow(void)
{
    struct fixture f;
    setup(&f, UINT64_MAX, 2, 4);
    zap_id huge = add64(&f, 1, ZAP_KIND_DATA, UINT64_MAX, NULL, 0);
    zap_id small = add64(&f, 2, ZAP_KIND_DATA, 1, NULL, 0);
    assert(zap_request(&f.pipe, huge, 2) == ZAP_OK);
    assert(zap_request(&f.pipe, small, 1) == ZAP_OK);
    struct zap_job job;
    assert(zap_dispatch(&f.pipe, &job) == ZAP_OK && job.id == huge);
    assert(zap_active_bytes(&f.pipe) == UINT64_MAX);
    assert(zap_dispatch(&f.pipe, &job) == ZAP_BACKPRESSURE);
    finish(&f, &job, ZAP_STATE_READY);

    struct fixture g;
    setup(&g, 100, 1, 2);
    zap_id id = add64(&g, 3, ZAP_KIND_DATA, 1, NULL, 0);
    assert(zap_request(&g.pipe, id, 1) == ZAP_OK);
    g.nodes[id].generation = UINT64_MAX;
    struct fixture before = g;
    assert(zap_dispatch(&g.pipe, &job) == ZAP_ERR_OVERFLOW);
    assert(!memcmp(&g, &before, sizeof g));
}

static void ready_digest(struct fixture *f, bool reverse, uint64_t *digest)
{
    setup(f, 1000, 2, 8);
    uint64_t first = reverse ? 2 : 1, second = reverse ? 1 : 2;
    zap_id a = add64(f, first, ZAP_KIND_TEXTURE, first == 1 ? 10 : 20, NULL, 0);
    zap_id b = add64(f, second, ZAP_KIND_TEXTURE, second == 1 ? 10 : 20, NULL, 0);
    const zap_id deps[] = {a, b};
    zap_id root = add64(f, 3, ZAP_KIND_MATERIAL, 5, deps, 2);
    assert(zap_request(&f->pipe, root, 6) == ZAP_OK);
    struct zap_job job;
    while (zap_dispatch(&f->pipe, &job) == ZAP_OK) finish(f, &job, ZAP_STATE_READY);
    assert(zap_digest(&f->pipe, digest) == ZAP_OK);
}

static void test_digest(uint64_t *out)
{
    struct fixture a, b;
    ready_digest(&a, false, out);
    uint64_t other;
    ready_digest(&b, true, &other);
    assert(*out == other);
    uint8_t bytes[ZAP_HASH_BYTES];
    for (uint8_t i = 0; i < ZAP_HASH_BYTES; ++i) bytes[i] = i;
    struct zap_hash source = zap_hash_256(bytes), options = zap_hash_64(9);
    zap_id id = add_asset(&a, source, options, ZAP_KIND_DATA, 0, NULL, 0);
    assert(zap_find(&a.pipe, &source, &(struct zap_hash){.width = 8}) == ZAP_ID_NONE);
    assert(zap_find(&a.pipe, &source, &options) == id);
    assert(zap_hash_256(NULL).width == 0);
    assert(zap_hash_64(UINT64_C(0x0102030405060708)).bytes[0] == 1);
    assert(zap_digest(&a.pipe, &other) == ZAP_OK && other != *out);
}

int main(void)
{
    test_dag();
    test_cycle_atomicity();
    test_backpressure();
    test_cancel_and_dedup();
    test_failure_and_active_dedup();
    test_shared_cancel();
    test_cache_order();
    test_guards();
    test_overflow();
    uint64_t digest;
    test_digest(&digest);
    assert(digest == UINT64_C(0x1a45b8f6eb9c30f2));
    printf("zassetpipe tests ok digest=%016" PRIx64 "\n", digest);
    return 0;
}
