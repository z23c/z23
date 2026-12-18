/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcook/zcook.h"
#include <stdio.h>
#include <string.h>

#define CHECK(x)                                                  \
    do {                                                          \
        if (!(x)) {                                               \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #x); \
            return 1;                                             \
        }                                                         \
    } while (0)

static struct zcook_dag dag, other;
static struct zcook_plan plan;
static struct zcook_stream stream;
static struct zcook_frame frame;
static struct zcook_cache_entry entries[32];
static uint32_t imported[32];
static uint32_t import_count;
static uint32_t refuse_id;

struct spec {
    uint32_t id;
    enum zcook_kind kind;
    uint32_t n;
    uint32_t deps[3];
};

/* Diamond scene(1) -> {mesh 2, material 3} -> texture 4, plus an unrelated
 * material 6 -> texture 5 and an audio 7. Consumers come first on purpose. */
static const struct spec graph[] = {
    {1, ZCOOK_KIND_SCENE, 2, {3, 2}},   {2, ZCOOK_KIND_MESH, 1, {4}},
    {3, ZCOOK_KIND_MATERIAL, 1, {4}},   {4, ZCOOK_KIND_TEXTURE, 0, {0}},
    {6, ZCOOK_KIND_MATERIAL, 1, {5}},   {5, ZCOOK_KIND_TEXTURE, 0, {0}},
    {7, ZCOOK_KIND_AUDIO, 0, {0}}};

static struct zcook_hash hash_of(uint8_t tag)
{
    struct zcook_hash h = {0};
    (void)zcook_hash_bytes(&tag, 1, &h);
    return h;
}

static bool same(const struct zcook_hash *a, const struct zcook_hash *b)
{
    return !memcmp(a->b, b->b, ZCOOK_HASH_BYTES);
}

static bool hex_is(const struct zcook_hash *h, const char *hex)
{
    char text[2 * ZCOOK_HASH_BYTES + 1];
    for (unsigned i = 0; i < ZCOOK_HASH_BYTES; ++i)
        snprintf(text + 2 * i, 3, "%02x", h->b[i]);
    return !strcmp(text, hex);
}

static enum zcook_status add(struct zcook_dag *d, const struct spec *s)
{
    struct zcook_hash source = hash_of((uint8_t)s->id);
    return zcook_dag_add(d, s->id, s->kind, &source, s->deps, s->n);
}

static bool load(struct zcook_dag *d, const struct spec *specs, unsigned n, bool reverse)
{
    zcook_dag_init(d);
    for (unsigned i = 0; i < n; ++i)
        if (add(d, &specs[reverse ? n - 1 - i : i]) != ZCOOK_OK)
            return false;
    return true;
}

static bool import_asset(void *ctx, const struct zcook_node *node,
                         const struct zcook_hash *key, struct zcook_cooked *out)
{
    (void)ctx;
    if (node->id == refuse_id || import_count >= 32)
        return false;
    imported[import_count++] = node->id;
    *out = (struct zcook_cooked){*key, 100, 100};
    return true;
}

static uint32_t position(uint32_t id)
{
    uint32_t i = 0;
    while (i < plan.count && plan.id[i] != id)
        ++i;
    return i;
}

static int test_hash(void)
{
    struct zcook_hash h;
    CHECK(zcook_hash_bytes(nullptr, 0, &h) == ZCOOK_OK);
    CHECK(hex_is(&h, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"));
    CHECK(zcook_hash_bytes("abc", 3, &h) == ZCOOK_OK);
    CHECK(hex_is(&h, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"));
    CHECK(zcook_hash_bytes(nullptr, 1, &h) == ZCOOK_ERR_ARG);
    return 0;
}

static int test_order(void)
{
    CHECK(load(&dag, graph, 7, false));
    CHECK(zcook_dag_plan(&dag, &plan) == ZCOOK_OK);
    CHECK(plan.count == 7 && plan.wave_count == 3);
    for (unsigned i = 0; i < 7; ++i)
        for (unsigned j = 0; j < graph[i].n; ++j) {
            uint32_t dep = position(graph[i].deps[j]), user = position(graph[i].id);
            CHECK(dep < user && plan.wave[dep] < plan.wave[user]);
        }
    CHECK(add(&dag, &graph[0]) == ZCOOK_ERR_DUPLICATE);
    struct spec twice = {9, ZCOOK_KIND_SCENE, 2, {4, 4}};
    CHECK(add(&dag, &twice) == ZCOOK_ERR_ARG && dag.node_count == 7);
    return 0;
}

static int test_fail_closed(void)
{
    static const struct spec cycle[] = {{1, ZCOOK_KIND_SCENE, 1, {2}},
                                        {2, ZCOOK_KIND_MATERIAL, 1, {3}},
                                        {3, ZCOOK_KIND_TEXTURE, 1, {1}},
                                        {4, ZCOOK_KIND_AUDIO, 0, {0}}};
    static const struct spec missing[] = {{1, ZCOOK_KIND_SCENE, 1, {99}},
                                          {2, ZCOOK_KIND_AUDIO, 0, {0}}};
    struct zcook_cache cache;
    struct zcook_report report;
    struct zcook_build build = {&dag, &cache, import_asset, nullptr, 1, 1};
    CHECK(zcook_cache_init(&cache, entries, 32, 10000, 10000) == ZCOOK_OK);
    import_count = 0;
    CHECK(load(&dag, cycle, 4, false));
    CHECK(zcook_dag_plan(&dag, &plan) == ZCOOK_ERR_CYCLE && !plan.count);
    CHECK(zcook_build_run(&build, &report) == ZCOOK_ERR_CYCLE);
    CHECK(load(&dag, missing, 2, false));
    CHECK(zcook_dag_plan(&dag, &plan) == ZCOOK_ERR_MISSING_DEP && !plan.count);
    CHECK(zcook_build_run(&build, &report) == ZCOOK_ERR_MISSING_DEP);
    CHECK(!import_count && !cache.count);
    return 0;
}

static int test_incremental(void)
{
    struct zcook_cache cache;
    struct zcook_report report;
    struct zcook_build build = {&dag, &cache, import_asset, nullptr, 1, 1};
    uint32_t dirtied = 0;
    CHECK(zcook_cache_init(&cache, entries, 32, 10000, 10000) == ZCOOK_OK);
    CHECK(load(&dag, graph, 7, false));
    import_count = 0;
    CHECK(zcook_build_run(&build, &report) == ZCOOK_OK && report.cooked == 7);
    import_count = 0;
    CHECK(zcook_build_run(&build, &report) == ZCOOK_OK);
    CHECK(!report.cooked && report.skipped == 7 && !import_count);

    struct zcook_hash edit = hash_of(200);
    CHECK(zcook_dag_set_source(&dag, 4, &edit, &dirtied) == ZCOOK_OK && dirtied == 4);
    for (uint32_t id = 1; id <= 7; ++id)
        CHECK(zcook_dag_find(&dag, id)->dirty == (id <= 4));
    CHECK(zcook_build_run(&build, &report) == ZCOOK_OK);
    CHECK(report.cooked == 4 && report.skipped == 3 && import_count == 4);
    for (uint32_t i = 0; i < import_count; ++i)
        CHECK(imported[i] >= 1 && imported[i] <= 4);
    CHECK(zcook_dag_set_source(&dag, 4, &edit, &dirtied) == ZCOOK_OK && !dirtied);

    build.target_profile = 2;
    import_count = 0;
    refuse_id = 3;
    CHECK(zcook_dag_invalidate(&dag, 4, nullptr) == ZCOOK_OK);
    CHECK(zcook_build_run(&build, &report) == ZCOOK_ERR_COOK);
    CHECK(zcook_dag_find(&dag, 3)->dirty && zcook_dag_find(&dag, 1)->dirty);
    refuse_id = 0;
    return 0;
}

static int test_recipe_and_lru(void)
{
    struct zcook_hash deps[2] = {hash_of(1), hash_of(2)};
    struct zcook_hash swapped[2] = {deps[1], deps[0]}, source = hash_of(3), a, b;
    CHECK(zcook_recipe_key(ZCOOK_KIND_MESH, &source, 1, 1, deps, 2, &a) == ZCOOK_OK);
    CHECK(zcook_recipe_key(ZCOOK_KIND_MESH, &source, 1, 1, swapped, 2, &b) == ZCOOK_OK);
    CHECK(same(&a, &b));
    CHECK(zcook_recipe_key(ZCOOK_KIND_MESH, &source, 2, 1, deps, 2, &b) == ZCOOK_OK);
    CHECK(!same(&a, &b));
    CHECK(zcook_recipe_key(ZCOOK_KIND_AUDIO, &source, 1, 1, deps, 2, &b) == ZCOOK_OK);
    CHECK(!same(&a, &b));

    struct zcook_cache cache;
    CHECK(zcook_recipe_key((enum zcook_kind)99, &source, 1, 1, deps, 2, &b) == ZCOOK_ERR_ARG);
    struct zcook_cooked item = {hash_of(9), 40, 10}, big = {hash_of(9), 101, 1};
    struct zcook_hash k1 = hash_of(11), k2 = hash_of(12), k3 = hash_of(13);
    CHECK(zcook_cache_init(&cache, entries, 32, 100, 100) == ZCOOK_OK);
    CHECK(zcook_cache_store(&cache, &k1, &item) == ZCOOK_OK);
    CHECK(zcook_cache_store(&cache, &k2, &item) == ZCOOK_OK);
    CHECK(zcook_cache_lookup(&cache, &k1, nullptr));
    CHECK(zcook_cache_store(&cache, &k3, &item) == ZCOOK_OK);
    CHECK(zcook_cache_lookup(&cache, &k1, nullptr) && !zcook_cache_lookup(&cache, &k2, nullptr));
    CHECK(cache.vram_used == 80 && cache.disk_used == 20 && cache.evictions == 1);
    CHECK(zcook_cache_store(&cache, &k2, &big) == ZCOOK_ERR_BUDGET && cache.count == 2);
    CHECK(zcook_cache_store(&cache, &k1, &item) == ZCOOK_OK && cache.vram_used == 80);
    return 0;
}

/* The caller's source hash may live in a slot that the insertion shifts and
 * clears, or in one that receives another node's record. */
static int test_alias_dag_add(void)
{
    static const struct spec base[] = {{5, ZCOOK_KIND_AUDIO, 0, {0}},
                                       {7, ZCOOK_KIND_AUDIO, 0, {0}}};
    for (unsigned from = 0; from < 2; ++from) {
        CHECK(load(&dag, base, 2, false));
        struct zcook_hash want = hash_of((uint8_t)base[from].id);
        CHECK(zcook_dag_add(&dag, 3, ZCOOK_KIND_AUDIO, &dag.nodes[from].source_hash,
                            nullptr, 0) == ZCOOK_OK);
        CHECK(same(&zcook_dag_find(&dag, 3)->source_hash, &want));
    }
    return 0;
}

/* Store a new record from the cooked struct of the entry it evicts, in both
 * slots: the last one is zeroed, an earlier one is overwritten. */
static int test_alias_cache_evict(void)
{
    struct zcook_cooked a = {hash_of(21), 40, 10}, b = {hash_of(22), 30, 5}, got;
    struct zcook_hash k1 = hash_of(11), k2 = hash_of(12), k3 = hash_of(13);
    for (unsigned victim = 0; victim < 2; ++victim) {
        struct zcook_cache cache;
        CHECK(zcook_cache_init(&cache, entries, 2, 100, 100) == ZCOOK_OK);
        CHECK(zcook_cache_store(&cache, &k1, &a) == ZCOOK_OK);
        CHECK(zcook_cache_store(&cache, &k2, &b) == ZCOOK_OK);
        CHECK(zcook_cache_lookup(&cache, victim ? &k1 : &k2, nullptr));
        struct zcook_cooked want = victim ? b : a;
        CHECK(zcook_cache_store(&cache, &k3, &entries[victim].cooked) == ZCOOK_OK);
        CHECK(zcook_cache_lookup(&cache, &k3, &got) && same(&got.hash, &want.hash));
        CHECK(got.vram_bytes == want.vram_bytes && got.disk_bytes == want.disk_bytes);
        CHECK(cache.count == 2 && cache.vram_used == 70 && cache.disk_used == 15);
    }
    return 0;
}

/* Store an existing record again from its own slot, key and record both. */
static int test_alias_cache_replace(void)
{
    struct zcook_cooked a = {hash_of(21), 40, 10}, b = {hash_of(22), 30, 5}, got;
    struct zcook_hash k1 = hash_of(11), k2 = hash_of(12);
    for (unsigned slot = 0; slot < 2; ++slot) {
        struct zcook_cache cache;
        CHECK(zcook_cache_init(&cache, entries, 2, 100, 100) == ZCOOK_OK);
        CHECK(zcook_cache_store(&cache, &k1, &a) == ZCOOK_OK);
        CHECK(zcook_cache_store(&cache, &k2, &b) == ZCOOK_OK);
        CHECK(zcook_cache_store(&cache, &entries[slot].key, &entries[slot].cooked) ==
              ZCOOK_OK);
        CHECK(zcook_cache_lookup(&cache, slot ? &k2 : &k1, &got));
        CHECK(same(&got.hash, slot ? &b.hash : &a.hash));
        CHECK(cache.count == 2 && cache.vram_used == 70 && cache.disk_used == 15);
    }
    return 0;
}

static bool submit(uint32_t id, enum zcook_tier tier, int32_t x, uint64_t bytes)
{
    return zcook_stream_submit(&stream, id, tier, (struct zcook_vec3){x, 0, 0}, bytes) ==
           ZCOOK_OK;
}

static int test_stream_priority(void)
{
    struct zcook_view view = {.velocity = {10, 0, 0}, .forward = {1, 0, 0},
                              .lookahead_ticks = 100};
    CHECK(zcook_stream_init(&stream, 4096, 100000, 50) == ZCOOK_OK);
    CHECK(submit(1, ZCOOK_TIER_BACKGROUND, 1000, 100));
    CHECK(submit(2, ZCOOK_TIER_NEAR_VISIBLE, 100, 1000));
    CHECK(submit(3, ZCOOK_TIER_NEAR_VISIBLE, 900, 1000)); /* on the path */
    CHECK(submit(4, ZCOOK_TIER_CRITICAL_PLAYER, 5000, 10000));
    CHECK(!submit(4, ZCOOK_TIER_CRITICAL_PLAYER, 5000, 1));
    for (unsigned n = 0; n < 2; ++n) {
        CHECK(zcook_stream_frame(&stream, &view, &frame) == ZCOOK_OK);
        CHECK(frame.bytes == 4096 && frame.upload_count == 1);
        CHECK(frame.uploads[0].asset_id == 4 && frame.uploads[0].offset == n * 4096u);
        CHECK(!frame.uploads[0].complete);
    }
    CHECK(zcook_stream_frame(&stream, &view, &frame) == ZCOOK_OK);
    CHECK(frame.bytes == 3908 && frame.upload_count == 4);
    static const uint32_t expect[] = {4, 3, 2, 1};
    for (unsigned i = 0; i < 4; ++i)
        CHECK(frame.uploads[i].asset_id == expect[i] && frame.uploads[i].complete);
    CHECK(!stream.count);
    return 0;
}

static int test_stream_cancel(void)
{
    struct zcook_view view = {.forward = {1, 0, 0}};
    CHECK(zcook_stream_init(&stream, 10, 1000, 50) == ZCOOK_OK);
    CHECK(submit(1, ZCOOK_TIER_NEAR_VISIBLE, 500, 100));
    CHECK(submit(2, ZCOOK_TIER_NEAR_VISIBLE, 2000, 100));  /* out of range */
    CHECK(submit(3, ZCOOK_TIER_NEAR_VISIBLE, -20, 100));   /* behind, close */
    CHECK(submit(4, ZCOOK_TIER_CRITICAL_PLAYER, -900, 5));
    CHECK(zcook_stream_frame(&stream, &view, &frame) == ZCOOK_OK);
    CHECK(frame.cancel_count == 1 && frame.cancelled[0] == 2 && frame.bytes == 10);
    view.forward.x = -1; /* turn away */
    CHECK(zcook_stream_frame(&stream, &view, &frame) == ZCOOK_OK);
    CHECK(frame.cancel_count == 1 && frame.cancelled[0] == 1);
    CHECK(frame.upload_count == 1 && frame.uploads[0].asset_id == 3);
    CHECK(stream.count == 1);
    CHECK(zcook_stream_cancel(&stream, 3) == ZCOOK_OK);
    CHECK(zcook_stream_cancel(&stream, 3) == ZCOOK_ERR_NOT_FOUND);
    /* Mid-path on a fast run: far from both ends, still wanted. */
    view = (struct zcook_view){.velocity = {100000, 0, 0}, .forward = {1, 0, 0},
                               .lookahead_ticks = 4096};
    CHECK(submit(5, ZCOOK_TIER_NEAR_VISIBLE, 200000000, 100));
    CHECK(zcook_stream_frame(&stream, &view, &frame) == ZCOOK_OK);
    CHECK(!frame.cancel_count && frame.upload_count == 1);
    /* x clamps part way, bending the path: it comes within range only after. */
    view = (struct zcook_view){.velocity = {255652, 131072, 0}, .forward = {1, 0, 0},
                               .lookahead_ticks = 4096};
    CHECK(zcook_stream_init(&stream, 4096, 415000000, 50) == ZCOOK_OK);
    CHECK(zcook_stream_submit(&stream, 6, ZCOOK_TIER_NEAR_VISIBLE,
                              (struct zcook_vec3){127826000, ZCOOK_COORD_LIMIT, 0},
                              100) == ZCOOK_OK);
    CHECK(zcook_stream_frame(&stream, &view, &frame) == ZCOOK_OK);
    CHECK(!frame.cancel_count && frame.upload_count == 1);
    view.pos.x = ZCOOK_COORD_LIMIT + 1;
    CHECK(zcook_stream_frame(&stream, &view, &frame) == ZCOOK_ERR_ARG && !frame.bytes);
    return 0;
}

static int scenario(struct zcook_dag *d, bool reverse, struct zcook_hash *out)
{
    struct zcook_cache cache;
    struct zcook_report report;
    struct zcook_build build = {d, &cache, import_asset, nullptr, 1, 1};
    CHECK(zcook_cache_init(&cache, entries, 32, 10000, 10000) == ZCOOK_OK);
    CHECK(load(d, graph, 7, reverse));
    import_count = 0;
    CHECK(zcook_build_run(&build, &report) == ZCOOK_OK);
    CHECK(zcook_stream_init(&stream, 64, 1000, 50) == ZCOOK_OK);
    CHECK(submit(reverse ? 2 : 1, ZCOOK_TIER_BACKGROUND, reverse ? 20 : 10, 100));
    CHECK(submit(reverse ? 1 : 2, ZCOOK_TIER_BACKGROUND, reverse ? 10 : 20, 100));
    CHECK(zcook_digest(d, &cache, &stream, out) == ZCOOK_OK);
    return 0;
}

static int test_digest(void)
{
    struct zcook_hash a, b;
    CHECK(!scenario(&dag, false, &a));
    CHECK(!scenario(&dag, false, &b) && same(&a, &b));
    CHECK(!scenario(&other, true, &b) && same(&a, &b));
    CHECK(zcook_digest(&dag, nullptr, nullptr, &a) == ZCOOK_OK);
    CHECK(zcook_digest(&other, nullptr, nullptr, &b) == ZCOOK_OK && same(&a, &b));
    CHECK(!scenario(&dag, false, &a));
    CHECK(hex_is(&a, "93ca81bc34406b39b1c24689758848bdf94e4cf0a0abc2a81443318372d2baf1"));
    return 0;
}

#include "test_batch.h"

int main(void)
{
    if (test_hash() || test_order() || test_fail_closed() || test_incremental() ||
        test_recipe_and_lru() || test_alias_dag_add() || test_alias_cache_evict() ||
        test_alias_cache_replace() || test_stream_priority() || test_stream_cancel() ||
        test_digest())
        return 1;
    test_batch();
    puts("zcook tests passed");
    return 0;
}
