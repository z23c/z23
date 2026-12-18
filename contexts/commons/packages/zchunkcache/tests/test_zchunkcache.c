/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zchunkcache/zchunkcache.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>

struct fixture {
    struct zcc_cache c;
    struct zcc_slot slots[8];
    uint8_t slab[8 * 16];
};

static void init(struct fixture *f)
{
    assert(zcc_init(&f->c, f->slab, sizeof f->slab, f->slots, 8, 16) == ZCC_OK);
}

static void zeros(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        assert(p[i] == 0);
}

static void fill(struct fixture *f)
{
    init(f);
    for (uint8_t i = 0; i < 8; ++i) {
        uint8_t payload[16];
        memset(payload, i + 1, 16);
        assert(zcc_put(&f->c, (zcc_id){i}, payload, 16, i, i < 2, true) == ZCC_OK);
    }
}

static void churn(void)
{
    struct fixture f;
    fill(&f);
    const uint8_t *p;
    size_t len;
    assert(zcc_get(&f.c, (zcc_id){2}, &p, &len) == ZCC_OK);
    assert(p == f.slab + 32 && len == 16);
    assert(zcc_evict_one(&f.c) == ZCC_OK);
    zeros(f.slab + 48, 16);
    assert(!f.slots[3].byte_len);
    assert(zcc_get(&f.c, (zcc_id){3}, &p, &len) == ZCC_ERR_MISS);
    assert(!p && !len);

    const size_t order[] = {3, 4, 5, 6, 7, 2, 3, 4};
    for (uint8_t i = 0; i < 8; ++i) {
        uint8_t value = i + 8;
        size_t j = order[i];
        assert(zcc_put(&f.c, (zcc_id){value}, &value, 1, 99, false, false) == ZCC_OK);
        assert(f.slots[j].chunk_id[0] == value && f.slots[j].verified_epoch == 99);
        assert(f.slab[16 * j] == value);
        zeros(f.slab + 16 * j + 1, 15);
        assert(f.slab[0] == 1 && f.slab[16] == 2);
    }
    uint8_t saved[96];
    memcpy(saved, f.slab + 32, sizeof saved);
    assert(zcc_pin(&f.c, (zcc_id){15}, true) == ZCC_OK);
    assert(zcc_flush_private(&f.c) == ZCC_OK);
    zeros(f.slab, 32);
    assert(!f.slots[0].byte_len && !f.slots[1].byte_len);
    assert(!memcmp(saved, f.slab + 32, sizeof saved));
    assert(f.slots[4].pinned);
    for (uint8_t i = 10; i < 16; ++i) {
        assert(zcc_get(&f.c, (zcc_id){i}, &p, &len) == ZCC_OK);
        assert(len == 1 && *p == i);
    }
}

static void planning(void)
{
    struct fixture f;
    fill(&f);
    const zcc_id ids[] = {{2}, {9}, {2}, {9}, {[31] = 9}, {0}};
    zcc_id q[2];
    struct zcc_plan plan = {1, 1, 1};
    assert(zcc_plan_prefetch(&f.c, ids, 6, q, 1, &plan) == ZCC_ERR_CAPACITY);
    assert(!plan.hits && !plan.missing && !plan.bytes_saved);
    zeros(q[0], sizeof q[0]);
    assert(f.c.tick == 8 && f.slots[2].last_tick == 3);
    f.c.tick = UINT64_MAX;
    assert(zcc_plan_prefetch(&f.c, ids, 6, q, 2, &plan) == ZCC_OK);
    assert(plan.hits == 2 && plan.missing == 2 && plan.bytes_saved == 32);
    assert(!memcmp(q[0], ids[1], 32) && !memcmp(q[1], ids[4], 32));
    assert(zcc_evict_one(&f.c) == ZCC_OK);
    assert(!f.slots[3].byte_len && f.slots[2].byte_len);
    assert(zcc_plan_prefetch(&f.c, ids, 1, q, 0, &plan) == ZCC_OK);
    assert(plan.hits == 1 && !plan.missing && plan.bytes_saved == 16);
}

static void pinned(void)
{
    struct fixture f;
    fill(&f);
    for (uint8_t i = 2; i < 8; ++i)
        assert(zcc_pin(&f.c, (zcc_id){i}, true) == ZCC_OK);
    uint8_t data[16] = {9};
    assert(zcc_put(&f.c, (zcc_id){9}, data, 1, 0, false, false) == ZCC_ERR_ALL_PINNED);
    assert(zcc_evict_one(&f.c) == ZCC_ERR_ALL_PINNED);
    assert(zcc_put(&f.c, (zcc_id){0}, data, 16, 0, false, false) == ZCC_ERR_CONFLICT);
    assert(f.c.tick == 8 && f.slab[0] == 1);
    memset(data, 1, 16);
    assert(zcc_put(&f.c, (zcc_id){0}, data, 16, 42, false, false) == ZCC_OK);
    assert(f.slots[0].pinned && f.slots[0].is_private && f.slots[0].verified_epoch == 42);
    assert(zcc_pin(&f.c, (zcc_id){0}, false) == ZCC_OK);
    assert(zcc_evict_one(&f.c) == ZCC_OK);
    zeros(f.slab, 16);
    assert(zcc_flush_private(&f.c) == ZCC_OK);
    zeros(f.slab, sizeof f.slab);
    assert(zcc_evict_one(&f.c) == ZCC_ERR_MISS);
}

static void invalid(void)
{
    struct fixture f;
    assert(zcc_init(&f.c, f.slab, 128, f.slots, 8, SIZE_MAX) == ZCC_ERR_INVALID);
    assert(!f.c.slab && !f.c.count);
    assert(zcc_init(&f.c, f.slab, 127, f.slots, 8, 16) == ZCC_ERR_INVALID);
    assert(zcc_init(&f.c, NULL, 128, f.slots, 8, 16) == ZCC_ERR_INVALID);
    init(&f);
    zcc_id id = {1};
    assert(zcc_put(&f.c, id, id, 17, 0, false, false) == ZCC_ERR_OVERSIZE);
    assert(zcc_put(&f.c, id, NULL, 1, 0, false, false) == ZCC_ERR_INVALID);
    assert(zcc_put(&f.c, NULL, id, 1, 0, false, false) == ZCC_ERR_INVALID);
    assert(zcc_put(&f.c, id, id, 0, 0, false, false) == ZCC_ERR_INVALID);
    assert(zcc_pin(&f.c, id, true) == ZCC_ERR_MISS);
    assert(zcc_evict_one(NULL) == ZCC_ERR_INVALID);
    assert(zcc_flush_private(NULL) == ZCC_ERR_INVALID);
    const uint8_t *p = id;
    size_t len = 9;
    assert(zcc_get(NULL, id, &p, &len) == ZCC_ERR_INVALID);
    assert(!p && !len);
    assert(zcc_get(&f.c, id, NULL, &len) == ZCC_ERR_INVALID);
    struct zcc_plan plan = {1, 1, 1};
    assert(zcc_plan_prefetch(&f.c, NULL, 1, &id, 1, &plan) == ZCC_ERR_INVALID);
    zeros(id, 32);
    assert(!plan.hits && !plan.missing && !plan.bytes_saved);
    assert(zcc_plan_prefetch(&f.c, &id, 1, NULL, 1, &plan) == ZCC_ERR_INVALID);
}

static void boundary(void)
{
    struct zcc_cache c;
    struct zcc_slot slots[64];
    uint8_t slab[64];
    assert(zcc_init(&c, slab, 64, slots, 64, 1) == ZCC_OK);
    for (uint8_t i = 0; i < 64; ++i)
        assert(zcc_put(&c, (zcc_id){i}, &i, 1, i, false, false) == ZCC_OK);
    const zcc_id ids[] = {{63}, {63}};
    zcc_id q[1];
    struct zcc_plan plan;
    assert(zcc_plan_prefetch(&c, ids, 2, q, 1, &plan) == ZCC_OK);
    assert(plan.hits == 1 && !plan.missing && plan.bytes_saved == 1);
}

static void full_capacity(void)
{
    static_assert(ZCC_MAX_SLOTS == 256);
    static struct zcc_slot slots[ZCC_MAX_SLOTS + 1];
    static uint8_t slab[ZCC_MAX_SLOTS + 1];
    static zcc_id ids[ZCC_MAX_SLOTS + 1];
    struct zcc_cache c;
    assert(zcc_init(&c, slab, sizeof slab, slots, ZCC_MAX_SLOTS, 1) == ZCC_OK);
    for (size_t i = 0; i < ZCC_MAX_SLOTS; ++i) {
        ids[i][0] = (uint8_t)i;
        assert(zcc_put(&c, ids[i], ids[i], 1, i, false, false) == ZCC_OK);
    }

    memcpy(ids[ZCC_MAX_SLOTS], ids[ZCC_MAX_SLOTS - 1], sizeof(zcc_id));
    zcc_id queue[1];
    struct zcc_plan plan;
    assert(zcc_plan_prefetch(&c, ids, ZCC_MAX_SLOTS + 1, queue, 0, &plan) == ZCC_OK);
    assert(plan.hits == ZCC_MAX_SLOTS && !plan.missing && plan.bytes_saved == ZCC_MAX_SLOTS);

    const uint8_t *data;
    size_t len;
    assert(zcc_get(&c, ids[0], &data, &len) == ZCC_OK);
    const zcc_id extra = {0, 1};
    assert(zcc_put(&c, extra, extra + 1, 1, 0, false, false) == ZCC_OK);
    assert(zcc_get(&c, ids[1], &data, &len) == ZCC_ERR_MISS);
    assert(zcc_get(&c, extra, &data, &len) == ZCC_OK && data == slab + 1 && len == 1);
    assert(zcc_get(&c, ids[0], &data, &len) == ZCC_OK && data == slab && len == 1);
    assert(zcc_get(&c, ids[255], &data, &len) == ZCC_OK && len == 1 && *data == 255);

    assert(zcc_init(&c, slab, sizeof slab, slots, ZCC_MAX_SLOTS + 1, 1) ==
           ZCC_ERR_CAPACITY);
    assert(!c.slab && !c.slots && !c.count && !c.stride && !c.tick);
}

int main(void)
{
    churn();
    planning();
    pinned();
    invalid();
    boundary();
    full_capacity();
    puts("zchunkcache tests ok");
    return 0;
}
