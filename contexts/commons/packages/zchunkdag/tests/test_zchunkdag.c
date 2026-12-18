/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zchunkdag/zchunkdag.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        digest ^= value & 255;
        digest *= UINT64_C(1099511628211);
        value >>= 8;
    }
}

static void zero(const void *p, size_t size)
{
    const unsigned char *bytes = p;
    for (size_t i = 0; i < size; ++i)
        assert(bytes[i] == 0);
}

static void ready(const struct zcd_dag *d, uint64_t expected)
{
    struct zcd_queue q;
    assert(zcd_ready_queue(d, &q));
    uint64_t mask = 0;
    for (unsigned i = 0; i < q.count; ++i) {
        assert(q.ids[i] < d->count);
        assert(!i || q.ids[i-1] < q.ids[i]);
        mask |= UINT64_C(1) << q.ids[i];
    }
    assert(mask == expected);
    record(mask);
}

static void path(const struct zcd_dag *d, uint64_t seconds, uint64_t blocked,
                 uint64_t stalled, uint64_t critical)
{
    struct zcd_path p;
    assert(zcd_critical_path(d, 30, &p));
    assert(p.remaining_s == seconds);
    assert(p.blocked_mask == blocked);
    assert(p.stalled_mask == stalled);
    assert(p.critical_mask == critical);
    record(p.remaining_s);
    record(p.blocked_mask);
    record(p.stalled_mask);
    record(p.critical_mask);
}

static void accept(struct zcd_dag *d, unsigned id)
{
    uint8_t root[32] = {0};
    root[31] = (uint8_t)(id + 1);
    assert(zcd_mark_accepted(d, id, root));
    assert(!memcmp(root, d->nodes[id].chunk_root, sizeof root));
    assert(d->nodes[id].state == ZCD_ACCEPTED);
    record(d->nodes[id].chunk_root[31]);
}

static void route(const struct zcd_dag *d, unsigned id, const struct zcd_family *f,
                  size_t count, uint32_t expected)
{
    uint32_t family = 99;
    assert(zcd_route_node(d, id, f, count, &family) == (expected != 0));
    assert(family == expected);
    record(family);
}

static void router(const struct zcd_dag *d)
{
    struct zcd_family f[] = {
        {1, 20, 1, 0, 80, 200}, {2, 2, 8, 5, 600, 1}, {3, 10, 1, 1, 90, 120}
    };
    route(d, 0, f, 3, 1);
    route(d, 6, f, 3, 3);
    route(d, 6, f, 2, 0);
    route(d, 7, f, 3, 0);
    route(d, 64, f, 3, 0);
    route(d, 0, NULL, 0, 0);
    f[1] = (struct zcd_family){2, 20, 0, 2, 60, 180};
    route(d, 0, f, 2, 1); /* 10.5 beats 10.8 despite lower raw cost for 2 */
    f[1].stalled_count = 0;
    route(d, 0, f, 2, 2);
    f[0] = (struct zcd_family){5, UINT16_MAX, UINT16_MAX, 65000, UINT64_MAX, UINT64_MAX};
    f[1] = f[0];
    f[1].family_id = 6;
    f[1].total_cost_microusd--;
    route(d, 0, f, 2, 6);
    f[1].total_cost_microusd++;
    f[1].total_elapsed_s--;
    route(d, 0, f, 2, 6);
    f[1].total_elapsed_s++;
    route(d, 0, f, 2, 5);
    f[1].family_id = 5;
    route(d, 0, f, 2, 0);
}

static void world(void)
{
    struct zcd_spec s[10] = {0};
    for (unsigned i = 0; i < 7; ++i)
        s[i] = (struct zcd_spec){.max_lines = 1500, .duration_s = 10 + i};
    s[6].task_class = ZCD_REVIEW;
    s[6].author_family = 1;
    s[7] = (struct zcd_spec){ZCD_T3, ZCD_SYSTEMS, 0, 6, 0, 3, {0,1,2}}; /* M3 */
    s[8] = (struct zcd_spec){ZCD_T3, ZCD_SYSTEMS, 0, 7, 0, 4, {3,4,5,6}}; /* M5 */
    s[9] = (struct zcd_spec){ZCD_T4, ZCD_SYSTEMS, 0, 9, 0, 2, {7,8}};
    struct zcd_dag d;
    assert(zcd_plan(s, 10, &d));
    ready(&d, 127);
    path(&d, 32, 896, 0, 832);
    router(&d);
    struct zcd_dag before;
    memcpy(&before, &d, sizeof d);
    assert(!zcd_mark_accepted(&d, 7, (uint8_t[32]){1}));
    assert(!zcd_mark_accepted(&d, 0, (uint8_t[32]){0}));
    assert(!zcd_progress(&d, 8, 3, 40));
    assert(!memcmp(&before, &d, sizeof d));
    assert(zcd_progress(&d, 6, 20, 30));
    ready(&d, 63);
    path(&d, 36, 896, 64, 832);
    accept(&d, 2);
    accept(&d, 0);
    ready(&d, 58);
    accept(&d, 1);
    ready(&d, 184);
    accept(&d, 6);
    path(&d, 31, 768, 0, 800);
    for (unsigned i = 3; i <= 5; ++i)
        accept(&d, i);
    ready(&d, 384);
    path(&d, 16, 512, 0, 768);
    accept(&d, 8);
    ready(&d, 128);
    accept(&d, 7);
    ready(&d, 512);
    path(&d, 9, 0, 0, 512);
    accept(&d, 9);
    assert(!zcd_mark_accepted(&d, 9, (uint8_t[32]){99}));
    ready(&d, 0);
    path(&d, 0, 0, 0, 0);
}

static void reject(const struct zcd_spec *s, size_t count)
{
    struct zcd_dag d;
    memset(&d, 127, sizeof d);
    assert(!zcd_plan(s, count, &d));
    zero(&d, sizeof d);
}

static void limits(void)
{
    struct zcd_spec s[64] = {0};
    for (unsigned i = 0; i < 64; ++i)
        s[i] = (struct zcd_spec){ZCD_LEAF, ZCD_OPT, 1, UINT32_MAX, 0, i < 63, {i+1}};
    struct zcd_dag d;
    assert(zcd_plan(s, 64, &d));
    ready(&d, UINT64_C(1) << 63);
    path(&d, UINT64_C(64) * UINT32_MAX, UINT64_MAX >> 1, 0, UINT64_MAX);
    s[0].dep_count = 8;
    for (unsigned j = 0; j < 8; ++j)
        s[0].deps[j] = j + 1;
    assert(zcd_plan(s, 64, &d));
    s[0].dep_count = 9;
    reject(s, 64);
    s[0].dep_count = 2;
    s[0].deps[1] = 1;
    reject(s, 64);
    s[0].dep_count = 0;
    s[62].deps[0] = 1;
    reject(s, 64);
    s[62].deps[0] = 64;
    reject(s, 64);
    reject(s, 65);
    reject(s, 0);
    s[0].max_lines = 1501;
    reject(s, 1);
    s[0].max_lines = 1;
    s[0].task_class = ZCD_REVIEW;
    reject(s, 1);
    d.nodes[1].spec.deps[0] = 1;
    struct zcd_path p;
    struct zcd_queue q;
    memset(&p, 1, sizeof p);
    memset(&q, 1, sizeof q);
    assert(!zcd_critical_path(&d, 10, &p));
    assert(!zcd_ready_queue(&d, &q));
    zero(&p, sizeof p);
    zero(&q, sizeof q);
}

int main(void)
{
    world();
    limits();
    printf("Z23 World FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
