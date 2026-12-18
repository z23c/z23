/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include <assert.h>
#include "zinterval/zinterval.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { N = 40, STEPS = 1200, PAIRS = N * (N - 1) / 2 };
#define ARG(call) assert((call) == ZINTERVAL_E_ARG)
#define ALIAS(call) assert((call) == ZINTERVAL_E_ALIAS)

static struct zinterval_slot slots[N];
static uint32_t order[3 * N];
static float tree[4 * N];
static struct zinterval ix;
/* Model keyed by slot index: the live box and handle, or zero; stale is the last retired handle. */
static struct zinterval_box boxes[N];
static zinterval_handle model[N], stale[N];
static uint32_t dims, live_count, rng;
static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        digest = (digest ^ (v >> (8 * i) & 255u)) * UINT64_C(1099511628211);
}

static uint32_t draw(void) { return (rng = rng * 1664525u + 1013904223u) >> 8; }

/* A box on a coarse integer grid, so boundaries touch exactly and often. */
static struct zinterval_box random_box(void)
{
    struct zinterval_box box = {{ 0, 0, 0 }, { 0, 0, 0 }};
    for (uint32_t a = 0; a < dims; ++a) {
        box.min[a] = (float)(draw() % 16);
        box.max[a] = box.min[a] + (float)(draw() % 7);
    }
    return box;
}

static bool overlaps(const struct zinterval_box *a, const struct zinterval_box *b)
{
    bool ok = true;
    for (uint32_t k = 0; k < dims; ++k)
        ok = ok && a->min[k] <= b->max[k] && b->min[k] <= a->max[k];
    return ok;
}

static uint32_t model_pairs(struct zinterval_pair *out)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < N; ++i) {
        for (uint32_t j = i + 1; j < N; ++j) {
            if (!model[i] || !model[j] || !overlaps(&boxes[i], &boxes[j]))
                continue;
            out[n++] = model[i] < model[j] ? (struct zinterval_pair){ model[i], model[j] }
                                           : (struct zinterval_pair){ model[j], model[i] };
        }
    }
    return n;
}

static uint32_t model_query(const struct zinterval_box *q, zinterval_handle *out)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < N; ++i)
        if (model[i] && overlaps(&boxes[i], q))
            out[n++] = model[i];
    return n;
}

/* ---- library calls that assert success ---- */
static uint32_t ask_pairs(struct zinterval_pair *out)
{
    uint32_t n;
    assert(zinterval_pairs(&ix, out, out ? PAIRS : 0, &n) == ZINTERVAL_OK);
    return n;
}
static uint32_t ask_box(struct zinterval_box q, zinterval_handle *out)
{
    uint32_t n;
    assert(zinterval_query_box(&ix, q, out, out ? N : 0, &n) == ZINTERVAL_OK);
    return n;
}
static uint32_t ask_point(const float p[3], zinterval_handle *out)
{
    uint32_t n;
    assert(zinterval_query_point(&ix, p, out, out ? N : 0, &n) == ZINTERVAL_OK);
    return n;
}
static zinterval_handle put(float lo, float hi)
{
    zinterval_handle h = zinterval_insert_interval(&ix, lo, hi);
    assert(h != ZINTERVAL_INVALID);
    return h;
}

/* The output must have the oracle's count, rise strictly and hold every oracle result. */
static void expect(uint32_t m, const zinterval_handle *got, uint32_t n, const zinterval_handle *expected)
{
    assert(m == n);
    mix(m);
    for (uint32_t i = 0; i < n; ++i) {
        bool found = false;
        assert(i == 0 || got[i - 1] < got[i]);
        for (uint32_t k = 0; k < n; ++k)
            found = found || got[k] == expected[i];
        assert(found);
        mix(got[i]);
    }
}

/* The box query must match the oracle, and so must a point stab at the box minimum. */
static void check_query(struct zinterval_box q)
{
    static zinterval_handle expected[N], got[N];
    struct zinterval_box point = {{ q.min[0], q.min[1], q.min[2] }, { q.min[0], q.min[1], q.min[2] }};
    uint32_t n = model_query(&q, expected), m, k;
    expect(ask_box(q, got), got, n, expected);
    expect(ask_point(q.min, got), got, model_query(&point, expected), expected);
    if (n == 0)
        return;
    /* One slot short: the total is reported and nothing is written. */
    memset(got, 0x5a, sizeof got);
    assert(zinterval_query_box(&ix, q, got, n - 1, &m) == ZINTERVAL_E_OVERFLOW && m == n);
    for (k = 0; k < N; ++k)
        assert(got[k] == UINT64_C(0x5a5a5a5a5a5a5a5a));
}

static void check_pairs(void)
{
    static struct zinterval_pair expected[PAIRS], got[PAIRS];
    uint32_t n = model_pairs(expected), m = ask_pairs(got);
    assert(m == n);
    mix(m);
    for (uint32_t i = 0; i < n; ++i) {
        bool found = false;
        assert(i == 0 || got[i - 1].a < got[i].a || (got[i - 1].a == got[i].a && got[i - 1].b < got[i].b));
        assert(got[i].a < got[i].b);
        for (uint32_t j = 0; j < n; ++j)
            found = found || (got[j].a == expected[i].a && got[j].b == expected[i].b);
        assert(found);
        mix(got[i].a);
        mix(got[i].b);
    }
    assert(ask_pairs(NULL) == n);
    if (n == 0)
        return;
    memset(got, 0x5a, sizeof got);
    memset(expected, 0x5a, sizeof expected);
    m = 0;
    assert(zinterval_pairs(&ix, got, n - 1, &m) == ZINTERVAL_E_OVERFLOW && m == n);
    assert(memcmp(got, expected, sizeof got) == 0);
}

static void op_insert(void)
{
    struct zinterval_box box = random_box(), got;
    zinterval_handle h;
    uint32_t s;
    if (live_count == N) { /* full: refused and unchanged */
        assert(zinterval_insert_interval(&ix, 0, 1) == ZINTERVAL_INVALID && zinterval_live(&ix) == N);
        return;
    }
    h = dims == 1 ? zinterval_insert_interval(&ix, box.min[0], box.max[0]) : zinterval_insert(&ix, box);
    s = zinterval_handle_index(h);
    assert(h != ZINTERVAL_INVALID && !model[s] && zinterval_valid(&ix, h));
    if (stale[s]) /* the reused slot is two generations on and the old handle stays dead */
        assert(!zinterval_valid(&ix, stale[s]) && zinterval_handle_generation(h) == zinterval_handle_generation(stale[s]) + 2);
    model[s] = h;
    boxes[s] = box;
    assert(zinterval_get(&ix, h, &got) && memcmp(&got, &box, sizeof box) == 0);
    assert(zinterval_live(&ix) == ++live_count);
}

/* Move a live slot, or remove it; removal retires the handle at once and a
 * second remove changes nothing. */
static void op_touch(uint32_t i, bool remove)
{
    struct zinterval_box box = random_box(), got;
    zinterval_handle h = model[i];
    if (!h)
        return;
    if (!remove) {
        assert(dims == 1 ? zinterval_update_interval(&ix, h, box.min[0], box.max[0]) : zinterval_update(&ix, h, box));
        boxes[i] = box;
        return;
    }
    assert(zinterval_remove(&ix, h) && !zinterval_remove(&ix, h) && !zinterval_valid(&ix, h));
    assert(!zinterval_get(&ix, h, &got) && !zinterval_update_interval(&ix, h, 0, 0) && !zinterval_update(&ix, h, (struct zinterval_box){ 0 }));
    stale[i] = h;
    model[i] = 0;
    assert(zinterval_live(&ix) == --live_count);
}

/* Empty the index and confirm that an empty index answers every call. */
static void reset(uint32_t d, uint32_t seed)
{
    static zinterval_handle hits[N];
    dims = d;
    rng = seed;
    live_count = 0;
    memset(model, 0, sizeof model);
    memset(stale, 0, sizeof stale);
    assert(zinterval_init(&ix, d, slots, order, tree, N));
    assert(zinterval_live(&ix) == 0 && zinterval_cap(&ix) == N && zinterval_dims(&ix) == d);
    assert(ask_pairs(NULL) == 0 && ask_box((struct zinterval_box){ 0 }, hits) == 0);
    assert(ask_point((const float[]){ 0, 0, 0 }, hits) == 0 && !zinterval_remove(&ix, 1) && !zinterval_valid(&ix, 0));
}

static void run_random(uint32_t d, uint32_t seed)
{
    struct zinterval_box all = {{ -1e9f, -1e9f, -1e9f }, { 1e9f, 1e9f, 1e9f }};
    reset(d, seed);
    for (uint32_t step = 0; step < STEPS; ++step) {
        uint32_t op = draw() % 100, i = draw() % N;
        if (op < 45)
            op_insert();
        else
            op_touch(i, op >= 85);
        if (step % 4 == 0) {
            check_pairs();
            check_query(all);
            for (uint32_t k = 0; k < N; ++k)
                check_query(boxes[k]);
        }
    }
    for (uint32_t i = 0; i < N; ++i)
        op_touch(i, true);
    assert(live_count == 0 && ask_pairs(NULL) == 0);
}

static void test_init_guards(void)
{
    struct zinterval_slot *alias = (struct zinterval_slot *)(void *)order;
    assert(!zinterval_init(NULL, 3, slots, order, tree, N) && !zinterval_init(&ix, 3, NULL, order, tree, N));
    assert(!zinterval_init(&ix, 3, slots, NULL, tree, N) && !zinterval_init(&ix, 3, slots, order, NULL, N));
    assert(!zinterval_init(&ix, 0, slots, order, tree, N) && !zinterval_init(&ix, 2, slots, order, tree, N));
    assert(!zinterval_init(&ix, 4, slots, order, tree, N) && !zinterval_init(&ix, 3, slots, order, tree, 0));
    assert(!zinterval_init(&ix, 3, alias, order, tree, N)); /* slots over order */
    assert(!zinterval_init((struct zinterval *)(void *)slots, 3, slots, order, tree, N)); /* index in slots */
    assert(!zinterval_init(&ix, 3, slots, order, (float *)(void *)&ix, N)); /* tree over index */
    assert(zinterval_init(&ix, 3, slots, order, tree, N));
}

/* Closed intervals touch: [0,1] [1,2] [2,3] form a chain, [5,5] is a point,
 * and in 3D two boxes sharing only a face overlap. */
static void test_touching(void)
{
    static zinterval_handle hits[N];
    static struct zinterval_pair pairs[PAIRS];
    struct zinterval_box box = {{ 3, 0, 0 }, { 5, 0, 0 }};
    reset(1, 1);
    zinterval_handle a = put(0, 1);
    zinterval_handle b = put(1, 2);
    zinterval_handle c = put(2, 3);
    zinterval_handle d = put(5, 5);
    uint32_t count = 0;
    assert(zinterval_pairs(&ix, pairs, 1, &count) == ZINTERVAL_E_OVERFLOW && count == 2);
    assert(memcmp(pairs, (struct zinterval_pair[2]){ 0 }, 2 * sizeof *pairs) == 0);
    assert(ask_pairs(pairs) == 2 && pairs[0].a == a && pairs[0].b == b && pairs[1].a == b && pairs[1].b == c);
    assert(ask_point((const float[]){ 1, 0, 0 }, hits) == 2 && hits[0] == a && hits[1] == b);
    assert(ask_point((const float[]){ -1, 0, 0 }, hits) == 0);
    assert(ask_point((const float[]){ 5, 0, 0 }, hits) == 1 && hits[0] == d);
    assert(ask_box(box, hits) == 2 && hits[0] == c && hits[1] == d);
    assert(zinterval_insert(&ix, (struct zinterval_box){{ 0, NAN, INFINITY }, { 1, 0, 7 }}) != ZINTERVAL_INVALID); /* 1D reads only x */
    reset(3, 1);
    a = zinterval_insert(&ix, (struct zinterval_box){{ 0, 0, 0 }, { 1, 1, 1 }});
    b = zinterval_insert(&ix, (struct zinterval_box){{ 1, 0, 0 }, { 2, 1, 1 }});
    assert(ask_pairs(pairs) == 1 && pairs[0].a == a && pairs[0].b == b);
    assert(ask_point((const float[]){ 1, 1, 1 }, hits) == 2 && hits[0] == a && hits[1] == b);
}

/* A slot one step from overflowing its generation is never reused. */
static void test_retire(void)
{
    zinterval_handle a;
    reset(3, 1);
    slots[0].gen = 0xfffffffeu;
    a = put(0, 1);
    assert(zinterval_handle_index(a) == 1 && zinterval_handle_generation(a) == 1);
    assert(zinterval_handle_index(put(2, 3)) == 2 && zinterval_live(&ix) == 2);
    assert(!zinterval_valid(&ix, UINT64_C(0xffffffff) << 32) && !zinterval_valid(&ix, UINT64_C(0xfffffffe) << 32));
}

static void test_invalid(void)
{
    static const struct zinterval_box bad[] = {
        {{ NAN, 0, 0 }, { 1, 1, 1 }},    {{ 0, 0, 0 }, { 1, INFINITY, 1 }}, {{ -INFINITY, 0, 0 }, { 1, 1, 1 }},
        {{ 2, 0, 0 }, { 1, 1, 1 }},      {{ 0, 0, 0 }, { 1, 1, NAN }},       {{ 0, 0, 3 }, { 0, 0, 2 }},
    };
    static zinterval_handle hits[4];
    struct zinterval_box got, zero = { 0 };
    struct zinterval_pair pair;
    zinterval_handle a;
    uint32_t count = 99;
    reset(3, 1);
    a = put(0, 1);
    /* Each bad box is refused by insert, update and query, changing nothing. */
    for (uint32_t k = 0; k < 6; ++k) {
        assert(zinterval_insert(&ix, bad[k]) == ZINTERVAL_INVALID && !zinterval_update(&ix, a, bad[k]));
        ARG(zinterval_query_box(&ix, bad[k], hits, 4, &count));
        assert(zinterval_get(&ix, a, &got) && got.min[0] == 0 && got.max[0] == 1 && zinterval_live(&ix) == 1);
    }
    assert(zinterval_insert_interval(&ix, 3, 2) == ZINTERVAL_INVALID && !zinterval_update_interval(&ix, a, 5, 4));
    /* Forged handles, NULL arguments and a count pointer all leave count alone. */
    assert(!zinterval_valid(&ix, UINT64_C(0)) && !zinterval_valid(&ix, UINT64_C(2) << 32));
    assert(!zinterval_valid(&ix, UINT64_MAX) && !zinterval_valid(&ix, ((zinterval_handle)1 << 32) | N));
    ARG(zinterval_query_point(&ix, (const float[]){ 0, INFINITY, 0 }, hits, 4, &count));
    ARG(zinterval_query_point(&ix, NULL, hits, 4, &count));
    ARG(zinterval_query_point(NULL, zero.min, hits, 4, &count));
    ARG(zinterval_query_box(&ix, zero, hits, 4, NULL));
    ARG(zinterval_query_box(NULL, zero, hits, 4, &count));
    ARG(zinterval_pairs(NULL, &pair, 1, &count));
    ARG(zinterval_pairs(&ix, &pair, 1, NULL));
    ARG(zinterval_pairs(&ix, NULL, 1, &count));
    assert(count == 99);
    assert(!zinterval_update(NULL, a, zero) && !zinterval_get(&ix, a, NULL) && !zinterval_get(NULL, a, &got));
    assert(!zinterval_valid(NULL, a) && !zinterval_remove(NULL, a) && zinterval_insert(NULL, zero) == ZINTERVAL_INVALID);
    assert(zinterval_live(NULL) == 0 && zinterval_cap(NULL) == 0 && zinterval_dims(NULL) == 0);
}

static void test_alias(void)
{
    static zinterval_handle hits[4];
    struct zinterval_box box, query = {{ 0, 0, 0 }, { 1, 0, 0 }};
    struct zinterval_pair pair;
    zinterval_handle a;
    uint32_t count = 7;
    reset(3, 1);
    a = put(0, 1);
    /* An output or count inside the index or its arrays is refused. */
    ALIAS(zinterval_query_box(&ix, query, (zinterval_handle *)(void *)slots, 4, &count));
    ALIAS(zinterval_query_box(&ix, query, (zinterval_handle *)(void *)tree, 4, &count));
    ALIAS(zinterval_query_box(&ix, query, (zinterval_handle *)(void *)&ix, 4, &count));
    ALIAS(zinterval_query_box(&ix, query, hits, 4, (uint32_t *)(void *)&ix));
    ALIAS(zinterval_query_box(&ix, query, hits, 4, (uint32_t *)(void *)hits));
    ALIAS(zinterval_pairs(&ix, (struct zinterval_pair *)(void *)(slots + 1), 4, &count));
    ALIAS(zinterval_pairs(&ix, &pair, 1, (uint32_t *)(void *)slots));
    assert(!zinterval_get(&ix, a, (struct zinterval_box *)(void *)slots) && !zinterval_get(&ix, a, (struct zinterval_box *)(void *)&ix));
    assert(count == 7 && zinterval_live(&ix) == 1);
    assert(ask_box(query, hits) == 1 && hits[0] == a); /* beside the index is fine */
    assert(zinterval_get(&ix, a, &box) && box.max[0] == 1);
}

int main(void)
{
    test_init_guards();
    test_touching();
    test_retire();
    test_invalid();
    test_alias();
    run_random(3, 267);
    run_random(1, 97);
    assert(digest == UINT64_C(0x824a69d9ddf7ddaf));
    printf("zinterval FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
