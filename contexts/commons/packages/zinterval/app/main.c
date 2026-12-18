/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zinterval/zinterval.h"

#include <inttypes.h>
#include <stdio.h>

enum { BODIES = 96, STEPS = 60, WORLD = 32, SMALL = 8, PAIRS = BODIES * (BODIES - 1) / 2 };

static struct zinterval_slot slots[BODIES];
static uint32_t order[3 * BODIES];
static float tree[4 * BODIES];
static struct zinterval ix;
static struct zinterval_box boxes[BODIES];
static float velocity[BODIES][3];
static zinterval_handle bodies[BODIES], hits[BODIES];
static struct zinterval_pair small[SMALL], pairs[PAIRS];
static uint64_t digest = UINT64_C(14695981039346656037);
static uint32_t rng = 2026;

static uint32_t draw(void) { return (rng = rng * 1664525u + 1013904223u) >> 8; }

static void mix(uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        digest = (digest ^ (v >> (8 * i) & 255u)) * UINT64_C(1099511628211);
}

static void mix_handles(const zinterval_handle *handles, uint32_t n)
{
    mix(n);
    for (uint32_t i = 0; i < n; ++i)
        mix(handles[i]);
}

/* Fill the index with bodies of random size, place and velocity. */
static bool setup(void)
{
    if (!zinterval_init(&ix, 3, slots, order, tree, BODIES))
        return false;
    for (uint32_t i = 0; i < BODIES; ++i) {
        struct zinterval_box box = {{ 0, 0, 0 }, { 0, 0, 0 }};
        for (uint32_t a = 0; a < 3; ++a) {
            box.min[a] = (float)(draw() % (WORLD - 5));
            box.max[a] = box.min[a] + 1.0f + (float)(draw() % 4);
            velocity[i][a] = (float)(draw() % 3) - 1.0f;
        }
        bodies[i] = zinterval_insert(&ix, box);
        boxes[i] = box;
    }
    return zinterval_live(&ix) == BODIES;
}

/* Move one body by its velocity and bounce it off the world walls. */
static struct zinterval_box advance(uint32_t i)
{
    struct zinterval_box next = boxes[i];
    for (uint32_t a = 0; a < 3; ++a) {
        if (next.min[a] + velocity[i][a] < 0.0f || next.max[a] + velocity[i][a] > (float)WORLD)
            velocity[i][a] = -velocity[i][a];
        next.min[a] += velocity[i][a];
        next.max[a] += velocity[i][a];
    }
    return next;
}

/* Find every overlapping pair. The first call uses a buffer that is too
 * small on purpose: an overflow reports the total and writes nothing, so
 * the retry with full room is safe and the result is checked for order. */
static bool broad_phase(uint32_t *count, uint32_t *overflows)
{
    enum zinterval_status status = zinterval_pairs(&ix, small, SMALL, count);
    if (status == ZINTERVAL_E_OVERFLOW) {
        ++*overflows;
        status = zinterval_pairs(&ix, pairs, PAIRS, count);
    }
    if (status != ZINTERVAL_OK)
        return false;
    mix(*count);
    for (uint32_t i = 0; i < *count; ++i) {
        bool later = i == 0 || pairs[i - 1].a < pairs[i].a
                               || (pairs[i - 1].a == pairs[i].a && pairs[i - 1].b < pairs[i].b);
        if (pairs[i].a >= pairs[i].b || !later)
            return false;
        mix(pairs[i].a);
        mix(pairs[i].b);
    }
    return true;
}

/* Stab a moving point, query a box around it and count the stab without an
 * output buffer. The box contains the point, so it cannot hit fewer bodies. */
static bool probe(void)
{
    struct zinterval_box box;
    enum zinterval_status status;
    float point[3] = { (float)(draw() % WORLD), (float)(draw() % WORLD), (float)(draw() % WORLD) };
    uint32_t count, stabbed;
    status = zinterval_query_point(&ix, point, hits, BODIES, &count);
    if (status != ZINTERVAL_OK)
        return false;
    stabbed = count;
    mix_handles(hits, count);
    box = (struct zinterval_box){{ point[0] - 2.0f, point[1] - 2.0f, point[2] - 2.0f },
                                 { point[0] + 2.0f, point[1] + 2.0f, point[2] + 2.0f }};
    status = zinterval_query_box(&ix, box, hits, BODIES, &count);
    if (status != ZINTERVAL_OK || count < stabbed)
        return false;
    mix_handles(hits, count);
    status = zinterval_query_point(&ix, point, NULL, 0, &count);
    return status == ZINTERVAL_OK && count == stabbed;
}

int main(void)
{
    uint64_t total = 0;
    uint32_t count, overflows = 0;
    if (!setup())
        return 1;
    for (uint32_t step = 0; step < STEPS; ++step) {
        for (uint32_t i = 0; i < BODIES; ++i) {
            boxes[i] = advance(i);
            if (!zinterval_update(&ix, bodies[i], boxes[i]))
                return 1;
        }
        if (!broad_phase(&count, &overflows) || !probe())
            return 1;
        total += count;
    }
    printf("%u bodies, %u steps, %" PRIu64 " overlapping pairs\n", BODIES, STEPS, total);
    printf("pairs buffer of %u overflowed %u times; every retry recovered the full list\n", SMALL, overflows);
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
