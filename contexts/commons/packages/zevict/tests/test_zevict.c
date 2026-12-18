/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: known-answer tests for the zevict policy engine. */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "zevict/zevict.h"

enum { HOT = 8, SCAN = 100 };

static uint64_t g_fold = UINT64_C(14695981039346656037);

static void fold(uint64_t v) { g_fold = (g_fold ^ v) * UINT64_C(1099511628211); }

static void expect(int ok, const char *what)
{
    if (!ok)
        fprintf(stderr, "expectation failed: %s\n", what);
    assert(ok);
}
static void yields(zevict_status actual, zevict_status wanted, const char *what)
{
    if (actual != wanted)
        fprintf(stderr, "%s: got %s, wanted %s\n", what,
                zevict_status_name(actual), zevict_status_name(wanted));
    assert(actual == wanted);
}
static void invalid(zevict_status actual, const char *what)
{
    yields(actual, ZEVICT_INVALID, what);
}
static zevict *ready(zevict *c, zevict_slot *slots, uint32_t n, uint64_t budget)
{
    yields(zevict_init(c, slots, n, budget), ZEVICT_OK, "init");
    return c;
}
static void puts_(zevict *c, uint64_t id, uint64_t bytes, uint8_t tier)
{
    yields(zevict_admit(c, id, bytes, tier), ZEVICT_OK, "admit");
}
static int somewhere(const zevict *c, uint64_t id, zevict_where where)
{
    return zevict_locate(c, id) == where;
}

/* Recency-only reference over the same byte budget: most recent first. */
typedef struct { uint64_t id, bytes; } ref_entry;
typedef struct { ref_entry e[128]; uint32_t n; uint64_t budget; } ref_lru;

static bool ref_touch(ref_lru *r, uint64_t id)
{
    uint32_t i;
    for (i = 0; i < r->n; i++) {
        ref_entry hit;
        if (r->e[i].id != id)
            continue;
        hit = r->e[i]; memmove(&r->e[1], &r->e[0], i * sizeof hit); r->e[0] = hit;
        return true;
    }
    return false;
}

static void ref_admit(ref_lru *r, uint64_t id, uint64_t bytes)
{
    uint64_t used = 0;
    uint32_t i;
    for (i = 0; i < r->n; i++)
        used += r->e[i].bytes;
    while (r->n > 0 && used + bytes > r->budget)
        used -= r->e[--r->n].bytes;
    assert(r->n < 128);
    memmove(&r->e[1], &r->e[0], r->n * sizeof r->e[0]);
    r->e[0].id = id; r->e[0].bytes = bytes;
    r->n++;
}

/* Eight hot 32-byte entries and a 100-item one-shot stream share a 1024-byte
 * budget. The stream must churn T1 only; a plain recency list loses all. */
static void test_scan_resistance(void)
{
    zevict_slot slots[128]; zevict c;
    ref_lru ref = { .budget = 1024 };
    unsigned arc = 0, lru = 0, pass, i;
    ready(&c, slots, 128, 1024);
    for (i = 0; i < HOT; i++) {
        puts_(&c, 1 + i, 32, 0); ref_admit(&ref, 1 + i, 32);
    }
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < HOT; i++) {
            zevict_status st = zevict_touch(&c, 1 + i);
            arc += st == ZEVICT_HIT_T1 || st == ZEVICT_HIT_T2;
            lru += ref_touch(&ref, 1 + i);
        }
        if (pass == 0)
            for (i = 0; i < SCAN; i++) {
                puts_(&c, 1000 + i, 32, 0); ref_admit(&ref, 1000 + i, 32);
                expect(zevict_check(&c), "invariants hold during the scan");
            }
    }
    printf("scan resistance: adaptive hits %u/16, recency-only hits %u/16\n", arc, lru);
    expect(arc == 16, "the hot set survives a 100-item scan");
    expect(lru == 8, "recency alone loses the hot set to the scan");
    expect(c.t2.count == HOT && c.stats.evicted_t2 == 0, "no frequency entry evicted");
    expect(c.stats.admitted_t1 == HOT + SCAN && c.stats.evicted_t1 == 76, "scan churned T1");
    expect(c.resident_bytes == 1024 && c.stats.evicted_bytes == 2432, "bytes match evictions");
    fold(zevict_digest(&c));
}

static void test_evict_minimum(void)
{
    zevict_slot slots[8]; zevict c;
    uint64_t freed = 1, before;
    ready(&c, slots, 8, 400); /* target 200 holds two 100-byte ghosts */
    puts_(&c, 1, 100, 0); puts_(&c, 2, 100, 0); puts_(&c, 3, 100, 0); puts_(&c, 4, 100, 0);
    yields(zevict_evict_for_bytes(&c, 150, &freed), ZEVICT_OK, "evict 150");
    expect(freed == 200, "smallest victim prefix: 100 + 100 reaches 150");
    expect(somewhere(&c, 1, ZEVICT_B1) && somewhere(&c, 2, ZEVICT_B1) && c.t1.count == 2,
           "victims in least-recent order");
    expect(zevict_free_bytes(&c) == 200, "free bytes follow the victims");
    yields(zevict_evict_for_bytes(&c, 1, &freed), ZEVICT_OK, "space already free");
    expect(freed == 0 && somewhere(&c, 3, ZEVICT_T1), "free space counts first");
    yields(zevict_evict_for_bytes(&c, 400, &freed), ZEVICT_OK, "evict to empty");
    expect(freed == 200 && zevict_free_bytes(&c) == 400, "the rest goes in order");
    expect(somewhere(&c, 4, ZEVICT_B1) && somewhere(&c, 1, ZEVICT_NOWHERE),
           "ghosts are trimmed to target");
    before = zevict_digest(&c);
    yields(zevict_evict_for_bytes(&c, 401, &freed), ZEVICT_OVERSIZE, "above budget");
    expect(freed == 0 && zevict_digest(&c) == before, "refusal changes nothing");
    fold(before);
}

static void test_pins_block(void)
{
    zevict_slot slots[4]; zevict c;
    uint64_t freed = 99, before; zevict_stats st;
    ready(&c, slots, 4, 200);
    puts_(&c, 1, 100, 0); puts_(&c, 2, 100, 0);
    yields(zevict_pin(&c, 1), ZEVICT_OK, "pin 1");
    yields(zevict_pin(&c, 1), ZEVICT_OK, "pin 1 again");
    yields(zevict_pin(&c, 2), ZEVICT_OK, "pin 2");
    expect(zevict_pin_count(&c, 1) == 2 && c.pinned_bytes == 200 && c.pinned_count == 2,
           "pin accounting");
    before = zevict_digest(&c);
    yields(zevict_evict_for_bytes(&c, 50, &freed), ZEVICT_ALL_PINNED, "all pinned");
    yields(zevict_admit(&c, 3, 50, 0), ZEVICT_ALL_PINNED, "admit against pins");
    expect(freed == 0 && zevict_digest(&c) == before, "refusals leave no trace");
    yields(zevict_unpin(&c, 2), ZEVICT_OK, "release 2");
    puts_(&c, 3, 90, 0);
    expect(somewhere(&c, 1, ZEVICT_T1) && somewhere(&c, 2, ZEVICT_B1),
           "the pinned entry survives, the released one goes");
    expect(zevict_free_bytes(&c) == 10 && zevict_pin_count(&c, 1) == 2, "totals");
    before = zevict_digest(&c);
    yields(zevict_admit(&c, 4, 200, 0), ZEVICT_CAPACITY, "a pin holds 100 bytes");
    expect(somewhere(&c, 3, ZEVICT_T1) && zevict_digest(&c) == before,
           "no partial eviction on a shortfall");
    zevict_telemetry(&c, &st);
    expect(st.evicted_t1 == 1 && st.evicted_bytes == 100, "only 2 was evicted");
    fold(before);
}

/* Budget 160 over 16 slots: one adaptation step is 10 bytes, target starts
 * at 80. Ghost counts steer it: B1 promotions raise, B2 promotions lower. */
static void test_ghost_adaptation(void)
{
    zevict_slot slots[16]; zevict c;
    uint64_t freed = 0; zevict_stats st; uint32_t i;
    ready(&c, slots, 16, 160);
    expect(zevict_target(&c) == 80, "target starts at half the budget");
    for (i = 1; i <= 8; i++)
        puts_(&c, i, 20, 0);
    puts_(&c, 9, 20, 0);
    expect(somewhere(&c, 1, ZEVICT_B1) && zevict_target(&c) == 80,
           "victim remembered, target unmoved");
    yields(zevict_touch(&c, 1), ZEVICT_GHOST_B1, "touch reports a B1 ghost");
    puts_(&c, 1, 20, 0);
    expect(zevict_target(&c) == 90 && somewhere(&c, 1, ZEVICT_T2) && somewhere(&c, 2, ZEVICT_B1),
           "a B1 promotion raises target by one step and takes room from T1");
    yields(zevict_evict_for_bytes(&c, 160, &freed), ZEVICT_OK, "drain");
    expect(freed == 160 && c.b1.count == 4 && c.b2.count == 1,
           "T1 victims first, then T2; ghosts trimmed to their caps");
    yields(zevict_touch(&c, 1), ZEVICT_GHOST_B2, "touch reports a B2 ghost");
    puts_(&c, 1, 20, 0);
    expect(zevict_target(&c) == 50 && c.b1.count == 2,
           "a B2 promotion lowers target by 4 / 1 steps and trims B1 to it");
    expect(zevict_check(&c), "ghost caps hold after the target moved down");
    puts_(&c, 8, 20, 0);
    expect(zevict_target(&c) == 60 && c.b1.count == 1 && c.b2.count == 0,
           "target moves back up and the ghost leaves its list");
    zevict_telemetry(&c, &st);
    expect(st.adapted_up == 2 && st.adapted_down == 1 && st.admitted_t2 == 3 &&
           st.ghosts_dropped == 6, "adaptation and trimming telemetry");
    fold(zevict_digest(&c));
}

/* Fat ghosts: a higher target tightens the B2 cap, a lower one the B1 cap. */
static void test_ghost_caps(void)
{
    zevict_slot slots[16]; zevict c;
    uint64_t freed = 0; zevict_stats st;
    ready(&c, slots, 16, 160);
    puts_(&c, 1, 40, 0); puts_(&c, 2, 40, 0); puts_(&c, 3, 40, 0); puts_(&c, 4, 40, 0);
    yields(zevict_touch(&c, 1), ZEVICT_HIT_T1, "promote 1");
    yields(zevict_touch(&c, 2), ZEVICT_HIT_T1, "promote 2");
    yields(zevict_evict_for_bytes(&c, 160, &freed), ZEVICT_OK, "drain");
    expect(freed == 160 && c.b1.count == 2 && c.b2.count == 2, "two fat ghosts per list");
    puts_(&c, 3, 40, 0);
    expect(zevict_target(&c) == 90 && c.b2.count == 1 && somewhere(&c, 1, ZEVICT_NOWHERE),
           "a B1 promotion tightens the B2 cap and trims it");
    expect(zevict_check(&c), "ghost caps hold after the target moved up");
    puts_(&c, 2, 40, 0);
    expect(zevict_target(&c) == 80, "the B2 promotion steps back down");
    zevict_telemetry(&c, &st);
    expect(st.adapted_up == 1 && st.adapted_down == 1 && st.admitted_t2 == 2 &&
           st.ghosts_dropped == 1, "one ghost lost to the tighter cap");
    fold(zevict_digest(&c));
}

static void test_tiers_and_pins(void)
{
    zevict_slot slots[8]; zevict c;
    ready(&c, slots, 8, 200);
    puts_(&c, 1, 100, 2); puts_(&c, 2, 100, 1);
    yields(zevict_touch(&c, 1), ZEVICT_HIT_T1, "first reuse promotes");
    puts_(&c, 3, 100, 0);
    expect(somewhere(&c, 2, ZEVICT_B1) && somewhere(&c, 1, ZEVICT_T2),
           "the lower tier loses although T1 is within target");
    puts_(&c, 4, 100, 0);
    expect(somewhere(&c, 3, ZEVICT_B1) && somewhere(&c, 1, ZEVICT_T2),
           "tiers are compared between the two candidates");
    fold(zevict_digest(&c));
    ready(&c, slots, 8, 300);
    puts_(&c, 1, 100, 0); puts_(&c, 2, 100, 0); puts_(&c, 3, 100, 0);
    yields(zevict_pin(&c, 1), ZEVICT_OK, "pin the least-recent entry");
    puts_(&c, 4, 100, 0);
    expect(somewhere(&c, 1, ZEVICT_T1) && somewhere(&c, 2, ZEVICT_B1),
           "a pin holds the least-recent entry");
    yields(zevict_pin(&c, 2), ZEVICT_MISS, "a ghost cannot be pinned");
    yields(zevict_touch(&c, 4), ZEVICT_HIT_T1, "use");
    yields(zevict_touch(&c, 4), ZEVICT_HIT_T2, "reuse");
    expect(somewhere(&c, 4, ZEVICT_T2) && zevict_check(&c), "twice-used sits in T2");
    fold(zevict_digest(&c));
}

static void test_guards(void)
{
    zevict c; zevict_slot slots[4];
    uint64_t freed = 7, before; zevict_stats st = { .pins = 1 };
    invalid(zevict_init(NULL, slots, 4, 100), "NULL cache");
    invalid(zevict_init(&c, NULL, 4, 100), "NULL slots");
    invalid(zevict_init(&c, slots, 0, 100), "zero slots");
    invalid(zevict_init(&c, slots, 4, 0), "zero budget");
    invalid(zevict_init(&c, (zevict_slot *)&c, 1, 10), "slots alias the cache");
    yields(zevict_init(&c, slots, 4, UINT64_MAX), ZEVICT_OVERFLOW, "huge budget");
    ready(&c, slots, 4, 100);
    invalid(zevict_touch(NULL, 1), "touch"); invalid(zevict_admit(NULL, 1, 1, 0), "admit");
    invalid(zevict_pin(NULL, 1), "pin"); invalid(zevict_unpin(NULL, 1), "unpin");
    invalid(zevict_evict_for_bytes(NULL, 1, &freed), "NULL cache");
    invalid(zevict_evict_for_bytes(&c, 1, NULL), "NULL out");
    invalid(zevict_evict_for_bytes(&c, 1, &c.resident_bytes), "out aliases cache");
    invalid(zevict_evict_for_bytes(&c, 1, &slots[1].bytes), "out aliases slot");
    expect(freed == 7 && zevict_check(&c), "guards wrote nothing");
    before = zevict_digest(&c);
    invalid(zevict_admit(&c, 1, 0, 0), "zero size");
    yields(zevict_admit(&c, 1, 101, 0), ZEVICT_OVERSIZE, "oversized item");
    expect(zevict_digest(&c) == before, "rejections change nothing");
    puts_(&c, 1, 40, 0);
    yields(zevict_admit(&c, 1, 40, 0), ZEVICT_DUPLICATE, "duplicate id");
    yields(zevict_unpin(&c, 1), ZEVICT_NOT_PINNED, "unpin without a pin");
    yields(zevict_pin(&c, 99), ZEVICT_MISS, "pin an unknown id");
    yields(zevict_unpin(&c, 99), ZEVICT_NOT_PINNED, "unpin an unknown id");
    yields(zevict_pin(&c, 1), ZEVICT_OK, "pin"); yields(zevict_pin(&c, 1), ZEVICT_OK, "pin again");
    expect(zevict_pin_count(&c, 1) == 2 && c.pinned_bytes == 40, "two pins, one entry");
    yields(zevict_unpin(&c, 1), ZEVICT_OK, "unpin"); yields(zevict_unpin(&c, 1), ZEVICT_OK, "unpin");
    yields(zevict_unpin(&c, 1), ZEVICT_NOT_PINNED, "double unpin");
    expect(c.pinned_bytes == 0 && c.pinned_count == 0, "pin totals return to zero");
    yields(zevict_pin(&c, 1), ZEVICT_OK, "pin for the overflow probe");
    slots[0].pins = UINT32_MAX;
    before = zevict_digest(&c);
    yields(zevict_pin(&c, 1), ZEVICT_OVERFLOW, "pin count overflow");
    expect(zevict_digest(&c) == before, "overflow refusal changes nothing");
    slots[0].pins = 1; yields(zevict_unpin(&c, 1), ZEVICT_OK, "restore");
    zevict_telemetry(NULL, &st); zevict_telemetry(&c, NULL);
    expect(st.pins == 1 && zevict_locate(NULL, 1) == ZEVICT_NOWHERE &&
           zevict_pin_count(NULL, 1) == 0 && zevict_free_bytes(NULL) == 0 &&
           zevict_digest(NULL) == UINT64_C(14695981039346656037) && !zevict_check(NULL),
           "NULL queries are inert");
    fold(zevict_digest(&c));
}

/* A full table discards ghosts first, then releases victims unremembered. */
static void test_slot_pressure(void)
{
    zevict_slot slots[3]; zevict c;
    uint64_t freed = 0; zevict_stats st;
    ready(&c, slots, 3, 30);
    puts_(&c, 1, 10, 0); puts_(&c, 2, 10, 0); puts_(&c, 3, 10, 0);
    yields(zevict_touch(&c, 1), ZEVICT_HIT_T1, "promote 1");
    yields(zevict_evict_for_bytes(&c, 30, &freed), ZEVICT_OK, "drain");
    expect(freed == 30 && c.b1.count == 1 && c.b2.count == 1 && c.free_count == 1,
           "drained: one ghost per list, trimming left a free slot");
    puts_(&c, 5, 10, 0);
    expect(c.free_count == 0 && somewhere(&c, 3, ZEVICT_B1) && somewhere(&c, 1, ZEVICT_B2),
           "the free slot is used before any ghost is touched");
    puts_(&c, 6, 10, 0);
    expect(somewhere(&c, 3, ZEVICT_NOWHERE) && somewhere(&c, 1, ZEVICT_B2) &&
           somewhere(&c, 5, ZEVICT_T1), "a ghost is discarded before any resident");
    puts_(&c, 7, 10, 0);
    expect(somewhere(&c, 1, ZEVICT_NOWHERE) && c.b1.count == 0 && c.b2.count == 0,
           "the last ghost goes next");
    puts_(&c, 8, 10, 0);
    expect(somewhere(&c, 5, ZEVICT_NOWHERE) && somewhere(&c, 8, ZEVICT_T1) &&
           c.b1.count == 0, "with no ghost left the victim is released, not remembered");
    zevict_telemetry(&c, &st);
    expect(st.ghosts_dropped == 3 && zevict_check(&c), "drops counted, invariants hold");
    fold(zevict_digest(&c));
}

static void drive(zevict *c)
{
    uint64_t freed;
    unsigned i;
    for (i = 0; i < 12; i++)
        zevict_admit(c, i, 10 + (i % 3) * 5, (uint8_t)(i % 4));
    for (i = 0; i < 12; i++)
        zevict_touch(c, (i * 5) % 12);
    zevict_pin(c, 3); zevict_pin(c, 3); zevict_unpin(c, 3);
    zevict_evict_for_bytes(c, 40, &freed);
    for (i = 12; i < 30; i++)
        zevict_admit(c, i, 20, 1);
    zevict_admit(c, 3, 10, 0); zevict_unpin(c, 3);
}

static void test_determinism(void)
{
    zevict_slot a_slots[10], b_slots[10]; zevict a, b;
    uint64_t da, db;
    ready(&a, a_slots, 10, 150); ready(&b, b_slots, 10, 150);
    drive(&a); drive(&b);
    expect(zevict_check(&a) && zevict_check(&b), "invariants after the script");
    da = zevict_digest(&a); db = zevict_digest(&b);
    printf("scripted digest %016" PRIx64 "\n", da);
    expect(da == db, "same operations, same state");
    expect(da == UINT64_C(0xd495eb5c4eda4be6), "known answer");
    yields(zevict_touch(&b, 99), ZEVICT_MISS, "extra miss");
    expect(zevict_digest(&b) != da, "a miss is visible in the digest");
    fold(da);
}

int main(void)
{
    static void (*const tests[])(void) = {
        test_scan_resistance, test_evict_minimum,   test_pins_block,
        test_ghost_adaptation, test_ghost_caps,     test_tiers_and_pins,
        test_guards,           test_slot_pressure,   test_determinism};
    for (size_t i = 0; i < sizeof tests / sizeof tests[0]; i++)
        tests[i]();
    printf("%016" PRIx64 "\n", g_fold);
    return 0;
}
