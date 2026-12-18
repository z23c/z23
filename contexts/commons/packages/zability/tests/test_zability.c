/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zability/zability.h"
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = 14695981039346656037ULL;

static void observe(uint64_t value)
{
    for (int i = 0; i < 8; ++i) {
        digest ^= value & 255;
        digest *= 1099511628211ULL;
        value >>= 8;
    }
}

static void expect_value(const struct zab_actor *a, uint64_t now, float expected)
{
    float v;
    assert(zab_attr_value(a, 1, now, &v));
    assert(v == expected);
    observe((uint64_t)(v * 1000));
}

static void modifiers(void)
{
    struct zab_actor a = {0};
    assert(zab_attr_define(&a.attrs, 1, 10, 0, 40));
    struct zab_effect e = {1, ZAB_MOD_MUL, 2, 0, 10, 1ULL << 63};
    assert(zab_apply_effect(&a, &e, 5));
    e.mod = ZAB_MOD_ADD;
    e.magnitude = 5;
    assert(zab_apply_effect(&a, &e, 5));
    expect_value(&a, 5, 30);
    assert(zab_apply_effect(&a, &e, 5));
    e.mod = ZAB_MOD_MUL;
    e.magnitude = 1.5f;
    assert(zab_apply_effect(&a, &e, 5));
    expect_value(&a, 5, 40);
    e.mod = ZAB_MOD_OVERRIDE;
    e.magnitude = 7;
    e.priority = 10;
    e.duration_ms = 4;
    assert(zab_apply_effect(&a, &e, 5));
    e.magnitude = -3;
    e.priority = 2;
    e.duration_ms = 6;
    assert(zab_apply_effect(&a, &e, 5));
    expect_value(&a, 8, 7);
    expect_value(&a, 9, 0);
    expect_value(&a, 11, 40);
    observe(zab_tags(&a, 14));
    assert(zab_tags(&a, 14) == 1ULL << 63);
    assert(!zab_tags(&a, 15));
    zab_tick(&a, 15);
    expect_value(&a, 15, 10);
}

static void denied(struct zab_actor *a, uint32_t id, uint64_t now,
                   enum zab_deny_reason expected)
{
    unsigned char before[sizeof *a];
    memcpy(before, a, sizeof *a);
    enum zab_deny_reason reason;
    assert(!zab_can_activate(a, id, now, &reason));
    assert(reason == expected);
    assert(!zab_activate(a, id, now));
    assert(!memcmp(before, a, sizeof *a));
    observe(reason);
}

static void abilities(void)
{
    enum { STUNNED = 1, READY = 2, CASTING = 4 };
    struct zab_actor a = {0};
    struct zab_spec cast = {1, 1, 5, 10, READY, STUNNED, CASTING};
    struct zab_effect stun = {1, ZAB_MOD_ADD, 0, 0, 3, STUNNED};
    assert(zab_attr_define(&a.attrs, 1, 12, 1, 20));
    assert(zab_grant(&a, &cast));
    assert(!zab_grant(&a, &cast));
    denied(&a, 1, 0, ZAB_REQUIRED);
    a.base_tags = READY;
    assert(zab_apply_effect(&a, &stun, 0));
    denied(&a, 1, 2, ZAB_BLOCKED);
    assert(zab_activate(&a, 1, 3));
    expect_value(&a, 3, 7);
    assert(zab_tags(&a, 3) == (READY | CASTING));
    denied(&a, 1, 3, ZAB_ACTIVE);
    struct zab_spec other = {.ability_id = 16, .active_tags = CASTING};
    assert(zab_grant(&a, &other));
    assert(zab_activate(&a, 16, 3));
    assert(zab_cancel(&a, 1));
    assert(zab_tags(&a, 3) & CASTING);
    assert(zab_cancel(&a, 16));
    assert(!zab_cancel(&a, 16));
    assert(zab_tags(&a, 3) == READY);
    denied(&a, 1, 12, ZAB_COOLDOWN);
    assert(zab_can_activate(&a, 1, 13, NULL));
    assert(zab_activate(&a, 1, 13));
    expect_value(&a, 13, 2);
    assert(zab_cancel(&a, 1));
    denied(&a, 1, 23, ZAB_COST);
    struct zab_actor late = a;
    denied(&late, 1, UINT64_MAX, ZAB_OVERFLOW);
    denied(&a, 0, 23, ZAB_INVALID);
    denied(&a, UINT32_MAX, 23, ZAB_INVALID);
    denied(&a, 2, 23, ZAB_INVALID);
}

static void senses(void)
{
    struct zab_sensor s = {{0}, {2, 0, 0}, 5, 0.5f, 5};
    const float edge[] = {3, 4, 0}, side[] = {1, 4, 0}, far[] = {6, 0, 0};
    float v, near;
    assert(zab_perception_check_vision(&s, edge, false, &v));
    assert(v == 0.5f);
    observe((uint64_t)(v * 1000));
    assert(!zab_perception_check_vision(&s, side, false, &v));
    assert(v == 0);
    assert(!zab_perception_check_vision(&s, edge, true, &v));
    assert(!zab_perception_check_vision(&s, far, false, &v));
    assert(zab_perception_check_sound(&s, side, 1, &near));
    assert(zab_perception_check_sound(&s, edge, 1, &v));
    assert(v < near && v == 1.0f / 6);
    observe((uint64_t)(v * 1000));
    assert(!zab_perception_check_sound(&s, far, 1, &v));
    assert(!zab_perception_check_sound(&s, side, NAN, &v));
    assert(v == 0);
    s.forward[0] = NAN;
    assert(!zab_perception_check_vision(&s, edge, false, &v));
}

static void memory(void)
{
    struct zab_memory m = {0};
    const float p[] = {1, 2, 3};
    uint32_t id;
    float score;
    assert(zab_memory_record(&m, 2, p, 1, 0));
    assert(zab_memory_record(&m, 1, p, 0.5f, 40));
    assert(zab_memory_select_target(&m, 40, 99, &id, &score));
    assert(id == 2 && score == 0.6f);
    observe(id);
    assert(zab_memory_select_target(&m, 70, 99, &id, &score));
    assert(id == 1 && score == 0.35f);
    observe(id);
    assert(zab_memory_select_target(&m, 139, 99, &id, &score));
    assert(!zab_memory_select_target(&m, 140, 99, &id, &score));
    assert(!id && !score);
    assert(!zab_memory_record(&m, 1, p, 1, 39));
    assert(!zab_memory_record(&m, 0, p, 1, 40));
    assert(!zab_memory_record(&m, 1, p, NAN, 40));
    assert(zab_memory_record(&m, 1, p, 1, UINT64_MAX));
    assert(zab_memory_select_target(&m, UINT64_MAX, UINT64_MAX, &id, &score));
    assert(id == 1 && score == 1);
}

static void limits(void)
{
    struct zab_actor a = {0};
    float v = 1;
    assert(!zab_attr_define(&a.attrs, 0, 1, 0, 2));
    assert(!zab_attr_define(&a.attrs, 17, 1, 0, 2));
    assert(!zab_attr_define(&a.attrs, 1, NAN, 0, 2));
    assert(!zab_attr_value(&a, 1, 0, &v));
    assert(!v);
    assert(zab_attr_define(&a.attrs, 1, 1, 0, 2));
    struct zab_spec spec = {.ability_id = 1, .cost_attr = 1, .cost_amount = INFINITY};
    assert(!zab_grant(&a, &spec));
    struct zab_effect e = {1, ZAB_MOD_MUL, FLT_MAX, 0, 0, 0};
    assert(!zab_apply_effect(&a, &e, 0));
    e.magnitude = 1000000;
    e.duration_ms = 1;
    struct zab_actor late = a;
    assert(!zab_apply_effect(&late, &e, UINT64_MAX));
    e.duration_ms = 0;
    for (int i = 0; i < ZAB_MAX_EFFECTS; ++i)
        assert(zab_apply_effect(&a, &e, 0));
    assert(!zab_apply_effect(&a, &e, 0));
    zab_tick(&a, UINT64_MAX);
    expect_value(&a, UINT64_MAX, 2);
}

int main(void)
{
    modifiers();
    abilities();
    senses();
    memory();
    limits();
    assert(digest == 0x6bb4796d82cb3939ULL);
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
