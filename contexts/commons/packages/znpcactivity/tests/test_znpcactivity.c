/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "znpcactivity/znpcactivity.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define COUNT 7u
#define GOLDEN UINT64_C(0x7bf165c715e0f5fa)

static uint64_t digest = UINT64_C(14695981039346656037);
static const enum zna_activity_id ids[COUNT] = {
    ZNA_EAT_MEAL, ZNA_SLEEP, ZNA_WORK, ZNA_SOCIALIZE,
    ZNA_SEEK_SHELTER, ZNA_FLEE, ZNA_STROLL
};

struct fixture {
    struct zna_drives drives;
    struct zna_context context;
    struct zna_consideration considerations[COUNT];
    struct zna_activity activities[COUNT];
    struct zna_score_entry scores[COUNT];
    struct zna_choice choice;
};

static void mix(uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)(value >> (i * 8u))) *
            UINT64_C(1099511628211);
    }
}

static void mix_double(double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof(bits));
    mix(bits);
}

static enum zna_drive activity_drive(enum zna_activity_id id)
{
    switch (id) {
    case ZNA_EAT_MEAL: return ZNA_HUNGER;
    case ZNA_SLEEP: return ZNA_ENERGY;
    case ZNA_WORK: return ZNA_DUTY;
    case ZNA_SOCIALIZE: return ZNA_SOCIAL;
    case ZNA_STROLL: return ZNA_FUN;
    default: return ZNA_SAFETY;
    }
}

static size_t activity_index(enum zna_activity_id id)
{
    for (size_t i = 0; i < COUNT; ++i)
        if (ids[i] == id) return i;
    return COUNT;
}

static void init_fixture(struct fixture *f)
{
    memset(f, 0, sizeof(*f));
    f->drives.rates[ZNA_HUNGER] = 0.00003;
    f->drives.rates[ZNA_ENERGY] = 0.00002;
    f->drives.rates[ZNA_SOCIAL] = 0.000015;
    f->drives.rates[ZNA_DUTY] = 0.00001;
    f->context.affordance_flags = ZNA_AFFORDANCE_MASK;
    f->context.location_flags = ZNA_LOCATION_MASK;
    f->context.current_activity_bonus = 0.08;
    for (size_t i = 0; i < COUNT; ++i) {
        enum zna_activity_id id = ids[i];
        f->considerations[i] = (struct zna_consideration){
            activity_drive(id), 1.0, {ZNA_CURVE_LINEAR, 1.0, 2.0, 0.0}
        };
        f->activities[i] = (struct zna_activity){
            .activity_id = id, .considerations = &f->considerations[i],
            .consideration_count = 1, .max_distance = 100.0, .distance = 1.0,
            .duration = 3600.0, .base_priority = 1.0,
            .emergency_threshold = 0.75
        };
    }
    f->activities[0].required_affordances = ZNA_AFFORDANCE_FOOD;
    f->activities[0].required_locations = ZNA_LOCATION_INDOORS;
    f->activities[0].cooldown = 7200.0;
    f->activities[0].drive_effect.rates[ZNA_HUNGER] = -0.0003;
    f->activities[1].required_affordances = ZNA_AFFORDANCE_BED;
    f->activities[1].required_locations = ZNA_LOCATION_INDOORS;
    f->activities[1].duration = 14400.0;
    f->activities[1].cooldown = 14400.0;
    f->activities[1].drive_effect.rates[ZNA_ENERGY] = -0.00008;
    f->activities[2].required_affordances = ZNA_AFFORDANCE_WORKSITE;
    f->activities[2].required_locations = ZNA_LOCATION_INDOORS | ZNA_LOCATION_WORK;
    f->activities[2].duration = 14400.0;
    f->activities[2].cooldown = 3600.0;
    f->activities[2].drive_effect.rates[ZNA_DUTY] = -0.00008;
    f->activities[3].required_affordances = ZNA_AFFORDANCE_PEOPLE;
    f->activities[3].drive_effect.rates[ZNA_SOCIAL] = -0.0001;
    f->activities[3].cooldown = 3600.0;
    f->activities[4].required_affordances = ZNA_AFFORDANCE_SHELTER;
    f->activities[4].required_locations = ZNA_LOCATION_INDOORS;
    f->activities[4].emergency = ZNA_EMERGENCY_SHELTER;
    f->activities[4].base_priority = 0.9;
    f->activities[5].emergency = ZNA_EMERGENCY_FLEE;
    f->activities[6].required_locations = ZNA_LOCATION_OUTDOORS;
    f->activities[6].weather_sensitivity = 1.0;
    f->activities[6].duration = 1800.0;
}

static enum zna_activity_id choose(struct fixture *f)
{
    assert(zna_select(&f->drives, &f->context, f->activities, COUNT,
                      f->scores, COUNT, &f->choice) == ZNA_OK);
    assert(f->choice.score_count == COUNT);
    for (size_t i = 0; i < COUNT; ++i) {
        mix((uint64_t)f->scores[i].activity_id);
        mix_double(f->scores[i].raw_score);
        mix_double(f->scores[i].final_score);
        mix((uint64_t)f->scores[i].dominant_reason | ((uint64_t)f->scores[i].blocked_mask << 32));
        if (i > 0) {
            assert(f->scores[i - 1].final_score > f->scores[i].final_score ||
                   (f->scores[i - 1].final_score == f->scores[i].final_score &&
                    f->scores[i - 1].activity_id < f->scores[i].activity_id));
        }
    }
    mix((uint64_t)f->choice.activity_id);
    mix_double(f->choice.final_score);
    return f->choice.activity_id;
}

static struct zna_score_entry *entry_of(struct fixture *f, enum zna_activity_id id)
{
    for (size_t i = 0; i < COUNT; ++i)
        if (f->scores[i].activity_id == id) return &f->scores[i];
    assert(false);
    return NULL;
}

static void step_hours(struct fixture *f, enum zna_activity_id id, double hours)
{
    size_t i = activity_index(id);
    assert(i < COUNT);
    assert(zna_step_drives(&f->drives, &f->activities[i].drive_effect,
                           hours * 3600.0) == ZNA_OK);
    for (size_t j = 0; j < ZNA_DRIVE_COUNT; ++j)
        mix_double(f->drives.values[j]);
}

static void test_curves_and_compensation(void)
{
    struct zna_curve curve = {ZNA_CURVE_LINEAR, 1.0, 2.0, 0.0};
    for (int kind = ZNA_CURVE_LINEAR; kind <= ZNA_CURVE_INVERSE; ++kind) {
        double previous = 0.0;
        curve.kind = (enum zna_curve_kind)kind;
        for (int x = 0; x <= 4; ++x) {
            double value = -1.0;
            assert(zna_curve_evaluate(&curve, x / 4.0, &value) == ZNA_OK);
            assert(value >= 0.0 && value <= 1.0 && value >= previous);
            previous = value;
            mix_double(value);
        }
    }
    curve = (struct zna_curve){ZNA_CURVE_LINEAR, 4.0, 1.0, 0.5};
    double value;
    assert(zna_curve_evaluate(&curve, 0.0, &value) == ZNA_OK && value == 0.0);
    assert(zna_curve_evaluate(&curve, 1.0, &value) == ZNA_OK && value == 1.0);
    struct fixture f;
    init_fixture(&f);
    f.drives.values[ZNA_HUNGER] = 0.5;
    f.drives.values[ZNA_DUTY] = 0.5;
    f.considerations[1] = f.considerations[2];
    f.activities[1] = f.activities[2];
    f.activities[0].consideration_count = 2;
    assert(zna_select(&f.drives, &f.context, f.activities, 2,
                      f.scores, 2, &f.choice) == ZNA_OK);
    assert(f.scores[1].activity_id == ZNA_EAT_MEAL);
    assert(fabs(f.scores[1].raw_score - 0.25) < 1e-15);
    assert(fabs(f.scores[1].final_score - 0.34375) < 1e-15);
    assert(f.scores[0].activity_id == ZNA_WORK && f.scores[0].final_score == 0.5);
}

static void scenario_resident_day(void)
{
    struct fixture f;
    bool seen[ZNA_ACTIVITY_COUNT] = {0};
    double elapsed = 0.0;
    init_fixture(&f);
    f.drives.values[ZNA_HUNGER] = 0.95;
    f.drives.values[ZNA_ENERGY] = 0.15;
    f.drives.values[ZNA_SOCIAL] = 0.25;
    f.drives.values[ZNA_DUTY] = 0.85;
    assert(choose(&f) == ZNA_EAT_MEAL);
    while (elapsed < 24.0) {
        enum zna_activity_id id = f.choice.activity_id;
        size_t i = activity_index(id);
        double hours = f.activities[i].duration / 3600.0;
        assert(id != ZNA_ACTIVITY_NONE && i < COUNT);
        seen[id] = true;
        if (elapsed + hours > 24.0) hours = 24.0 - elapsed;
        for (size_t j = 0; j < COUNT; ++j) {
            double left = f.activities[j].cooldown_remaining - hours * 3600.0;
            f.activities[j].cooldown_remaining = left > 0.0 ? left : 0.0;
        }
        step_hours(&f, id, hours);
        f.activities[i].cooldown_remaining = f.activities[i].cooldown;
        f.context.current_activity = ZNA_ACTIVITY_NONE;
        elapsed += hours;
        if (elapsed < 24.0) {
            assert(choose(&f) != ZNA_ACTIVITY_NONE);
            if (elapsed == 1.0) {
                assert(f.choice.activity_id == ZNA_WORK);
                assert((entry_of(&f, ZNA_EAT_MEAL)->blocked_mask &
                        ZNA_BLOCK_COOLDOWN) != 0);
            }
        }
    }
    assert(seen[ZNA_EAT_MEAL] && seen[ZNA_WORK] && seen[ZNA_SOCIALIZE]);
    assert(seen[ZNA_SLEEP]);
    assert(f.drives.values[ZNA_HUNGER] >= 0.0 && f.drives.values[ZNA_ENERGY] <= 1.0);

    init_fixture(&f);
    f.drives.values[ZNA_ENERGY] = 0.99;
    assert(choose(&f) == ZNA_SLEEP);

    init_fixture(&f);
    f.drives.values[ZNA_DUTY] = 0.5;
    f.drives.values[ZNA_SOCIAL] = 0.5001;
    f.context.current_activity = ZNA_WORK;
    f.context.current_activity_bonus = 0.1;
    assert(choose(&f) == ZNA_WORK);
    f.drives.values[ZNA_SOCIAL] = 0.55;
    assert(choose(&f) == ZNA_WORK);
    assert(entry_of(&f, ZNA_WORK)->dominant_reason == ZNA_REASON_DUTY);
    f.drives.values[ZNA_SOCIAL] = 0.7;
    assert(choose(&f) == ZNA_SOCIALIZE);

    init_fixture(&f);
    f.drives.values[ZNA_HUNGER] = 1.0;
    f.drives.values[ZNA_DUTY] = 0.2;
    f.activities[0].cooldown_remaining = 3600.0;
    assert(choose(&f) == ZNA_WORK);
    assert(entry_of(&f, ZNA_EAT_MEAL)->blocked_mask == ZNA_BLOCK_COOLDOWN);
    assert(entry_of(&f, ZNA_EAT_MEAL)->final_score == 0.0);
}

static void scenario_emergencies(void)
{
    struct fixture f;
    init_fixture(&f);
    f.drives.values[ZNA_HUNGER] = 0.9;
    f.drives.values[ZNA_FUN] = 0.4;
    f.activities[0].required_locations = ZNA_LOCATION_OUTDOORS;
    f.activities[0].weather_sensitivity = 1.0;
    f.context.current_activity = ZNA_EAT_MEAL;
    f.context.current_activity_bonus = 0.2;
    assert(choose(&f) == ZNA_EAT_MEAL);
    f.context.storm_severity = 1.0;
    assert(choose(&f) == ZNA_SEEK_SHELTER);
    assert(entry_of(&f, ZNA_SEEK_SHELTER)->dominant_reason == ZNA_REASON_STORM);
    assert((entry_of(&f, ZNA_EAT_MEAL)->blocked_mask & ZNA_BLOCK_WEATHER) != 0);
    assert((entry_of(&f, ZNA_STROLL)->blocked_mask & ZNA_BLOCK_WEATHER) != 0);
    assert(entry_of(&f, ZNA_WORK)->blocked_mask == ZNA_BLOCK_NONE);
    assert(entry_of(&f, ZNA_SEEK_SHELTER)->final_score > 2.0);
    f.context.storm_severity = 0.0;
    f.context.hazard_threat = 1.0;
    f.drives.values[ZNA_SAFETY] = 1.0;
    assert(choose(&f) == ZNA_FLEE);
    assert(entry_of(&f, ZNA_FLEE)->dominant_reason == ZNA_REASON_HAZARD);
    assert(entry_of(&f, ZNA_WORK)->blocked_mask == ZNA_BLOCK_NONE);
    f.activities[5].cooldown_remaining = 100.0;
    assert(choose(&f) == ZNA_FLEE);
}

static void scenario_invalid_step(void)
{
    for (int test = 0; test < 13; ++test) {
        struct zna_drives d = {.values = {.5, .5, .5, .5, .5, .5, .5, .5}};
        struct zna_drive_effect effect = {0};
        struct zna_drives before_d = d;
        struct zna_drive_effect before_effect = effect;
        struct zna_drives *dp = &d;
        struct zna_drive_effect *ep = &effect;
        double dt = 1.0;
        if (test == 0) dp = NULL;
        if (test == 1) ep = NULL;
        if (test == 2) dt = NAN;
        if (test == 3) dt = INFINITY;
        if (test == 4) dt = -1.0;
        if (test == 5) d.values[0] = NAN;
        if (test == 6) d.values[0] = INFINITY;
        if (test == 7) d.values[0] = -0.01;
        if (test == 8) d.values[0] = 1.01;
        if (test == 9) d.rates[0] = NAN;
        if (test == 10) effect.rates[0] = INFINITY;
        if (test == 11) effect.rates[0] = -1.01;
        if (test == 12) ep = (struct zna_drive_effect *)(void *)&d;
        before_d = d;
        before_effect = effect;
        assert(zna_step_drives(dp, ep, dt) != ZNA_OK);
        assert(memcmp(&d, &before_d, sizeof(d)) == 0);
        assert(memcmp(&effect, &before_effect, sizeof(effect)) == 0);
    }
}

static void invalidate_select_fixture(struct fixture *f, int test)
{
    if (test == 5) f->drives.values[0] = 1.1;
    if (test == 6) f->activities[0].distance = NAN;
    if (test == 7) f->considerations[0].weight = NAN;
    if (test == 8) f->considerations[0].curve.kind = 99;
    if (test == 9) f->activities[0].activity_id = 99;
    if (test == 10) f->activities[0].cooldown = -1.0;
    if (test == 11) f->activities[0].duration = -1.0;
    if (test == 14) f->activities[0].distance = INFINITY;
    if (test == 15) f->considerations[0].weight = INFINITY;
}

static void scenario_invalid_select(void)
{
    for (int test = 0; test < 16; ++test) {
        struct fixture f;
        struct fixture before;
        struct zna_drives *drives = NULL;
        struct zna_context *context = NULL;
        struct zna_activity *activities = NULL;
        struct zna_score_entry *scores = NULL;
        struct zna_choice *choice = NULL;
        init_fixture(&f);
        invalidate_select_fixture(&f, test);
        memset(f.scores, 0xa5, sizeof(f.scores));
        memset(&f.choice, 0xa5, sizeof(f.choice));
        before = f;
        if (test != 0) drives = &f.drives;
        if (test != 1) context = &f.context;
        if (test != 2) activities = f.activities;
        if (test != 3) scores = f.scores;
        if (test != 4) choice = &f.choice;
        if (test == 12) scores = (struct zna_score_entry *)(void *)&f.drives;
        if (test == 13) choice = (struct zna_choice *)(void *)&f.context;
        assert(zna_select(drives, context, activities, COUNT, scores, COUNT, choice) != ZNA_OK);
        assert(memcmp(&f, &before, sizeof(f)) == 0);
    }
    struct zna_curve curve = {ZNA_CURVE_LINEAR, 1.0, 1.0, 0.0};
    struct zna_curve before = curve;
    assert(zna_curve_evaluate(&curve, NAN, (double *)(void *)&curve) != ZNA_OK);
    assert(memcmp(&curve, &before, sizeof(curve)) == 0);
}

static void test_zero_need_commitment(void)
{
    struct fixture f;
    init_fixture(&f);
    f.drives = (struct zna_drives){0};
    f.context.current_activity = ZNA_EAT_MEAL;
    f.context.current_activity_bonus = 0.08;
    assert(zna_select(&f.drives, &f.context, f.activities, COUNT,
                      f.scores, COUNT, &f.choice) == ZNA_OK);
    assert(f.choice.activity_id == ZNA_ACTIVITY_NONE);
}

int main(void)
{
    test_curves_and_compensation();
    test_zero_need_commitment();
    scenario_resident_day();
    scenario_emergencies();
    scenario_invalid_step();
    scenario_invalid_select();
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
    assert(digest == GOLDEN);
    return 0;
}
