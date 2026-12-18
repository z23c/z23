/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsimdetail/zsimdetail.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ENTITY_COUNT 200u
#define BALANCE_VARIANCE_LIMIT 1.0
#define GOLDEN_DIGEST UINT64_C(0xb9d2a8f48c5b10c4)

static void check(bool ok, int line, const char *expr)
{
    if (ok) return;
    fprintf(stderr, "line %d failed: %s\n", line, expr);
    exit(EXIT_FAILURE);
}
#define CHECK(expr) check((expr), __LINE__, #expr)

typedef struct fixture {
    zsd_allocator allocator;
    zsd_record records[ENTITY_COUNT];
    zsd_assignment out[ENTITY_COUNT];
    zss_governor governor;
    zsd_report report;
} fixture;

/* A fixture is about 50 KiB (records, assignments and a 10312-byte
 * governor). Every scenario keeps it in static storage so no function frame
 * approaches the 16 KiB stack limit; fixture_init clears it each time. */

static void populate(zsd_allocator *allocator)
{
    for (unsigned i = 0; i < ENTITY_COUNT; ++i) {
        double x = i < 10 ? 4.0 + i : i < 60 ? 30.0 + i % 3 : 140.0 + i % 5;
        uint32_t flags = i < 10 ? ZSD_HERO_PINNED | ZSD_VISIBLE
                                : i < 60 || i % 5 == 0 ? ZSD_VISIBLE : 0;
        zsd_entity_desc desc = {
            .entity = i + 1, .kind = (zsd_subsystem)(i % ZSD_SUBSYSTEM_COUNT),
            .position = {x, 0, 0}, .flags = flags,
            .cost_us = {100, 80, 60, 50, 0}
        };
        if (i < 10) {
            const double costs[ZSD_TIER_COUNT] = {200, 160, 120, 80, 0};
            memcpy(desc.cost_us, costs, sizeof costs);
        } else if (i < 60) {
            const double costs[ZSD_TIER_COUNT] = {180, 140, 110, 70, 0};
            memcpy(desc.cost_us, costs, sizeof costs);
        }
        CHECK(zsimdetail_add(allocator, &desc) == ZCONTRACT_OK);
    }
}

static void red_pressure(zss_governor *governor)
{
    for (unsigned i = 0; i < 6; ++i)
        CHECK(zss_step_governor(governor, 100, 1000, 10000));
    CHECK(governor->tier == ZSS_PRESSURE_RED);
}

static void fixture_init(fixture *f)
{
    memset(f, 0, sizeof *f);
    zsd_config config = zsimdetail_default_config();
    zss_config scale = zss_default_config();
    CHECK(zsimdetail_init(&f->allocator, f->records, ENTITY_COUNT,
                          &config) == ZCONTRACT_OK);
    CHECK(zss_init(&f->governor, &scale));
}

static zsd_frame frame_at(uint64_t tick, bool red)
{
    zsd_frame frame = {
        .tick_no = tick, .dt = 1.0 / 60.0,
        .budget_us = red ? 4000 : 14000
    };
    for (unsigned i = 0; i < ZSD_SUBSYSTEM_COUNT; ++i)
        frame.subsystem_budget_us[i] = red ? 1000 : 3000;
    return frame;
}

static void mix_word(struct zcontract_digest *digest, uint64_t word)
{
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; ++i) bytes[i] = word >> (i * 8);
    CHECK(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void mix_report(struct zcontract_digest *digest,
                       const zsd_report *report, const zsd_assignment *out)
{
    mix_word(digest, report->tick_no);
    mix_word(digest, (uint64_t)(report->total_assigned_us * 1000.0));
    for (unsigned i = 0; i < ZSD_TIER_COUNT; ++i)
        mix_word(digest, report->tier_counts[i]);
    for (unsigned i = 0; i < report->due_this_tick_count; ++i) {
        mix_word(digest, out[i].entity);
        mix_word(digest, (unsigned)out[i].tier);
        mix_word(digest, out[i].phase);
        mix_word(digest, (uint64_t)(out[i].dt_accum * 1e9));
    }
}

static uint64_t pressure_scenario(void)
{
    static fixture f;
    struct zcontract_digest digest;
    fixture_init(&f);
    populate(&f.allocator);
    zcontract_digest_init(&digest);
    for (uint64_t tick = 0; tick < 120; ++tick) {
        bool red = tick >= 60;
        if (tick == 60) red_pressure(&f.governor);
        zsd_frame frame = frame_at(tick, red);
        CHECK(zsimdetail_step(&f.allocator, &f.governor, &frame, f.out,
                              ENTITY_COUNT, &f.report) == ZCONTRACT_OK);
        CHECK(f.report.total_assigned_us <= frame.budget_us);
        CHECK(f.report.hero_preserved_count == 10);
        for (unsigned i = 0; i < ZSD_SUBSYSTEM_COUNT; ++i)
            CHECK(f.report.subsystem_assigned_us[i] <=
                  frame.subsystem_budget_us[i]);
        if (red) {
            CHECK(f.report.shed_count > 0);
            for (unsigned i = 0; i < 10; ++i)
                CHECK(f.records[i].tier == ZSD_HERO_60HZ);
            for (unsigned i = 60; i < ENTITY_COUNT; ++i)
                CHECK(f.records[i].tier == ZSD_LOW_5HZ ||
                      f.records[i].tier == ZSD_DORMANT_STAT);
        }
        mix_report(&digest, &f.report, f.out);
    }
    return zcontract_digest_finish(&digest);
}

static void balance_and_time_scenario(void)
{
    static fixture f;
    double sums[ENTITY_COUNT] = {0};
    unsigned counts[60];
    fixture_init(&f);
    populate(&f.allocator);
    for (uint64_t tick = 0; tick < 60; ++tick) {
        zsd_frame frame = frame_at(tick, false);
        CHECK(zsimdetail_step(&f.allocator, &f.governor, &frame, f.out,
                              ENTITY_COUNT, &f.report) == ZCONTRACT_OK);
        counts[tick] = f.report.due_this_tick_count;
        CHECK(isfinite(f.report.load_balance_ratio));
        for (unsigned i = 0; i < f.report.due_this_tick_count; ++i)
            sums[f.out[i].entity_index] += f.out[i].dt_accum;
    }
    double mean = 0;
    for (unsigned i = 0; i < 60; ++i) mean += counts[i];
    mean /= 60;
    double variance = 0;
    for (unsigned i = 0; i < 60; ++i)
        variance += (counts[i] - mean) * (counts[i] - mean);
    variance /= 60;
    if (variance >= BALANCE_VARIANCE_LIMIT)
        fprintf(stderr, "due mean %.6f variance %.6f\n", mean, variance);
    CHECK(variance < BALANCE_VARIANCE_LIMIT);
    for (unsigned i = 0; i < ENTITY_COUNT; ++i) {
        zsd_entity_state state;
        CHECK(f.records[i].tier != ZSD_DORMANT_STAT);
        CHECK(f.records[i].skip_ticks < f.allocator.config.max_skip_ticks);
        CHECK(zsimdetail_get(&f.allocator, i + 1, &state) == ZCONTRACT_OK);
        CHECK(fabs(sums[i] + state.dt_accum - 1.0) < 1e-6);
    }
}

static void hysteresis_scenario(void)
{
    static fixture f;
    fixture_init(&f);
    zsd_entity_desc desc = {
        .entity = 1, .kind = ZSD_PHYSICS_PROP, .position = {8, 0, 0},
        .cost_us = {10, 8, 6, 4, 0}
    };
    CHECK(zsimdetail_add(&f.allocator, &desc) == ZCONTRACT_OK);
    const double positions[] = {8, 13.5, 11.5, 20, 13.5, 11.5, 8};
    const zsd_tier tiers[] = {
        ZSD_HIGH_30HZ, ZSD_HIGH_30HZ, ZSD_HIGH_30HZ, ZSD_MEDIUM_15HZ,
        ZSD_MEDIUM_15HZ, ZSD_MEDIUM_15HZ, ZSD_HIGH_30HZ
    };
    for (size_t tick = 0; tick < sizeof positions / sizeof positions[0]; ++tick) {
        desc.position.x = positions[tick];
        CHECK(zsimdetail_update(&f.allocator, &desc) == ZCONTRACT_OK);
        zsd_frame frame = frame_at(tick, false);
        CHECK(zsimdetail_step(&f.allocator, &f.governor, &frame, f.out,
                              ENTITY_COUNT, &f.report) == ZCONTRACT_OK);
        CHECK(f.records[0].tier == tiers[tick]);
    }
}

static void starvation_scenario(void)
{
    zsd_allocator allocator;
    zsd_record records[1];
    zsd_assignment out[1];
    zsd_report report;
    static zss_governor governor;
    zsd_config config = zsimdetail_default_config();
    zss_config scale = zss_default_config();
    config.max_skip_ticks = 5;
    CHECK(zsimdetail_init(&allocator, records, 1, &config) == ZCONTRACT_OK);
    CHECK(zss_init(&governor, &scale));
    zsd_entity_desc desc = {
        .entity = 9, .kind = ZSD_AUDIO_EMITTER, .position = {140, 0, 0},
        .cost_us = {10, 8, 6, 4, 0}
    };
    CHECK(zsimdetail_add(&allocator, &desc) == ZCONTRACT_OK);
    for (uint64_t tick = 0; tick < 11; ++tick) {
        zsd_frame frame = frame_at(tick, false);
        CHECK(zsimdetail_step(&allocator, &governor, &frame, out, 1,
                              &report) == ZCONTRACT_OK);
        if (tick == 5 || tick == 10) {
            CHECK(report.due_this_tick_count == 1);
            CHECK(out[0].starvation_due);
            CHECK(fabs(out[0].dt_accum - 5.0 / 60.0) < 1e-12);
        }
    }
}

static void dormant_wake_scenario(void)
{
    enum { count = 60 };
    static fixture f;
    fixture_init(&f);
    zsd_entity_desc desc = {.kind = ZSD_PHYSICS_PROP, .cost_us = {10, 8, 6, 4, 0}};
    for (unsigned i = 0; i < count; ++i) {
        desc.entity = i + 1;
        CHECK(zsimdetail_add(&f.allocator, &desc) == ZCONTRACT_OK);
    }
    uint64_t wake_tick = (uint64_t)f.allocator.config.max_skip_ticks + 1;
    unsigned wake_due = 0;
    for (uint64_t tick = 0; tick < wake_tick + 2; ++tick) {
        zsd_frame frame = frame_at(tick, false);
        frame.camera.x = tick < wake_tick ? 1000 : 0;
        CHECK(zsimdetail_step(&f.allocator, &f.governor, &frame, f.out,
                              ENTITY_COUNT, &f.report) == ZCONTRACT_OK);
        if (tick < wake_tick) {
            CHECK(f.report.tier_counts[ZSD_DORMANT_STAT] == count);
            CHECK(f.report.due_this_tick_count == 0);
            continue;
        }
        CHECK(f.report.tier_counts[ZSD_HIGH_30HZ] == count);
        CHECK(f.report.due_this_tick_count <= (count + 1) / 2);
        CHECK(f.report.starvation_due_count == 0);
        wake_due += f.report.due_this_tick_count;
        for (unsigned i = 0; i < f.report.due_this_tick_count; ++i) {
            CHECK(f.out[i].entity_index % 2 == tick % 2);
            CHECK(fabs(f.out[i].dt_accum - (tick + 1) * frame.dt) < 1e-12);
        }
    }
    CHECK(wake_due == count);
}

#define REJECT_UNCHANGED(call) do { \
    zsd_record saved[4]; \
    unsigned char saved_report[sizeof report]; \
    memcpy(saved, records, sizeof saved); \
    memcpy(saved_report, &report, sizeof saved_report); \
    uint64_t saved_tick = allocator.next_tick; \
    CHECK((call) != ZCONTRACT_OK); \
    CHECK(allocator.next_tick == saved_tick); \
    CHECK(memcmp(saved, records, sizeof saved) == 0); \
    CHECK(memcmp(saved_report, &report, sizeof saved_report) == 0); \
} while (0)

static void fail_closed_scenario(void)
{
    zsd_allocator allocator;
    zsd_record records[4];
    zsd_assignment out[4];
    zsd_report report = {.tick_no = 99, .due_this_tick_count = 42};
    static zss_governor governor;
    zsd_config config = zsimdetail_default_config();
    zss_config scale = zss_default_config();
    CHECK(zsimdetail_init(&allocator, records, 4, &config) == ZCONTRACT_OK);
    CHECK(zss_init(&governor, &scale));
    zsd_entity_desc desc = {
        .entity = 1, .kind = ZSD_NPC, .cost_us = {10, 8, 6, 4, 0}
    };
    CHECK(zsimdetail_add(&allocator, &desc) == ZCONTRACT_OK);
    REJECT_UNCHANGED(zsimdetail_add(&allocator, NULL));
    REJECT_UNCHANGED(zsimdetail_add(&allocator, &desc));
    desc.kind = (zsd_subsystem)99;
    REJECT_UNCHANGED(zsimdetail_update(&allocator, &desc));
    desc.kind = ZSD_NPC;
    const double invalid[] = {NAN, INFINITY, -INFINITY};
    for (unsigned i = 0; i < 3; ++i) {
        desc.position.x = invalid[i];
        REJECT_UNCHANGED(zsimdetail_update(&allocator, &desc));
        desc.position.x = 0;
        desc.velocity.y = invalid[i];
        REJECT_UNCHANGED(zsimdetail_update(&allocator, &desc));
        desc.velocity.y = 0;
        desc.cost_us[2] = invalid[i];
        REJECT_UNCHANGED(zsimdetail_update(&allocator, &desc));
        desc.cost_us[2] = 6;
    }
    desc.cost_us[0] = -1;
    REJECT_UNCHANGED(zsimdetail_update(&allocator, &desc));
    desc.cost_us[0] = 10;
    REJECT_UNCHANGED(zsimdetail_update(&allocator,
                                       (const zsd_entity_desc *)records));
    zsd_frame frame = frame_at(0, false);
    frame.dt = NAN;
    REJECT_UNCHANGED(zsimdetail_step(&allocator, &governor, &frame, out, 4,
                                     &report));
    frame.dt = INFINITY;
    REJECT_UNCHANGED(zsimdetail_step(&allocator, &governor, &frame, out, 4,
                                     &report));
    frame.dt = -1;
    REJECT_UNCHANGED(zsimdetail_step(&allocator, &governor, &frame, out, 4,
                                     &report));
    frame = frame_at(0, false);
    frame.budget_us = 0;
    REJECT_UNCHANGED(zsimdetail_step(&allocator, &governor, &frame, out, 4,
                                     &report));
    frame = frame_at(0, false);
    frame.subsystem_budget_us[2] = 0;
    REJECT_UNCHANGED(zsimdetail_step(&allocator, &governor, &frame, out, 4,
                                     &report));
    frame = frame_at(0, false);
    REJECT_UNCHANGED(zsimdetail_step(&allocator, &governor, &frame,
                                     (zsd_assignment *)records, 4, &report));
    REJECT_UNCHANGED(zsimdetail_step(&allocator, &governor, &frame, out, 0,
                                     &report));
    REJECT_UNCHANGED(zsimdetail_step(&allocator, &governor, &frame, out, 4,
                                     NULL));
    CHECK(zsimdetail_step(&allocator, &governor, &frame, out, 4,
                          &report) == ZCONTRACT_OK);
    desc.entity = 2;
    desc.flags = ZSD_HERO_PINNED;
    desc.cost_us[0] = 20000;
    CHECK(zsimdetail_add(&allocator, &desc) == ZCONTRACT_OK);
    frame = frame_at(1, false);
    frame.budget_us = 1000;
    enum zcontract_err error;
    REJECT_UNCHANGED(error = zsimdetail_step(&allocator, &governor, &frame,
                                            out, 4, &report));
    CHECK(error == ZCONTRACT_OVERFLOW);
    CHECK(zsimdetail_remove(&allocator, 1) == ZCONTRACT_OK);
    CHECK(zsimdetail_remove(&allocator, 1) == ZCONTRACT_NOT_FOUND);
}

static void capacity_scenario(void)
{
    static zsd_record records[ZSD_DEFAULT_CAPACITY + 1];
    zsd_allocator allocator;
    zsd_config config = zsimdetail_default_config();
    size_t capacity = ZSD_DEFAULT_CAPACITY + 1;
    CHECK(zsimdetail_init(&allocator, records, capacity,
                          &config) == ZCONTRACT_OK);
    zsd_entity_desc desc = {.kind = ZSD_INTERACTABLE};
    for (size_t i = 0; i < capacity; ++i) {
        desc.entity = i + 1;
        CHECK(zsimdetail_add(&allocator, &desc) == ZCONTRACT_OK);
    }
    desc.entity = capacity + 1;
    CHECK(zsimdetail_add(&allocator, &desc) == ZCONTRACT_CAPACITY);
    CHECK(allocator.count == capacity);
}

int main(void)
{
    uint64_t digest = pressure_scenario();
    balance_and_time_scenario();
    hysteresis_scenario();
    starvation_scenario();
    dormant_wake_scenario();
    fail_closed_scenario();
    capacity_scenario();
    if (digest != GOLDEN_DIGEST)
        fprintf(stderr, "golden digest %016" PRIx64 " expected %016" PRIx64 "\n",
                digest, GOLDEN_DIGEST);
    CHECK(digest == GOLDEN_DIGEST);
    printf("zsimdetail tests passed; variance<%.1f; digest=%016" PRIx64 "\n",
           BALANCE_VARIANCE_LIMIT, digest);
    return 0;
}
