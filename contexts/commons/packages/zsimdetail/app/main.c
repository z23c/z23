/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsimdetail/zsimdetail.h"

#include <stdio.h>
#include <string.h>

#define COUNT 200u

typedef struct world {
    zsd_allocator allocator;
    zsd_record records[COUNT];
    zsd_assignment out[COUNT];
    zss_governor governor;
} world;

static int populate(world *w)
{
    for (unsigned i = 0; i < COUNT; ++i) {
        double x = i < 10 ? 4.0 + i : i < 60 ? 30.0 + i % 3 : 140.0 + i % 5;
        zsd_entity_desc desc = {
            .entity = i + 1, .kind = (zsd_subsystem)(i % ZSD_SUBSYSTEM_COUNT),
            .position = {x, 0, 0},
            .flags = i < 10 ? ZSD_HERO_PINNED | ZSD_VISIBLE
                            : i < 60 || i % 5 == 0 ? ZSD_VISIBLE : 0,
            .cost_us = {100, 80, 60, 50, 0}
        };
        if (i < 10) {
            const double costs[ZSD_TIER_COUNT] = {200, 160, 120, 80, 0};
            memcpy(desc.cost_us, costs, sizeof costs);
        } else if (i < 60) {
            const double costs[ZSD_TIER_COUNT] = {180, 140, 110, 70, 0};
            memcpy(desc.cost_us, costs, sizeof costs);
        }
        if (zsimdetail_add(&w->allocator, &desc) != ZCONTRACT_OK) return 0;
    }
    return 1;
}

static zsd_frame make_frame(uint64_t tick)
{
    zsd_frame frame = {
        .tick_no = tick, .dt = 1.0 / 60.0,
        .budget_us = tick < 60 ? 14000 : 4000
    };
    for (unsigned i = 0; i < ZSD_SUBSYSTEM_COUNT; ++i)
        frame.subsystem_budget_us[i] = tick < 60 ? 3000 : 1000;
    return frame;
}

static int check_tiers(const world *w, uint64_t tick)
{
    if (tick < 60) return 1;
    for (unsigned i = 0; i < 10; ++i) {
        if (w->records[i].tier != ZSD_HERO_60HZ) return 0;
    }
    for (unsigned i = 60; i < COUNT; ++i) {
        if (w->records[i].tier != ZSD_LOW_5HZ &&
            w->records[i].tier != ZSD_DORMANT_STAT)
            return 0;
    }
    return 1;
}

int main(void)
{
    static world w;
    zsd_config config = zsimdetail_default_config();
    zss_config scale = zss_default_config();
    if (zsimdetail_init(&w.allocator, w.records, COUNT,
                        &config) != ZCONTRACT_OK ||
        !zss_init(&w.governor, &scale) || !populate(&w))
        return 1;

    puts("tick pressure assigned_us due shed heroes balance");
    for (uint64_t tick = 0; tick < 120; ++tick) {
        if (tick == 60) {
            for (unsigned i = 0; i < 6; ++i)
                if (!zss_step_governor(&w.governor, 100, 1000, 10000)) return 1;
        }
        zsd_frame frame = make_frame(tick);
        zsd_report report;
        if (zsimdetail_step(&w.allocator, &w.governor, &frame, w.out, COUNT,
                            &report) != ZCONTRACT_OK ||
            report.total_assigned_us > frame.budget_us || !check_tiers(&w, tick))
            return 2;
        if (tick == 0 || tick == 59 || tick == 60 || tick == 119)
            printf("%3llu %8d %11.0f %4u %5u %6u %7.3f\n",
                   (unsigned long long)tick, (int)w.governor.tier,
                   report.total_assigned_us, report.due_this_tick_count,
                   report.shed_count, report.hero_preserved_count,
                   report.load_balance_ratio);
    }
    return 0;
}
