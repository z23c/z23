/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "zinteriorstream/zinteriorstream.h"

enum { BUILDINGS = 12 };
static const zis_config limits = {4, 8, 1, 300, 2};
static struct zcontract_digest digest;

struct fixture {
    zis_world world;
    zis_building buildings[BUILDINGS];
    zis_cmd loads[BUILDINGS], evicts[BUILDINGS];
    zis_rank work[BUILDINGS];
    zis_plan plan;
    zis_view view;
};

static void hash(uint64_t value)
{
    unsigned char bytes[8];
    for (size_t i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (unsigned char)(value >> (8 * i));
    assert(zcontract_digest_update(&digest, bytes, sizeof(bytes)) == ZCONTRACT_OK);
}

static void setup(struct fixture *f, zis_config config)
{
    memset(f, 0, sizeof(*f));
    const double positions[] = {0, 10, 20, 30, 34, 38, 42, 60, 70, 80, 90, 100};
    for (size_t i = 0; i < BUILDINGS; ++i) {
        double x = positions[i];
        f->buildings[i] = (zis_building){
            .building_id = i + 1, .interior_byte_cost = 100,
            .exterior_aabb = {{x - 1, 0, 0}, {x + 1, 2, 3}},
            .portal_count = 1, .portals = {{{x, 0, 0}, 0, true, false}}
        };
    }
    f->plan = (zis_plan){.load_cmds = f->loads, .evict_cmds = f->evicts, .work = f->work,
                         .load_capacity = BUILDINGS, .evict_capacity = BUILDINGS,
                         .work_capacity = BUILDINGS};
    assert(zis_world_init(&f->world, config, f->buildings, BUILDINGS) == ZIS_OK);
}

static void audit(const struct fixture *f)
{
    zis_telemetry t = f->world.telemetry;
    uint64_t bytes = 0;
    size_t full = 0, loading = 0;
    for (size_t i = 0; i < BUILDINGS; ++i) {
        const zis_building *b = &f->buildings[i];
        if (b->state != ZIS_UNLOADED)
            bytes += b->interior_byte_cost;
        full += b->state == ZIS_RESIDENT_FULL;
        loading += b->state == ZIS_PREFETCHING;
        if (b->player_inside || b->npc_occupants)
            assert(b->state != ZIS_EVICTING);
        hash(b->state);
        hash(b->last_needed_frame);
    }
    assert(t.resident_bytes == bytes && bytes <= f->world.config.max_bytes);
    assert(t.resident_full == full && t.prefetching == loading);
    hash(bytes);
    hash(full);
    hash(loading);
    hash(t.cancellations);
    hash(t.evictions);
    hash(t.budget_deferrals);
}

static void step(struct fixture *f, double x, double y, double vx)
{
    f->view = (zis_view){{x, y, 0}, {vx, 0, 0}};
    assert(zis_plan_frame(&f->world, &f->view, &f->plan) == ZIS_OK);
    assert(f->plan.load_count <= f->world.config.max_loads_per_frame);
    hash(f->world.frame);
    hash(f->plan.load_count);
    hash(f->plan.evict_count);
    for (size_t i = 0; i < f->plan.load_count; ++i) {
        hash(f->loads[i].building_id);
        hash(f->loads[i].ticket);
    }
    for (size_t i = 0; i < f->plan.evict_count; ++i) {
        hash(f->evicts[i].building_id);
        hash(f->evicts[i].ticket);
        hash(f->evicts[i].cancel);
    }
    audit(f);
}

static void finish_load(struct fixture *f, zis_cmd cmd)
{
    assert(zis_commit_load(&f->world, cmd, ZIS_RESIDENT_FULL) == ZIS_ERR_STATE);
    assert(zis_commit_load(&f->world, cmd, ZIS_RESIDENT_PROXY) == ZIS_OK);
    audit(f);
    assert(zis_commit_load(&f->world, cmd, ZIS_RESIDENT_FULL) == ZIS_OK);
    audit(f);
}

static void revisit(struct fixture *f, zis_cmd passed)
{
    step(f, -2, 0, 0);
    assert(f->plan.load_count == 0 && f->plan.evict_count == 3);
    for (size_t i = 0; i < f->plan.evict_count; ++i)
        assert(zis_cancel_load(&f->world, f->evicts[i]) == ZIS_OK);
    step(f, -2, 0, 0);
    assert(f->plan.load_count == 1 && f->loads[0].building_id == passed.building_id);
    assert(zis_commit_load(&f->world, passed, ZIS_RESIDENT_PROXY) == ZIS_ERR_STATE);
    assert(zis_cancel_load(&f->world, passed) == ZIS_ERR_STATE);
    audit(f);
}

static void approach_and_pin(void)
{
    struct fixture f;
    setup(&f, limits);
    step(&f, -6, 0, 4);
    assert(f.plan.load_count == 1 && f.loads[0].building_id == 1);
    zis_cmd passed = f.loads[0];
    step(&f, 14, 0, 4);
    assert(20 - f.view.pos.x > limits.load_dist);
    assert(f.plan.load_count == 2 && f.loads[0].building_id == 3);
    assert(f.buildings[2].state == ZIS_PREFETCHING);
    assert(f.plan.evict_count == 1 && f.evicts[0].building_id == 1 && f.evicts[0].cancel);
    assert(f.world.telemetry.resident_bytes == 300);
    assert(zis_commit_load(&f.world, passed, ZIS_RESIDENT_PROXY) == ZIS_ERR_STATE);
    assert(zis_cancel_load(&f.world, f.evicts[0]) == ZIS_OK);
    assert(f.world.telemetry.cancellations == 1);
    finish_load(&f, f.loads[0]);
    finish_load(&f, f.loads[1]);
    step(&f, 20, 0, 0);
    assert(zis_set_occupancy(&f.world, 3, true, 1) == ZIS_OK);
    assert(f.plan.evict_count == 1 && f.evicts[0].building_id == 2);
    assert(zis_commit_evict(&f.world, f.evicts[0]) == ZIS_OK);
    assert(f.world.telemetry.evictions == 1);
    assert(zis_set_occupancy(&f.world, 3, false, 0) == ZIS_OK);
    for (size_t i = 0; i < 8; ++i) {
        step(&f, 20, i % 2 ? 5 : 7, 0);
        assert(!f.plan.load_count && !f.plan.evict_count);
    }
    assert(f.buildings[2].state == ZIS_RESIDENT_FULL);
    assert(zis_set_occupancy(&f.world, 3, true, 0) == ZIS_OK);
    step(&f, 36, 0, 0);
    assert(f.plan.load_count == 2 && !f.plan.evict_count);
    step(&f, 36, 0, 4);
    assert(f.world.telemetry.budget_deferrals == 1 && !f.plan.evict_count);
    assert(zis_set_occupancy(&f.world, 3, false, 2) == ZIS_OK);
    step(&f, 36, 0, 4);
    assert(!f.plan.evict_count && f.buildings[2].state == ZIS_RESIDENT_FULL);
    assert(zis_set_occupancy(&f.world, 3, false, 0) == ZIS_OK);
    step(&f, 36, 0, 4);
    assert(f.plan.evict_count == 1 && f.evicts[0].building_id == 3);
    assert(!f.plan.load_count && f.world.telemetry.budget_deferrals == 3);
    assert(zis_set_occupancy(&f.world, 3, true, 0) == ZIS_ERR_STATE);
    assert(zis_commit_evict(&f.world, f.evicts[0]) == ZIS_OK);
    step(&f, 36, 0, 4);
    assert(f.plan.load_count == 1 && f.loads[0].building_id == 7);

    revisit(&f, passed);
}

static void visibility_and_budget(void)
{
    struct fixture f;
    zis_config config = limits;
    config.max_bytes = 100;
    config.max_loads_per_frame = 1;
    setup(&f, config);
    f.buildings[4].portals[0].door_open_factor = 1;
    f.buildings[4].portals[0].visible = true;
    f.buildings[5].portals[0].visible = true;
    step(&f, 36, 0, 0);
    assert(f.plan.load_count == 1 && f.loads[0].building_id == 5);
    assert(f.world.telemetry.budget_deferrals == 0);
    step(&f, 36, 0, 0);
    assert(!f.plan.load_count && f.world.telemetry.budget_deferrals == 1);
    assert(zis_cancel_load(&f.world, f.loads[0]) == ZIS_OK);

    f.buildings[4].portals[0].entry = false;
    f.buildings[4].portals[0].visible = false;
    step(&f, 34, 6, 0);
    assert(!f.plan.load_count);
    f.buildings[4].portals[0].visible = true;
    step(&f, 34, 6, 0);
    assert(f.plan.load_count == 1 && f.loads[0].building_id == 5);

    setup(&f, config);
    f.buildings[5].portals[0].door_open_factor = 1;
    f.buildings[5].portals[0].visible = true;
    step(&f, 36, 0, 0);
    assert(f.plan.load_count == 1 && f.loads[0].building_id == 6);
}

static void fast_crossing(void)
{
    struct fixture f;
    setup(&f, limits);
    step(&f, -10, 0, 16);
    assert(f.plan.load_count == 2 && f.loads[0].building_id == 1);
    assert(f.buildings[0].state == ZIS_PREFETCHING);
}

static void lru(void)
{
    struct fixture f;
    setup(&f, limits);
    f.buildings[0].portals[0].center.x = 4;
    f.buildings[1].portals[0].center.x = 10;
    step(&f, 4, 0, 0);
    assert(f.plan.load_count == 1 && f.loads[0].building_id == 1);
    finish_load(&f, f.loads[0]);
    step(&f, 10, 0, 0);
    assert(f.plan.load_count == 1 && f.loads[0].building_id == 2);
    finish_load(&f, f.loads[0]);
    step(&f, 7, 9, 0);
    assert(f.plan.evict_count == 2);
    assert(f.evicts[0].building_id == 1 && f.evicts[1].building_id == 2);
}

static zis_status corrupt_buffer(struct fixture *f, unsigned case_id)
{
    switch (case_id) {
    case 0: f->plan.load_cmds = nullptr; return ZIS_ERR_INPUT;
    case 1: f->plan.evict_cmds = f->loads + 1; return ZIS_ERR_ALIAS;
    case 2: f->plan.load_cmds = (void *)&f->world; return ZIS_ERR_ALIAS;
    case 3: f->plan.work = (void *)f->buildings; return ZIS_ERR_ALIAS;
    case 4: f->plan.load_capacity = 1; return ZIS_ERR_CAPACITY;
    case 5: f->plan.evict_capacity = BUILDINGS - 1; return ZIS_ERR_CAPACITY;
    case 6: f->plan.work_capacity = BUILDINGS - 1; return ZIS_ERR_CAPACITY;
    default: f->plan.work_capacity = SIZE_MAX; return ZIS_ERR_INPUT;
    }
}

static void invalid_plan(void)
{
    for (unsigned i = 0; i < 16; ++i) {
        struct fixture f;
        setup(&f, limits);
        step(&f, 0, 0, 0);
        zis_plan *plan = &f.plan;
        const zis_view *view = &f.view;
        zis_world *world = &f.world;
        zis_status want = ZIS_ERR_INPUT;
        switch (i) {
        case 0: world = nullptr; break;
        case 1: view = nullptr; break;
        case 2: plan = nullptr; break;
        case 3: f.view.pos.x = NAN; break;
        case 4: f.view.vel.z = INFINITY; break;
        case 5:
            f.view.pos.x = DBL_MAX;
            f.view.vel.x = DBL_MAX;
            break;
        case 6: f.buildings[0].portals[0].door_open_factor = INFINITY; break;
        case 7: f.buildings[0].portals[0].center.y = NAN; break;
        default: want = corrupt_buffer(&f, i - 8); break;
        }
        unsigned char before[sizeof(f)];
        memcpy(before, &f, sizeof(f));
        assert(zis_plan_frame(world, view, plan) == want);
        assert(memcmp(before, &f, sizeof(f)) == 0);
    }
}

static void invalid_init(void)
{
    const struct {
        zis_config config;
        zis_status status;
    } cases[] = {
        {{NAN, 8, 1, 300, 2}, ZIS_ERR_INPUT},
        {{4, INFINITY, 1, 300, 2}, ZIS_ERR_INPUT},
        {{4, 4, 1, 300, 2}, ZIS_ERR_INPUT},
        {{4, 3, 1, 300, 2}, ZIS_ERR_INPUT},
        {{4, 8, INFINITY, 300, 2}, ZIS_ERR_INPUT},
        {{4, 8, 1, 0, 2}, ZIS_ERR_INPUT},
        {{4, 8, 1, 300, 0}, ZIS_ERR_INPUT},
        {limits, ZIS_ERR_ID},
        {limits, ZIS_ERR_ID}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        struct fixture f;
        setup(&f, limits);
        if (i == 7)
            f.buildings[1].building_id = 1;
        if (i == 8)
            f.buildings[0].building_id = 0;
        unsigned char before[sizeof(f)];
        memcpy(before, &f, sizeof(f));
        assert(zis_world_init(&f.world, cases[i].config, f.buildings, BUILDINGS) == cases[i].status);
        assert(memcmp(before, &f, sizeof(f)) == 0);
    }
}

static void invalid_completion(void)
{
    struct fixture f;
    setup(&f, limits);
    step(&f, 0, 0, 0);
    assert(zis_set_occupancy(&f.world, 1, true, 0) == ZIS_OK);
    unsigned char before[sizeof(f)];
    memcpy(before, &f, sizeof(f));
    assert(zis_cancel_load(&f.world, f.loads[0]) == ZIS_ERR_PINNED);
    assert(zis_commit_evict(&f.world, f.loads[0]) == ZIS_ERR_PINNED);
    assert(zis_commit_load(&f.world, (zis_cmd){.building_id = 99}, ZIS_RESIDENT_PROXY) == ZIS_ERR_ID);
    assert(zis_set_occupancy(&f.world, 0, false, 0) == ZIS_ERR_ID);
    assert(memcmp(before, &f, sizeof(f)) == 0);
}

int main(void)
{
    zcontract_digest_init(&digest);
    approach_and_pin();
    visibility_and_budget();
    fast_crossing();
    lru();
    invalid_plan();
    invalid_init();
    invalid_completion();
    uint64_t result = zcontract_digest_finish(&digest);
    assert(result == UINT64_C(0x658fb286e948a63d));
    printf("%016" PRIx64 "\n", result);
    return 0;
}
