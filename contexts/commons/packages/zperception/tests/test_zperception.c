/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zperception/zperception.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>

static const zper_observer eye = {{0}, {1}, 10, 0.5235987755982989, 0.5235987755982989, 40, 1, 15};
static const float target[] = {10, 0, 0};
static const zper_aabb walls[] = {
    {{5, -1, -1}, {6, 1, 1}, true}, {{8, -1, -1}, {9, 1, 1}, true},
    {{15, -1, -1}, {16, 1, 1}, true}
};

static void vision(void)
{
    assert(zper_can_see(&eye, target, NULL, 0));
    assert(!zper_can_see(&eye, (float[]){11, 0, 0}, NULL, 0));
    assert(!zper_can_see(&eye, (float[]){4, 4, 0}, NULL, 0));
    assert(!zper_can_see(&eye, (float[]){4, 0, -4}, NULL, 0));
    assert(!zper_can_see(&eye, target, walls, 1));
    assert(zper_can_see(&eye, target, walls + 2, 1));
    zper_aabb box = {{10, 0, 0}, {12, 1, 1}, true};
    assert(zper_can_see(&eye, target, &box, 1));
    box = (zper_aabb){{-1, -1, -1}, {0, 1, 1}, true};
    assert(zper_can_see(&eye, target, &box, 1));
    box.max[0] = 1;
    assert(!zper_can_see(&eye, target, &box, 1));
    assert(!zper_can_see(&eye, eye.pos, &box, 1));
    box = (zper_aabb){{3, 0, 0}, {3, 0, 0}, true};
    assert(!zper_can_see(&eye, target, &box, 1));
    box.solid = false;
    assert(zper_can_see(&eye, target, &box, 1));
    zper_observer o = eye;
    o.horizontal_half_rad = o.vertical_half_rad = 0;
    o.forward[1] = 5;
    o.forward[2] = -2;
    assert(zper_can_see(&o, o.forward, NULL, 0));
    o.forward[0] = o.forward[1] = 0;
    assert(zper_can_see(&o, o.forward, walls, 3));
}

static void hearing(void)
{
    assert(zper_can_hear(&eye, target, 80, NULL, 0));
    assert(zper_can_hear(&eye, target, 80, walls, 1));
    assert(!zper_can_hear(&eye, target, 80, walls, 2));
    zper_observer o = eye;
    o.min_audible_db = 60;
    assert(zper_can_hear(&o, target, 80, NULL, 0));
    assert(!zper_can_hear(&o, target, 79.99f, NULL, 0));
    o.min_audible_db = 30;
    assert(zper_can_hear(&o, target, 80, walls, 3));
    assert(!zper_can_hear(&o, target, 79.99f, walls, 3));
    assert(!zper_can_hear(&o, eye.pos, 29, NULL, 0));
}

static void semantic(void)
{
    enum { TAG_VEHICLE = 1, TAG_HAZARD = 2, mask = TAG_VEHICLE | TAG_HAZARD };
    zper_stimulus items[] = {
        {9, TAG_HAZARD, {10}, 80}, {4, TAG_VEHICLE, {-2}, 80},
        {8, 4, {1}, 80}, {2, mask, {2}, 30}, {3, mask, {11}, 80}
    };
    zper_match out[4];
    assert(zper_query_semantic(&eye, items, 5, walls, 2, mask, 10, 0, out, 4) == 3);
    assert(out[0].entity_id == 2 && out[1].entity_id == 4 && out[2].entity_id == 9);
    assert(out[0].distance_m == 2 && out[2].distance_m == 10);
    assert(zper_query_semantic(&eye, items, 5, walls, 2, mask, 10, 0, out, 1) == 1);
    assert(out[0].entity_id == 2);
    assert(zper_query_semantic(&eye, items, 5, walls, 2, mask, 10, ZPER_SIGHT, out, 4) == 1);
    assert(out[0].entity_id == 2);
    assert(zper_query_semantic(&eye, items, 5, walls, 2, mask, 10, ZPER_SOUND, out, 4) == 1);
    assert(out[0].entity_id == 4);
    assert(!zper_query_semantic(&eye, items, 5, walls, 2, mask, 10,
                                ZPER_SOUND | ZPER_SIGHT, out, 4));
    items[4].pos[0] = NAN;
    out[0].entity_id = 42;
    assert(!zper_query_semantic(&eye, items, 5, NULL, 0, mask, 10, 0, out, 4));
    assert(!out[0].entity_id && !out[0].distance_m);
}

static void memory(void)
{
    zper_memory m = {};
    zper_observation obs = {1, {2, 3, 4}, ZPER_SOUND, 1, 7}, out;
    assert(zper_mem_record(&m, obs));
    assert(zper_mem_query(&m, 1, &m.entries[0]));
    assert(zper_mem_tick(&m, 3, 3, 0.5));
    assert(zper_mem_query(&m, 1, &out) && out.confidence == 0.5);
    assert(out.last_seen_s == 7 && out.last_pos[2] == 4 && out.modality == ZPER_SOUND);
    assert(zper_mem_tick(&m, 3, 3, 0.5));
    assert(!zper_mem_query(&m, 1, &out) && !out.entity_id && !out.confidence);
    for (unsigned i = 0; i < 40; ++i) {
        obs.entity_id = i;
        obs.confidence = i % 2 ? 0.2 : 1;
        assert(zper_mem_record(&m, obs));
    }
    assert(m.count == 32 && !zper_mem_query(&m, 7, &out));
    obs.entity_id = 8;
    obs.confidence = 1;
    assert(zper_mem_record(&m, obs));
    obs.entity_id = 40;
    assert(zper_mem_record(&m, obs));
    assert(!zper_mem_query(&m, 9, &out));
    assert(zper_mem_tick(&m, 0, 1, 0.3) && m.count == 17);
    for (unsigned i = 8; i <= 40; i += 2) assert(zper_mem_query(&m, i, &out));
    obs.confidence = NAN;
    assert(!zper_mem_record(&m, obs));
    assert(!zper_mem_tick(&m, 1, 0, 0));
    assert(!zper_mem_tick(&m, INFINITY, 1, 0));
    assert(zper_mem_query(&m, 40, &out) && out.confidence == 1);
}

static void invalid(void)
{
    zper_observer o = eye;
    o.forward[0] = 0;
    assert(!zper_can_see(&o, target, NULL, 0));
    o = eye;
    o.max_range_m = -1;
    assert(!zper_can_see(&o, eye.pos, NULL, 0));
    assert(!zper_can_see(&eye, (float[]){NAN, 0, 0}, NULL, 0));
    assert(!zper_can_hear(&eye, target, INFINITY, NULL, 0));
    assert(!zper_can_see(&eye, target, NULL, 1));
    zper_aabb box = walls[0];
    box.min[1] = INFINITY;
    assert(!zper_can_hear(&eye, target, 80, &box, 1));
}

int main(void)
{
    vision();
    hearing();
    semantic();
    memory();
    invalid();
    puts("zperception tests passed");
    return 0;
}
