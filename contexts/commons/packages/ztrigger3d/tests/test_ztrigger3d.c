/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "ztrigger3d/ztrigger3d.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define GOLDEN UINT64_C(0x90f1f2a91b95693e)
#define PEDESTRIAN UINT64_C(1)
#define VEHICLE UINT64_C(2)

static uint64_t digest = UINT64_C(14695981039346656037);

static void hash_word(uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (unsigned char)(word >> (i * 8)))
            * UINT64_C(1099511628211);
    }
}

static void hash_event(struct ztr3_event event)
{
    hash_word(event.volume_id);
    hash_word(event.actor_id);
    hash_word((uint64_t)event.kind);
    hash_word((uint64_t)(event.dwell_elapsed_s * 1000000.0 + 0.5));
}

static size_t step(struct ztr3_system *s, const struct ztr3_actor *actors,
                   size_t actor_count, double dt, struct ztr3_event *events,
                   size_t cap)
{
    size_t count = 12345;
    assert(ztr3_step(s, actors, actor_count, dt, events, cap, &count) == ZTR3_OK);
    for (size_t i = 0; i < count; ++i) hash_event(events[i]);
    return count;
}

static struct ztr3_volume_desc box_desc(uint64_t id, uint64_t mask)
{
    return (struct ztr3_volume_desc){.volume_id = id, .actor_mask = mask,
        .kind = ZTR3_BOX, .shape.box = {.min = {-1, -1, -1}, .max = {1, 1, 1}},
        .dwell_s = 1000, .enabled = true};
}

static size_t kind_count(const struct ztr3_event *events, size_t count,
                         enum ztr3_event_kind kind)
{
    size_t found = 0;
    for (size_t i = 0; i < count; ++i) found += events[i].kind == kind;
    return found;
}

static void scenario_door_hysteresis_dwell(void)
{
    struct ztr3_system s;
    struct ztr3_volume volumes[2];
    struct ztr3_pair pairs[8];
    struct ztr3_event events[16];
    zcontract_handle door, checkpoint;
    assert(ztr3_init(&s, volumes, 2, pairs, 8) == ZTR3_OK);
    struct ztr3_volume_desc box = box_desc(10, PEDESTRIAN);
    box.exit_pad_m = 0.25f;
    assert(ztr3_add(&s, &box, &door) == ZTR3_OK);
    struct ztr3_volume_desc cylinder = {.volume_id = 11,
        .actor_mask = PEDESTRIAN, .kind = ZTR3_CYLINDER,
        .shape.cylinder = {.center = {5, 0, 0}, .radius = 2, .height = 3},
        .dwell_s = 1.0, .enabled = true};
    assert(ztr3_add(&s, &cylinder, &checkpoint) == ZTR3_OK);
    struct ztr3_actor player = {.actor_id = 1, .mask = PEDESTRIAN,
        .position = {-2, 0, 0}};
    assert(step(&s, &player, 1, 0.1, events, 16) == 0);
    player.position.x = 0;
    size_t n = step(&s, &player, 1, 0, events, 16);
    assert(n == 1 && events[0].kind == ZTR3_ENTER && events[0].volume_id == 10);
    unsigned enters = 1, exits = 0;
    for (unsigned i = 0; i < 10; ++i) {
        player.position.x = i % 2 ? 1.10f : 0.90f;
        n = step(&s, &player, 1, 0.05, events, 16);
        enters += kind_count(events, n, ZTR3_ENTER);
        exits += kind_count(events, n, ZTR3_EXIT);
        assert(n == 1 && events[0].kind == ZTR3_STAY);
    }
    assert(enters == 1 && exits == 0);
    player.position.x = 1.31f;
    n = step(&s, &player, 1, 0.1, events, 16);
    assert(n == 1 && events[0].kind == ZTR3_EXIT);
    player.position = (struct zcol_vec3){5, 0, 0};
    n = step(&s, &player, 1, 0, events, 16);
    assert(n == 1 && events[0].kind == ZTR3_ENTER && events[0].volume_id == 11);
    unsigned dwells = 0;
    for (unsigned i = 0; i < 15; ++i) {
        n = step(&s, &player, 1, 0.1, events, 16);
        dwells += kind_count(events, n, ZTR3_DWELL);
        assert(n == 1 || n == 2);
        if (n == 2) assert(events[0].kind == ZTR3_STAY
                           && events[1].kind == ZTR3_DWELL);
    }
    assert(dwells == 1);
}

static void exercise_vehicle(struct ztr3_system *s, struct ztr3_event *events)
{
    struct ztr3_actor vehicle = {.actor_id = 2, .mask = VEHICLE,
        .position = {0, 0, 0}};
    size_t n = step(s, &vehicle, 1, 0, events, 16);
    assert(n == 1 && events[0].volume_id == 21 && events[0].kind == ZTR3_ENTER);
    vehicle.position.x = 2;
    assert(step(s, &vehicle, 1, 0, events, 16) == 1);
    vehicle.position.x = 0;
    assert(step(s, &vehicle, 1, 0.1, events, 16) == 0);
    n = step(s, &vehicle, 1, 0.4, events, 16);
    assert(n == 1 && events[0].kind == ZTR3_ENTER);
    n = step(s, NULL, 0, 0, events, 16);
    assert(n == 1 && events[0].kind == ZTR3_EXIT && events[0].actor_id == 2);
}

static void scenario_masks_one_shot_despawn(void)
{
    struct ztr3_system s;
    struct ztr3_volume volumes[3];
    struct ztr3_pair pairs[12];
    struct ztr3_event events[16];
    zcontract_handle pedestrian_gate, toll, alarm;
    assert(ztr3_init(&s, volumes, 3, pairs, 12) == ZTR3_OK);
    struct ztr3_volume_desc desc = box_desc(20, PEDESTRIAN);
    assert(ztr3_add(&s, &desc, &pedestrian_gate) == ZTR3_OK);
    desc = box_desc(21, VEHICLE);
    desc.cooldown_s = 0.5;
    assert(ztr3_add(&s, &desc, &toll) == ZTR3_OK);
    desc = box_desc(22, PEDESTRIAN);
    desc.one_shot = true;
    assert(ztr3_add(&s, &desc, &alarm) == ZTR3_OK);
    exercise_vehicle(&s, events);
    struct ztr3_actor person = {.actor_id = 1, .mask = PEDESTRIAN,
        .position = {0, 0, 0}};
    size_t n = step(&s, &person, 1, 0, events, 16);
    assert(n == 2 && events[0].volume_id == 20 && events[1].volume_id == 22);
    person.position.x = 2;
    n = step(&s, &person, 1, 0, events, 16);
    assert(n == 2 && kind_count(events, n, ZTR3_EXIT) == 2);
    person.position.x = 0;
    n = step(&s, &person, 1, 0, events, 16);
    assert(n == 1 && events[0].volume_id == 20 && events[0].kind == ZTR3_ENTER);
    n = step(&s, NULL, 0, 0, events, 16);
    assert(n == 1 && events[0].volume_id == 20 && events[0].kind == ZTR3_EXIT);
    assert(ztr3_reset(&s, alarm) == ZTR3_OK);
    n = step(&s, &person, 1, 0, events, 16);
    assert(n == 2 && kind_count(events, n, ZTR3_ENTER) == 2);
    assert(ztr3_set_enabled(&s, pedestrian_gate, false) == ZTR3_OK);
    n = step(&s, &person, 1, 0, events, 16);
    assert(n == 2 && kind_count(events, n, ZTR3_EXIT) == 1
           && kind_count(events, n, ZTR3_STAY) == 1);
}

static void scenario_shapes_scene(void)
{
    unsigned char memory[2048];
    struct zscene scene;
    assert(zscene_bytes_needed(1, 0, 0) <= sizeof memory);
    assert(zscene_init(&scene, memory, sizeof memory, 1, 0, 0));
    zscene_node_t node = zscene_node_create(&scene, "trigger", ZSCENE_NODE_NULL);
    assert(node != ZSCENE_NODE_NULL);
    assert(zscene_node_set_local_trs(&scene, node, (float[]){10, 0, 0},
           (float[]){0, 0, 0, 1}, (float[]){1, 1, 1}));
    assert(zscene_update_world_transforms(&scene));
    struct ztr3_system s;
    struct ztr3_volume volumes[2];
    struct ztr3_pair pairs[4];
    struct ztr3_event events[8];
    zcontract_handle handle;
    assert(ztr3_init(&s, volumes, 2, pairs, 4) == ZTR3_OK);
    struct ztr3_volume_desc desc = {.volume_id = 30, .actor_mask = 1,
        .kind = ZTR3_SPHERE, .shape.sphere = {.center = {0, 0, 0}, .radius = 1},
        .dwell_s = 1000, .enabled = true, .scene = &scene, .scene_node = node};
    assert(ztr3_add(&s, &desc, &handle) == ZTR3_OK);
    desc = (struct ztr3_volume_desc){.volume_id = 31, .actor_mask = 1,
        .kind = ZTR3_CAPSULE, .shape.capsule = {.a = {0, 0, 0}, .b = {0, 2, 0},
        .radius = 0.5}, .dwell_s = 1000, .enabled = true};
    assert(ztr3_add(&s, &desc, &handle) == ZTR3_OK);
    struct ztr3_actor actor = {.actor_id = 3, .mask = 1, .position = {10, 0, 0}};
    size_t n = step(&s, &actor, 1, 0, events, 8);
    assert(n == 1 && events[0].volume_id == 30);
    assert(zscene_node_set_local_trs(&scene, node, (float[]){20, 0, 0},
           (float[]){0, 0, 0, 1}, (float[]){1, 1, 1}));
    assert(zscene_update_world_transforms(&scene));
    n = step(&s, &actor, 1, 0, events, 8);
    assert(n == 1 && events[0].kind == ZTR3_EXIT);
    actor.position = (struct zcol_vec3){0, 1, 0};
    n = step(&s, &actor, 1, 0, events, 8);
    assert(n == 1 && events[0].volume_id == 31 && events[0].kind == ZTR3_ENTER);
    actor.position.z = 0.6f;
    n = step(&s, &actor, 1, 0, events, 8);
    assert(n == 1 && events[0].volume_id == 31 && events[0].kind == ZTR3_EXIT);
}

struct state_snapshot {
    struct ztr3_system sys;
    struct ztr3_volume volumes[2];
    struct ztr3_pair pairs[4];
    struct ztr3_event events[8];
    zcontract_handle handle;
    size_t out_count;
};

static void unchanged(const struct state_snapshot *a,
                      const struct state_snapshot *b)
{
    assert(memcmp(a, b, sizeof *a) == 0);
}

#include "test_edges.h"

static void scenario_validation(void)
{
    struct state_snapshot s = {0};
    assert(ztr3_init(&s.sys, s.volumes, 2, s.pairs, 4) == ZTR3_OK);
    struct ztr3_volume_desc good = box_desc(90, 1);
    good.dwell_s = 1;
    assert(ztr3_add(&s.sys, &good, &s.handle) == ZTR3_OK);
    struct ztr3_actor actors[2] = {{.actor_id = 1, .mask = 1},
        {.actor_id = 2, .mask = 1}};
    assert(ztr3_step(&s.sys, actors, 1, 0, s.events, 8, &s.out_count) == ZTR3_OK);
    memset(s.events, 0x5a, sizeof s.events);
    s.out_count = 777;
    s.sys.pair_cap = 1;
    struct state_snapshot before = s;
    const double bad_dt[] = {NAN, INFINITY, -INFINITY, -0.01};
    for (unsigned i = 0; i < 4; ++i) {
        assert(ztr3_step(&s.sys, actors, 1, bad_dt[i], s.events, 8,
                         &s.out_count) == ZTR3_INVALID_ARG);
        unchanged(&s, &before);
    }
    assert(ztr3_step(NULL, actors, 1, 0, s.events, 8, &s.out_count)
           == ZTR3_INVALID_ARG);
    assert(ztr3_step(&s.sys, NULL, 1, 0, s.events, 8, &s.out_count)
           == ZTR3_INVALID_ARG);
    assert(ztr3_step(&s.sys, actors, 1, 0, s.events, 8, NULL)
           == ZTR3_INVALID_ARG);
    assert(ztr3_step(&s.sys, actors, 1, 0, NULL, 1, &s.out_count)
           == ZTR3_INVALID_ARG);
    unchanged(&s, &before);
    actors[0].position.x = NAN;
    assert(ztr3_step(&s.sys, actors, 1, 0, s.events, 8, &s.out_count)
           == ZTR3_INVALID_ARG);
    unchanged(&s, &before);
    actors[0].position.x = 0;
    actors[1].actor_id = actors[0].actor_id;
    assert(ztr3_step(&s.sys, actors, 2, 0, s.events, 8, &s.out_count)
           == ZTR3_INVALID_ARG);
    unchanged(&s, &before);
    actors[1].actor_id = 2;
    assert(ztr3_step(&s.sys, actors, 1, 0, NULL, 0, &s.out_count)
           == ZTR3_CAPACITY);
    unchanged(&s, &before);
    assert(ztr3_step(&s.sys, actors, 2, 0, s.events, 8, &s.out_count)
           == ZTR3_CAPACITY);
    unchanged(&s, &before);
    zcontract_handle stale = s.handle + (UINT64_C(1) << 32);
    assert(ztr3_set_enabled(&s.sys, stale, false) == ZTR3_STALE_HANDLE);
    assert(ztr3_reset(&s.sys, stale) == ZTR3_STALE_HANDLE);
    assert(ztr3_remove(&s.sys, stale) == ZTR3_STALE_HANDLE);
    unchanged(&s, &before);
    struct ztr3_volume_desc invalid[12];
    for (unsigned i = 0; i < 12; ++i) {
        invalid[i] = good;
        invalid[i].volume_id = 91;
        switch (i) {
        case 0: invalid[i].kind = (enum ztr3_shape)99; break;
        case 1: invalid[i].shape.box.min.x = 2; break;
        case 2: invalid[i].shape.box.max.x = NAN; break;
        case 3: invalid[i].shape.box.min.y = INFINITY; break;
        case 4: invalid[i].exit_pad_m = -1; break;
        case 5: invalid[i].exit_pad_m = NAN; break;
        case 6: invalid[i].dwell_s = INFINITY; break;
        case 7: invalid[i].dwell_s = -1; break;
        case 8: invalid[i].cooldown_s = -1; break;
        case 9: invalid[i].kind = ZTR3_SPHERE;
            invalid[i].shape.sphere.radius = -1; break;
        case 10: invalid[i].kind = ZTR3_CYLINDER;
            invalid[i].shape.cylinder.height = -1; break;
        case 11: invalid[i].kind = ZTR3_CAPSULE;
            invalid[i].shape.capsule.a.x = NAN; break;
        }
        zcontract_handle out = s.handle;
        assert(ztr3_add(&s.sys, &invalid[i], &out) == ZTR3_INVALID_ARG);
        assert(out == s.handle);
        unchanged(&s, &before);
    }
    s.pairs[0].dwell_elapsed_s = DBL_MAX;
    before = s;
    assert(ztr3_step(&s.sys, actors, 1, DBL_MAX, s.events, 8, &s.out_count)
           == ZTR3_OVERFLOW);
    unchanged(&s, &before);
}

int main(void)
{
    scenario_door_hysteresis_dwell();
    scenario_masks_one_shot_despawn();
    scenario_shapes_scene();
    scenario_validation();
    scenario_remove_reuse();
    scenario_inclusive_boundaries();
    scenario_padded_sphere_cylinder();
    scenario_zero_dwell_and_mask_change();
    scenario_one_shot_batch();
    scenario_duplicate_volume_id();
    scenario_capacity_edges();
    printf("ztrigger3d golden %016" PRIx64 "\n", digest);
    assert(digest == GOLDEN);
    puts("ztrigger3d tests passed");
    return 0;
}
