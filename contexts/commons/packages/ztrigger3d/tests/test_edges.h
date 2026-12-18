/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTR3_TEST_EDGES_H
#define ZTR3_TEST_EDGES_H

#include "../src/ztr3_internal.h"

/* Keep these assertions independent of the golden event stream. */
static void expect_actor_event(struct ztr3_system *sys, uint64_t volume_id,
                               const struct ztr3_actor *actor, double dt,
                               enum ztr3_event_kind kind)
{
    struct ztr3_event event;
    size_t count;
    assert(ztr3_step(sys, actor, 1, dt, &event, 1, &count) == ZTR3_OK);
    assert(count == 1);
    assert(event.kind == kind);
    assert(event.volume_id == volume_id);
    assert(event.actor_id == actor->actor_id);
}

static void scenario_remove_reuse(void)
{
    struct state_snapshot s = {0};
    assert(ztr3_init(&s.sys, s.volumes, 2, s.pairs, 4) == ZTR3_OK);
    struct ztr3_volume_desc desc = box_desc(100, PEDESTRIAN);
    desc.cooldown_s = 1.0;
    assert(ztr3_add(&s.sys, &desc, &s.handle) == ZTR3_OK);
    const zcontract_handle old = s.handle;
    struct ztr3_actor actor = {.actor_id = 1, .mask = PEDESTRIAN};
    expect_actor_event(&s.sys, desc.volume_id, &actor, 0, ZTR3_ENTER);
    assert(ztr3_remove(&s.sys, old) == ZTR3_DENIED);

    actor.position.x = 2;
    expect_actor_event(&s.sys, desc.volume_id, &actor, 0, ZTR3_EXIT);
    assert(ztr3_remove(&s.sys, old) == ZTR3_DENIED);
    assert(ztr3_step(&s.sys, &actor, 1, 0.5, s.events, 8, &s.out_count) == ZTR3_OK);
    assert(s.out_count == 0);
    assert(ztr3_remove(&s.sys, old) == ZTR3_DENIED);
    assert(ztr3_step(&s.sys, &actor, 1, 0.5, s.events, 8, &s.out_count) == ZTR3_OK);
    assert(s.out_count == 0);
    assert(ztr3_remove(&s.sys, old) == ZTR3_OK);

    desc.volume_id = 101;
    assert(ztr3_add(&s.sys, &desc, &s.handle) == ZTR3_OK);
    const struct zcontract_parts prior = zcontract_handle_unpack(old);
    const struct zcontract_parts current = zcontract_handle_unpack(s.handle);
    assert(current.index == prior.index);
    assert(current.generation == prior.generation + 1);
    struct state_snapshot before;
    memcpy(&before, &s, sizeof before);
    uint32_t index = UINT32_MAX;
    assert(ztr3_lookup(&s.sys, old, &index) == ZTR3_STALE_HANDLE);
    assert(index == UINT32_MAX);
    assert(ztr3_remove(&s.sys, old) == ZTR3_STALE_HANDLE);
    assert(ztr3_set_enabled(&s.sys, old, false) == ZTR3_STALE_HANDLE);
    unchanged(&s, &before);
    assert(ztr3_lookup(&s.sys, s.handle, &index) == ZTR3_OK);
    assert(index == current.index);
}

static struct ztr3_volume_desc sphere_desc(void)
{
    return (struct ztr3_volume_desc){.volume_id = 102, .actor_mask = PEDESTRIAN,
        .kind = ZTR3_SPHERE, .shape.sphere = {.radius = 2},
        .dwell_s = 1000, .enabled = true};
}

static struct ztr3_volume_desc cylinder_desc(void)
{
    return (struct ztr3_volume_desc){.volume_id = 103, .actor_mask = PEDESTRIAN,
        .kind = ZTR3_CYLINDER, .shape.cylinder = {.radius = 2, .height = 6},
        .dwell_s = 1000, .enabled = true};
}

static void expect_boundary_enters(const struct ztr3_volume_desc *desc,
                                   const struct zcol_vec3 *points, size_t count)
{
    struct state_snapshot s = {0};
    assert(ztr3_init(&s.sys, s.volumes, 2, s.pairs, 4) == ZTR3_OK);
    assert(ztr3_add(&s.sys, desc, &s.handle) == ZTR3_OK);
    for (size_t i = 0; i < count; ++i) {
        struct ztr3_actor actor = {.actor_id = 1, .mask = PEDESTRIAN,
            .position = points[i]};
        expect_actor_event(&s.sys, desc->volume_id, &actor, 0, ZTR3_ENTER);
        assert(ztr3_reset(&s.sys, s.handle) == ZTR3_OK);
    }
}

static void scenario_inclusive_boundaries(void)
{
    const struct ztr3_volume_desc box = box_desc(104, PEDESTRIAN);
    expect_boundary_enters(&box, (struct zcol_vec3[]){{1, 0, 0}, {1, 1, 1}}, 2);
    const struct ztr3_volume_desc sphere = sphere_desc();
    expect_boundary_enters(&sphere, (struct zcol_vec3[]){{2, 0, 0}}, 1);
    const struct ztr3_volume_desc cylinder = cylinder_desc();
    expect_boundary_enters(&cylinder,
                           (struct zcol_vec3[]){{2, 0, 0}, {0, 3, 0}, {0, -3, 0}}, 3);
    const struct ztr3_volume_desc capsule = {.volume_id = 105,
        .actor_mask = PEDESTRIAN, .kind = ZTR3_CAPSULE,
        .shape.capsule = {.a = {0, 0, 0}, .b = {0, 2, 0}, .radius = 0.5f},
        .dwell_s = 1000, .enabled = true};
    expect_boundary_enters(&capsule,
                           (struct zcol_vec3[]){{0.5f, 1, 0}, {0, -0.5f, 0}, {0, 2.5f, 0}},
                           3);
}

static void expect_padded_exit(struct ztr3_volume_desc desc,
                               struct zcol_vec3 inside_pad, struct zcol_vec3 on_pad,
                               struct zcol_vec3 outside_pad)
{
    struct state_snapshot s = {0};
    desc.exit_pad_m = 0.5f;
    assert(ztr3_init(&s.sys, s.volumes, 2, s.pairs, 4) == ZTR3_OK);
    assert(ztr3_add(&s.sys, &desc, &s.handle) == ZTR3_OK);
    struct ztr3_actor actor = {.actor_id = 1, .mask = PEDESTRIAN, .position = inside_pad};
    assert(ztr3_step(&s.sys, &actor, 1, 0, s.events, 8, &s.out_count) == ZTR3_OK);
    assert(s.out_count == 0);
    assert(s.sys.pair_count == 0);

    actor.position = (struct zcol_vec3){0, 0, 0};
    expect_actor_event(&s.sys, desc.volume_id, &actor, 0, ZTR3_ENTER);
    actor.position = inside_pad;
    expect_actor_event(&s.sys, desc.volume_id, &actor, 0, ZTR3_STAY);
    actor.position = on_pad;
    expect_actor_event(&s.sys, desc.volume_id, &actor, 0, ZTR3_STAY);
    actor.position = outside_pad;
    expect_actor_event(&s.sys, desc.volume_id, &actor, 0, ZTR3_EXIT);
}

static void scenario_padded_sphere_cylinder(void)
{
    const struct zcol_vec3 inside = {2.25f, 0, 0}, boundary = {2.5f, 0, 0};
    const struct zcol_vec3 outside = {2.75f, 0, 0};
    expect_padded_exit(sphere_desc(), inside, boundary, outside);
    expect_padded_exit(cylinder_desc(), inside, boundary, outside);
    expect_padded_exit(cylinder_desc(), (struct zcol_vec3){1, 3.25f, 0},
                       (struct zcol_vec3){1, 3.5f, 0}, (struct zcol_vec3){1, 3.75f, 0});
    expect_padded_exit(cylinder_desc(), (struct zcol_vec3){1, -3.25f, 0},
                       (struct zcol_vec3){1, -3.5f, 0}, (struct zcol_vec3){1, -3.75f, 0});
}

static void scenario_zero_dwell_and_mask_change(void)
{
    struct state_snapshot s = {0};
    assert(ztr3_init(&s.sys, s.volumes, 2, s.pairs, 4) == ZTR3_OK);
    struct ztr3_volume_desc desc = box_desc(106, PEDESTRIAN);
    desc.dwell_s = 0.0;
    assert(ztr3_add(&s.sys, &desc, &s.handle) == ZTR3_OK);
    const struct ztr3_actor actor = {.actor_id = 1, .mask = PEDESTRIAN};
    assert(ztr3_step(&s.sys, &actor, 1, 0, s.events, 8, &s.out_count) == ZTR3_OK);
    assert(s.out_count == 2);
    assert(s.events[0].kind == ZTR3_ENTER);
    assert(s.events[1].kind == ZTR3_DWELL);
    for (size_t i = 0; i < s.out_count; ++i) {
        assert(s.events[i].actor_id == actor.actor_id);
        assert(s.events[i].volume_id == desc.volume_id);
        assert(s.events[i].dwell_elapsed_s == 0.0);
    }
    expect_actor_event(&s.sys, desc.volume_id, &actor, 0.5, ZTR3_STAY);

    /* The caller-owned descriptor has no public mask setter. */
    uint32_t index;
    assert(ztr3_lookup(&s.sys, s.handle, &index) == ZTR3_OK);
    s.volumes[index].desc.actor_mask = VEHICLE;
    expect_actor_event(&s.sys, desc.volume_id, &actor, 0, ZTR3_EXIT);
}

static void scenario_one_shot_batch(void)
{
    struct state_snapshot s = {0};
    assert(ztr3_init(&s.sys, s.volumes, 2, s.pairs, 4) == ZTR3_OK);
    struct ztr3_volume_desc desc = box_desc(107, PEDESTRIAN);
    desc.one_shot = true;
    assert(ztr3_add(&s.sys, &desc, &s.handle) == ZTR3_OK);
    const struct ztr3_actor actors[] = {{.actor_id = 2, .mask = PEDESTRIAN},
        {.actor_id = 1, .mask = PEDESTRIAN}, {.actor_id = 3, .mask = PEDESTRIAN}};
    assert(ztr3_step(&s.sys, actors, 2, 0, s.events, 8, &s.out_count) == ZTR3_OK);
    assert(s.out_count == 2);
    for (size_t i = 0; i < s.out_count; ++i) {
        assert(s.events[i].kind == ZTR3_ENTER);
        assert(s.events[i].volume_id == desc.volume_id);
        assert(s.events[i].actor_id == i + 1);
    }
    assert(ztr3_step(&s.sys, actors, 3, 0, s.events, 8, &s.out_count) == ZTR3_OK);
    assert(s.out_count == 2);
    for (size_t i = 0; i < s.out_count; ++i) {
        assert(s.events[i].kind == ZTR3_STAY);
        assert(s.events[i].volume_id == desc.volume_id);
        assert(s.events[i].actor_id == i + 1);
    }
}

static void scenario_duplicate_volume_id(void)
{
    struct state_snapshot s = {0};
    assert(ztr3_init(&s.sys, s.volumes, 2, s.pairs, 4) == ZTR3_OK);
    struct ztr3_volume_desc desc = box_desc(108, PEDESTRIAN);
    assert(ztr3_add(&s.sys, &desc, &s.handle) == ZTR3_OK);
    const struct ztr3_actor actor = {.actor_id = 1, .mask = PEDESTRIAN};
    expect_actor_event(&s.sys, desc.volume_id, &actor, 0, ZTR3_ENTER);
    struct state_snapshot before;
    memcpy(&before, &s, sizeof before);
    desc.actor_mask = VEHICLE;
    assert(ztr3_add(&s.sys, &desc, &s.handle) == ZTR3_DENIED);
    unchanged(&s, &before);
}

static void scenario_capacity_edges(void)
{
    struct state_snapshot s = {0};
    assert(ztr3_init(&s.sys, s.volumes, 2, s.pairs, 2) == ZTR3_OK);
    const struct ztr3_volume_desc desc = box_desc(109, PEDESTRIAN);
    assert(ztr3_add(&s.sys, &desc, &s.handle) == ZTR3_OK);
    const struct ztr3_actor actors[] = {{.actor_id = 1, .mask = PEDESTRIAN},
        {.actor_id = 2, .mask = PEDESTRIAN}, {.actor_id = 3, .mask = PEDESTRIAN}};
    memset(s.events, 0x5a, sizeof s.events);
    s.out_count = 777;
    struct state_snapshot before;
    memcpy(&before, &s, sizeof before);
    assert(ztr3_step(&s.sys, actors, 3, 0, s.events, 8, &s.out_count) == ZTR3_CAPACITY);
    unchanged(&s, &before);
    assert(ztr3_step(&s.sys, actors, 2, 0, s.events, 1, &s.out_count) == ZTR3_CAPACITY);
    unchanged(&s, &before);
    assert(ztr3_step(&s.sys, actors, 2, 0, s.events, 2, &s.out_count) == ZTR3_OK);
    assert(s.sys.pair_count == 2);
    assert(s.out_count == 2);
    for (size_t i = 0; i < s.out_count; ++i) {
        assert(s.events[i].kind == ZTR3_ENTER);
        assert(s.events[i].volume_id == desc.volume_id);
        assert(s.events[i].actor_id == actors[i].actor_id);
    }
}

#endif
