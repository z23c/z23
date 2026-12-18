/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znetsess_internal.h"

#include <float.h>
#include <math.h>
#include <string.h>

static bool entities_ok(const struct znetsess_entity *entities, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!zns_entity_ok(&entities[i]))
            return false;
        for (size_t j = 0; j < i; ++j) {
            if (entities[i].id == entities[j].id)
                return false;
        }
    }
    return true;
}

static bool snapshot_shape_ok(const struct znetsess_snapshot_ring *ring)
{
    return ring && ring->frames && ring->entities && ring->frame_capacity &&
           ring->frame_capacity <= ZNETSESS_MAX_SNAPSHOTS &&
           ring->entities_per_frame &&
           ring->entities_per_frame <= ZNETSESS_MAX_ENTITIES &&
           ring->next < ring->frame_capacity &&
           ring->count <= ring->frame_capacity;
}

static bool snapshot_contents_ok(const struct znetsess_snapshot_ring *ring)
{
    size_t occupied = 0;
    uint64_t newest = 0;
    for (size_t i = 0; i < ring->frame_capacity; ++i) {
        const struct znetsess_snapshot *frame = &ring->frames[i];
        if (!frame->occupied)
            continue;
        if (frame->count > ring->entities_per_frame ||
            !entities_ok(ring->entities + i * ring->entities_per_frame,
                         frame->count))
            return false;
        for (size_t j = 0; j < i; ++j) {
            if (ring->frames[j].occupied && ring->frames[j].tick == frame->tick)
                return false;
        }
        if (!occupied || frame->tick > newest)
            newest = frame->tick;
        ++occupied;
    }
    return occupied == ring->count && ring->has_tick == (occupied != 0) &&
           (!occupied || ring->newest_tick == newest);
}

bool zns_snapshot_ok(const struct znetsess_snapshot_ring *ring)
{
    return snapshot_shape_ok(ring) && snapshot_contents_ok(ring);
}

bool znetsess_snapshot_init(struct znetsess_snapshot_ring *ring,
                            struct znetsess_snapshot *frames,
                            size_t frame_capacity,
                            struct znetsess_entity *entities,
                            size_t entities_per_frame)
{
    size_t frame_bytes, entity_count, entity_bytes;
    if (!ring || frame_capacity > ZNETSESS_MAX_SNAPSHOTS ||
        entities_per_frame > ZNETSESS_MAX_ENTITIES ||
        !zns_storage_size(frames, frame_capacity, sizeof *frames, &frame_bytes) ||
        entities_per_frame > SIZE_MAX / frame_capacity)
        return false;
    entity_count = frame_capacity * entities_per_frame;
    if (!zns_storage_size(entities, entity_count, sizeof *entities,
                          &entity_bytes) ||
        zns_overlap(ring, sizeof *ring, frames, frame_bytes) ||
        zns_overlap(ring, sizeof *ring, entities, entity_bytes) ||
        zns_overlap(frames, frame_bytes, entities, entity_bytes))
        return false;
    *ring = (struct znetsess_snapshot_ring){
        .frames = frames, .entities = entities,
        .frame_capacity = frame_capacity,
        .entities_per_frame = entities_per_frame
    };
    memset(frames, 0, frame_bytes);
    return true;
}

static size_t frame_for_tick(const struct znetsess_snapshot_ring *ring,
                             uint64_t tick)
{
    for (size_t i = 0; i < ring->frame_capacity; ++i) {
        if (ring->frames[i].occupied && ring->frames[i].tick == tick)
            return i;
    }
    return ring->frame_capacity;
}

static struct znetsess_entity *frame_entity(
    const struct znetsess_snapshot_ring *ring, size_t frame, uint64_t id)
{
    size_t base = frame * ring->entities_per_frame;
    for (size_t i = 0; i < ring->frames[frame].count; ++i) {
        if (ring->entities[base + i].id == id)
            return &ring->entities[base + i];
    }
    return NULL;
}

static size_t replacement_slot(const struct znetsess_snapshot_ring *ring,
                               uint64_t tick)
{
    size_t oldest = 0;
    if (ring->count < ring->frame_capacity)
        return ring->next;
    for (size_t i = 1; i < ring->frame_capacity; ++i) {
        if (ring->frames[i].tick < ring->frames[oldest].tick)
            oldest = i;
    }
    return tick > ring->frames[oldest].tick ? oldest : ring->frame_capacity;
}

bool znetsess_snapshot_push(struct znetsess_snapshot_ring *ring,
                            uint64_t tick, uint64_t arrival_tick,
                            const struct znetsess_entity *entities,
                            size_t count)
{
    size_t slot, offset;
    if (!zns_snapshot_ok(ring) || count > ring->entities_per_frame ||
        (count && !entities) || frame_for_tick(ring, tick) != ring->frame_capacity)
        return false;
    if (!entities_ok(entities, count))
        return false;
    slot = replacement_slot(ring, tick);
    if (slot == ring->frame_capacity)
        return false;
    offset = slot * ring->entities_per_frame;
    if (count)
        memmove(ring->entities + offset, entities, count * sizeof *entities);
    ring->frames[slot] = (struct znetsess_snapshot){
        .tick = tick, .arrival_tick = arrival_tick,
        .count = (uint32_t)count, .occupied = true
    };
    if (ring->count < ring->frame_capacity)
        ++ring->count;
    ring->next = (slot + 1) % ring->frame_capacity;
    if (!ring->has_tick || tick > ring->newest_tick)
        ring->newest_tick = tick;
    ring->has_tick = true;
    return true;
}

bool znetsess_snapshot_at(const struct znetsess_snapshot_ring *ring,
                          uint64_t tick, uint64_t entity_id,
                          struct znetsess_entity *entity)
{
    size_t frame;
    struct znetsess_entity *found;
    if (!zns_snapshot_ok(ring) || !entity_id || !entity)
        return false;
    frame = frame_for_tick(ring, tick);
    if (frame == ring->frame_capacity)
        return false;
    found = frame_entity(ring, frame, entity_id);
    if (!found)
        return false;
    *entity = *found;
    return true;
}

bool znetsess_render_tick(uint64_t server_tick, uint64_t interp_delay,
                          uint64_t *render_tick)
{
    if (!render_tick || server_tick < interp_delay)
        return false;
    *render_tick = server_tick - interp_delay;
    return true;
}

static float finite_axis(double value)
{
    if (!isfinite(value) || value > FLT_MAX || value < -FLT_MAX)
        return NAN;
    return (float)value;
}

static struct znetsess_vec3 linear_vec(struct znetsess_vec3 a,
                                       struct znetsess_vec3 b, double t)
{
    return (struct znetsess_vec3){
        finite_axis((1.0 - t) * a.x + t * b.x),
        finite_axis((1.0 - t) * a.y + t * b.y),
        finite_axis((1.0 - t) * a.z + t * b.z)
    };
}

static float hermite_axis(float a, float b, float va, float vb,
                          double dt, double t)
{
    double t2 = t * t, t3 = t2 * t;
    double h00 = 2.0 * t3 - 3.0 * t2 + 1.0;
    double h10 = t3 - 2.0 * t2 + t;
    double h01 = 3.0 * t2 - 2.0 * t3;
    double h11 = t3 - t2;
    double value = h00 * a + h10 * dt * va + h01 * b + h11 * dt * vb;
    return finite_axis(value);
}

static void bracket(const struct znetsess_snapshot_ring *ring,
                    uint64_t tick, uint64_t id, size_t *before, size_t *after)
{
    *before = ring->frame_capacity;
    *after = ring->frame_capacity;
    for (size_t i = 0; i < ring->frame_capacity; ++i) {
        uint64_t candidate;
        if (!ring->frames[i].occupied || !frame_entity(ring, i, id))
            continue;
        candidate = ring->frames[i].tick;
        if (candidate < tick && (*before == ring->frame_capacity ||
            candidate > ring->frames[*before].tick))
            *before = i;
        if (candidate > tick && (*after == ring->frame_capacity ||
            candidate < ring->frames[*after].tick))
            *after = i;
    }
}

bool znetsess_snapshot_interpolate(const struct znetsess_snapshot_ring *ring,
                                   uint64_t render_tick, uint64_t entity_id,
                                   enum znetsess_interpolation mode,
                                   struct znetsess_entity *entity)
{
    size_t a, b;
    struct znetsess_entity next;
    const struct znetsess_entity *ea, *eb;
    double dt, t;
    if (!zns_snapshot_ok(ring) || !entity_id || !entity ||
        (mode != ZNETSESS_INTERPOLATE_LINEAR &&
         mode != ZNETSESS_INTERPOLATE_HERMITE))
        return false;
    if (znetsess_snapshot_at(ring, render_tick, entity_id, &next)) {
        *entity = next;
        return true;
    }
    bracket(ring, render_tick, entity_id, &a, &b);
    if (a == ring->frame_capacity || b == ring->frame_capacity)
        return false;
    ea = frame_entity(ring, a, entity_id);
    eb = frame_entity(ring, b, entity_id);
    dt = (double)(ring->frames[b].tick - ring->frames[a].tick);
    t = (double)(render_tick - ring->frames[a].tick) / dt;
    next = *ea;
    if (mode == ZNETSESS_INTERPOLATE_HERMITE) {
        next.position.x = hermite_axis(ea->position.x, eb->position.x,
                                      ea->velocity.x, eb->velocity.x, dt, t);
        next.position.y = hermite_axis(ea->position.y, eb->position.y,
                                      ea->velocity.y, eb->velocity.y, dt, t);
        next.position.z = hermite_axis(ea->position.z, eb->position.z,
                                      ea->velocity.z, eb->velocity.z, dt, t);
    } else {
        next.position = linear_vec(ea->position, eb->position, t);
    }
    next.velocity = linear_vec(ea->velocity, eb->velocity, t);
    if (!zns_entity_ok(&next))
        return false;
    *entity = next;
    return true;
}
