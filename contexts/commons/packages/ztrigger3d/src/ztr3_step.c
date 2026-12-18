/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztr3_internal.h"

#include <math.h>

static size_t actor_index(const struct ztr3_actor *actors, size_t count,
                          uint64_t id)
{
    for (size_t i = 0; i < count; ++i)
        if (actors[i].actor_id == id) return i;
    return SIZE_MAX;
}

static bool actors_valid(const struct ztr3_actor *actors, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        struct zcol_vec3 p = actors[i].position;
        if (!isfinite(p.x) || !isfinite(p.y) || !isfinite(p.z)) return false;
        for (size_t j = 0; j < i; ++j)
            if (actors[j].actor_id == actors[i].actor_id) return false;
    }
    return true;
}

static bool pairs_valid(const struct ztr3_system *s)
{
    for (uint32_t i = 0; i < s->pair_count; ++i) {
        const struct ztr3_pair *p = &s->pairs[i];
        if (!isfinite(p->dwell_elapsed_s) || p->dwell_elapsed_s < 0
            || !isfinite(p->cooldown_remaining_s) || p->cooldown_remaining_s < 0
            || ztr3_volume_index(s, p->volume_id) == SIZE_MAX) return false;
        for (uint32_t j = 0; j < i; ++j)
            if (s->pairs[j].volume_id == p->volume_id
                && s->pairs[j].actor_id == p->actor_id) return false;
    }
    return true;
}

static enum ztr3_status validate_step(const struct ztr3_system *s,
                                      const struct ztr3_actor *actors,
                                      size_t actor_count, double dt,
                                      const struct ztr3_event *events,
                                      size_t event_cap, const size_t *out_count)
{
    if (!ztr3_system_valid(s) || !out_count || (!events && event_cap)
        || (!actors && actor_count) || !isfinite(dt) || dt < 0)
        return ZTR3_INVALID_ARG;
    if (!actors_valid(actors, actor_count) || !pairs_valid(s))
        return ZTR3_INVALID_ARG;
    for (uint32_t i = 0; i < s->volume_cap; ++i) {
        if (!s->volumes[i].live) continue;
        double offset[3];
        if (!ztr3_desc_valid(&s->volumes[i].desc)
            || !ztr3_offset(&s->volumes[i].desc, offset)) return ZTR3_INVALID_ARG;
    }
    return ZTR3_OK;
}

static bool add_count(size_t *value, size_t amount)
{
    if (*value > SIZE_MAX - amount) return false;
    *value += amount;
    return true;
}

static bool count_plan(struct ztr3_plan p, size_t *pairs, size_t *events)
{
    size_t emitted = (size_t)p.enter + (size_t)p.stay + (size_t)p.exit
        + (size_t)p.dwell;
    return add_count(pairs, p.keep) && add_count(events, emitted);
}

static enum ztr3_status existing_plan(const struct ztr3_system *s, uint32_t i,
                                      const struct ztr3_actor *actors,
                                      size_t actor_count, double dt,
                                      struct ztr3_plan *out)
{
    const struct ztr3_pair *pair = &s->pairs[i];
    size_t vi = ztr3_volume_index(s, pair->volume_id);
    if (vi == SIZE_MAX) return ZTR3_INVALID_ARG;
    size_t ai = actor_index(actors, actor_count, pair->actor_id);
    const struct ztr3_actor *actor = ai == SIZE_MAX ? NULL : &actors[ai];
    double offset[3];
    if (!ztr3_offset(&s->volumes[vi].desc, offset)) return ZTR3_INVALID_ARG;
    return ztr3_plan_make(&s->volumes[vi], pair, actor, dt, offset, out)
        ? ZTR3_OK : ZTR3_OVERFLOW;
}

static enum ztr3_status preflight(const struct ztr3_system *s,
                                  const struct ztr3_actor *actors,
                                  size_t actor_count, double dt,
                                  size_t *needed_pairs, size_t *needed_events)
{
    *needed_pairs = *needed_events = 0;
    for (uint32_t i = 0; i < s->pair_count; ++i) {
        struct ztr3_plan p;
        enum ztr3_status status = existing_plan(s, i, actors, actor_count, dt, &p);
        if (status != ZTR3_OK) return status;
        if (!count_plan(p, needed_pairs, needed_events)) return ZTR3_OVERFLOW;
    }
    for (uint32_t i = 0; i < s->volume_cap; ++i) {
        const struct ztr3_volume *v = &s->volumes[i];
        if (!v->live) continue;
        double offset[3];
        if (!ztr3_offset(&v->desc, offset)) return ZTR3_INVALID_ARG;
        for (size_t j = 0; j < actor_count; ++j) {
            if (ztr3_pair_index(s, v->desc.volume_id,
                                actors[j].actor_id) != SIZE_MAX) continue;
            struct ztr3_plan p;
            if (!ztr3_plan_make(v, NULL, &actors[j], dt, offset, &p))
                return ZTR3_OVERFLOW;
            if (!count_plan(p, needed_pairs, needed_events)) return ZTR3_OVERFLOW;
        }
    }
    return ZTR3_OK;
}

static void emit(struct ztr3_event *events, size_t *count, uint64_t volume_id,
                 uint64_t actor_id, enum ztr3_event_kind kind, double elapsed)
{
    events[(*count)++] = (struct ztr3_event){.volume_id = volume_id,
        .actor_id = actor_id, .kind = kind, .dwell_elapsed_s = elapsed};
}

static void emit_plan(struct ztr3_event *events, size_t *count, uint64_t volume_id,
                      uint64_t actor_id, const struct ztr3_pair *old,
                      struct ztr3_plan p)
{
    double elapsed = p.exit && old ? old->dwell_elapsed_s : p.elapsed;
    if (p.enter) emit(events, count, volume_id, actor_id, ZTR3_ENTER, elapsed);
    if (p.stay) emit(events, count, volume_id, actor_id, ZTR3_STAY, elapsed);
    if (p.exit) emit(events, count, volume_id, actor_id, ZTR3_EXIT, elapsed);
    if (p.dwell) emit(events, count, volume_id, actor_id, ZTR3_DWELL, elapsed);
}

static void apply_pair(struct ztr3_pair *pair, struct ztr3_plan p)
{
    pair->active = p.active;
    pair->dwell_elapsed_s = p.elapsed;
    pair->cooldown_remaining_s = p.cooldown;
    pair->dwell_fired = p.dwell_fired;
}

static void commit_existing(struct ztr3_system *s,
                            const struct ztr3_actor *actors, size_t actor_count,
                            double dt, struct ztr3_event *events, size_t *count)
{
    for (uint32_t i = 0; i < s->pair_count;) {
        struct ztr3_pair old = s->pairs[i];
        struct ztr3_plan p;
        (void)existing_plan(s, i, actors, actor_count, dt, &p);
        emit_plan(events, count, old.volume_id, old.actor_id, &old, p);
        if (!p.keep) {
            s->pairs[i] = s->pairs[--s->pair_count];
            continue;
        }
        apply_pair(&s->pairs[i], p);
        ++i;
    }
}

static void commit_new(struct ztr3_system *s, const struct ztr3_actor *actors,
                       size_t actor_count, double dt,
                       struct ztr3_event *events, size_t *count)
{
    for (uint32_t i = 0; i < s->volume_cap; ++i) {
        struct ztr3_volume *v = &s->volumes[i];
        if (!v->live) continue;
        double offset[3];
        (void)ztr3_offset(&v->desc, offset);
        for (size_t j = 0; j < actor_count; ++j) {
            if (ztr3_pair_index(s, v->desc.volume_id,
                                actors[j].actor_id) != SIZE_MAX) continue;
            struct ztr3_plan p;
            (void)ztr3_plan_make(v, NULL, &actors[j], dt, offset, &p);
            if (!p.keep) continue;
            struct ztr3_pair *pair = &s->pairs[s->pair_count++];
            *pair = (struct ztr3_pair){.volume_id = v->desc.volume_id,
                .actor_id = actors[j].actor_id};
            apply_pair(pair, p);
            emit_plan(events, count, pair->volume_id, pair->actor_id, NULL, p);
        }
    }
}

static bool event_before(struct ztr3_event a, struct ztr3_event b)
{
    if (a.volume_id != b.volume_id) return a.volume_id < b.volume_id;
    if (a.actor_id != b.actor_id) return a.actor_id < b.actor_id;
    return a.kind < b.kind;
}

static void sort_events(struct ztr3_event *events, size_t count)
{
    for (size_t i = 1; i < count; ++i) {
        struct ztr3_event key = events[i];
        size_t j = i;
        while (j > 0 && event_before(key, events[j - 1])) {
            events[j] = events[j - 1];
            --j;
        }
        events[j] = key;
    }
}

static void disarm_one_shots(struct ztr3_system *s,
                             const struct ztr3_event *events, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (events[i].kind != ZTR3_ENTER && events[i].kind != ZTR3_DWELL) continue;
        size_t vi = ztr3_volume_index(s, events[i].volume_id);
        if (vi != SIZE_MAX && s->volumes[vi].desc.one_shot)
            s->volumes[vi].armed = false;
    }
}

enum ztr3_status ztr3_step(struct ztr3_system *s,
                           const struct ztr3_actor *actors, size_t actor_count,
                           double dt, struct ztr3_event *events,
                           size_t event_cap, size_t *out_count)
{
    enum ztr3_status status = validate_step(s, actors, actor_count, dt,
                                            events, event_cap, out_count);
    if (status != ZTR3_OK) return status;
    size_t needed_pairs, needed_events;
    status = preflight(s, actors, actor_count, dt, &needed_pairs, &needed_events);
    if (status != ZTR3_OK) return status;
    if (needed_pairs > s->pair_cap || needed_events > event_cap)
        return ZTR3_CAPACITY;
    size_t count = 0;
    commit_existing(s, actors, actor_count, dt, events, &count);
    commit_new(s, actors, actor_count, dt, events, &count);
    sort_events(events, count);
    disarm_one_shots(s, events, count);
    *out_count = count;
    return ZTR3_OK;
}
