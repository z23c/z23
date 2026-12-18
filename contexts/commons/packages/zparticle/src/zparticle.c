/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * The simulation step, sub-emitter queue and state digest.
 */
#include "zptc_internal.h"

#include <float.h>
#include <math.h>
#include <string.h>

/* Per-step bookkeeping shared by the particle loop. */
typedef struct {
    zptc_pool *pool;
    const zptc_world *world;
    zptc_step_stats stats;
    size_t events;
    double seconds;
} zptc_frame;

static zptc_status sub_check(const zptc_sub_emitter *sub)
{
    if (!sub)
        return ZPTC_OK;
    zptc_status status = zptc_desc_check(&sub->desc);
    if (status != ZPTC_OK)
        return status;
    if (!isfinite(sub->min_speed))
        return ZPTC_ERR_NONFINITE;
    return sub->min_speed >= 0.0f ? ZPTC_OK : ZPTC_ERR_ARGS;
}

static zptc_status events_check(const zptc_pool *p, const zptc_world *w)
{
    if (!w->on_death && !w->on_hit)
        return ZPTC_OK;
    if (!w->sub_state || !w->events || w->event_capacity == 0 ||
        w->event_capacity > ZPTC_CAPACITY_MAX)
        return ZPTC_ERR_ARGS;
    zptc_span spans[ZPTC_POOL_SPANS + 2];
    zptc_pool_spans(p, spans);
    spans[ZPTC_POOL_SPANS] =
        (zptc_span){w->events, w->event_capacity * sizeof *w->events};
    spans[ZPTC_POOL_SPANS + 1] =
        (zptc_span){w->sub_state, sizeof *w->sub_state};
    return zptc_spans_disjoint(spans, ZPTC_POOL_SPANS + 2) ? ZPTC_OK
                                                           : ZPTC_ERR_ALIAS;
}

static zptc_status step_check(const zptc_pool *p, const zptc_world *w,
                              float seconds)
{
    zptc_status status = zptc_pool_check(p);
    if (status != ZPTC_OK)
        return status;
    if (!w)
        return ZPTC_ERR_ARGS;
    if (!isfinite(seconds))
        return ZPTC_ERR_NONFINITE;
    if (!(seconds > 0.0f && seconds <= ZPTC_DT_MAX))
        return ZPTC_ERR_ARGS;
    status = zptc_forces_check(&w->forces);
    if (status == ZPTC_OK)
        status = zptc_colliders_check(w);
    if (status == ZPTC_OK)
        status = sub_check(w->on_death);
    if (status == ZPTC_OK)
        status = sub_check(w->on_hit);
    return status == ZPTC_OK ? events_check(p, w) : status;
}

static bool fits(const double v[3])
{
    for (int k = 0; k < 3; k++)
        if (!(fabs(v[k]) <= (double)FLT_MAX))
            return false;
    return true;
}

static void queue_event(zptc_frame *f, const double at[3], uint32_t kind)
{
    if (f->events >= f->world->event_capacity) {
        f->stats.events_dropped++;
        return;
    }
    zptc_event *e = &f->world->events[f->events++];
    for (int k = 0; k < 3; k++)
        e->position[k] = (float)at[k];
    e->kind = kind;
}

static void collide_event(zptc_frame *f, size_t i, double speed,
                          const double contact[3])
{
    const zptc_sub_emitter *sub = f->world->on_hit;
    if (speed < 0.0)
        return;
    f->stats.hits++;
    if (!sub || !(f->pool->flags[i] & ZPTC_FLAG_BURST_ON_HIT) ||
        speed < (double)sub->min_speed || !fits(contact))
        return;
    queue_event(f, contact, ZPTC_FLAG_BURST_ON_HIT);
    f->pool->flags[i] &= ~ZPTC_FLAG_BURST_ON_HIT;
}

/* Move one particle to the end of the step or of its life. False: it dies. */
static bool update(zptc_frame *f, size_t i)
{
    zptc_pool *p = f->pool;
    float age = p->age[i] + (float)f->seconds;
    bool alive = age < p->lifetime[i];
    double dt = alive ? f->seconds : (double)p->lifetime[i] - (double)p->age[i];
    zptc_motion m = {.p = {p->pos_x[i], p->pos_y[i], p->pos_z[i]},
                     .v = {p->vel_x[i], p->vel_y[i], p->vel_z[i]}};
    zptc_fields(&f->world->forces, dt, &m);
    double contact[3] = {0.0, 0.0, 0.0};
    double speed = zptc_advance(f->world, dt, &m, contact);
    /* A state that left the float range retires the particle silently. */
    if (!fits(m.p) || !fits(m.v))
        return false;
    collide_event(f, i, speed, contact);
    if (!alive) {
        if (f->world->on_death && (p->flags[i] & ZPTC_FLAG_BURST_ON_DEATH))
            queue_event(f, m.p, ZPTC_FLAG_BURST_ON_DEATH);
        return false;
    }
    p->pos_x[i] = (float)m.p[0];
    p->pos_y[i] = (float)m.p[1];
    p->pos_z[i] = (float)m.p[2];
    p->vel_x[i] = (float)m.v[0];
    p->vel_y[i] = (float)m.v[1];
    p->vel_z[i] = (float)m.v[2];
    p->age[i] = age;
    return true;
}

static void swap_remove(zptc_pool *p, size_t i)
{
    size_t last = --p->alive;
    if (i == last)
        return;
    float *fields[] = {p->pos_x, p->pos_y, p->pos_z, p->vel_x, p->vel_y,
                       p->vel_z, p->age, p->lifetime, p->size};
    for (size_t k = 0; k < sizeof fields / sizeof fields[0]; k++)
        fields[k][i] = fields[k][last];
    memcpy(p->rgba[i], p->rgba[last], sizeof p->rgba[i]);
    p->seed[i] = p->seed[last];
    p->flags[i] = p->flags[last];
}

/* Runs after compaction, so new particles start their life next step. */
static void run_events(zptc_frame *f)
{
    for (size_t i = 0; i < f->events; i++) {
        const zptc_event *e = &f->world->events[i];
        const zptc_sub_emitter *sub = e->kind == ZPTC_FLAG_BURST_ON_DEATH
                                          ? f->world->on_death
                                          : f->world->on_hit;
        zptc_emitter_desc desc = sub->desc;
        memcpy(desc.origin, e->position, sizeof desc.origin);
        f->stats.sub_spawned +=
            zptc_spawn(f->pool, &desc, f->world->sub_state, sub->count);
    }
}

zptc_status zptc_step(zptc_pool *p, const zptc_world *w, float seconds,
                      zptc_step_stats *stats)
{
    zptc_status status = step_check(p, w, seconds);
    if (status != ZPTC_OK)
        return status;
    zptc_frame f = {.pool = p, .world = w, .seconds = seconds};
    for (size_t i = 0; i < p->alive;) {
        if (update(&f, i)) {
            i++;
        } else {
            swap_remove(p, i);
            f.stats.died++;
        }
    }
    run_events(&f);
    if (stats)
        *stats = f.stats;
    return ZPTC_OK;
}

static uint64_t mix(uint64_t hash, uint32_t word)
{
    for (int shift = 0; shift < 32; shift += 8)
        hash = (hash ^ ((word >> shift) & 0xffu)) * UINT64_C(1099511628211);
    return hash;
}

static uint64_t mix_particle(uint64_t hash, const zptc_pool *p, size_t i)
{
    const float values[] = {p->pos_x[i], p->pos_y[i], p->pos_z[i],
                            p->vel_x[i], p->vel_y[i], p->vel_z[i],
                            p->age[i], p->lifetime[i], p->size[i]};
    for (size_t k = 0; k < sizeof values / sizeof values[0]; k++) {
        uint32_t bits;
        memcpy(&bits, &values[k], sizeof bits);
        hash = mix(hash, bits);
    }
    const uint8_t *c = p->rgba[i];
    hash = mix(hash, (uint32_t)c[0] | (uint32_t)c[1] << 8 |
                         (uint32_t)c[2] << 16 | (uint32_t)c[3] << 24);
    return mix(mix(hash, p->seed[i]), p->flags[i]);
}

zptc_status zptc_digest(const zptc_pool *p, uint64_t *digest)
{
    zptc_status status = zptc_pool_check(p);
    if (status != ZPTC_OK)
        return status;
    if (!digest)
        return ZPTC_ERR_ARGS;
    uint64_t hash = mix(UINT64_C(14695981039346656037), (uint32_t)p->alive);
    for (size_t i = 0; i < p->alive; i++)
        hash = mix_particle(hash, p, i);
    *digest = hash;
    return ZPTC_OK;
}
