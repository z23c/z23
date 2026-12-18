/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct {
    const void *ptr;
    size_t count, width, alignment;
} lod_span;

#define SPAN(ptr, count) {(ptr), (count), sizeof *(ptr), alignof(typeof_unqual(*(ptr)))}
#define ARRAY_COUNT(array) (sizeof (array) / sizeof *(array))
#define WORLD_SPANS(world) \
    SPAN((world)->districts, (world)->district_count), \
    SPAN((world)->actors, (world)->actor_capacity), \
    SPAN((world)->ledger, (world)->district_count), \
    SPAN((world)->crowd, (world)->actor_capacity), \
    SPAN((world)->next, (world)->actor_capacity), \
    SPAN((world)->planes, (world)->plane_capacity)

/* Check descriptors separately so no field is read from an invalid or
 * overlapping descriptor. Empty arrays have no storage span. */
static bool disjoint(const lod_span *spans, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        lod_span current = spans[i];
        if (!current.count)
            continue;
        uintptr_t start = (uintptr_t)current.ptr;
        if (!start || start % current.alignment ||
            current.count > SIZE_MAX / current.width ||
            current.count > (UINTPTR_MAX - start) / current.width)
            return false;
        uintptr_t end = start + current.count * current.width;
        for (size_t j = 0; j < i; ++j) {
            lod_span prior = spans[j];
            uintptr_t other = (uintptr_t)prior.ptr;
            if (prior.count && other < end && start < other + prior.count * prior.width)
                return false;
        }
    }
    return true;
}

static bool valid_position(zactorlod_vec p)
{
    return fabs(p.x) <= LOD_WORLD_LIMIT && fabs(p.y) <= LOD_WORLD_LIMIT &&
           fabs(p.z) <= LOD_WORLD_LIMIT;
}

static bool valid_distances(const zactorlod_config *c)
{
    return c->hero_enter >= 0 && c->hero_enter < c->hero_exit &&
           c->hero_exit <= c->mid_enter && c->mid_enter < c->mid_exit &&
           isfinite(c->mid_exit);
}

static bool valid_capacity(const zactorlod_config *c, const zactorlod_world *w)
{
    return w->district_count > 0 && w->actor_capacity <= ZACTORLOD_MAX_ACTIVE &&
           c->hero_cap > 0 && c->hero_cap <= w->actor_capacity &&
           c->mid_cap > 0 && c->mid_cap <= w->actor_capacity - c->hero_cap &&
           c->admit_per_tick > 0 && c->admit_per_tick <= w->actor_capacity;
}

static bool enough_planes(const zactorlod_config *c, const zactorlod_world *w,
                          size_t wall_count)
{
    size_t peers = c->hero_cap - 1;
    size_t half_capacity = w->plane_capacity / 2;
    return w->plane_capacity > 0 && peers <= half_capacity &&
           wall_count <= half_capacity - peers;
}

static bool population(const zactorlod_world *w, uint64_t *total)
{
    uint64_t sum = 0;
    for (size_t i = 0; i < w->district_count; ++i) {
        const zactorlod_district *d = &w->districts[i];
        if (!valid_position(d->center) || d->work >= w->district_count ||
            d->shopping >= w->district_count || d->leisure >= w->district_count)
            return false;
        for (unsigned a = 0; a < ZACTORLOD_ARCHETYPES; ++a) {
            if (d->population[a] >= UINT64_MAX - sum)
                return false;
            sum += d->population[a];
        }
    }
    if (!sum)
        return false;
    *total = sum;
    return true;
}

bool lod_check_init(const zactorlod *city, const zactorlod_config *config,
                    const zactorlod_world *world, uint64_t *total)
{
    lod_span descriptors[] = {
        SPAN(city, 1), SPAN(config, 1), SPAN(world, 1), SPAN(total, 1)
    };
    if (!disjoint(descriptors, ARRAY_COUNT(descriptors)))
        return false;
    lod_span spans[] = {
        SPAN(city, 1), SPAN(config, 1), SPAN(world, 1), SPAN(total, 1),
        WORLD_SPANS(world)
    };
    return valid_distances(config) && valid_capacity(config, world) &&
           enough_planes(config, world, 0) && disjoint(spans, ARRAY_COUNT(spans)) &&
           population(world, total);
}

static bool valid_occluder(const zper_aabb *box)
{
    for (unsigned k = 0; k < 3; ++k)
        if (!(box->min[k] >= -LOD_WORLD_LIMIT && box->max[k] <= LOD_WORLD_LIMIT &&
              box->min[k] <= box->max[k]))
            return false;
    return true;
}

static bool valid_stimulus(const zper_stimulus *item)
{
    return isfinite(item->src_db) &&
           valid_position((zactorlod_vec){item->pos[0], item->pos[1], item->pos[2]});
}

static bool valid_wall(const zcrowdsim_wall *wall)
{
    zcrowdsim_vec a = wall->a;
    zcrowdsim_vec b = wall->b;
    return valid_position((zactorlod_vec){a.x, a.y, 0}) &&
           valid_position((zactorlod_vec){b.x, b.y, 0}) &&
           hypot(b.x - a.x, b.y - a.y) >= 1e-9;
}

static bool valid_scene(const zactorlod_input *input)
{
    for (size_t i = 0; i < input->wall_count; ++i)
        if (!valid_wall(&input->walls[i]))
            return false;
    for (size_t i = 0; i < input->occluder_count; ++i)
        if (!valid_occluder(&input->occluders[i]))
            return false;
    for (size_t i = 0; i < input->stimulus_count; ++i)
        if (!valid_stimulus(&input->stimuli[i]))
            return false;
    return true;
}

static bool valid_clock(const zactorlod *city, const zactorlod_input *input)
{
    return city->tick < UINT64_MAX && input->dt >= 1e-6 && input->dt <= 1.0 / 30 &&
           input->minute < 1440;
}

static bool ready(const zactorlod *city)
{
    const zactorlod_frame *frame = &city->frame;
    return city->total > 0 && valid_distances(&city->config) &&
           valid_capacity(&city->config, &city->world) &&
           frame->hero <= city->config.hero_cap && frame->mid <= city->config.mid_cap &&
           frame->hero + frame->mid <= city->total &&
           frame->stat == city->total - (frame->hero + frame->mid);
}

bool lod_check_step(const zactorlod *city, const zactorlod_input *input,
                    zss_shed_plan *plan)
{
    lod_span descriptors[] = {SPAN(city, 1), SPAN(input, 1), SPAN(plan, 1)};
    if (!disjoint(descriptors, ARRAY_COUNT(descriptors)))
        return false;
    const zactorlod_world *world = &city->world;
    lod_span spans[] = {
        SPAN(city, 1), SPAN(input, 1), SPAN(plan, 1), WORLD_SPANS(world),
        SPAN(input->governor, 1), SPAN(input->stimuli, input->stimulus_count),
        SPAN(input->occluders, input->occluder_count), SPAN(input->walls, input->wall_count)
    };
    return ready(city) && valid_clock(city, input) &&
           valid_position(input->player) && valid_position(input->view) &&
           enough_planes(&city->config, world, input->wall_count) &&
           disjoint(spans, ARRAY_COUNT(spans)) && valid_scene(input) &&
           input->governor->config.split_hold_ticks > 0 &&
           zss_compute_shed_plan(input->governor, plan);
}
