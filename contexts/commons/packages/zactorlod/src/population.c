/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

#define LANE_SPACING 3.0

static lod_schedule stationary(const zactorlod *city, size_t district,
                               unsigned phase, zactorlod_activity activity)
{
    return (lod_schedule){city->world.districts[district].center, district,
                          phase, activity};
}

static lod_schedule commute(const zactorlod *city, size_t from, size_t to,
                            unsigned phase, unsigned start)
{
    double fraction = (phase - start) / 60.0;
    zactorlod_vec a = city->world.districts[from].center;
    zactorlod_vec b = city->world.districts[to].center;
    return (lod_schedule){lod_add(a, lod_scale(lod_sub(b, a), fraction)),
                          fraction < 0.5 ? from : to, phase, ZACTORLOD_COMMUTING};
}

lod_schedule lod_get_schedule(const zactorlod *city, size_t home, unsigned archetype,
                              unsigned minute)
{
    const zactorlod_district *d = &city->world.districts[home];
    unsigned phase = (minute + 1440 - 15 * archetype) % 1440;
    if (phase < 420 || phase >= 1200)
        return stationary(city, home, phase, ZACTORLOD_HOME);
    if (phase < 480)
        return commute(city, home, d->work, phase, 420);
    if (phase < 720)
        return stationary(city, d->work, phase, ZACTORLOD_WORKING);
    if (phase < 780)
        return stationary(city, d->shopping, phase, ZACTORLOD_SHOPPING);
    if (phase < 1020)
        return stationary(city, d->work, phase, ZACTORLOD_WORKING);
    if (phase < 1080)
        return commute(city, d->work, d->leisure, phase, 1020);
    return stationary(city, d->leisure, phase, ZACTORLOD_LEISURE);
}

static uint32_t lane_width(uint32_t count)
{
    uint32_t n = (uint32_t)sqrt((double)count);
    return n + ((uint64_t)n * n < count);
}

static zactorlod_vec lane_origin(lod_schedule schedule, unsigned archetype,
                               uint32_t width, uint32_t count)
{
    uint32_t rows = (count - 1) / width + 1;
    return lod_add(schedule.center,
                   (zactorlod_vec){(archetype % 2) * 1.1 - (width - 1) * 1.5,
                                   (archetype / 2) * 1.1 - (rows - 1) * 1.5, 0});
}

zactorlod_vec lod_lane(lod_schedule schedule, unsigned archetype, uint32_t rank,
                      uint32_t count)
{
    uint32_t width = lane_width(count);
    zactorlod_vec offset = {LANE_SPACING * (rank % width), LANE_SPACING * (rank / width), 0};
    return lod_add(lane_origin(schedule, archetype, width, count), offset);
}

uint64_t lod_tally(zactorlod *city, unsigned minute)
{
    zactorlod_world *w = &city->world;
    uint64_t stat = 0;
    for (size_t i = 0; i < w->district_count; ++i)
        memset(w->ledger[i].activity, 0, sizeof w->ledger[i].activity);
    for (size_t i = 0; i < w->district_count; ++i) {
        for (unsigned a = 0; a < ZACTORLOD_ARCHETYPES; ++a) {
            lod_schedule s = lod_get_schedule(city, i, a, minute);
            uint32_t count = w->ledger[i].cohort[a].stat;
            w->ledger[s.district].activity[a][s.activity] += count;
            stat += count;
        }
    }
    return stat;
}

void lod_dematerialize(zactorlod *city, zactorlod_actor *actor)
{
    ++city->world.ledger[actor->home].cohort[actor->archetype].stat;
    ++city->frame.demoted_stat;
    *actor = (zactorlod_actor){0};
}

typedef struct {
    lod_schedule schedule;
    zactorlod_vec origin;
    uint64_t first_id;
    size_t home;
    unsigned archetype;
    uint32_t width, count, rows;
} lane;

static zactorlod_actor *vacancy(zactorlod *city, uint64_t id)
{
    zactorlod_actor *slot = NULL;
    for (size_t i = 0; i < city->world.actor_capacity; ++i) {
        zactorlod_actor *actor = &city->world.actors[i];
        if (actor->id == id) return NULL;
        if (!actor->id && !slot) slot = actor;
    }
    return slot;
}

static bool make_room(zactorlod *city, const zactorlod_input *input)
{
    if (city->frame.mid < city->frame.mid_cap) return true;
    zactorlod_actor *victim = NULL;
    double farthest = -1;
    for (size_t i = 0; i < city->world.actor_capacity; ++i) {
        zactorlod_actor *a = &city->world.actors[i];
        if (!a->id || a->tier != ZACTORLOD_MID || a->id == input->interaction_id)
            continue;
        double distance = lod_dist2(a->position, input->player);
        if (distance > farthest && !lod_near_hero(city, input, a->position)) {
            victim = a;
            farthest = distance;
        }
    }
    if (!victim) return false;
    lod_dematerialize(city, victim);
    --city->frame.mid;
    return true;
}

static double entry_radius(const zactorlod *city, bool near)
{
    return near ? city->config.hero_enter : city->config.mid_enter;
}

static void place(zactorlod *city, const zactorlod_input *input, const lane *l,
                  int32_t x, int32_t y, bool near)
{
    if (x < 0 || y < 0 || (uint32_t)x >= l->width || (uint32_t)y >= l->rows)
        return;
    uint64_t rank = (uint64_t)(uint32_t)y * l->width + (uint32_t)x;
    if (rank >= l->count) return;
    zactorlod_vec position = lod_add(l->origin,
                                    (zactorlod_vec){x * LANE_SPACING, y * LANE_SPACING, 0});
    double radius = entry_radius(city, near);
    if (lod_dist2(position, input->player) > radius * radius) return;
    if (near && !lod_near_hero(city, input, position)) return;
    zactorlod_actor *slot = vacancy(city, l->first_id + rank);
    if (!slot || !lod_spawn_clear(city, input, position) || !make_room(city, input)) return;
    *slot = (zactorlod_actor){
        .id = l->first_id + rank, .home = l->home, .district = l->schedule.district,
        .archetype = l->archetype, .phase = l->schedule.phase, .tier = ZACTORLOD_MID,
        .activity = l->schedule.activity, .position = position, .heading = {1, 0, 0}
    };
    --city->world.ledger[l->home].cohort[l->archetype].stat;
    ++city->frame.mid;
    ++city->frame.promoted_mid;
}

static bool admits(const zactorlod *city, bool near)
{
    if (city->frame.promoted_mid >= city->config.admit_per_tick) return false;
    if (city->frame.mid < city->frame.mid_cap) return true;
    return near && city->frame.promoted_mid < city->frame.hero_cap - city->frame.hero;
}

static void place_ring(zactorlod *city, const zactorlod_input *input,
                       const lane *l, int32_t x, int32_t y, int32_t r, bool near)
{
    for (int32_t j = -r + 1; j <= r && admits(city, near); ++j) {
        place(city, input, l, x + j, y - r, near);
        if (admits(city, near)) place(city, input, l, x + r, y + j, near);
        if (admits(city, near)) place(city, input, l, x - j, y + r, near);
        if (admits(city, near)) place(city, input, l, x - r, y - j, near);
    }
}

static int32_t closest_cell(double relative, uint32_t count)
{
    return (int32_t)fmax(0.0, fmin(count - 1.0, floor(relative / LANE_SPACING + 0.5)));
}

static void scan_lane(zactorlod *city, const zactorlod_input *input,
                      const lane *l, bool near)
{
    zactorlod_vec delta = lod_sub(input->player, l->origin);
    int32_t x = closest_cell(delta.x, l->width);
    int32_t y = closest_cell(delta.y, l->rows);
    double dx = delta.x - x * LANE_SPACING;
    double dy = delta.y - y * LANE_SPACING;
    double radius = entry_radius(city, near);
    if (dx * dx + dy * dy + delta.z * delta.z > radius * radius) return;

    place(city, input, l, x, y, near);
    double rings = 1 + ceil(radius / LANE_SPACING);
    double budget = 2 * ceil(sqrt((double)city->world.actor_capacity)) + 2;
    int32_t end = (int32_t)fmin(rings, fmin(budget, fmax(l->width, l->rows) - 1));
    for (int32_t r = 1; r <= end && admits(city, near); ++r) {
        if (!city->world.ledger[l->home].cohort[l->archetype].stat) break;
        place_ring(city, input, l, x, y, r, near);
    }
}

static void scan_city(zactorlod *city, const zactorlod_input *input, bool near)
{
    const zactorlod_world *w = &city->world;
    for (size_t i = 0; i < w->district_count && admits(city, near); ++i) {
        for (unsigned a = 0; a < ZACTORLOD_ARCHETYPES && admits(city, near); ++a) {
            if (!w->ledger[i].cohort[a].stat) continue;
            uint32_t count = w->districts[i].population[a];
            uint32_t width = lane_width(count);
            lod_schedule s = lod_get_schedule(city, i, a, input->minute);
            lane l = {s, lane_origin(s, a, width, count), w->ledger[i].cohort[a].first_id,
                      i, a, width, count, (count - 1) / width + 1};
            scan_lane(city, input, &l, near);
        }
    }
}

void lod_materialize(zactorlod *city, const zactorlod_input *input)
{
    scan_city(city, input, true);
    scan_city(city, input, false);
}
