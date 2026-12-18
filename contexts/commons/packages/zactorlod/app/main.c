/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zactorlod/zactorlod.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum {
    CITY_SIDE = 4,
    CITY_DISTRICTS = CITY_SIDE * CITY_SIDE,
    CITY_POPULATION = 100000,
    DISTRICT_SPACING = 52,
    TOUR_TICKS = 240,
    HERO_CAP = 12,
    MID_CAP = 45,
    ACTOR_CAP = HERO_CAP + MID_CAP
};

static const zactorlod_config tour_config = {
    .hero_enter = 24.0, .hero_exit = 30.0,
    .mid_enter = 60.0, .mid_exit = 75.0,
    .hero_cap = HERO_CAP, .mid_cap = MID_CAP, .admit_per_tick = 8,
};

struct tour_city {
    zactorlod_district districts[CITY_DISTRICTS];
    zper_stimulus stimuli[CITY_DISTRICTS];
    zactorlod_ledger ledger[CITY_DISTRICTS];
    zactorlod_actor actors[ACTOR_CAP];
    zcrowdsim_agent crowd[ACTOR_CAP];
    zcrowdsim_vec next[ACTOR_CAP];
    zcrowdsim_plane planes[2 * ACTOR_CAP];
};

struct tour_result {
    uint64_t digest, activities;
    size_t promoted_hero, promoted_mid, demoted_hero, demoted_stat;
    size_t red_ticks, shed_ticks, red_demotions, full_green_ticks;
    size_t investigating_ticks, crowd_ticks;
    unsigned detected_modalities;
    double min_clearance;
};

static zactorlod_world tour_world(struct tour_city *storage)
{
    return (zactorlod_world){
        .districts = storage->districts, .district_count = CITY_DISTRICTS,
        .actors = storage->actors, .actor_capacity = ACTOR_CAP,
        .ledger = storage->ledger, .crowd = storage->crowd, .next = storage->next,
        .planes = storage->planes, .plane_capacity = 2 * ACTOR_CAP,
    };
}

static void build_districts(struct tour_city *storage)
{
    for (size_t i = 0; i < CITY_DISTRICTS; ++i) {
        const size_t row = i / CITY_SIDE;
        const size_t col = i % CITY_SIDE;
        storage->districts[i] = (zactorlod_district){
            .center = {(double)(DISTRICT_SPACING * col), (double)(DISTRICT_SPACING * row), 0.0},
            .work = row * CITY_SIDE + (col + 1) % CITY_SIDE,
            .shopping = ((row + 1) % CITY_SIDE) * CITY_SIDE + col,
            .leisure = ((row + 1) % CITY_SIDE) * CITY_SIDE + (col + 1) % CITY_SIDE,
            .population = {1563, 1563, 1562, 1562},
        };
        storage->stimuli[i] = (zper_stimulus){
            .entity_id = CITY_POPULATION + i + 1,
            .tags = 1,
            .pos = {(float)(DISTRICT_SPACING * col), (float)(DISTRICT_SPACING * row), 0.0f},
            .src_db = 95.0f,
        };
    }
}

static uint64_t hash_u64(uint64_t digest, uint64_t value)
{
    /* Fixed little-endian serialization of integral simulation state. */
    for (unsigned byte = 0; byte < 8; ++byte) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
    return digest;
}

static uint64_t record_ledger(uint64_t digest, const zactorlod *city,
                              uint64_t *stat, uint64_t *activities)
{
    for (size_t d = 0; d < city->world.district_count; ++d) {
        for (unsigned a = 0; a < ZACTORLOD_ARCHETYPES; ++a) {
            const uint64_t *counts = city->world.ledger[d].activity[a];
            for (unsigned activity = 0; activity < ZACTORLOD_ACTIVITIES; ++activity) {
                *stat += counts[activity];
                if (counts[activity]) *activities |= UINT64_C(1) << activity;
                digest = hash_u64(digest, counts[activity]);
            }
        }
    }
    return digest;
}

static bool is_unique(const zactorlod_actor *actors, size_t index)
{
    for (size_t i = 0; i < index; ++i)
        if (actors[i].id == actors[index].id) return false;
    return true;
}

struct tour_census {
    size_t hero, mid;
    uint32_t cohort[CITY_DISTRICTS][ZACTORLOD_ARCHETYPES];
    bool investigating;
};

static bool record_cohort(struct tour_census *census, const zactorlod_world *world,
                          const zactorlod_actor *actor, unsigned minute)
{
    size_t home = actor->home;
    unsigned archetype = actor->archetype;
    if (home >= world->district_count || archetype >= ZACTORLOD_ARCHETYPES)
        return false;
    uint64_t first = world->ledger[home].cohort[archetype].first_id;
    uint32_t count = world->districts[home].population[archetype];
    if (actor->id < first || actor->id - first >= count ||
        actor->phase != (minute + 1440 - 15 * archetype) % 1440)
        return false;
    ++census->cohort[home][archetype];
    return true;
}

static bool cohorts_match(const struct tour_census *census, const zactorlod *city)
{
    const zactorlod_world *w = &city->world;
    uint64_t first = 1;
    for (size_t d = 0; d < w->district_count; ++d) {
        for (unsigned a = 0; a < ZACTORLOD_ARCHETYPES; ++a) {
            uint32_t population = w->districts[d].population[a];
            uint64_t stat = w->ledger[d].cohort[a].stat;
            if (w->ledger[d].cohort[a].first_id != first ||
                stat + census->cohort[d][a] != population)
                return false;
            first += population;
        }
    }
    return first == city->total + 1;
}

static bool record_actors(struct tour_result *out, const zactorlod *city,
                          struct tour_census *census, unsigned minute)
{
    for (size_t i = 0; i < city->world.actor_capacity; ++i) {
        const zactorlod_actor *actor = &city->world.actors[i];
        if (!actor->id) continue;
        if (actor->district >= city->world.district_count ||
            (unsigned)actor->activity >= ZACTORLOD_ACTIVITIES ||
            !is_unique(city->world.actors, i) ||
            !record_cohort(census, &city->world, actor, minute))
            return false;
        switch (actor->tier) {
        case ZACTORLOD_HERO:
            ++census->hero;
            out->detected_modalities |= actor->sensed;
            if (actor->sensed && actor->action == ZACTORLOD_INVESTIGATE)
                census->investigating = true;
            break;
        case ZACTORLOD_MID:
            ++census->mid;
            break;
        default:
            return false;
        }
        out->digest = hash_u64(out->digest, actor->id);
        out->digest = hash_u64(out->digest, actor->district);
        out->digest = hash_u64(out->digest, actor->phase);
        out->digest = hash_u64(out->digest, actor->activity);
        out->digest = hash_u64(out->digest, actor->tier);
        out->digest = hash_u64(out->digest, actor->sensed);
        out->digest = hash_u64(out->digest, actor->action);
    }
    return true;
}

static bool record_population(struct tour_result *out, const zactorlod *city,
                               unsigned minute)
{
    uint64_t stat = 0;
    struct tour_census census = {0};
    out->digest = record_ledger(out->digest, city, &stat, &out->activities);
    if (!record_actors(out, city, &census, minute) || !cohorts_match(&census, city))
        return false;
    const zactorlod_frame *frame = &city->frame;
    if (stat != frame->stat || census.hero != frame->hero || census.mid != frame->mid ||
        stat + census.hero + census.mid != CITY_POPULATION || census.hero > frame->hero_cap ||
        census.mid > frame->mid_cap || frame->promoted_mid > tour_config.admit_per_tick)
        return false;
    out->investigating_ticks += census.investigating;
    return true;
}

static bool record_tick(struct tour_result *out, const zactorlod *city,
                        const zactorlod_input *input)
{
    if (!record_population(out, city, input->minute)) return false;

    const zactorlod_frame *frame = &city->frame;
    out->promoted_hero += frame->promoted_hero;
    out->promoted_mid += frame->promoted_mid;
    out->demoted_hero += frame->demoted_hero;
    out->demoted_stat += frame->demoted_stat;
    if (frame->hero > 1) {
        if (!(frame->min_hero_clearance >= -1e-6 && frame->min_hero_clearance < DBL_MAX)) {
            fprintf(stderr, "Invalid HERO clearance %.9g m\n", frame->min_hero_clearance);
            return false;
        }
        out->min_clearance = fmin(out->min_clearance, frame->min_hero_clearance);
        ++out->crowd_ticks;
    }
    if (input->governor->tier == ZSS_PRESSURE_RED) {
        ++out->red_ticks;
        out->red_demotions += frame->demoted_stat;
        if (frame->hero_cap < HERO_CAP && frame->mid_cap < MID_CAP)
            ++out->shed_ticks;
    } else if (input->governor->tier == ZSS_PRESSURE_GREEN && frame->mid == MID_CAP) {
        ++out->full_green_ticks;
    }
    out->digest = hash_u64(out->digest, frame->promoted_hero);
    out->digest = hash_u64(out->digest, frame->promoted_mid);
    out->digest = hash_u64(out->digest, frame->demoted_hero);
    out->digest = hash_u64(out->digest, frame->demoted_stat);
    return true;
}

static bool run_tour(struct tour_result *out, bool verbose)
{
    /* The city (about 20 KiB) and its governor (10312 bytes) are caller
     * storage: static, so no frame approaches the 16 KiB stack limit. */
    static struct tour_city storage;
    zactorlod city;
    static zss_governor governor;
    const zss_config pressure = zss_default_config();
    const zactorlod_world world = tour_world(&storage);
    build_districts(&storage);
    if (!zss_init(&governor, &pressure) ||
        !zactorlod_init(&city, &tour_config, &world))
        return false;
    *out = (struct tour_result){
        .digest = UINT64_C(14695981039346656037), .min_clearance = INFINITY,
    };
    const double finish = DISTRICT_SPACING * (CITY_SIDE - 1);
    unsigned waypoint = 0;
    for (unsigned tick = 0; tick < TOUR_TICKS; ++tick) {
        const zactorlod_input input = {
            .player = {finish * (double)tick / (TOUR_TICKS - 1), 0.0, 0.0},
            .dt = 1.0 / 60.0, .minute = 360 + 405 * tick / (TOUR_TICKS - 1),
            .governor = &governor,
            .stimuli = storage.stimuli, .stimulus_count = CITY_DISTRICTS,
        };
        /* Inject pressure samples so the tour remains reproducible. */
        const double frame_ms = tick >= 130 && tick < 165 ? 70.0 : 12.0;
        if (!zss_step_governor(&governor, frame_ms, 57, 0) ||
            !zactorlod_step(&city, &input) || !record_tick(out, &city, &input)) {
            fprintf(stderr, "City tour failed at tick %u\n", tick + 1);
            return false;
        }
        if (verbose && tick == (TOUR_TICKS - 1) * waypoint / (CITY_SIDE - 1)) {
            printf("district=%u tick=%u time=%02u:%02u hero=%zu mid=%zu stat=%" PRIu64 "\n",
                   waypoint, tick + 1, input.minute / 60, input.minute % 60,
                   city.frame.hero, city.frame.mid, city.frame.stat);
            ++waypoint;
        }
    }
    return true;
}

#ifndef ZACTORLOD_SCENARIO_TEST
int main(void)
{
    struct tour_result tour;
    printf("%u districts, %u residents, %u ticks at 60 Hz\n",
           (unsigned)CITY_DISTRICTS, (unsigned)CITY_POPULATION, (unsigned)TOUR_TICKS);
    if (!run_tour(&tour, true)) return 1;
    printf("promoted hero=%zu mid=%zu, demoted hero=%zu stat=%zu\n",
           tour.promoted_hero, tour.promoted_mid, tour.demoted_hero, tour.demoted_stat);
    printf("red ticks=%zu, shed ticks=%zu, red stat demotions=%zu, "
           "investigating ticks=%zu, minimum clearance=%.6f m\n",
           tour.red_ticks, tour.shed_ticks, tour.red_demotions,
           tour.investigating_ticks, tour.min_clearance);
    printf("digest=%016" PRIx64 "\n", tour.digest);
    return 0;
}
#endif
