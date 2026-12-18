/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#define ZACTORLOD_SCENARIO_TEST
#include "../app/main.c"

#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Line %d failed: %s\n", __LINE__, #condition); \
        return false; \
    } \
} while (0)

static bool test_tour(void)
{
    struct tour_result first, replay;
    CHECK(run_tour(&first, false));
    CHECK(run_tour(&replay, false));
    CHECK(first.digest == replay.digest);
    printf("tour digest=%016" PRIx64 "\n", first.digest);

    const uint64_t expected_activities = (UINT64_C(1) << ZACTORLOD_HOME) |
        (UINT64_C(1) << ZACTORLOD_COMMUTING) |
        (UINT64_C(1) << ZACTORLOD_WORKING) |
        (UINT64_C(1) << ZACTORLOD_SHOPPING);
    CHECK(first.activities == expected_activities);
    CHECK(first.promoted_hero > 0 && first.promoted_mid > 0);
    CHECK(first.demoted_hero > 0 && first.demoted_stat > 0);
    CHECK(first.full_green_ticks > 0);
    CHECK(first.red_ticks > 0 && first.shed_ticks == first.red_ticks);
    CHECK(first.red_demotions > 0);
    CHECK(first.investigating_ticks > 0);
    CHECK(first.detected_modalities == (ZPER_SIGHT | ZPER_SOUND));
    CHECK(first.crowd_ticks > 0 && first.min_clearance >= -1e-6);
    CHECK(first.digest == UINT64_C(0xb146693a672cff4e));
    return true;
}

static bool move_player(zactorlod *city, zactorlod_input *input, double x,
                        zactorlod_tier expected)
{
    input->player.x = x;
    CHECK(zactorlod_step(city, input));
    CHECK(city->frame.hero + city->frame.mid + city->frame.stat == 1);
    CHECK(city->frame.hero == (size_t)(expected == ZACTORLOD_HERO));
    CHECK(city->frame.mid == (size_t)(expected == ZACTORLOD_MID));
    CHECK(city->frame.stat == (uint64_t)(expected == ZACTORLOD_STAT));
    if (expected != ZACTORLOD_STAT) CHECK(city->world.actors[0].id == 1);
    return true;
}

static bool oscillate(zactorlod *city, zactorlod_input *input,
                      double boundary, zactorlod_tier tier)
{
    for (unsigned tick = 0; tick < 32; ++tick) {
        const double offset = tick % 2 == 0 ? -2.0 : 2.0;
        CHECK(move_player(city, input, boundary + offset, tier));
        CHECK(city->frame.promoted_hero == 0 && city->frame.promoted_mid == 0);
        CHECK(city->frame.demoted_hero == 0 && city->frame.demoted_stat == 0);
    }
    return true;
}

static bool test_stimulus(zactorlod *city, zactorlod_input *input)
{
    const zactorlod_actor *actor = &city->world.actors[0];
    CHECK(actor->action == ZACTORLOD_FOLLOW && actor->sensed == 0);
    const zper_stimulus stimulus = {
        .entity_id = 2, .tags = 1, .pos = {3.0f, 0.0f, 0.0f}, .src_db = 95.0f,
    };
    input->stimuli = &stimulus;
    input->stimulus_count = 1;
    CHECK(zactorlod_step(city, input));
    CHECK(actor->sensed == (ZPER_SIGHT | ZPER_SOUND));
    CHECK(actor->action == ZACTORLOD_INVESTIGATE && actor->velocity.x > 0);
    const zper_aabb occluder = {
        .min = {1.0f, -1.0f, -1.0f}, .max = {2.0f, 1.0f, 1.0f}, .solid = true,
    };
    input->occluders = &occluder;
    input->occluder_count = 1;
    CHECK(zactorlod_step(city, input));
    CHECK(actor->sensed == ZPER_SOUND && actor->action == ZACTORLOD_INVESTIGATE);
    input->occluders = NULL;
    input->occluder_count = 0;
    input->stimuli = NULL;
    input->stimulus_count = 0;
    CHECK(zactorlod_step(city, input));
    CHECK(actor->action == ZACTORLOD_FOLLOW && actor->sensed == 0);
    return true;
}

static bool test_rejections(zactorlod *city, const zactorlod_input *input)
{
    unsigned char saved_city[sizeof *city];
    unsigned char saved_actors[2 * sizeof *city->world.actors];
    unsigned char saved_ledger[sizeof *city->world.ledger];
    memcpy(saved_city, city, sizeof saved_city);
    memcpy(saved_actors, city->world.actors, sizeof saved_actors);
    memcpy(saved_ledger, city->world.ledger, sizeof saved_ledger);

    zactorlod_input bad = *input;
    bad.dt = NAN;
    CHECK(!zactorlod_step(city, &bad));
    bad.dt = 1.0 / 29.0;
    CHECK(!zactorlod_step(city, &bad));
    bad = *input;
    bad.minute = 1440;
    CHECK(!zactorlod_step(city, &bad));
    bad = *input;
    bad.stimulus_count = 1;
    CHECK(!zactorlod_step(city, &bad));
    bad.stimuli = (const void *)city->world.actors;
    CHECK(!zactorlod_step(city, &bad));

    const zactorlod_config config = city->config;
    zactorlod_world world = city->world;
    world.next = (void *)world.crowd;
    CHECK(!zactorlod_init(city, &config, &world));
    CHECK(memcmp(saved_city, city, sizeof saved_city) == 0);
    CHECK(memcmp(saved_actors, city->world.actors, sizeof saved_actors) == 0);
    CHECK(memcmp(saved_ledger, city->world.ledger, sizeof saved_ledger) == 0);
    return true;
}

static bool test_hysteresis(void)
{
    const zactorlod_district district = {.population = {1, 0, 0, 0}};
    zactorlod_actor actors[2];
    zactorlod_ledger ledger = {0};
    zcrowdsim_agent crowd[2];
    zcrowdsim_vec next[2];
    zcrowdsim_plane planes[2];
    zactorlod city;

    const zactorlod_config config = {
        .hero_enter = 24.0, .hero_exit = 34.0,
        .mid_enter = 60.0, .mid_exit = 74.0,
        .hero_cap = 1, .mid_cap = 1, .admit_per_tick = 1,
    };
    const zactorlod_world world = {
        .districts = &district, .district_count = 1, .actors = actors,
        .actor_capacity = 2, .ledger = &ledger, .crowd = crowd, .next = next,
        .planes = planes, .plane_capacity = 2,
    };
    /* A governor is 10312 bytes and a tour city about 20 KiB: both live in
     * static storage so no test frame approaches the 16 KiB stack limit. */
    static zss_governor governor;
    const zss_config pressure = zss_default_config();
    zactorlod_input input = {.dt = 1.0 / 60.0, .minute = 360, .governor = &governor};

    CHECK(zss_init(&governor, &pressure));
    CHECK(zactorlod_init(&city, &config, &world));
    CHECK(move_player(&city, &input, 0.0, ZACTORLOD_MID));
    CHECK(move_player(&city, &input, 0.0, ZACTORLOD_HERO));
    CHECK(oscillate(&city, &input, 24.0, ZACTORLOD_HERO));
    CHECK(move_player(&city, &input, 48.0, ZACTORLOD_MID));
    CHECK(oscillate(&city, &input, 34.0, ZACTORLOD_MID));
    CHECK(oscillate(&city, &input, 60.0, ZACTORLOD_MID));
    CHECK(move_player(&city, &input, 5000.0, ZACTORLOD_STAT));
    CHECK(oscillate(&city, &input, 74.0, ZACTORLOD_STAT));
    CHECK(move_player(&city, &input, 48.0, ZACTORLOD_MID));
    CHECK(move_player(&city, &input, 0.0, ZACTORLOD_HERO));
    CHECK(test_stimulus(&city, &input));
    CHECK(test_rejections(&city, &input));
    return true;
}

static bool test_schedule(void)
{
    static const struct {
        unsigned minute;
        size_t district;
        zactorlod_activity activity;
    } cases[] = {
        {450, 0, ZACTORLOD_HOME},
        {465, 0, ZACTORLOD_COMMUTING},
        {497, 1, ZACTORLOD_COMMUTING},
        {525, 1, ZACTORLOD_WORKING},
        {765, 2, ZACTORLOD_SHOPPING},
        {825, 1, ZACTORLOD_WORKING},
        {1096, 3, ZACTORLOD_COMMUTING},
        {1125, 3, ZACTORLOD_LEISURE},
        {1245, 0, ZACTORLOD_HOME},
    };
    static struct tour_city storage;
    zactorlod city;
    static zss_governor governor;
    const zss_config pressure = zss_default_config();
    zactorlod_world world = tour_world(&storage);
    world.district_count = 4;
    storage.districts[0] = (zactorlod_district){
        .work = 1, .shopping = 2, .leisure = 3, .population = {0, 0, 0, 1},
    };
    for (size_t d = 1; d < world.district_count; ++d)
        storage.districts[d] = (zactorlod_district){.center = {52.0 * (double)d, 0.0, 0.0}};
    CHECK(zss_init(&governor, &pressure));
    CHECK(zactorlod_init(&city, &tour_config, &world));
    zactorlod_input input = {
        .dt = 1.0 / 60.0, .governor = &governor, .player = {-200.0, 0.0, 0.0},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        input.minute = cases[i].minute;
        CHECK(zactorlod_step(&city, &input));
        CHECK(city.frame.stat == 1 && city.frame.hero == 0 && city.frame.mid == 0);
        CHECK(storage.ledger[cases[i].district].activity[3][cases[i].activity] == 1);
    }
    return true;
}

static bool test_pressure(void)
{
    static struct tour_city storage;
    zactorlod city;
    static zss_governor governor;
    const zss_config pressure = zss_default_config();
    const zactorlod_world world = tour_world(&storage);
    const zactorlod_input input = {.dt = 1.0 / 60.0, .minute = 360, .governor = &governor};
    build_districts(&storage);
    CHECK(zss_init(&governor, &pressure));
    CHECK(zactorlod_init(&city, &tour_config, &world));
    for (unsigned tick = 0; tick < 24; ++tick)
        CHECK(zactorlod_step(&city, &input));
    CHECK(city.frame.hero == HERO_CAP && city.frame.mid == MID_CAP);
    const uint64_t green_stat = city.frame.stat;
    for (unsigned tick = 0; tick < 12 && governor.tier != ZSS_PRESSURE_RED; ++tick) {
        CHECK(zss_step_governor(&governor, 80.0, ACTOR_CAP, 0));
        CHECK(zactorlod_step(&city, &input));
    }
    CHECK(governor.tier == ZSS_PRESSURE_RED);
    CHECK(city.frame.hero < HERO_CAP && city.frame.mid < MID_CAP);
    CHECK(city.frame.stat > green_stat && city.frame.demoted_stat > 0);
    CHECK(city.frame.stat + city.frame.hero + city.frame.mid == CITY_POPULATION);
    return true;
}

static const zactorlod_actor *find_actor(const zactorlod *city, uint64_t id)
{
    for (size_t i = 0; i < city->world.actor_capacity; ++i)
        if (city->world.actors[i].id == id) return &city->world.actors[i];
    return NULL;
}

static bool test_full_mid_admission(void)
{
    const zactorlod_district districts[2] = {
        {.center = {30.0, 0.0, 0.0}, .population = {1, 0, 0, 0}},
        {.center = {70.0, 0.0, 0.0}, .population = {1, 0, 0, 0}},
    };
    zactorlod_actor actors[2];
    zactorlod_ledger ledger[2];
    zcrowdsim_agent crowd[2];
    zcrowdsim_vec next[2];
    zcrowdsim_plane planes[2];
    zactorlod city;
    static zss_governor governor;
    const zss_config pressure = zss_default_config();
    const zactorlod_config config = {
        .hero_enter = 5.0, .hero_exit = 10.0, .mid_enter = 40.0, .mid_exit = 60.0,
        .hero_cap = 1, .mid_cap = 1, .admit_per_tick = 1,
    };
    const zactorlod_world world = {
        .districts = districts, .district_count = 2, .actors = actors, .actor_capacity = 2,
        .ledger = ledger, .crowd = crowd, .next = next, .planes = planes, .plane_capacity = 2,
    };
    zactorlod_input input = {.dt = 1.0 / 60.0, .minute = 360, .governor = &governor};
    CHECK(zss_init(&governor, &pressure));
    CHECK(zactorlod_init(&city, &config, &world));
    CHECK(zactorlod_step(&city, &input));
    CHECK(find_actor(&city, 1) && city.frame.mid == 1 && city.frame.hero == 0);
    input.player.x = 70;
    CHECK(zactorlod_step(&city, &input));
    CHECK(!find_actor(&city, 1) && find_actor(&city, 2));
    CHECK(city.frame.mid == 1 && city.frame.hero == 0);
    CHECK(ledger[0].cohort[0].stat == 1 && ledger[1].cohort[0].stat == 0);
    CHECK(zactorlod_step(&city, &input));
    const zactorlod_actor *hero = find_actor(&city, 2);
    CHECK(hero && hero->tier == ZACTORLOD_HERO);
    CHECK(city.frame.hero == 1 && city.frame.mid == 1);
    CHECK(city.frame.stat == 0);
    return true;
}

int main(void)
{
    const bool tour = test_tour();
    const bool hysteresis = test_hysteresis();
    const bool schedule = test_schedule();
    const bool pressure = test_pressure();
    const bool admission = test_full_mid_admission();
    return tour && hysteresis && schedule && pressure && admission ? 0 : 1;
}
