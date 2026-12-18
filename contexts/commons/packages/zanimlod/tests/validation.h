/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZANIMLOD_TEST_VALIDATION_H
#define ZANIMLOD_TEST_VALIDATION_H

static void reject_rig(const struct zal_rig *descriptor)
{
    struct zal_rig out;
    unsigned char saved[sizeof(out)];
    memset(&out, 0xa5, sizeof(out));
    memcpy(saved, &out, sizeof(saved));
    assert(zal_rig_init(&out, descriptor) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(saved, &out, sizeof(saved)) == 0);
}

static void check_invalid_rigs(void)
{
    zanim_bone bone = {.parent_idx = -1, .bind = bind};
    zanim_key keys[] = {{0, bind}, {1, bind}};
    zanim_channel channel = {keys, 2};
    const struct zal_rig descriptor = {
        .bones = &bone, .channels = &channel, .bone_count = 1,
        .tier_bones = {1, 1, 1, 1}, .duration_s = 1,
    };
    struct zal_rig rig = descriptor;
    assert(zal_rig_init(&rig, &rig) == ZCONTRACT_OK);
    reject_rig(NULL);
    rig = descriptor;
    rig.bones = NULL;
    reject_rig(&rig);
    rig = descriptor;
    rig.channels = NULL;
    reject_rig(&rig);
    rig = descriptor;
    rig.bone_count = 0;
    reject_rig(&rig);

    rig = descriptor;
    rig.duration_s = 0;
    reject_rig(&rig);
    rig.duration_s = -1;
    reject_rig(&rig);
    rig.duration_s = NAN;
    reject_rig(&rig);
    rig = descriptor;
    rig.tier_bones[0] = 2;
    reject_rig(&rig);
    rig = descriptor;
    rig.tier_bones[2] = 2;
    reject_rig(&rig);
    rig.tier_bones[2] = 0;
    reject_rig(&rig);

    bone.parent_idx = 1;
    reject_rig(&descriptor);
    bone.parent_idx = -2;
    reject_rig(&descriptor);
    bone.parent_idx = -1;
    bone.bind.r.w = 2;
    reject_rig(&descriptor);
    bone.bind = bind;

    const float invalid_times[] = {0, -0.25f, 1.25f};
    for (size_t i = 0; i < sizeof(invalid_times) / sizeof(invalid_times[0]); ++i) {
        keys[1].time = invalid_times[i];
        reject_rig(&descriptor);
    }
    keys[0].time = 0.5f;
    keys[1].time = 0.25f;
    reject_rig(&descriptor);
    keys[1].time = NAN;
    reject_rig(&descriptor);
    keys[1].time = 1;
    keys[1].pose.r.w = 2;
    reject_rig(&descriptor);
    channel.keys = NULL;
    reject_rig(&descriptor);
}

enum invalid_field { DISTANCE, COVERAGE, DT, BAND, FADE, FIRST_THRESHOLD, THRESHOLD, MIN_COVERAGE };
static void set_invalid(enum invalid_field field, double value, struct zal_config *cfg,
                        struct zal_view *view, double *dt)
{
    switch (field) {
    case DISTANCE: view->distance_m = value; break;
    case COVERAGE: view->coverage = value; break;
    case DT: *dt = value; break;
    case BAND: cfg->hysteresis = value; break;
    case FADE: cfg->blend_duration_s = value; break;
    case FIRST_THRESHOLD: cfg->tiers[0].enter_dist_m = value; break;
    case THRESHOLD: cfg->tiers[1].enter_dist_m = value; break;
    case MIN_COVERAGE: cfg->tiers[1].min_coverage = value; break;
    }
}

static void reject_frame(const struct zal_config *cfg, struct zal_actor actors[2],
                         const zanim_trs *poses, const struct zal_view views[2], double dt)
{
    struct zal_frame_stats stats = {1, 2, 3, 4, 5, 6};
    unsigned char saved_actors[2 * sizeof(*actors)], saved_stats[sizeof(stats)];
    unsigned char saved_poses[8 * BONES * sizeof(*poses)];
    memcpy(saved_actors, actors, sizeof(saved_actors));
    memcpy(saved_poses, poses, sizeof(saved_poses));
    memcpy(saved_stats, &stats, sizeof(saved_stats));
    assert(zal_step(cfg, 1, dt, actors, 2, views, 2, &stats) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(saved_actors, actors, sizeof(saved_actors)) == 0);
    assert(memcmp(saved_poses, poses, sizeof(saved_poses)) == 0);
    assert(memcmp(saved_stats, &stats, sizeof(saved_stats)) == 0);
}

static void check_invalid_values(struct zal_actor actors[2], const zanim_trs *poses)
{
    const struct {
        enum invalid_field field;
        double value;
    } cases[] = {
        {DISTANCE, NAN}, {DISTANCE, INFINITY}, {DISTANCE, -1},
        {COVERAGE, NAN}, {COVERAGE, 1.01}, {DT, NAN}, {DT, INFINITY}, {DT, -1},
        {BAND, NAN}, {BAND, INFINITY}, {BAND, -0.01}, {FADE, NAN}, {FADE, INFINITY},
        {FIRST_THRESHOLD, 0}, {THRESHOLD, NAN}, {THRESHOLD, INFINITY}, {THRESHOLD, 6}, {THRESHOLD, 5},
        {MIN_COVERAGE, NAN}, {MIN_COVERAGE, INFINITY}, {MIN_COVERAGE, 0.04},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        struct zal_config cfg = config;
        struct zal_view views[2] = {{1, 1, true}, {1, 1, false}};
        double dt = 0.01;
        set_invalid(cases[i].field, cases[i].value, &cfg, &views[1], &dt);
        reject_frame(&cfg, actors, poses, views, dt);
    }
}

static void check_invalid_buffers(const struct zal_rig *rig, struct zal_actor actors[2],
                                  const zanim_trs *poses)
{
    struct zal_rig unsealed = {
        .bones = rig->bones, .channels = rig->channels, .bone_count = BONES,
        .tier_bones = {BONES, 24, 12, 6}, .duration_s = 4,
    };
    const struct zal_view views[2] = {{1, 1, true}, {1, 1, true}};
    actors[1].rig = &unsealed;
    reject_frame(&config, actors, poses, views, .01);
    actors[1].rig = rig;
    actors[1].pose = actors[1].storage = actors[0].storage + 4 * BONES - 1;
    reject_frame(&config, actors, poses, views, .01);
    actors[1].pose = actors[1].storage = actors[0].storage;
    reject_frame(&config, actors, poses, views, .01);
    actors[1].pose = actors[1].storage = actors[0].storage + 4 * BONES;

    struct zal_frame_stats stats = {1, 2, 3, 4, 5, 6};
    actors[1].storage_capacity--;
    unsigned char saved_actors[sizeof(struct zal_actor) * 2], saved_stats[sizeof(stats)];
    unsigned char saved_poses[sizeof(zanim_trs) * 8 * BONES];
    memcpy(saved_actors, actors, sizeof(saved_actors));
    memcpy(saved_poses, poses, sizeof(saved_poses));
    memcpy(saved_stats, &stats, sizeof(saved_stats));
    assert(zal_actor_init(&actors[0], &unsealed, 1, 0, actors[0].storage, 4 * BONES)
           == ZCONTRACT_INVALID_ARG);
    assert(zal_actor_init(&actors[0], rig, 1, 0, actors[0].storage, 1) == ZCONTRACT_CAPACITY);
    assert(zal_actor_init(&actors[0], rig, 1, NAN, actors[0].storage, 4 * BONES)
           == ZCONTRACT_INVALID_ARG);
    assert(zal_actor_init(&actors[0], rig, 1, 0, NULL, 4 * BONES) == ZCONTRACT_INVALID_ARG);
    assert(zal_step(&config, 1, .01, actors, 2, views, 1, &stats) == ZCONTRACT_CAPACITY);
    assert(zal_step(&config, 1, .01, actors, 2, views, 2, &stats) == ZCONTRACT_CAPACITY);
    assert(zal_step(&config, 1, .01, NULL, 2, views, 2, &stats) == ZCONTRACT_INVALID_ARG);
    assert(zal_step(&config, 1, .01, actors, 2, NULL, 2, &stats) == ZCONTRACT_INVALID_ARG);
    assert(zal_step(&config, 1, .01, actors, 2, views, 2, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zal_step(NULL, 1, .01, actors, 2, views, 2, &stats) == ZCONTRACT_INVALID_ARG);

    assert(memcmp(saved_actors, actors, sizeof(saved_actors)) == 0);
    assert(memcmp(saved_poses, poses, sizeof(saved_poses)) == 0);
    assert(memcmp(saved_stats, &stats, sizeof(saved_stats)) == 0);
}

static void check_unordered_buffers(const struct zal_rig *rig)
{
    zanim_trs poses[3][4 * BONES];
    struct zal_actor actors[3];
    const struct zal_view views[3] = {{1, 1, true}, {1, 1, true}, {1, 1, true}};
    struct zal_frame_stats stats;
    const size_t order[] = {2, 0, 1};
    for (size_t i = 0; i < 3; ++i)
        assert(zal_actor_init(&actors[i], rig, i, 0, poses[order[i]], 4 * BONES) == ZCONTRACT_OK);
    assert(zal_step(&config, 0, .01, actors, 3, views, 3, &stats) == ZCONTRACT_OK);
    assert(stats.actors_evaluated == 3);
}

#endif
