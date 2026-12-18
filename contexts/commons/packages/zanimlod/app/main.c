/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zanimlod/zanimlod.h"

#include <stdio.h>
#include <stdlib.h>

enum { ACTORS = 1024, BONES = 48, FRAMES = 60 };

static zanim_bone skeleton[BONES];
static zanim_channel channels[BONES];
static struct zal_actor actors[ACTORS];
static struct zal_view views[ACTORS];
static zanim_trs poses[ACTORS][4 * BONES];

static enum zcontract_err prepare_crowd(struct zal_rig *rig)
{
    const zanim_trs bind = {{0, 0, 0}, {0, 0, 0, 1}, {1, 1, 1}};
    static const zanim_key keys[] = {
        {0, {{0, 0, 0}, {0, 0, 0, 1}, {1, 1, 1}}},
        {1, {{0, 0.1f, 0}, {0, 0, 0.38268343f, 0.92387953f}, {1, 1, 1}}},
    };
    for (int i = 0; i < BONES; ++i) {
        skeleton[i] = (zanim_bone){i - 1, bind};
        channels[i] = (zanim_channel){keys, 2};
    }
    const struct zal_rig description = {
        .bones = skeleton, .channels = channels, .bone_count = BONES,
        .tier_bones = {BONES, 24, 12, 6}, .duration_s = 2,
    };
    enum zcontract_err error = zal_rig_init(rig, &description);
    if (error != ZCONTRACT_OK)
        return error;
    for (size_t i = 0; i < ACTORS; ++i) {
        const double distance = 2.0 + 248.0 * (double)i / (ACTORS - 1);
        views[i] = (struct zal_view){distance, 2.0 / distance, i % 11 != 0};
        error = zal_actor_init(&actors[i], rig, i, (double)(i % 64) / 32,
                               poses[i], 4 * BONES);
        if (error != ZCONTRACT_OK)
            return error;
    }
    return ZCONTRACT_OK;
}

int main(void)
{
    const struct zal_config config = {
        .tiers = {{8, .2}, {25, .07}, {85, .02}, {200, .009}},
        .hysteresis = .2, .blend_duration_s = .2, .near_ik = false,
    };
    struct zal_rig rig;
    enum zcontract_err error = prepare_crowd(&rig);
    if (error != ZCONTRACT_OK) {
        fprintf(stderr, "Crowd initialization failed (%d)\n", (int)error);
        return EXIT_FAILURE;
    }

    size_t total = 0, full = 0, peak = 0;
    struct zal_frame_stats stats;
    for (uint64_t frame = 0; frame < FRAMES; ++frame) {
        error = zal_step(&config, frame, 1.0 / 60, actors, ACTORS, views, ACTORS, &stats);
        if (error != ZCONTRACT_OK) {
            fprintf(stderr, "Animation frame failed (%d)\n", (int)error);
            return EXIT_FAILURE;
        }
        total += stats.bones_evaluated;
        full += stats.bones_full_equivalent;
        if (stats.actors_evaluated > peak)
            peak = stats.actors_evaluated;
    }
    printf("%d actors, %d frames, %zu culled, peak %zu evaluated actors per frame\n",
           ACTORS, FRAMES, stats.actors_culled, peak);
    printf("%zu / %zu bone evaluations (%.1f%% reduction)\n",
           total, full, 100.0 * (1.0 - (double)total / (double)full));
    return EXIT_SUCCESS;
}
