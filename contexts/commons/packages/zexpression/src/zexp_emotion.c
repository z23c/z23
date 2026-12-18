/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zexp_internal.h"

#include <math.h>

enum { MOUTH_N = 9, VISEME_N = 8 };

/* Rows are jaw, lips-part, funnel, pucker, press, tighten, stretch,
   lower lip, upper lip. Columns follow the viseme enum order. */
static const double MOUTH[MOUTH_N][VISEME_N] = {
    {0.00, 0.82, 0.20, 0.38, 0.00, 0.14, 0.10, 0.22},
    {0.00, 0.70, 0.35, 0.20, 0.00, 0.25, 0.12, 0.40},
    {0.00, 0.10, 0.00, 0.85, 0.00, 0.00, 0.00, 0.05},
    {0.00, 0.00, 0.00, 0.55, 0.00, 0.00, 0.00, 0.00},
    {0.15, 0.00, 0.00, 0.00, 0.90, 0.00, 0.05, 0.00},
    {0.00, 0.00, 0.05, 0.00, 0.20, 0.10, 0.70, 0.05},
    {0.00, 0.05, 0.75, 0.00, 0.00, 0.15, 0.25, 0.10},
    {0.00, 0.08, 0.05, 0.05, 0.00, 0.65, 0.08, 0.35},
    {0.00, 0.15, 0.10, 0.12, 0.05, 0.20, 0.06, 0.08}
};

static const int MOUTH_AU[MOUTH_N] = {
    ZFAC_JAW_OPEN, ZFAC_LIPS_PART, ZFAC_FUNNEL, ZFAC_PUCKER, ZFAC_LIP_PRESS,
    ZFAC_LIP_TIGHTEN, ZFAC_LIP_STRETCH, ZFAC_LOWER_LIP, ZFAC_UPPER_LIP
};

static const int MICRO_AU[3] = {
    ZFAC_DIMPLE_L, ZFAC_CHEEK_PUFF, ZFAC_DIMPLE_R
};

static double speech_weight(const double *vis, int row)
{
    double sum = 0.0;
    int i;
    for (i = 0; i < VISEME_N; ++i)
        sum += MOUTH[row][i] * vis[i];
    return zexp_clamp(sum, 0.0, 1.0);
}

static void fill_goals(enum zfac_emotion emotion, const double *vis, double *goal)
{
    zfac_pose preset = zfac_preset(emotion);
    int i;
    for (i = 0; i < ZFAC_AU_COUNT; ++i)
        goal[i] = preset.w[i];
    for (i = 0; i < MOUTH_N; ++i) {
        double base = goal[MOUTH_AU[i]];
        double speech = speech_weight(vis, i);
        goal[MOUTH_AU[i]] = base + (1.0 - base) * speech;
    }
}

static double rate_for(int au)
{
    int i;
    for (i = 0; i < MOUTH_N; ++i)
        if (MOUTH_AU[i] == au)
            return 32.0;
    return 8.0;
}

static void spring_goals(zexp_actor *actor, const double *goal, double dt)
{
    int i;
    for (i = 0; i < ZFAC_AU_COUNT; ++i)
        zexp_spring(&actor->au[i], &actor->au_v[i], goal[i], rate_for(i), dt);
}

static void micro_impulse(zexp_actor *actor, double dt)
{
    int slot;
    int au;
    actor->micro_age += dt;
    if (actor->micro_age >= 2.5) {
        actor->micro_age = 0.0;
        actor->micro = 0.04;
        actor->micro_slot = (uint8_t)((actor->micro_slot + 1u) % 3u);
    }
    actor->micro *= exp(-7.0 * dt);
    slot = (int)(actor->micro_slot % 3u);
    au = MICRO_AU[slot];
    actor->au[au] = zexp_clamp(actor->au[au] + actor->micro, 0.0, 1.0);
}

int zexp_emotion_step(zexp_actor *actor, enum zfac_emotion emotion, double dt,
                      const zb_cue *cues, size_t cue_count)
{
    double vis[ZFAC_VISEME_COUNT];
    double goal[ZFAC_AU_COUNT];
    if (!zb_visemes(cues, cue_count, actor->time, vis, ZFAC_VISEME_COUNT))
        return ZEXP_ERR_VALUE;
    fill_goals(emotion, vis, goal);
    spring_goals(actor, goal, dt);
    micro_impulse(actor, dt);
    return ZEXP_OK;
}
