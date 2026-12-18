/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zchoreo/zchoreo.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static const char *CAMERA_NAME[ZCH_SHOT_COUNT] = {
    "WIDE", "OVER_SHOULDER", "CLOSEUP_FACE", "LOW_ACTION",
};

static const char *CLIP_NAME[ZCH_CLIP_COUNT] = {
    "IDLE_BREATHE", "DANCE_GROOVE", "DANCE_WAVE", "DANCE_SPIN", "DANCE_VICTORY",
    "KATA_GUARD", "KATA_KICK", "KATA_SLASH", "BOW_GREET",
};

/* Three shots in six seconds: greet, groove and spin, then a low-angle slash. */
static zch_status build_movie(zch_movie *m)
{
    static const char hello[] = "HELLO THERE";
    static const char ha[] = "HA!";
    zch_status st = zch_movie_init(m);
    zch_cue c;

    if (st != ZCH_OK) return st;
    memset(&c, 0, sizeof c);
    c = (zch_cue){0, 2000, ZCH_CLIP_BOW_GREET, 120, ZCH_SHOT_WIDE, 1,
                  hello, sizeof hello - 1, ZCH_BUBBLE_SPEECH, 10, 500};
    if ((st = zch_movie_add_cue(m, &c)) != ZCH_OK) return st;
    c = (zch_cue){2000, 2000, ZCH_CLIP_DANCE_GROOVE, 120, ZCH_SHOT_OVER_SHOULDER, 2,
                  NULL, 0, ZCH_BUBBLE_SPEECH, 0, 0};
    if ((st = zch_movie_add_cue(m, &c)) != ZCH_OK) return st;
    c = (zch_cue){4000, 1000, ZCH_CLIP_DANCE_SPIN, 120, ZCH_SHOT_OVER_SHOULDER, 2,
                  NULL, 0, ZCH_BUBBLE_SPEECH, 0, 0};
    if ((st = zch_movie_add_cue(m, &c)) != ZCH_OK) return st;
    c = (zch_cue){5000, 1000, ZCH_CLIP_KATA_SLASH, 120, ZCH_SHOT_LOW_ACTION, 3,
                  ha, sizeof ha - 1, ZCH_BUBBLE_SHOUT, 30, 0};
    return zch_movie_add_cue(m, &c);
}

int main(void)
{
    zch_movie m;
    zch_status st = build_movie(&m);
    if (st != ZCH_OK) {
        fprintf(stderr, "zchoreo: movie build refused (status %d)\n", (int)st);
        return 1;
    }
    printf("t_ms cue camera clip visible_chars scale_milli alpha_milli\n");
    for (uint32_t t = 0; t < m.end_ms; t += 500) {
        zch_frame f;
        st = zch_movie_sample(&m, t, &f);
        if (st != ZCH_OK) {
            fprintf(stderr, "zchoreo: sample at %" PRIu32 " refused (status %d)\n", t, (int)st);
            return 1;
        }
        printf("%" PRIu32 " %" PRIu32 " %s %s %zu %" PRIu32 " %" PRIu32 "\n", t, f.cue_index, CAMERA_NAME[f.camera],
               CLIP_NAME[f.clip], f.bubble.visible_chars, f.bubble.scale_milli,
               f.bubble.alpha_milli);
    }
    return 0;
}
