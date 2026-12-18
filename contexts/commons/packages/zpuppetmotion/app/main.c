/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: walk up a step, turn and wave at a world-space target. */
#include "zpuppetmotion/zpuppetmotion.h"

#include <stdio.h>
#include <string.h>

static int selftest(void)
{
    struct zpm_state s;
    struct zpm_input i = {.move_z = 1.4f, .look_target = {2, 1, 6}};
    struct zpm_pose p;
    if (!zpm_init(&s))
        return 1;
    for (int t = 0; t < 180; ++t) {
        if (t == 90) {
            i.move_z = 0;
            i.body_yaw = .3f;
            i.ground_y_left = .08f;
            i.has_look_target = true;
            i.gesture = ZPM_GESTURE_WAVE;
            i.emotion = ZPM_EMOTION_HAPPY;
            i.emotion_weight = .9f;
        }
        i.root_pos[2] += i.move_z / 60;
        if (!zpm_step(&s, &i, 1.f / 60, &p))
            return 1;
    }
    uint64_t digest = zpm_pose_digest(&p);
    if (!digest || p.knee_flex[0] <= p.knee_flex[1] || p.smile < .8f)
        return 1;
    return printf("ok: digest=%016llx knees=%.3f,%.3f smile=%.2f\n", (unsigned long long)digest,
                  p.knee_flex[0], p.knee_flex[1], p.smile) < 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    fprintf(stderr, "usage: zpuppetmotion selftest\n");
    return 2;
}
