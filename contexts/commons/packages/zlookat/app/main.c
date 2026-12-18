/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlookat/zlookat.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

#define DEG 0.01745329251994329577
#define DT (1.0 / 60)

static const zdq_pose root = {.real = {.w = 1}};

static zlookat_target point(uint64_t id, double degrees, double range, double salience)
{
    double yaw = degrees * DEG;
    return (zlookat_target){
        .id = id, .kind = ZLOOKAT_POINT, .priority = 1, .salience = salience,
        .world = {range * sin(yaw), 0, -range * cos(yaw)}
    };
}

static bool run(zlookat_state *state, zlookat_target target, unsigned frames,
                zlookat_output *out)
{
    if (zlookat_set_target(state, &target) != ZCONTRACT_OK) return false;
    for (unsigned i = 0; i < frames; ++i)
        if (zlookat_step(state, &root, DT, out) != ZCONTRACT_OK) return false;
    return true;
}

static bool saccade(zlookat_state *state)
{
    zlookat_output out;
    if (!run(state, point(1, 0, 10, 1), 1, &out)) return false;
    if (!run(state, point(1, 50, 10, 1), 6, &out)) return false;
    double first_error = out.gaze_error_rad / DEG;
    if (!run(state, point(1, 50, 10, 1), 84, &out)) return false;
    double final_error = out.gaze_error_rad / DEG;
    printf("Saccade error at 100 ms %.3f deg and at 1.5 s %.3f deg\n",
           first_error, final_error);
    return first_error < 0.5 && final_error < 0.5;
}

static bool vergence(zlookat_state *state)
{
    static const double range[] = {10, 0.5, 0.05};
    zlookat_output out;
    for (size_t i = 0; i < sizeof(range) / sizeof(*range); ++i) {
        if (!run(state, point(1, 0, range[i], 1), 75, &out)) return false;
        printf("Focus at %.2f m gives eye yaw %.3f / %.3f deg\n",
               range[i], out.eye_left.angles.yaw / DEG, out.eye_right.angles.yaw / DEG);
    }
    double expected = atan2(state->config.ipd_m / 2, 0.25);
    return fabs(out.eye_left.angles.yaw - expected) < 0.05 * DEG &&
           fabs(out.eye_right.angles.yaw + expected) < 0.05 * DEG;
}

static bool attention(zlookat_state *state)
{
    zlookat_output out;
    if (!run(state, point(1, 60, 10, 1), 60, &out)) return false;
    if (!run(state, point(1, 160, 10, 1), 1, &out)) return false;
    double first_weight = out.blend_weight;
    if (!run(state, point(1, -160, 10, 1), 90, &out)) return false;
    double last_weight = out.blend_weight;
    if (!run(state, point(1, 20, 10, 0.98), 1, &out)) return false;
    if (!run(state, point(2, -20, 10, 1), 30, &out)) return false;
    printf("Rear blend %.3f to %.3f, retained interest %" PRIu64 "\n",
           first_weight, last_weight, out.active_target_id);
    return first_weight > 0 && first_weight < 1 && last_weight == 0 && out.active_target_id == 1;
}

int main(void)
{
    static bool (*const scenarios[])(zlookat_state *) = {saccade, vergence, attention};
    zlookat_config config;
    zlookat_state state;
    if (zlookat_defaults(&config) != ZCONTRACT_OK) return 1;
    for (size_t i = 0; i < sizeof(scenarios) / sizeof(*scenarios); ++i) {
        if (zlookat_init(&state, &config, 2) != ZCONTRACT_OK || !scenarios[i](&state))
            return 1;
    }
    zlookat_output out;
    enum zcontract_err status = zlookat_step(&state, &root, -DT, &out);
    printf("Negative time rejected %s\n", status == ZCONTRACT_INVALID_ARG ? "yes" : "no");
    return status == ZCONTRACT_INVALID_ARG ? 0 : 1;
}
