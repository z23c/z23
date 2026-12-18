/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zchassis/zchassis.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t sample(uint64_t hash, double value)
{
    uint64_t bits = (uint64_t)llround(value * 1000);
    for (int i = 0; i < 8; ++i) {
        hash ^= bits & 255;
        hash *= UINT64_C(1099511628211);
        bits >>= 8;
    }
    return hash;
}

static bool exercise_controls(void)
{
    struct zchassis_coupe c = zchassis_sports_coupe();
    struct zchassis_motion aided = zchassis_start(&c, 0), raw = aided;
    struct zchassis_controls in = {.pedals = {.throttle = 1, .surface = ZC_ICE}};
    if (!zchassis_run(&c, &in, &aided, .05, &aided))
        return false;
    c.tcs = false;
    if (!zchassis_run(&c, &in, &raw, .05, &raw) || raw.body.slip[2] <= aided.body.slip[2])
        return false;
    c.automatic = false;
    c.layout = ZC_FWD;
    in.shift = -1;
    in.pedals.surface = ZC_DRY;
    raw = zchassis_start(&c, 0);
    if (!zchassis_run(&c, &in, &raw, .01, &raw) || raw.gear != 0)
        return false;
    if (!zchassis_run(&c, &in, &raw, .05, &raw) || raw.body.vx >= 0 || raw.drive[2] != 0)
        return false;
    c.layout = ZC_AWD;
    raw = zchassis_start(&c, 10);
    in.shift = 0;
    if (!zchassis_run(&c, &in, &raw, .05, &raw))
        return false;
    return raw.drive[0] > 0 && raw.drive[2] > 0;
}

static bool demonstrate_stability(void)
{
    struct zchassis_coupe c = zchassis_sports_coupe();
    struct zchassis_controls in = {0};
    struct zchassis_motion s = zchassis_start(&c, 20);
    s.body.yaw_rate = .4;
    struct zchassis_motion raw = s;
    if (!zchassis_run(&c, &in, &s, .001, &s))
        return false;
    c.esc = false;
    if (!zchassis_run(&c, &in, &raw, .001, &raw))
        return false;
    return s.body.brake_torque[1] > 0 && raw.body.brake_torque[1] == 0
        && s.body.yaw_rate < raw.body.yaw_rate;
}

int main(void)
{
    if (!exercise_controls() || !demonstrate_stability())
        return 1;
    struct zchassis_coupe coupe = zchassis_sports_coupe();
    uint64_t hash = UINT64_C(14695981039346656037);
    for (int surface = ZC_DRY; surface <= ZC_ICE; ++surface) {
        struct zchassis_controls in = {.pedals = {.brake = 1, .surface = surface}};
        struct zchassis_motion s = zchassis_start(&coupe, 30);
        for (int j = 0; j < 3000 && s.body.vx > 0; ++j) {
            if (!zchassis_run(&coupe, &in, &s, .01, &s))
                return 1;
            hash = sample(sample(hash, s.body.x), s.body.vx);
            for (int i = 0; i < 4; ++i)
                hash = sample(sample(hash, s.body.slip[i]), s.body.rotor[i]);
        }
        if (s.body.vx != 0)
            return 1;
        static const char *const names[] = {"dry", "wet", "gravel", "ice"};
        printf("%s stop %.2f m, front rotor %.1f C\n", names[surface], s.body.x, s.body.rotor[0]);
    }
    struct zchassis_motion motion = zchassis_start(&coupe, 0);
    struct zchassis_controls controls = {.pedals.throttle = 1};
    int ticks = 0;
    while (motion.body.vx < 27.8 && ticks < 650) {
        if (!zchassis_run(&coupe, &controls, &motion, .01, &motion))
            return 1;
        ++ticks;
        hash = sample(sample(hash, motion.rpm), motion.body.vx);
    }
    if (motion.body.vx < 27.8 || motion.gear != 3)
        return 1;
    printf("coupe 0-100 km/h %.2f s, gear %d\n", ticks * .01, motion.gear);
    printf("FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}
