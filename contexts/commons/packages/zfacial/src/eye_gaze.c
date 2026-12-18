// SPDX-License-Identifier: Apache-2.0
#include "zfac_internal.h"

static bool direction(zfac_vec a, zfac_vec b, double *yaw, double *pitch)
{
    double x = b.x - a.x, y = b.y - a.y, z = b.z - a.z;
    if (!isfinite(x) || !isfinite(y) || !isfinite(z))
        return false;
    double scale = fmax(fabs(x), fmax(fabs(y), fabs(z)));
    if (scale == 0)
        return false;
    double radius = hypot(x / scale, z / scale);
    const double degrees = 57.29577951308232;
    *yaw = radius == 0 ? 0 : atan2(x, z) * degrees;
    *pitch = atan2(y / scale, radius) * degrees;
    return true;
}

// Rapid target acquisition in world angles. Subtract head motion below
// so the line of sight remains stable throughout the slower neck turn.
static double acquire(double current, double target, double dt)
{
    double error = target - current;
    return current + zfac_limit(error * -expm1(-65 * dt), 850 * dt);
}

static double blink_at(double time)
{
    double phase = fmod(time, 3.7);
    if (phase < 3.5)
        return 0;
    double t = phase < 3.57 ? (phase - 3.5) / .07 : (3.7 - phase) / .13;
    t = fmin(1, fmax(0, t));
    return t * t * (3 - 2 * t);
}

bool zfac_track(zfac_gaze *g, zfac_vec origin, zfac_vec target, double dt)
{
    double yaw, pitch;
    if (!g || !(dt > 0 && dt <= 1) || !direction(origin, target, &yaw, &pitch))
        return false;
    // Hold the chosen side near the rear seam until the target clears it.
    if (fabs(yaw) > 170 && fabs(g->fixation_yaw) > 160)
        yaw = copysign(fabs(yaw), g->fixation_yaw);
    g->time += dt;
    g->blink = blink_at(g->time);
    zfac_damp(&g->head_yaw, &g->yaw_speed, zfac_limit(.75 * yaw, 65), 9, dt);
    zfac_damp(&g->head_pitch, &g->pitch_speed, zfac_limit(.7 * pitch, 35), 9, dt);
    g->head_yaw = zfac_limit(g->head_yaw, 65);
    g->head_pitch = zfac_limit(g->head_pitch, 35);

    double t = g->time;
    double dx = .12 * tanh(8 * sin(9 * t)) + .035 * sin(41 * t);
    double dy = .08 * tanh(7 * sin(13 * t)) + .025 * sin(37 * t);
    g->fixation_yaw = acquire(g->fixation_yaw, yaw + dx, dt);
    g->fixation_pitch = acquire(g->fixation_pitch, pitch + dy, dt);
    g->eye_yaw = zfac_limit(g->fixation_yaw - g->head_yaw, 35);
    g->eye_pitch = zfac_limit(g->fixation_pitch - g->head_pitch, 25);
    return true;
}
