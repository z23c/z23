/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static double uniform(uint64_t *s)
{
    uint64_t v = (*s += UINT64_C(0x9e3779b97f4a7c15));
    v = (v ^ (v >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    v = (v ^ (v >> 27)) * UINT64_C(0x94d049bb133111eb);
    return ((v ^ (v >> 31)) >> 12) * 0x1p-52 + 0x1p-53;
}

/* Unit-variance pole and orthogonal all-pass residual. Mixing the two
 * states gives the transverse (1 + sqrt(3)s)/(1+s)^2 shape in scaled
 * frequency. The orthogonal update preserves stationary RMS at any dt. */
static double gust(uint64_t *seed, double distance, double length, double *first,
                   double *second)
{
    double radius = sqrt(-2 * log(uniform(seed)));
    double noise = radius * cos(6.283185307179586 * uniform(seed));
    double rate = distance / length;
    double a = exp(-rate), b = sqrt(-expm1(-2 * rate));
    double old = *first;
    *first = a * old + b * noise;
    if (!second)
        return *first;
    *second = a * *second + b * (b * old - a * noise);
    return ((1 + sqrt(3)) * *first + (1 - sqrt(3)) * *second) / sqrt(8);
}

static bool wind_ok(const struct zair_wind *w)
{
    if (!w || !v_finite(w->length_m) || !v_finite(w->sigma_mps))
        return false;
    return w->length_m.x > 0 && w->length_m.y > 0 && w->length_m.z > 0
        && w->sigma_mps.x >= 0 && w->sigma_mps.y >= 0 && w->sigma_mps.z >= 0
        && isfinite(w->downdraft_mps) && w->downdraft_mps >= 0
        && isfinite(w->center_m) && isfinite(w->width_m)
        && (w->downdraft_mps == 0 || w->width_m > 0);
}

bool zair_wind_step(const struct zair_wind *w, struct zair_gust *state,
                    double h, double speed, double dt, struct zair_vec3 *out)
{
    if (!state || !out || !wind_ok(w) || !isfinite(h) || h < 0)
        return false;
    if (!(dt > 0 && speed > 0 && isfinite(dt * speed)))
        return false;
    struct zair_gust s = *state;
    struct zair_vec3 v = v_add(w->mean_mps, v_scale(w->shear_per_s, h));
    double d = dt * speed;
    v.x += w->sigma_mps.x * gust(&s.seed, d, w->length_m.x, &s.first.x, nullptr);
    v.y += w->sigma_mps.y * gust(&s.seed, d, w->length_m.y, &s.first.y, &s.lateral);
    v.z += w->sigma_mps.z * gust(&s.seed, d, w->length_m.z, &s.first.z, &s.vertical);
    if (w->downdraft_mps > 0) {
        double z = (h - w->center_m) / w->width_m;
        v.z -= w->downdraft_mps * exp(-0.5 * z * z);
    }
    if (!v_finite(v))
        return false;
    *state = s;
    *out = v;
    return true;
}
