/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztriplanar/ztriplanar.h"

#include <math.h>

typedef struct zcontract_vec3d vec3;

static uint64_t mix_bits(uint64_t x)
{
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static uint64_t cell_key(double cell)
{
    uint64_t magnitude = (uint64_t)fmod(fabs(cell), 0x1p63);
    return cell < 0.0 ? UINT64_C(0) - magnitude : magnitude;
}

static void jitter_plane(ztp_uv uv, uint64_t seed, ztp_tap taps[ZTP_TAPS])
{
    double x = uv.u * 0.25, y = uv.v * 0.25;
    double ix = floor(x), iy = floor(y);
    double u = x - ix, v = y - iy;
    u = u * u * (3.0 - 2.0 * u);
    v = v * v * (3.0 - 2.0 * v);
    const double wx[] = {1.0 - u, u}, wy[] = {1.0 - v, v};
    uint64_t key_x = cell_key(ix), key_y = cell_key(iy);
    for (unsigned j = 0; j < 2; ++j) {
        for (unsigned i = 0; i < 2; ++i) {
            uint64_t h = mix_bits(seed ^ mix_bits(key_x + i) ^
                                  mix_bits(key_y + j + UINT64_C(0x9e3779b97f4a7c15)));
            double du = (double)(h & UINT64_C(0xffffff)) * 0x1p-24 - 0.5;
            double dv = (double)(h >> 40) * 0x1p-24 - 0.5;
            taps[2 * j + i] = (ztp_tap){{uv.u + du, uv.v + dv}, wx[i] * wy[j]};
        }
    }
}

bool ztp_eval_stochastic(const vec3 *position, const vec3 *normal,
                         double tiling_per_m, uint64_t seed, ztp_stochastic *out)
{
    ztp_stochastic result;
    if (!out || !ztp_project_uv(position, normal, tiling_per_m, &result.projection))
        return false;
    for (unsigned i = 0; i < ZTP_AXES; ++i)
        jitter_plane(result.projection.axis[i].uv, seed ^ mix_bits(i), result.taps[i]);
    *out = result;
    return true;
}
