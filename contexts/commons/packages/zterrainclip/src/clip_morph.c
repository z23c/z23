/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztc_internal.h"

static struct zterrainclip_sample resident(const struct zterrainclip *clip, unsigned level,
                                            int64_t x, int64_t z)
{
    unsigned n = clip->config.grid_size;
    return clip->resident[(size_t)level * n * n + ztc_slot(n, x, z)];
}

static double lerp(double a, double b, double t)
{
    return (1.0 - t) * a + t * b;
}

static struct zterrainclip_sample blend(struct zterrainclip_sample a,
                                        struct zterrainclip_sample b, double t)
{
    return (struct zterrainclip_sample){
        lerp(a.height, b.height, t),
        {lerp(a.normal.x, b.normal.x, t), lerp(a.normal.y, b.normal.y, t),
         lerp(a.normal.z, b.normal.z, t)},
    };
}

static struct zterrainclip_sample parent_sample(const struct zterrainclip *clip, unsigned level,
                                                int64_t x, int64_t z)
{
    /* Floor division works across zero. Both finer boundaries have even grid
     * coordinates, so their parent interpolation runs along a coarse edge. */
    int64_t bx = x % 2 != 0, bz = z % 2 != 0;
    x = (x - bx) / 2;
    z = (z - bz) / 2;
    struct zterrainclip_sample a = resident(clip, level, x, z);
    if (bx) a = blend(a, resident(clip, level, x + 1, z), 0.5);
    if (!bz) return a;
    struct zterrainclip_sample b = resident(clip, level, x, z + 1);
    if (bx) b = blend(b, resident(clip, level, x + 1, z + 1), 0.5);
    return blend(a, b, 0.5);
}

static double weight(unsigned n, unsigned x, unsigned z)
{
    double radius = (n - 1u) * 0.5;
    double distance = fmax(fabs(x - radius), fabs(z - radius));
    double band = radius * 0.1;
    return fmax(0.0, 1.0 - (radius - distance) / band);
}

struct zterrainclip_surface ztc_morph(const struct zterrainclip *clip, unsigned level,
                                     unsigned x, unsigned z)
{
    struct zterrainclip_level l = clip->levels[level];
    int64_t gx = l.origin_x + x, gz = l.origin_z + z;
    struct zterrainclip_sample s = resident(clip, level, gx, gz);
    double alpha = 0;
    if (level + 1u < clip->config.level_count)
        alpha = weight(clip->config.grid_size, x, z);
    if (alpha > 0) {
        struct zterrainclip_sample parent = parent_sample(clip, level + 1u, gx, gz);
        s = alpha == 1 ? parent : blend(s, parent, alpha);
        if (alpha != 1 || gx % 2 || gz % 2)
            s.normal = ztc_normal(s.normal.x, s.normal.y, s.normal.z);
    }
    return (struct zterrainclip_surface){s.height, alpha, s.normal, level};
}

enum zcontract_err zterrainclip_grid_sample(const struct zterrainclip *clip, unsigned level,
                                           unsigned x, unsigned z,
                                           struct zterrainclip_surface *out)
{
    if (!ztc_ready(clip) || !ztc_output(clip, out, sizeof *out)) return ZCONTRACT_INVALID_ARG;
    if (level >= clip->config.level_count || x >= clip->config.grid_size ||
        z >= clip->config.grid_size)
        return ZCONTRACT_OUT_OF_RANGE;
    *out = ztc_morph(clip, level, x, z);
    return ZCONTRACT_OK;
}
