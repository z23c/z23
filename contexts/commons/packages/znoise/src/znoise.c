/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znoise/znoise.h"

#include <math.h>
#include <stddef.h>

static uint64_t mix_axis(uint64_t seed, int64_t axis)
{
    uint64_t n = seed + (uint64_t)axis + UINT64_C(0x9e3779b97f4a7c15);
    n = (n ^ (n >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    n = (n ^ (n >> 27)) * UINT64_C(0x94d049bb133111eb);
    return n ^ (n >> 31);
}

static uint64_t cell(uint64_t seed, int64_t x, int64_t y)
{
    return mix_axis(mix_axis(seed, x), y);
}

static bool coordinate(double x)
{
    return fabs(x) < 0x1p52;
}

static double fade(double t)
{
    return t * t * t * (t * (6.0 * t - 15.0) + 10.0);
}

static double blend(double a, double b, double t)
{
    return a + (b - a) * t;
}

/* Two signed components, each bounded by one half of the corner offset. */
static double gradient(uint64_t hash, double x, double y)
{
    return 0.5 * ((hash & 1 ? -x : x) + (hash & 2 ? -y : y));
}

static double plane(uint64_t seed, double x, double y, double dz, bool volume)
{
    uint64_t key = mix_axis(seed, 0);
    int64_t ix = (int64_t)floor(x), iy = (int64_t)floor(y);
    double u = x - ix, v = y - iy;
    double dots[2][2];
    for (int j = 0; j < 2; ++j) {
        for (int i = 0; i < 2; ++i) {
            uint64_t hash = cell(key, ix + i, iy + j);
            double a = u - i, b = v - j;
            if (volume) {
                switch ((hash >> 2) % 3) {
                case 0: a = dz; break;
                case 1: b = dz; break;
                default: break;
                }
            }
            dots[j][i] = gradient(hash, a, b);
        }
    }
    double t = fade(u);
    return blend(blend(dots[0][0], dots[0][1], t),
                 blend(dots[1][0], dots[1][1], t), fade(v));
}

bool zns_perlin2(uint64_t seed, double x, double y, float *out_val)
{
    if (!out_val) return false;
    *out_val = 0;
    if (!coordinate(x) || !coordinate(y)) return false;
    *out_val = (float)plane(seed, x, y, 0, false);
    return true;
}

bool zns_perlin3(uint64_t seed, double x, double y, double z, float *out_val)
{
    if (!out_val) return false;
    *out_val = 0;
    if (!coordinate(x) || !coordinate(y) || !coordinate(z)) return false;
    int64_t k = (int64_t)floor(z);
    double t = z - k;
    uint64_t key = mix_axis(seed, 0);
    double lo = plane(mix_axis(key, k), x, y, t, true);
    double hi = plane(mix_axis(key, k + 1), x, y, t - 1, true);
    *out_val = (float)blend(lo, hi, fade(t));
    return true;
}

bool zns_worley2(uint64_t seed, double x, double y, struct zns_worley *out)
{
    if (!out) return false;
    *out = (struct zns_worley){0};
    if (!coordinate(x) || !coordinate(y)) return false;
    uint64_t key = mix_axis(seed, 0);
    int64_t ix = (int64_t)floor(x), iy = (int64_t)floor(y);
    double first = INFINITY, second = INFINITY;
    for (int j = -1; j <= 1; ++j) {
        for (int i = -1; i <= 1; ++i) {
            uint64_t hash = cell(key, ix + i, iy + j);
            double dx = i - (x - ix) + (uint32_t)hash * 0x1p-32;
            double dy = j - (y - iy) + (hash >> 32) * 0x1p-32;
            double d = dx * dx + dy * dy;
            if (d < first) {
                second = first;
                first = d;
                out->cell_id = (uint32_t)mix_axis(hash, 0);
            } else if (d < second) {
                second = d;
            }
        }
    }
    out->f1 = (float)sqrt(first);
    out->f2 = (float)sqrt(second);
    return true;
}

static bool configured(const struct zns_fbm_cfg *cfg)
{
    return cfg && cfg->octaves >= 1 && cfg->octaves <= 12 &&
           isfinite(cfg->frequency) && cfg->frequency > 0 &&
           isfinite(cfg->lacunarity) && cfg->lacunarity > 0 &&
           cfg->gain >= 0 && cfg->gain <= 1 &&
           (cfg->mode == ZNS_FRACTAL_FBM || cfg->mode == ZNS_FRACTAL_RIDGED ||
            cfg->mode == ZNS_FRACTAL_BILLOW);
}

bool zns_fbm2(const struct zns_fbm_cfg *cfg, double x, double y, float *out_val)
{
    if (!out_val) return false;
    *out_val = 0;
    if (!configured(cfg) || !coordinate(x) || !coordinate(y)) return false;
    double sum = 0, weight = 0, amp = 1;
    x *= cfg->frequency;
    y *= cfg->frequency;
    for (uint32_t i = 0; i < cfg->octaves; ++i) {
        if (!coordinate(x) || !coordinate(y)) return false;
        double n = plane(cfg->seed + i, x, y, 0, false);
        if (cfg->mode == ZNS_FRACTAL_RIDGED) n = 1 - fabs(n);
        if (cfg->mode == ZNS_FRACTAL_BILLOW) n = fabs(n);
        sum += amp * n;
        weight += amp;
        amp *= cfg->gain;
        x *= cfg->lacunarity;
        y *= cfg->lacunarity;
    }
    *out_val = (float)(sum / weight);
    return true;
}

bool zns_domain_warp2(const struct zns_fbm_cfg *cfg, double x, double y,
                      float warp_amp, float *out_val)
{
    if (!out_val) return false;
    *out_val = 0;
    if (!cfg || !isfinite(warp_amp)) return false;
    if (warp_amp == 0) return zns_fbm2(cfg, x, y, out_val);
    struct zns_fbm_cfg offset = *cfg;
    offset.mode = ZNS_FRACTAL_FBM;
    offset.seed = mix_axis(cfg->seed, 0);
    float dx, dy;
    if (!zns_fbm2(&offset, x, y, &dx)) return false;
    offset.seed = mix_axis(offset.seed, 0);
    if (!zns_fbm2(&offset, x, y, &dy)) return false;
    return zns_fbm2(cfg, x + (double)warp_amp * dx, y + (double)warp_amp * dy, out_val);
}

bool zns_fill_grid2(const struct zns_fbm_cfg *cfg, double ox, double oz,
                    double step, uint32_t w, uint32_t h, float *out_grid)
{
    uint64_t count = (uint64_t)w * h;
    if (!out_grid || !count || count > 65536) return false;
    for (uint32_t i = 0; i < count; ++i) {
        if (!coordinate(step) || step <= 0 ||
            !zns_fbm2(cfg, ox + (i % w) * step, oz + (i / w) * step, &out_grid[i])) {
            for (uint32_t j = 0; j < count; ++j) out_grid[j] = 0;
            return false;
        }
    }
    return true;
}
