/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

struct zup_color zup_rgb_to_ycocg(struct zup_color c)
{
    return (struct zup_color){0.25 * (c.y + c.cg) + 0.5 * c.co,
                              0.5 * (c.y - c.cg),
                              0.5 * c.co - 0.25 * (c.y + c.cg)};
}

struct zup_color zup_ycocg_to_rgb(struct zup_color c)
{
    return (struct zup_color){c.y + c.co - c.cg, c.y + c.cg, c.y - c.co - c.cg};
}

struct zup_color zup_encode(struct zup_color rgb)
{
    const struct zup_color c = zup_rgb_to_ycocg(rgb);
    return zup_scaled(c, 1 / (1 + c.y));
}

struct zup_color zup_decode(struct zup_color mapped)
{
    mapped.y = zup_clamp(mapped.y, 0, (double)ZUP_MAX_RGB / (1 + (double)ZUP_MAX_RGB));
    const struct zup_color rgb = zup_ycocg_to_rgb(zup_scaled(mapped, 1 / (1 - mapped.y)));
    return (struct zup_color){zup_clamp(rgb.y, 0, ZUP_MAX_RGB),
                              zup_clamp(rgb.co, 0, ZUP_MAX_RGB),
                              zup_clamp(rgb.cg, 0, ZUP_MAX_RGB)};
}

static double ray_fraction(double delta, double extent)
{
    return fabs(delta) > extent ? extent / fabs(delta) : 1;
}

struct zup_color zup_clip_aabb(struct zup_color value, struct zup_color mean,
                              struct zup_color extent)
{
    const struct zup_color ray = zup_madd(value, mean, -1);
    const double t = fmin(ray_fraction(ray.y, extent.y),
                         fmin(ray_fraction(ray.co, extent.co), ray_fraction(ray.cg, extent.cg)));
    return t < 1 ? zup_madd(mean, ray, t) : value;
}

size_t zup_closest(struct zup_grid grid, const float *depth, bool reverse_z,
                   int64_t x, int64_t y)
{
    size_t best = zup_index(grid, x, y);
    for (int j = -1; j <= 1; ++j) {
        for (int i = -1; i <= 1; ++i) {
            const size_t k = zup_index(grid, x + i, y + j);
            if (reverse_z ? depth[k] > depth[best] : depth[k] < depth[best])
                best = k;
        }
    }
    return best;
}

enum zcontract_err zup_dilate_velocity(const struct zup_config *cfg,
                                      const struct zup_frame_io *io,
                                      uint32_t x, uint32_t y, struct zup_motion *out)
{
    const enum zcontract_err err = zup_validate_depth_motion(cfg, io);
    if (err != ZCONTRACT_OK)
        return err;
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    if (x >= cfg->src_w || y >= cfg->src_h)
        return ZCONTRACT_OUT_OF_RANGE;
    if (zup_overlap(out, sizeof(*out), io->depth,
                    (size_t)cfg->src_w * cfg->src_h * sizeof(float)) ||
        zup_overlap(out, sizeof(*out), io->motion,
                    (size_t)cfg->src_w * cfg->src_h * 2 * sizeof(float)) ||
        zup_overlap(out, sizeof(*out), cfg, sizeof(*cfg)) ||
        zup_overlap(out, sizeof(*out), io, sizeof(*io)))
        return ZCONTRACT_INVALID_ARG;
    const size_t p = zup_closest((struct zup_grid){cfg->src_w, cfg->src_h}, io->depth,
                                 cfg->reverse_z, x, y);
    *out = (struct zup_motion){io->motion[2 * p], io->motion[2 * p + 1]};
    return ZCONTRACT_OK;
}

static double lanczos(double x)
{
    x = fabs(x);
    if (x < 1e-8)
        return 1;
    if (x >= 2)
        return 0;
    const double a = 3.14159265358979323846 * x;
    return 2 * sin(a) * sin(0.5 * a) / (a * a);
}

struct moments {
    struct zup_color sum, squared;
    unsigned count;
};

static void add_moment(struct moments *m, struct zup_color c)
{
    m->sum = zup_madd(m->sum, c, 1);
    const struct zup_color square = {c.y * c.y, c.co * c.co, c.cg * c.cg};
    m->squared = zup_madd(m->squared, square, 1);
    ++m->count;
}

static struct zup_color deviation(struct moments m, struct zup_color mean, double gamma)
{
    const struct zup_color avg = zup_scaled(m.squared, 1.0 / m.count);
    return (struct zup_color){
        gamma * sqrt(fmax(0, avg.y - mean.y * mean.y)) + 1e-6,
        gamma * sqrt(fmax(0, avg.co - mean.co * mean.co)) + 1e-6,
        gamma * sqrt(fmax(0, avg.cg - mean.cg * mean.cg)) + 1e-6,
    };
}

struct weighted { struct zup_color sum; double weight; };

static void accumulate(struct weighted *a, struct zup_color sample, double w)
{
    a->sum = zup_madd(a->sum, sample, w);
    a->weight += w;
}

struct axis {
    int64_t start;
    double broad[4], fine[4];
    unsigned far;
};

static struct axis make_axis(double p, double scale)
{
    struct axis a = {.start = (int64_t)floor(p) - 1};
    a.far = p - (double)(a.start + 1) < 0.5 ? 3u : 0u;
    for (unsigned i = 0; i < 4; ++i) {
        const double delta = (double)(a.start + i) - p;
        a.broad[i] = lanczos(delta);
        const double distance = fabs(delta) * scale;
        /* The positive lobe within 0.6 output texel supplies temporal evidence.
         * Wider Lanczos support fills holes until jitter supplies a close sample. */
        a.fine[i] = distance < 0.6 ? lanczos(distance / 0.6) : 0;
    }
    return a;
}

static void finish_moments(struct moments m, struct zup_color fallback, double gamma,
                           struct zup_color *mean, struct zup_color *spread)
{
    if (m.count == 0) {
        *mean = fallback;
        *spread = (struct zup_color){0};
        return;
    }
    *mean = zup_scaled(m.sum, 1.0 / m.count);
    *spread = deviation(m, *mean, gamma);
}

struct zup_current zup_reconstruct(const struct zup_config *cfg,
                                   const struct zup_frame_io *io,
                                   struct zup_point p, float depth)
{
    const struct zup_grid g = {cfg->src_w, cfg->src_h};
    const struct axis x = make_axis(p.x, (double)cfg->dst_w / cfg->src_w);
    const struct axis y = make_axis(p.y, (double)cfg->dst_h / cfg->src_h);
    struct weighted full = {0}, fine = {0};
    struct moments neighborhood = {0};
    const size_t center = zup_index(g, (int64_t)floor(p.x + 0.5), (int64_t)floor(p.y + 0.5));
    for (unsigned j = 0; j < 4; ++j) {
        for (unsigned i = 0; i < 4; ++i) {
            const size_t k = zup_index(g, x.start + i, y.start + j);
            if (!zup_same_depth(depth, io->depth[k], cfg->depth_threshold))
                continue;
            const struct zup_color c = zup_encode(zup_load(io->rgb + 3 * k));
            accumulate(&full, c, x.broad[i] * y.broad[j]);
            accumulate(&fine, c, x.fine[i] * y.fine[j]);
            if (i != x.far && j != y.far)
                add_moment(&neighborhood, c);
        }
    }
    const struct zup_color fallback = full.weight > 0.05
        ? zup_scaled(full.sum, 1 / full.weight) : zup_encode(zup_load(io->rgb + 3 * center));
    const struct zup_color color = fine.weight > 1e-8 ? zup_scaled(fine.sum, 1 / fine.weight)
                                                    : fallback;
    struct zup_color mean, spread;
    finish_moments(neighborhood, color, cfg->variance_gamma, &mean, &spread);
    return (struct zup_current){color, mean, spread, zup_clamp(fine.weight, 0, 1)};
}
