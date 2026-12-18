/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "common.h"

struct temporal {
    const float *current, *previous;
    const struct zdn_gbuffer *g, *old;
    const uint16_t *history;
    const struct zdn_temporal_cfg *cfg;
};

static bool temporal_params(const struct zdn_temporal_cfg *c)
{
    return c->alpha_min >= 0 && c->alpha_min <= c->alpha_max && c->alpha_max <= 1 &&
           isfinite(c->depth_rel_thresh) && c->depth_rel_thresh >= 0 &&
           c->normal_cos_thresh >= -1 && c->normal_cos_thresh <= 1 && isfinite(c->variance_gamma) &&
           c->variance_gamma >= 0 && c->max_history;
}

static bool temporal_valid(struct temporal t, size_t n, float *rgb, uint16_t *len, float *var)
{
    const struct zdn_gbuffer *g = t.g, *p = t.old;
    if (!n || !p || p->width != g->width || p->height != g->height)
        return false;
    size_t f = n * sizeof(float), h = n * sizeof(uint16_t);
    struct span s[] = {{rgb, 3 * f},
                       {len, h},
                       {var, f},
                       {t.current, 3 * f},
                       {t.previous, 3 * f},
                       {t.history, h},
                       {g, sizeof *g},
                       {p, sizeof *p},
                       {t.cfg, sizeof *t.cfg},
                       {g->depth, f},
                       {g->normal, 3 * f},
                       {g->motion_xy, 2 * f},
                       {p->depth, f},
                       {p->normal, 3 * f},
                       {p->motion_xy, 2 * f}};
    return layout(s, sizeof s / sizeof *s - !p->motion_xy, 3) && temporal_params(t.cfg) &&
           geometry(g, n) && geometry(p, n) && finite_plane(t.current, 3 * n, false) &&
           finite_plane(t.previous, 3 * n, false);
}

static bool matches(struct temporal t, size_t i, size_t j)
{
    double d = t.g->depth[i], old = t.old->depth[j];
    return t.history[j] && fabs(d - old) <= t.cfg->depth_rel_thresh * d &&
           cosine(t.g->normal + 3 * i, t.old->normal + 3 * j) >= t.cfg->normal_cos_thresh;
}

static unsigned reproject(struct temporal t, size_t i, double color[3])
{
    uint32_t w = t.g->width, h = t.g->height;
    double x = (double)(i % w) + t.g->motion_xy[2 * i],
           y = (double)(i / w) + t.g->motion_xy[2 * i + 1];
    if (x < 0 || x > w - 1 || y < 0 || y > h - 1)
        return 0;
    struct footprint taps = bilinear(x, y, w, h);
    double sum = 0, age = 0;
    for (int k = 0; k < 4; ++k) {
        size_t j = taps.sample[k];
        double a = taps.weight[k];
        if (a == 0 || !matches(t, i, j))
            continue;
        sum += a;
        age += a * t.history[j];
        for (int c = 0; c < 3; ++c)
            color[c] += a * t.previous[3 * j + c];
    }
    if (!sum)
        return 0;
    for (int c = 0; c < 3; ++c)
        color[c] /= sum;
    return (unsigned)round(age / sum);
}

/* Online means and second central moments for RGB and luminance. */
struct stats {
    double mean[4], m2[4], lo[3], hi[3];
};

static struct stats neighborhood(struct temporal t, size_t i)
{
    struct stats s = {0};
    int64_t x = i % t.g->width, y = i / t.g->width;
    for (int k = 0; k < 9; ++k) {
        size_t j = index_at(x + k % 3 - 1, y + k / 3 - 1, t.g->width, t.g->height);
        const float *p = t.current + 3 * j;
        for (int c = 0; c < 4; ++c) {
            double v = c == 3 ? luma(p) : p[c];
            double delta = v - s.mean[c];
            s.mean[c] += delta / (k + 1);
            s.m2[c] += delta * (v - s.mean[c]);
            if (c < 3) {
                s.lo[c] = k ? fmin(s.lo[c], v) : v;
                s.hi[c] = k ? fmax(s.hi[c], v) : v;
            }
        }
    }
    return s;
}

bool zdn_temporal_reproject(const float *cur, const float *prev, const struct zdn_gbuffer *g,
                            const struct zdn_gbuffer *p, const uint16_t *history,
                            const struct zdn_temporal_cfg *cfg, float *rgb, uint16_t *len,
                            float *var)
{
    struct temporal t = {cur, prev, g, p, history, cfg};
    size_t n = count(g);
    if (!temporal_valid(t, n, rgb, len, var)) {
        clear_output(rgb, 3 * n * sizeof *rgb);
        clear_output(len, n * sizeof *len);
        return clear_output(var, n * sizeof *var);
    }
    for (size_t i = 0; i < n; ++i) {
        double old[3] = {0};
        unsigned age = reproject(t, i, old);
        len[i] = age >= cfg->max_history ? cfg->max_history : age + 1;
        double alpha = age ? clamp(1.0 / len[i], cfg->alpha_min, cfg->alpha_max) : 1;
        struct stats s = neighborhood(t, i);
        var[i] = (float)clamp(s.m2[3] / (9.0 * len[i]), 0, FLT_MAX);
        for (int c = 0; c < 3; ++c) {
            double r = cfg->variance_gamma * sqrt(fmax(0, s.m2[c] / 9));
            double v = clamp(old[c], s.mean[c] - r, s.mean[c] + r);
            v = clamp(v, s.lo[c], s.hi[c]);
            rgb[3 * i + c] =
                (float)clamp(alpha * cur[3 * i + c] + (1 - alpha) * v, -FLT_MAX, FLT_MAX);
        }
    }
    return true;
}

static bool spatial_params(const struct zdn_atrous_cfg *c)
{
    uint32_t d = c->step_size;
    return d && d <= 16 && !(d & (d - 1)) && isfinite(c->sigma_color) && c->sigma_color > 0 &&
           isfinite(c->sigma_depth) && c->sigma_depth > 0 && isfinite(c->sigma_normal) &&
           c->sigma_normal > 0;
}

struct spatial {
    const float *rgb, *var;
    const struct zdn_gbuffer *g;
    const struct zdn_atrous_cfg *cfg;
};

static double edge(struct spatial t, size_t i, size_t j)
{
    if (i == j)
        return 1;
    double noise = sqrt(0.5 * ((double)t.var[i] + t.var[j]) + 1e-12);
    double color = fabs(luma(t.rgb + 3 * i) - luma(t.rgb + 3 * j)) / (noise * t.cfg->sigma_color);
    double depth = fabs((double)t.g->depth[i] - t.g->depth[j]) / t.cfg->sigma_depth;
    double normal = (1 - cosine(t.g->normal + 3 * i, t.g->normal + 3 * j)) / t.cfg->sigma_normal;
    return exp(-(color + depth + normal));
}

static void smooth(struct spatial t, size_t i, float *out)
{
    int64_t x = i % t.g->width, y = i / t.g->width, d = t.cfg->step_size;
    double sum = 0, color[3] = {0};
    const int kernel[] = {1, 2, 1};
    for (int k = 0; k < 9; ++k) {
        size_t j = index_at(x + (k % 3 - 1) * d, y + (k / 3 - 1) * d, t.g->width, t.g->height);
        double a = kernel[k % 3] * kernel[k / 3] * edge(t, i, j);
        sum += a;
        for (int c = 0; c < 3; ++c)
            color[c] += a * t.rgb[3 * j + c];
    }
    for (int c = 0; c < 3; ++c)
        out[3 * i + c] = (float)clamp(color[c] / sum, -FLT_MAX, FLT_MAX);
}

bool zdn_atrous_filter(const float *rgb, const float *var, const struct zdn_gbuffer *g,
                       const struct zdn_atrous_cfg *cfg, float *out)
{
    size_t n = count(g), f = n * sizeof(float);
    if (!n)
        return false;
    struct span s[] = {{out, 3 * f},       {rgb, 3 * f},         {var, f},
                       {g, sizeof *g},     {cfg, sizeof *cfg},   {g->depth, f},
                       {g->normal, 3 * f}, {g->motion_xy, 2 * f}};
    if (!layout(s, sizeof s / sizeof *s - !g->motion_xy, 1) || !spatial_params(cfg) ||
        !geometry(g, n) || !finite_plane(rgb, 3 * n, false) || !finite_plane(var, n, true))
        return clear_output(out, 3 * f);
    struct spatial t = {rgb, var, g, cfg};
    for (size_t i = 0; i < n; ++i)
        smooth(t, i, out);
    return true;
}

static void resize_pixel(const float *low, struct footprint taps, float *dst)
{
    for (int c = 0; c < 3; ++c) {
        double v = 0;
        for (int k = 0; k < 4; ++k)
            v += taps.weight[k] * low[3 * taps.sample[k] + c];
        dst[c] = (float)clamp(v, -FLT_MAX, FLT_MAX);
    }
}

/* Bound the negative lobe by the ring's black and white headroom.
   Use one coefficient for all channels to preserve hue. */
static void sharpen(const float *src, size_t i, uint32_t w, uint32_t h, double strength, float *dst)
{
    int64_t x = i % w, y = i / w;
    size_t ring[] = {index_at(x - 1, y, w, h), index_at(x + 1, y, w, h), index_at(x, y - 1, w, h),
                     index_at(x, y + 1, w, h)};
    double lo[3], hi[3], sum[3] = {0}, limit = 0.1875;
    for (int c = 0; c < 3; ++c) {
        double mn = FLT_MAX, mx = -FLT_MAX;
        for (int k = 0; k < 4; ++k) {
            double v = src[3 * ring[k] + c];
            mn = fmin(mn, v);
            mx = fmax(mx, v);
            sum[c] += v;
        }
        lo[c] = fmin(mn, src[3 * i + c]);
        hi[c] = fmax(mx, src[3 * i + c]);
        double black = fmax(0, lo[c]) / (4 * fmax(mx, 1e-12));
        double white = fmax(0, 1 - hi[c]) / (4 * fmax(1 - mn, 1e-12));
        limit = fmin(limit, fmin(black, white));
    }
    double lobe = -strength * limit;
    for (int c = 0; c < 3; ++c) {
        double v = (src[3 * i + c] + lobe * sum[c]) / (1 + 4 * lobe);
        dst[3 * i + c] = (float)clamp(v, lo[c], hi[c]);
    }
}

bool zdn_upscale_bilinear_rcas(const float *low, uint32_t lw, uint32_t lh, uint32_t w, uint32_t h,
                               float strength, float *scratch, size_t capacity, float *out)
{
    size_t n = pixels(w, h), m = pixels(lw, lh), bytes = 3 * n * sizeof(float);
    struct span s[] = {
        {out, bytes}, {scratch, capacity * sizeof(float)}, {low, 3 * m * sizeof(float)}};
    if (w < lw || h < lh || !(strength >= 0 && strength <= 1) || capacity < 3 * n ||
        capacity > PTRDIFF_MAX / sizeof(float) || !layout(s, 3, 2) ||
        !finite_plane(low, 3 * m, false))
        return clear_output(out, bytes);
    for (size_t i = 0; i < n; ++i) {
        double x = ((i % w) + 0.5) * lw / w - 0.5, y = ((i / w) + 0.5) * lh / h - 0.5;
        resize_pixel(low, bilinear(x, y, lw, lh), scratch + 3 * i);
    }
    for (size_t i = 0; i < n; ++i)
        sharpen(scratch, i, w, h, strength, out);
    return true;
}
