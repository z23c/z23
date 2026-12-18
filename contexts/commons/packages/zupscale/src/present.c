/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

static double headroom(double c, double lo, double hi, double peak)
{
    const double dark = c + 3 * (c - lo);
    const double bright = (peak - c) + 3 * (hi - c);
    return fmin(dark > 0 ? c / dark : 1,
                bright > 0 ? (peak - c) / bright : 1);
}

static struct zup_color sharpen(struct zup_color center, const struct zup_color n[4], double sharp)
{
    const double c[3] = {center.y, center.co, center.cg};
    const double axes[3][4] = {
        {n[0].y, n[1].y, n[2].y, n[3].y},
        {n[0].co, n[1].co, n[2].co, n[3].co},
        {n[0].cg, n[1].cg, n[2].cg, n[3].cg},
    };
    double lo[3], hi[3], sum[3], result[3];
    double limit = 0.1875;
    for (unsigned i = 0; i < 3; ++i) {
        const double *v = axes[i];
        lo[i] = fmin(c[i], fmin(fmin(v[0], v[1]), fmin(v[2], v[3])));
        hi[i] = fmax(c[i], fmax(fmax(v[0], v[1]), fmax(v[2], v[3])));
        sum[i] = v[0] + v[1] + v[2] + v[3];
        const double peak = fmax(1, hi[i]);
        const double overshoot = 4 * c[i] - sum[i];
        const double room = overshoot > 0 ? hi[i] - c[i] : c[i] - lo[i];
        const double bound = fabs(overshoot) + 4 * room;
        if (bound > 0)
            limit = fmin(limit, fmin(room / bound, headroom(c[i], lo[i], hi[i], peak)));
    }
    const double w = -sharp * limit;
    for (unsigned i = 0; i < 3; ++i)
        result[i] = zup_clamp((c[i] + w * sum[i]) / (1 + 4 * w), lo[i], hi[i]);
    return (struct zup_color){result[0], result[1], result[2]};
}

static struct zup_color pixel(struct zup_grid grid, const float *history, int64_t x, int64_t y)
{
    return zup_decode(zup_load(history + ZUP_STRIDE * zup_index(grid, x, y)));
}

void zup_present(const struct zup_config *cfg, const struct zup_frame_io *io)
{
    const struct zup_grid g = {cfg->dst_w, cfg->dst_h};
    const float *history = io->next_history.data;
    for (uint32_t y = 0; y < g.h; ++y) {
        for (uint32_t x = 0; x < g.w; ++x) {
            struct zup_color rgb = pixel(g, history, x, y);
            if (cfg->sharpness > 0) {
                const struct zup_color n[4] = {
                    pixel(g, history, (int64_t)x - 1, y), pixel(g, history, (int64_t)x + 1, y),
                    pixel(g, history, x, (int64_t)y - 1), pixel(g, history, x, (int64_t)y + 1),
                };
                rgb = sharpen(rgb, n, cfg->sharpness);
            }
            float *out = io->output + 3 * ((size_t)y * g.w + x);
            out[0] = (float)rgb.y;
            out[1] = (float)rgb.co;
            out[2] = (float)rgb.cg;
        }
    }
}
