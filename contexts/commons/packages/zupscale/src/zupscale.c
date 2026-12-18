/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

struct zup_config zup_default_config(uint32_t sw, uint32_t sh, uint32_t dw, uint32_t dh)
{
    return (struct zup_config){sw, sh, dw, dh, false, 0.015f, 2.5f, 0.25f};
}

static double halton(uint32_t index, uint32_t base)
{
    double sample = 0;
    for (double place = 1.0 / base; index; place /= base) {
        sample += (index % base) * place;
        index /= base;
    }
    return sample - 0.5;
}

static uint32_t phase_count(uint32_t sw, uint32_t dw)
{
    const uint64_t src_squared = (uint64_t)sw * sw;
    const uint64_t dst_squared = (uint64_t)dw * dw;
    uint32_t lo = 8, hi = 64;
    while (lo < hi) {
        const uint32_t mid = (lo + hi) / 2;
        /* Compare dst² to floor(mid * src² / 8) without widening the product. */
        const uint64_t remainder = (src_squared % 8) * mid / 8;
        if (dst_squared <= remainder ||
            (dst_squared - remainder - 1) / mid < src_squared / 8)
            hi = mid;
        else
            lo = mid + 1;
    }
    return lo;
}

enum zcontract_err zup_jitter_sample(uint32_t sw, uint32_t dw, uint64_t frame,
                                    struct zup_jitter *out)
{
    /* First consecutive Halton window with both absolute means below 0.01. */
    static const unsigned char first[] = {
        7, 13, 5, 17, 12, 15, 10, 11, 12, 7, 10, 5, 10, 5, 11, 5, 11, 5, 7,
        19, 5, 7, 6, 5, 13, 11, 11, 7, 11, 5, 10, 11, 8, 7, 10, 5, 4, 7, 10,
        5, 6, 5, 5, 3, 4, 5, 6, 5, 4, 5, 2, 4, 3, 2, 1, 6, 2,
    };
    if (!out || !sw || !dw)
        return ZCONTRACT_INVALID_ARG;
    if (sw > dw || dw > 4ull * sw)
        return ZCONTRACT_OUT_OF_RANGE;
    const uint32_t phases = phase_count(sw, dw);
    const uint32_t index = first[phases - 8] + (uint32_t)(frame % phases);
    *out = (struct zup_jitter){(float)halton(index, 2), (float)halton(index, 3), phases};
    return ZCONTRACT_OK;
}

struct resolve {
    const struct zup_config *cfg;
    const struct zup_frame_io *io;
    struct zup_grid src, dst;
    double sx, sy;
};

static const float *reproject(struct resolve r, struct zup_point p, float depth,
                              struct zup_point *prev, size_t center, size_t closest)
{
    const struct zup_frame_io *io = r.io;
    const float tolerance = r.cfg->depth_threshold;
    /* A foreground vector cannot describe a background pixel in its wake. */
    const size_t motion = zup_same_depth(depth, io->depth[closest], tolerance) ? closest : center;
    prev->x = p.x + io->motion[2 * motion] * r.sx;
    prev->y = p.y + io->motion[2 * motion + 1] * r.sy;
    if (prev->x < -0.5 || prev->x >= r.dst.w - 0.5 ||
        prev->y < -0.5 || prev->y >= r.dst.h - 0.5)
        return nullptr;
    const size_t k = zup_index(r.dst, (int64_t)floor(prev->x + 0.5),
                                    (int64_t)floor(prev->y + 0.5));
    const float *anchor = io->prev_history.data + ZUP_STRIDE * k;
    return zup_same_depth(depth, anchor[ZUP_DEPTH], tolerance) ? anchor : nullptr;
}

static void resolve_pixel(struct resolve r, uint32_t x, uint32_t y, struct zup_stats *stats)
{
    const struct zup_point p = {((double)x + 0.5) / r.sx - 0.5 - r.io->jitter_x,
                                ((double)y + 0.5) / r.sy - 0.5 - r.io->jitter_y};
    const int64_t ix = (int64_t)floor(p.x + 0.5), iy = (int64_t)floor(p.y + 0.5);
    const size_t center = zup_index(r.src, ix, iy);
    const float depth = r.io->depth[center];
    const struct zup_current current = zup_reconstruct(r.cfg, r.io, p, depth);
    struct zup_color color = current.color;
    double lock = current.coverage;
    if (!r.io->reset_history) {
        const size_t closest = zup_closest(r.src, r.io->depth, r.cfg->reverse_z, ix, iy);
        struct zup_point prev;
        const float *anchor = reproject(r, (struct zup_point){x, y}, depth, &prev, center, closest);
        if (anchor) {
            const float *old = r.io->prev_history.data;
            const struct zup_color history = zup_sample_history(r.dst, old, prev, anchor, depth,
                                                                r.cfg->depth_threshold);
            const struct zup_color clipped = zup_clip_aabb(history, current.mean, current.extent);
            stats->history_clipped += clipped.y != history.y || clipped.co != history.co ||
                                      clipped.cg != history.cg;
            const double reactive = r.io->reactive ? r.io->reactive[center] : 0;
            const double prior = anchor[ZUP_LOCK] * (1 - reactive);
            const double fresh = fmax(current.coverage, reactive);
            if (prior > 0)
                color = zup_scaled(zup_madd(zup_scaled(clipped, prior), color, fresh),
                                   1 / (prior + fresh));
            lock = fmin(ZUP_MAX_LOCK, prior + fresh);
        } else {
            ++stats->disoccluded;
            lock = 0;
        }
    }
    float *dst = r.io->next_history.data + ZUP_STRIDE * ((size_t)y * r.dst.w + x);
    dst[0] = (float)zup_clamp(color.y, 0, 1);
    dst[1] = (float)zup_clamp(color.co, -2, 2);
    dst[2] = (float)zup_clamp(color.cg, -1, 1);
    dst[ZUP_DEPTH] = depth;
    dst[ZUP_LOCK] = (float)lock;
}

enum zcontract_err zup_resolve(const struct zup_config *cfg,
                               const struct zup_frame_io *io, struct zup_stats *out)
{
    const enum zcontract_err err = zup_validate(cfg, io, out);
    if (err != ZCONTRACT_OK)
        return err;
    const struct resolve r = {cfg, io, {cfg->src_w, cfg->src_h}, {cfg->dst_w, cfg->dst_h},
                              (double)cfg->dst_w / cfg->src_w, (double)cfg->dst_h / cfg->src_h};
    struct zup_stats stats = {.pixels = (size_t)cfg->dst_w * cfg->dst_h};
    for (uint32_t y = 0; y < cfg->dst_h; ++y) {
        for (uint32_t x = 0; x < cfg->dst_w; ++x)
            resolve_pixel(r, x, y, &stats);
    }
    zup_present(cfg, io);
    *out = stats;
    return ZCONTRACT_OK;
}
