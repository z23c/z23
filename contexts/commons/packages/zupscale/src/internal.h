/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZUP_INTERNAL_H
#define ZUP_INTERNAL_H

#include <math.h>
#include <zupscale/zupscale.h>

enum { ZUP_STRIDE = 5, ZUP_DEPTH = 3, ZUP_LOCK = 4, ZUP_MAX_LOCK = 16 };
struct zup_grid { uint32_t w, h; };
struct zup_point { double x, y; };
struct zup_current {
    struct zup_color color, mean, extent;
    double coverage;
};

static inline double zup_clamp(double x, double lo, double hi)
{
    return fmin(fmax(x, lo), hi);
}

static inline size_t zup_index(struct zup_grid grid, int64_t x, int64_t y)
{
    x = x < 0 ? 0 : x;
    y = y < 0 ? 0 : y;
    x = x < grid.w ? x : (int64_t)grid.w - 1;
    y = y < grid.h ? y : (int64_t)grid.h - 1;
    return (size_t)y * grid.w + (size_t)x;
}

static inline struct zup_color zup_load(const float *p)
{
    return (struct zup_color){p[0], p[1], p[2]};
}

static inline struct zup_color zup_madd(struct zup_color sum,
                                       struct zup_color c, double w)
{
    return (struct zup_color){sum.y + c.y * w, sum.co + c.co * w, sum.cg + c.cg * w};
}

static inline struct zup_color zup_scaled(struct zup_color c, double w)
{
    return zup_madd((struct zup_color){0}, c, w);
}

static inline bool zup_same_depth(float a, float b, float tolerance)
{
    return fabs((double)a - b) <= tolerance;
}

enum zcontract_err zup_validate(const struct zup_config *cfg,
                                const struct zup_frame_io *io, struct zup_stats *out);
enum zcontract_err zup_validate_depth_motion(const struct zup_config *cfg,
                                             const struct zup_frame_io *io);
bool zup_float_range(const float *data, size_t count, double lo, double hi);
bool zup_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
size_t zup_closest(struct zup_grid grid, const float *depth, bool reverse_z,
                   int64_t x, int64_t y);
struct zup_color zup_encode(struct zup_color rgb);
struct zup_color zup_decode(struct zup_color mapped);
struct zup_current zup_reconstruct(const struct zup_config *cfg,
                                   const struct zup_frame_io *io,
                                   struct zup_point p, float depth);
struct zup_color zup_sample_history(struct zup_grid grid, const float *history,
                                    struct zup_point p, const float *anchor, float depth, float tolerance);
void zup_present(const struct zup_config *cfg, const struct zup_frame_io *io);

#endif
