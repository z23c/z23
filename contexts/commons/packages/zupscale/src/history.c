/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

struct cubic_axis {
    int64_t base;
    double left, middle, right, fraction;
};

static struct cubic_axis cubic(double p)
{
    const double base = floor(p);
    const double t = p - base;
    const double left = -0.5 * t * (1 - t) * (1 - t);
    const double right = -0.5 * t * t * (1 - t);
    const double second = t * (0.5 + t * (2 - 1.5 * t));
    const double middle = 1 - left - right;
    return (struct cubic_axis){(int64_t)base, left, middle, right, second / middle};
}

struct sampler {
    struct zup_grid grid;
    const float *data, *anchor;
    float depth, tolerance;
};

static struct zup_color tap(struct sampler s, int64_t x, int64_t y)
{
    const float *p = s.data + ZUP_STRIDE * zup_index(s.grid, x, y);
    return zup_load(zup_same_depth(p[ZUP_DEPTH], s.depth, s.tolerance)
                    ? p : s.anchor);
}

static struct zup_color mix(struct zup_color a, struct zup_color b, double t)
{
    return zup_madd(zup_scaled(a, 1 - t), b, t);
}

struct zup_color zup_sample_history(struct zup_grid grid, const float *history,
                                    struct zup_point p, const float *anchor, float depth, float tolerance)
{
    const struct sampler s = {grid, history, anchor, depth, tolerance};
    const struct cubic_axis x = cubic(p.x), y = cubic(p.y);
    const struct zup_color top = mix(tap(s, x.base, y.base), tap(s, x.base + 1, y.base), x.fraction);
    const struct zup_color bottom = mix(tap(s, x.base, y.base + 1),
                                        tap(s, x.base + 1, y.base + 1), x.fraction);
    struct zup_color sum = zup_scaled(mix(top, bottom, y.fraction), x.middle * y.middle);
    sum = zup_madd(sum, mix(tap(s, x.base - 1, y.base), tap(s, x.base - 1, y.base + 1),
                            y.fraction), x.left * y.middle);
    sum = zup_madd(sum, mix(tap(s, x.base + 2, y.base), tap(s, x.base + 2, y.base + 1),
                            y.fraction), x.right * y.middle);
    sum = zup_madd(sum, mix(tap(s, x.base, y.base - 1), tap(s, x.base + 1, y.base - 1),
                            x.fraction), x.middle * y.left);
    sum = zup_madd(sum, mix(tap(s, x.base, y.base + 2), tap(s, x.base + 1, y.base + 2),
                            x.fraction), x.middle * y.right);
    /* The omitted outer corners have product weights on both negative lobes. */
    const double weight = 1 - (x.left + x.right) * (y.left + y.right);
    return zup_scaled(sum, 1 / weight);
}
