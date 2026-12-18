/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwavmix/zwavmix.h"

#include <math.h>
#include <stdint.h>

int zwavmix_hermite(double ym1, double y0, double y1, double y2, double t,
                    double *out)
{
    double c1, c2, c3, y;
    if (!out)
        return 0;
    if (!isfinite(ym1) || !isfinite(y0) || !isfinite(y1) || !isfinite(y2))
        return 0;
    if (!isfinite(t) || t < 0.0 || t >= 1.0)
        return 0;
    if (t == 0.0) {
        *out = y0;
        return 1;
    }
    c1 = 0.5 * (y1 - ym1);
    c2 = ym1 - 2.5 * y0 + 2.0 * y1 - 0.5 * y2;
    c3 = 0.5 * (y2 - ym1) + 1.5 * (y0 - y1);
    y = ((c3 * t + c2) * t + c1) * t + y0;
    if (!isfinite(y))
        return 0;
    *out = y;
    return 1;
}

int zwavmix_doppler_init(struct zwavmix_doppler *d, double ratio, double slew)
{
    if (!d)
        return 0;
    if (!isfinite(ratio) || !(ratio > 0.0))
        return 0;
    if (!isfinite(slew) || slew < 0.0 || slew > 1.0)
        return 0;
    d->ratio = ratio;
    d->target = ratio;
    d->slew = slew;
    d->pos = 0.0;
    return 1;
}

int zwavmix_doppler_set_ratio(struct zwavmix_doppler *d, double ratio)
{
    if (!d || !isfinite(ratio) || !(ratio > 0.0))
        return 0;
    if (!isfinite(d->slew))
        return 0;
    d->target = ratio;
    if (!(d->slew > 0.0))
        d->ratio = ratio;
    return 1;
}

static void slew_ratio(struct zwavmix_doppler *d)
{
    double gap;
    if (!(d->slew > 0.0))
        return;
    gap = d->target - d->ratio;
    if (gap == 0.0)
        return;
    d->ratio += d->slew * gap;
    if (fabs(d->target - d->ratio) <= 1e-15 * (1.0 + fabs(d->target)))
        d->ratio = d->target;
}

static int tap_at(const double *in, size_t nin, double base, int rel,
                  double *y)
{
    double at = base + (double)rel;
    if (!isfinite(at))
        return 0;
    if (at <= 0.0) {
        *y = in[0];
        return 1;
    }
    if (at >= (double)nin) {
        *y = in[nin - 1];
        return 1;
    }
    *y = in[(size_t)at];
    return 1;
}

static int read_one(struct zwavmix_doppler *d, const double *in, size_t nin,
                    double *y)
{
    double base, t, ym1, y0, y1, y2;
    slew_ratio(d);
    if (!isfinite(d->pos) || d->pos < 0.0 || !(d->pos < (double)nin))
        return 0;
    if (!isfinite(d->ratio) || !(d->ratio > 0.0))
        return 0;
    base = floor(d->pos);
    t = d->pos - base;
    if (!tap_at(in, nin, base, -1, &ym1))
        return 0;
    if (!tap_at(in, nin, base, 0, &y0))
        return 0;
    if (!tap_at(in, nin, base, 1, &y1))
        return 0;
    if (!tap_at(in, nin, base, 2, &y2))
        return 0;
    if (!zwavmix_hermite(ym1, y0, y1, y2, t, y))
        return 0;
    d->pos += d->ratio;
    if (!isfinite(d->pos))
        return 0;
    return 1;
}

static double step_bound(const struct zwavmix_doppler *d)
{
    double step = d->ratio;
    if (d->slew > 0.0 && d->target > step)
        step = d->target;
    return step;
}

static int span_ok(const struct zwavmix_doppler *d, size_t nin, size_t nout)
{
    double last, steps;
    if (nin == 0 || nout == 0)
        return 0;
    if (nin > ZWAVMIX_CAP || nout > ZWAVMIX_CAP)
        return 0;
    if (!isfinite(d->pos) || d->pos < 0.0 || !(d->pos < (double)nin))
        return 0;
    if (!isfinite(d->ratio) || !(d->ratio > 0.0))
        return 0;
    steps = (double)(nout - 1);
    last = d->pos + step_bound(d) * steps;
    if (!isfinite(last) || !(last < (double)nin))
        return 0;
    return 1;
}

static int block_finite(const double *x, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (!isfinite(x[i]))
            return 0;
    }
    return 1;
}

static int ranges_overlap(const double *a, const double *b, size_t na,
                          size_t nb)
{
    uintptr_t ua, ub, ea, eb, ba, bb;
    if (na == 0 || nb == 0)
        return 0;
    ba = na * sizeof(double);
    bb = nb * sizeof(double);
    ua = (uintptr_t)a;
    ub = (uintptr_t)b;
    if (ua > UINTPTR_MAX - ba || ub > UINTPTR_MAX - bb)
        return 1;
    ea = ua + ba;
    eb = ub + bb;
    return ua < eb && ub < ea;
}

int zwavmix_doppler_process(struct zwavmix_doppler *d, const double *in,
                            size_t nin, double *out, size_t nout, size_t *wrote)
{
    size_t i;
    if (!d || !in || !out || !wrote)
        return 0;
    *wrote = 0;
    if (!span_ok(d, nin, nout))
        return 0;
    if (!block_finite(in, nin))
        return 0;
    if (ranges_overlap(in, out, nin, nout))
        return 0;
    for (i = 0; i < nout; i++) {
        if (!read_one(d, in, nin, &out[i]))
            return 0;
    }
    *wrote = nout;
    return 1;
}
