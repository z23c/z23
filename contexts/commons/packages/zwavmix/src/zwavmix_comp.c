/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwavmix/zwavmix.h"

#include <math.h>
#include <stdint.h>

static int smooth_ok(double k)
{
    if (!isfinite(k) || !(k > 0.0) || k > 1.0)
        return 0;
    return 1;
}

static int params_ok(const struct zwavmix_comp *c)
{
    if (!isfinite(c->threshold_db) || !isfinite(c->makeup_db))
        return 0;
    if (!isfinite(c->knee_db) || c->knee_db < 0.0)
        return 0;
    if (!isfinite(c->ratio) || c->ratio < 1.0)
        return 0;
    if (!smooth_ok(c->attack) || !smooth_ok(c->release))
        return 0;
    if (!isfinite(c->ceiling) || !(c->ceiling > 0.0))
        return 0;
    if (!isfinite(c->env) || c->env < 0.0)
        return 0;
    return 1;
}

int zwavmix_comp_gain_db(const struct zwavmix_comp *c, double level_db,
                         double *gain_db)
{
    double half, span, g;
    if (!c || !gain_db)
        return 0;
    if (!params_ok(c) || !isfinite(level_db))
        return 0;
    half = 0.5 * c->knee_db;
    if (level_db <= c->threshold_db - half) {
        *gain_db = 0.0;
        return 1;
    }
    if (level_db >= c->threshold_db + half) {
        *gain_db = (level_db - c->threshold_db) * (1.0 / c->ratio - 1.0);
        return 1;
    }
    span = level_db - c->threshold_db + half;
    g = (1.0 / c->ratio - 1.0) * (span * span) / (2.0 * c->knee_db);
    if (!isfinite(g))
        return 0;
    *gain_db = g;
    return 1;
}

int zwavmix_comp_init(struct zwavmix_comp *c, double threshold_db, double ratio,
                      double knee_db, double attack, double release,
                      double makeup_db)
{
    if (!c)
        return 0;
    c->threshold_db = threshold_db;
    c->ratio = ratio;
    c->knee_db = knee_db;
    c->makeup_db = makeup_db;
    c->attack = attack;
    c->release = release;
    c->env = 0.0;
    c->ceiling = 1.0;
    if (!params_ok(c))
        return 0;
    return 1;
}

static double follow(struct zwavmix_comp *c, double x)
{
    double ax = fabs(x);
    double k = c->release;
    if (ax > c->env)
        k = c->attack;
    c->env += k * (ax - c->env);
    if (c->env < 0.0)
        c->env = 0.0;
    if (c->env < 1e-20)
        c->env = 0.0;
    return c->env;
}

static double lin_from_db(double gdb)
{
    if (gdb == 0.0)
        return 1.0;
    return pow(10.0, gdb / 20.0);
}

static double hold_ceiling(double y, double ceiling)
{
    if (y > ceiling)
        return ceiling;
    if (y < -ceiling)
        return -ceiling;
    return y;
}

static int comp_tick(struct zwavmix_comp *c, double x, double *y)
{
    double level, gdb, lin, s;
    double env = follow(c, x);
    if (env <= 0.0)
        level = -240.0;
    else
        level = 20.0 * log10(env);
    if (!zwavmix_comp_gain_db(c, level, &gdb))
        return 0;
    gdb += c->makeup_db;
    if (!isfinite(gdb))
        return 0;
    lin = lin_from_db(gdb);
    if (!isfinite(lin))
        return 0;
    s = hold_ceiling(x * lin, c->ceiling);
    if (!isfinite(s))
        return 0;
    *y = s;
    return 1;
}

static int ranges_overlap(const double *a, const double *b, size_t n)
{
    uintptr_t ua, ub, ea, eb, bytes;
    if (a == b || n == 0)
        return 0;
    bytes = n * sizeof(double);
    ua = (uintptr_t)a;
    ub = (uintptr_t)b;
    if (ua > UINTPTR_MAX - bytes || ub > UINTPTR_MAX - bytes)
        return 1;
    ea = ua + bytes;
    eb = ub + bytes;
    return ua < eb && ub < ea;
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

int zwavmix_comp_process(struct zwavmix_comp *c, const double *in, double *out,
                         size_t n)
{
    size_t i;
    if (!c || !in || !out)
        return 0;
    if (n > ZWAVMIX_CAP)
        return 0;
    if (ranges_overlap(in, out, n))
        return 0;
    if (!params_ok(c) || !block_finite(in, n))
        return 0;
    for (i = 0; i < n; i++) {
        if (!comp_tick(c, in[i], &out[i]))
            return 0;
    }
    return 1;
}
