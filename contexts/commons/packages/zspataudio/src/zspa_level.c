/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspa_internal.h"

static int spread_ranges(const zspa_spread *s)
{
    if (!(s->ref_m > 0) || !(s->max_m > s->ref_m)) return 0;
    if (!(s->rolloff >= 0) || !(s->min_gain >= 0) || !(s->min_gain <= 1)) return 0;
    if (!(s->air_per_m >= 0) || !(s->air_hz >= 0)) return 0;
    return zspa_finite(s->ref_m) && zspa_finite(s->max_m) && zspa_finite(s->rolloff) &&
           zspa_finite(s->min_gain) && zspa_finite(s->air_per_m) && zspa_finite(s->air_hz);
}

static int cone_ranges(const zspa_spread *s)
{
    if (!s->cone) return 1;
    if (!(s->inner_rad >= 0) || !(s->outer_rad > s->inner_rad)) return 0;
    if (!(s->outer_rad <= zspa_pi()) || !(s->outer_gain >= 0)) return 0;
    if (!(s->outer_gain <= 1) || !zspa_v3_ok(s->aim)) return 0;
    return zspa_finite(s->inner_rad) && zspa_finite(s->outer_rad) && zspa_finite(s->outer_gain);
}

static double model_gain(const zspa_spread *s, double dist)
{
    double d = zspa_clamp(dist, s->ref_m, s->max_m);
    double span;
    double t;
    double x;
    if (s->model == ZSPA_LINEAR) {
        span = zspa_sub(s->max_m, s->ref_m);
        t = zspa_div(zspa_sub(d, s->ref_m), span);
        return zspa_sub(1, zspa_mul(s->rolloff, t));
    }
    if (s->model == ZSPA_EXPONENTIAL) {
        x = zspa_div(zspa_sub(d, s->ref_m), s->ref_m);
        return zspa_exp(zspa_sub(0, zspa_mul(s->rolloff, x)));
    }
    span = zspa_add(s->ref_m, zspa_mul(s->rolloff, zspa_sub(d, s->ref_m)));
    if (!(span > 0)) return s->min_gain;
    return zspa_div(s->ref_m, span);
}

static int cone_gain(const zspa_spread *s, zspa_v3 source, zspa_v3 listener, double *out)
{
    zspa_v3 to;
    zspa_v3 aim;
    double c;
    double inner;
    double outer;
    double t;
    if (!s->cone) {
        *out = 1;
        return 1;
    }
    to = zspa_sub3(listener, source);
    if (!zspa_unit(to, &to) || !zspa_unit(s->aim, &aim)) return 0;
    c = zspa_clamp(zspa_dot(aim, to), -1, 1);
    inner = zspa_cos(s->inner_rad);
    outer = zspa_cos(s->outer_rad);
    if (c >= inner) {
        *out = 1;
        return 1;
    }
    if (c <= outer) {
        *out = s->outer_gain;
        return 1;
    }
    t = zspa_div(zspa_sub(inner, c), zspa_sub(inner, outer));
    *out = zspa_add(1, zspa_mul(t, zspa_sub(s->outer_gain, 1)));
    return 1;
}

static double air_hz(const zspa_spread *s, double dist)
{
    double den;
    if (!(s->air_hz > 0)) return 0;
    den = zspa_add(1, zspa_mul(s->air_per_m, dist));
    if (!(den > 0)) return 0;
    return zspa_div(s->air_hz, den);
}

static double clamp_gain(const zspa_spread *s, double g)
{
    if (g < s->min_gain) return s->min_gain;
    if (g > 1) return 1;
    return g;
}

bool zspa_level(const zspa_spread *spread, zspa_v3 source, zspa_v3 listener, zspa_loud *out)
{
    double dist;
    double cone = 1;
    double gain;
    zspa_loud local;
    if (!spread || !out || !spread_ranges(spread) || !cone_ranges(spread)) return false;
    if (!zspa_v3_ok(source) || !zspa_v3_ok(listener)) return false;
    if (spread->model != ZSPA_INVERSE && spread->model != ZSPA_LINEAR &&
        spread->model != ZSPA_EXPONENTIAL) return false;
    dist = zspa_length(zspa_sub3(source, listener));
    if (!zspa_finite(dist)) return false;
    if (!cone_gain(spread, source, listener, &cone)) return false;
    gain = clamp_gain(spread, zspa_mul(model_gain(spread, dist), cone));
    local.gain = gain;
    local.db = gain > 0 ? zspa_mul(20, zspa_log10(gain)) : -240;
    local.distance_m = dist;
    local.cone = cone;
    local.air_hz = air_hz(spread, dist);
    if (!zspa_finite(local.db) || !zspa_finite(local.air_hz)) return false;
    *out = local;
    return true;
}

bool zspa_surface(int id, double *gain, double *cutoff_hz)
{
    static const double g[4] = {0.55, 0.80, 1.00, 0.85};
    static const double hz[4] = {450, 1400, 3200, 7000};
    if (!gain || !cutoff_hz || id < ZSPA_CARPET || id > ZSPA_TILE) return false;
    *gain = g[id];
    *cutoff_hz = hz[id];
    return true;
}

bool zspa_transition(int from, int to, double blend, double *gain, double *cutoff_hz)
{
    double g0, g1, c0, c1;
    if (!gain || !cutoff_hz || !zspa_finite(blend) || blend < 0 || blend > 1) return false;
    if (!zspa_surface(from, &g0, &c0) || !zspa_surface(to, &g1, &c1)) return false;
    *gain = zspa_add(zspa_mul(zspa_sub(1, blend), g0), zspa_mul(blend, g1));
    *cutoff_hz = zspa_add(zspa_mul(zspa_sub(1, blend), c0), zspa_mul(blend, c1));
    return true;
}

bool zspa_footstep(int surface, double rate, float *mono, size_t frames)
{
    double gain;
    double cutoff;
    double coeff;
    double state = 0;
    size_t i;
    if (!mono || frames == 0 || frames > ZSPA_MAX_FRAMES) return false;
    if (!zspa_surface(surface, &gain, &cutoff)) return false;
    if (!zspa_lowpass_coeff(cutoff, rate, &coeff)) return false;
    for (i = 0; i < frames; ++i) {
        double env = zspa_div(gain, zspa_add(1, (double)i));
        double s = (i & 1u) ? zspa_sub(0, env) : env;
        double y = 0;
        if (!zspa_lowpass(coeff, &state, s, &y)) return false;
        mono[i] = (float)y;
    }
    return true;
}
