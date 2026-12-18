/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztire/ztire.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    assert(isfinite(value) && fabs(value) < 1e9);
    uint64_t bits = (uint64_t)llround(value * 1e6);
    digest = (digest ^ bits) * UINT64_C(1099511628211);
}

static ztire_input sample(void)
{
    return (ztire_input){
        .load_n = 4000, .speed_m_s = 20, .dt_s = 0.01,
        .tread_c = 75, .pressure_kpa = 225
    };
}

static ztire_output steady(ztire_model m, ztire_input i)
{
    ztire_state s = {i.kappa, i.alpha_rad};
    ztire_output o;
    assert(ztire_run(&m, &s, &i, 1, &o, 1));
    record(o.fx);
    record(o.fy);
    record(o.mz);
    return o;
}

static double pure(ztire_model m, bool lateral, double slip)
{
    ztire_input i = sample();
    i.load_n = m.reference_n;
    if (lateral) i.alpha_rad = slip;
    else i.kappa = slip;
    ztire_output o = steady(m, i);
    assert((lateral ? o.fx : o.fy) == 0);
    return lateral ? o.fy : o.fx;
}

static void curves(bool lateral)
{
    ztire_model m = ztire_default();
    m.reference_n = 1;
    ztire_curve a = lateral ? m.y : m.x;
    double h = 1e-9;
    double slope = (pure(m, lateral, h) - pure(m, lateral, -h)) / (2 * h);
    assert(fabs(slope - a.b * a.c * a.d) < 1e-12);
    for (int j = 1; j <= 100; ++j) {
        double s = j * 0.01, u = a.b * s;
        double expected = a.d * sin(a.c * atan((1 - a.e) * u + a.e * atan(u)));
        double force = pure(m, lateral, s);
        assert(fabs(force - expected) < 1e-12);
        assert(fabs(force + pure(m, lateral, -s)) < 1e-12);
    }
    /* Invert the inner argument at the crest by bisection. */
    double target = tan(acos(-1) / (2 * a.c));
    double lo = 0, hi = a.b;
    for (int j = 0; j < 60; ++j) {
        double u = (lo + hi) / 2;
        if ((1 - a.e) * u + a.e * atan(u) < target) lo = u;
        else hi = u;
    }
    assert(fabs(pure(m, lateral, hi / a.b) - a.d) < 1e-12);
}

static void combined(void)
{
    ztire_model m = ztire_default();
    ztire_input i = sample();
    i.alpha_rad = 0.1;
    ztire_output turn = steady(m, i);
    assert(turn.mz == -turn.trail_m * turn.fy && turn.mz < 0);
    i.kappa = -0.35;
    ztire_output brake = steady(m, i);
    assert(brake.fx < 0 && brake.fy > 0 && brake.fy < turn.fy / 2);
    bool saturated = false;
    for (int j = -40; j <= 40; ++j) {
        i.kappa = 0.015 * j;
        for (int k = -30; k <= 30; ++k) {
            i.alpha_rad = 0.01 * k;
            ztire_output o = steady(m, i);
            double ratio = hypot(o.fx / o.fx_max, o.fy / o.fy_max);
            assert(ratio <= 1 + 1e-12);
            if (ratio > 1 - 1e-12) saturated = true;
        }
    }
    assert(saturated);
}

static void transient(void)
{
    ztire_model m = ztire_default();
    ztire_state s = {0};
    ztire_input i = sample();
    ztire_output o;
    i.speed_m_s = 0;
    i.dt_s = 1;
    i.kappa = 0.25;
    i.alpha_rad = -0.2;
    assert(ztire_run(&m, &s, &i, 1, &o, 1));
    assert(s.kappa == 0 && s.alpha_rad == 0);
    i.speed_m_s = 0.01;
    for (int j = 1; j <= 2000; ++j) {
        ztire_state prev = s;
        assert(ztire_run(&m, &s, &i, 1, &o, 1));
        assert(prev.kappa <= s.kappa && s.kappa <= i.kappa);
        assert(prev.alpha_rad >= s.alpha_rad && s.alpha_rad >= i.alpha_rad);
        double d = j * 0.01;
        assert(fabs(s.kappa - i.kappa * (1 - exp(-d / m.sigma_x_m))) < 1e-12);
        assert(fabs(s.alpha_rad - i.alpha_rad * (1 - exp(-d / m.sigma_y_m))) < 1e-12);
        record(s.kappa);
        record(s.alpha_rad);
    }
    assert(fabs(s.kappa - i.kappa) < 1e-12);
    assert(fabs(s.alpha_rad - i.alpha_rad) < 1e-12);
}

static void conditions(void)
{
    ztire_model m = ztire_default();
    ztire_input i = sample();
    i.gamma_rad = 0.05;
    ztire_output a = steady(m, i);
    assert(a.fy > 0 && a.residual_nm > 0);
    assert(a.mz == -a.trail_m * a.fy + a.residual_nm);
    i.load_n *= 2;
    assert(steady(m, i).fy < 2 * a.fy);
    i.load_n = 0;
    i.kappa = 0.1;
    ztire_output empty = steady(m, i);
    assert(empty.fx == 0 && empty.fy == 0 && empty.mz == 0);
    i.load_n = 4000;
    a = steady(m, i);
    i.tread_c += 40;
    double hot = steady(m, i).fx;
    i.tread_c -= 80;
    assert(hot < a.fx && steady(m, i).fx == hot);
    i.tread_c = 75;
    i.wet_fraction = 1;
    assert(a.hydro_m_s == 27);
    i.speed_m_s = a.hydro_m_s;
    assert(steady(m, i).fx == a.fx);
    for (int j = 1; j <= 100; ++j) {
        i.speed_m_s += 0.5;
        ztire_output b = steady(m, i);
        assert(b.fx < a.fx && b.fx > 0 && b.fy < a.fy);
        a = b;
    }
}

static void guards(void)
{
    ztire_model m = ztire_default();
    ztire_state s = {0};
    ztire_input i[2] = {sample(), sample()};
    ztire_output o[2] = {{.fx = 42}, {.fy = 17}};
    assert(!ztire_run(NULL, &s, i, 1, o, 2));
    assert(!ztire_run(&m, NULL, i, 1, o, 2));
    assert(!ztire_run(&m, &s, NULL, 1, o, 2));
    assert(!ztire_run(&m, &s, i, 1, NULL, 2));
    assert(!ztire_run(&m, &s, i, 0, o, 2));
    assert(!ztire_run(&m, &s, i, 2, o, 1));
    assert(!ztire_run(&m, &s, i, SIZE_MAX, o, SIZE_MAX));
    assert(!ztire_run(&m, &s, i, 1, o, SIZE_MAX));
    assert(!ztire_run(&m, &s, i, 2, (void *)&i[1], 2));
    assert(!ztire_run(&m, (void *)o, i, 2, o, 2));
    i[0].kappa = 0.1;
    i[1].dt_s = DBL_MAX;
    assert(!ztire_run(&m, &s, i, 2, o, 2));
    i[1].dt_s = NAN;
    assert(!ztire_run(&m, &s, i, 2, o, 2));
    assert(s.kappa == 0 && o[0].fx == 42 && o[1].fy == 17);
    i[1] = i[0];
    assert(ztire_run(&m, &s, i, 2, o, 2));
    assert(o[1].fx > o[0].fx && o[0].fx > 0);
    m.x.b = INFINITY;
    assert(!ztire_run(&m, &s, i, 2, o, 2));
}

int main(void)
{
    curves(false);
    curves(true);
    combined();
    transient();
    conditions();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
