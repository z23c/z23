/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztire/ztire.h"
#include <math.h>
#include <stdint.h>

ztire_model ztire_default(void)
{
    return (ztire_model){
        .x = {12, 1.8, 1.1, 0.6}, .y = {9, 1.4, 1.05, 0.3},
        .reference_n = 4000, .sensitivity = 0.12, .camber_gain = 0.15,
        .sigma_x_m = 0.3, .sigma_y_m = 0.5,
        .trail_m = 0.045, .residual_m = 0.008,
        .optimum_c = 75, .width_c = 40, .hydro_coefficient = 1.8
    };
}

static bool within(double value, double low, double high)
{
    return isfinite(value) && value >= low && value <= high;
}

static bool curve_valid(ztire_curve a)
{
    return within(a.b, 0.01, 1000) && within(a.c, 1.01, 2) &&
           within(a.d, 0.01, 10) && within(a.e, -10, 0.999);
}

static bool model_valid(const ztire_model *m)
{
    return curve_valid(m->x) && curve_valid(m->y) &&
           within(m->reference_n, 1, 1e8) && within(m->sensitivity, 0, 0.9) &&
           within(m->camber_gain, -2, 2) && within(m->sigma_x_m, 1e-6, 100) &&
           within(m->sigma_y_m, 1e-6, 100) && within(m->trail_m, 0, 5) &&
           within(m->residual_m, -5, 5) && within(m->optimum_c, -273, 1000) &&
           within(m->width_c, 0.1, 1000) && within(m->hydro_coefficient, 0.01, 100);
}

static bool slip_valid(double kappa, double alpha)
{
    return within(kappa, -100, 100) && within(alpha, -1.571, 1.571);
}

static bool input_valid(const ztire_input *i)
{
    return slip_valid(i->kappa, i->alpha_rad) && within(i->gamma_rad, -1.571, 1.571) &&
           within(i->load_n, 0, 1e8) && within(i->speed_m_s, -2000, 2000) &&
           within(i->dt_s, 0, 1e6) && within(i->tread_c, -273, 1000) &&
           within(i->pressure_kpa, 1, 1e5) && within(i->wet_fraction, 0, 1);
}

static bool separate(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x < y ? y - x >= na : x - y >= nb;
}

static bool regions_valid(const ztire_model *m, const ztire_state *s,
                          const ztire_input *i, size_t n, ztire_output *o, size_t cap)
{
    if (!m || !s || !i || !o || !n || cap < n ||
        n > SIZE_MAX / sizeof *i || cap > SIZE_MAX / sizeof *o)
        return false;
    size_t ni = n * sizeof *i, no = cap * sizeof *o;
    return separate(m, sizeof *m, s, sizeof *s) &&
           separate(m, sizeof *m, i, ni) && separate(m, sizeof *m, o, no) &&
           separate(s, sizeof *s, i, ni) && separate(s, sizeof *s, o, no) &&
           separate(i, ni, o, no);
}

static double relax(double old, double target, double distance, double sigma)
{
    double weight = -expm1(-distance / sigma);
    if (weight == 1) return target;
    double next = old + weight * (target - old);
    return target >= old ? fmin(target, next) : fmax(target, next);
}

static double magic(ztire_curve a, double slip)
{
    double u = a.b * slip;
    return sin(a.c * atan(u - a.e * (u - atan(u))));
}

static double contact(const ztire_model *m, const ztire_input *i, double hydro)
{
    double heat = (i->tread_c - m->optimum_c) / m->width_c;
    double thermal = 0.45 + 0.55 * exp(-0.5 * heat * heat);
    double excess = fmax(0, fabs(i->speed_m_s) / hydro - 1);
    double lift = 1 - 1 / (1 + 9 * excess * excess);
    double load = 1 + m->sensitivity * (i->load_n / m->reference_n - 1);
    return i->load_n * thermal * (1 - i->wet_fraction * lift) / load;
}

static ztire_output step(const ztire_model *m, ztire_state *s, const ztire_input *i)
{
    double distance = fabs(i->speed_m_s) * i->dt_s;
    s->kappa = relax(s->kappa, i->kappa, distance, m->sigma_x_m);
    s->alpha_rad = relax(s->alpha_rad, i->alpha_rad, distance, m->sigma_y_m);
    double hydro = m->hydro_coefficient * sqrt(i->pressure_kpa);
    double normal = contact(m, i, hydro);
    if (normal < 1e-290) normal = 0;
    double alpha = s->alpha_rad + m->camber_gain * i->gamma_rad;
    double g_xa = cos(atan(0.5 * m->y.b * alpha));
    double g_yk = cos(atan(0.5 * m->x.b * s->kappa));
    double x = magic(m->x, s->kappa) * g_xa;
    double y = magic(m->y, alpha) * g_yk;
    double norm = fmax(1, hypot(x, y));
    double bend = m->y.b * s->alpha_rad;
    ztire_output o = {
        .fx_max = m->x.d * normal, .fy_max = m->y.d * normal,
        .trail_m = m->trail_m / (1 + bend * bend),
        .hydro_m_s = hydro
    };
    o.fx = o.fx_max * (x / norm);
    o.fy = o.fy_max * (y / norm);
    o.residual_nm = normal * m->residual_m * sin(i->gamma_rad) * g_yk;
    o.mz = -o.trail_m * o.fy + o.residual_nm;
    return o;
}

bool ztire_run(const ztire_model *m, ztire_state *s,
               const ztire_input *i, size_t n, ztire_output *o, size_t cap)
{
    if (!regions_valid(m, s, i, n, o, cap) || !model_valid(m) ||
        !slip_valid(s->kappa, s->alpha_rad))
        return false;
    for (size_t j = 0; j < n; ++j)
        if (!input_valid(&i[j]))
            return false;
    for (size_t j = 0; j < n; ++j)
        o[j] = step(m, s, &i[j]);
    return true;
}
