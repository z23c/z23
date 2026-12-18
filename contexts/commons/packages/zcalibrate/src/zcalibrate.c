/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zcalibrate/zcalibrate.h"

#include <float.h>
#include <math.h>
#include <stdint.h>
#include <string.h>

static_assert(DBL_MAX_10_EXP >= 308 && DBL_DIG >= 15);

typedef struct {
    size_t m;
    double a[ZCAL_LINEAR_MAX][ZCAL_LINEAR_MAX], b[ZCAL_LINEAR_MAX];
    double observed_energy;
} system_matrix;

typedef struct {
    zcal_data data;
    const double *design;
    zcal_model model;
    void *context;
    size_t m;
} problem;

/* Reserve exponent headroom for products, sums and elimination. */
static bool bounded(double v)
{
    return isfinite(v) && fabs(v) <= 1e30;
}

static double weight(zcal_data d, size_t i)
{
    return d.weights ? d.weights[i] : 1;
}

static bool prepare(problem p, zcal_fit *fit)
{
    zcal_data d = p.data;
    if (!d.x || !d.y || !p.m || p.m > ZCAL_LINEAR_MAX || d.n < p.m ||
        d.n > SIZE_MAX / sizeof(double) / p.m)
        return false;
    zcal_envelope *e = &fit->evidence;
    e->x_min = DBL_MAX;
    e->x_max = -DBL_MAX;
    size_t used = 0;
    for (size_t i = 0; i < d.n; ++i) {
        double w = weight(d, i);
        if (!bounded(w) || w < 0 || !bounded(d.x[i]) || !bounded(d.y[i]))
            return false;
        if (w == 0) continue;
        ++used;
        e->x_min = fmin(e->x_min, d.x[i]);
        e->x_max = fmax(e->x_max, d.x[i]);
    }
    fit->n_params = p.m;
    return used >= p.m;
}

static bool coordinate(zcal_envelope e, double x, double *t)
{
    double span = e.x_max - e.x_min;
    if (span < 1e-100 || fabs(x - e.x_min) > 1e6 * span) return false;
    *t = 2 * ((x - e.x_min) / span) - 1;
    return true;
}

static bool basis(problem p, const zcal_fit *fit, size_t i, double *row)
{
    if (p.design) {
        for (size_t j = 0; j < p.m; ++j) {
            row[j] = p.design[i * p.m + j];
            if (!bounded(row[j])) return false;
        }
        return true;
    }
    double t;
    if (!coordinate(fit->evidence, p.data.x[i], &t)) return false;
    row[0] = 1;
    for (size_t j = 1; j < p.m; ++j) row[j] = row[j-1] * t;
    return true;
}

static double dot(const double *a, const double *b, size_t m)
{
    double sum = 0;
    for (size_t j = 0; j < m; ++j) sum += a[j] * b[j];
    return sum;
}

static bool central(problem p, double x, double *q, size_t j, double h, double *slope, double *noise)
{
    double v = q[j];
    q[j] = v + h;
    double hi = p.model(x, q, p.context);
    q[j] = v - h;
    double lo = p.model(x, q, p.context);
    q[j] = v;
    if (!bounded(hi) || !bounded(lo)) return false;
    *slope = (hi - lo) / ((v + h) - (v - h));
    *noise = DBL_EPSILON * (fabs(hi) + fabs(lo)) / h;
    return true;
}

static bool derivative(problem p, const zcal_fit *fit, double x, double *row)
{
    double q[ZCAL_LM_MAX];
    memcpy(q, fit->params, p.m * sizeof(double));
    for (size_t j = 0; j < p.m; ++j) {
        double h = 6e-6 * fmax(1, fabs(q[j])), coarse, fine, noise;
        if (!central(p, x, q, j, h, &coarse, &noise)) return false;
        /* Unequal steps can mimic independent columns. Refine before
         * Richardson extrapolation to limit truncation error. */
        for (unsigned k = 0; ; ++k) {
            h *= 0.5;
            if (!central(p, x, q, j, h, &fine, &noise)) return false;
            if (fabs(fine - coarse) <= 1e-7 * fabs(fine) + noise) break;
            if (k == 11) return false;
            coarse = fine;
        }
        row[j] = fine + (fine - coarse) / 3;
    }
    return true;
}

static void accumulate(system_matrix *s, const double *row, double w, double target)
{
    for (size_t j = 0; j < s->m; ++j) {
        double a = w * row[j];
        s->b[j] += a * target;
        for (size_t k = 0; k < s->m; ++k) s->a[j][k] += a * row[k];
    }
}

static bool equations(problem p, const zcal_fit *fit, system_matrix *s)
{
    *s = (system_matrix){.m = p.m};
    for (size_t i = 0; i < p.data.n; ++i) {
        double row[ZCAL_LINEAR_MAX], y = p.data.y[i], w = weight(p.data, i);
        if (w == 0 && !p.design) continue;
        if (p.model) {
            s->observed_energy += w * y * y;
            double x = p.data.x[i], value = p.model(x, fit->params, p.context);
            if (!bounded(value) || !derivative(p, fit, x, row)) return false;
            y -= value;
        } else if (!basis(p, fit, i, row)) return false;
        accumulate(s, row, w, y);
    }
    return true;
}

static bool pivot(system_matrix *s, size_t k, double floor)
{
    size_t best = k;
    for (size_t i = k + 1; i < s->m; ++i)
        if (fabs(s->a[i][k]) > fabs(s->a[best][k])) best = i;
    if (fabs(s->a[best][k]) <= floor) return false;
    double tmp = s->b[k];
    s->b[k] = s->b[best];
    s->b[best] = tmp;
    for (size_t j = k; j < s->m; ++j) {
        tmp = s->a[k][j];
        s->a[k][j] = s->a[best][j];
        s->a[best][j] = tmp;
    }
    return true;
}

/* Partial pivoting. Lambda is dimensionless, relative to each column energy. */
static bool solve(system_matrix s, double lambda, double *answer)
{
    double scale = 0;
    for (size_t j = 0; j < s.m; ++j) {
        scale = fmax(scale, s.a[j][j]);
        s.a[j][j] *= 1 + lambda;
    }
    if (scale < 1e-100) return false;
    for (size_t k = 0; k < s.m; ++k) {
        if (!pivot(&s, k, scale * 1e-12)) return false;
        for (size_t i = k + 1; i < s.m; ++i) {
            double f = s.a[i][k] / s.a[k][k];
            for (size_t j = k + 1; j < s.m; ++j) s.a[i][j] -= f * s.a[k][j];
            s.b[i] -= f * s.b[k];
        }
    }
    for (size_t i = s.m; i-- > 0;) {
        double v = s.b[i];
        for (size_t j = i + 1; j < s.m; ++j) v -= s.a[i][j] * answer[j];
        answer[i] = v / s.a[i][i];
        if (!bounded(answer[i])) return false;
    }
    return true;
}

static bool diagnostics(problem p, zcal_fit *fit)
{
    zcal_envelope *e = &fit->evidence;
    e->residual_min = DBL_MAX;
    e->residual_max = -DBL_MAX;
    fit->rss = 0;
    double total = 0, mean = 0, tss = 0;
    for (size_t i = 0; i < p.data.n; ++i) {
        double w = weight(p.data, i), y = p.data.y[i], value;
        if (w == 0) continue;
        if (p.model) {
            value = p.model(p.data.x[i], fit->params, p.context);
        } else {
            double row[ZCAL_LINEAR_MAX];
            if (!basis(p, fit, i, row)) return false;
            value = dot(row, fit->params, p.m);
        }
        if (!bounded(value)) return false;
        double r = value - y;
        e->residual_min = fmin(e->residual_min, r);
        e->residual_max = fmax(e->residual_max, r);
        fit->rss += w * r * r;
        double previous = total, delta = y - mean;
        total += w;
        tss += (w / total) * previous * delta * delta;
        mean += (w / total) * delta;
    }
    e->max_abs_error = fmax(fabs(e->residual_min), fabs(e->residual_max));
    if (total < 1e-150) return false;
    fit->rms = sqrt(fit->rss / total);
    if (tss > 0 && tss < 1e-150) return false;
    fit->r_squared = tss > 0 ? 1 - fit->rss / tss : (fit->rss == 0);
    return true;
}

static bool linear(problem p, zcal_fit *out)
{
    zcal_fit fit = {0};
    system_matrix s;
    if (!prepare(p, &fit) || !equations(p, &fit, &s) ||
        !solve(s, 0, fit.params) || !diagnostics(p, &fit)) return false;
    fit.converged = true;
    fit.iterations = 1;
    fit.polynomial = !p.design;
    *out = fit;
    return true;
}

bool zcal_fit_linear(zcal_data d, const double *design, size_t m, zcal_fit *out)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    return design && linear((problem){.data=d, .design=design, .m=m}, out);
}

bool zcal_rom_poly_fit(zcal_data d, size_t degree, zcal_fit *out)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!degree || degree > ZCAL_DEGREE_MAX) return false;
    return linear((problem){.data=d, .m=degree+1}, out);
}

static bool stationary(const zcal_fit *fit, const system_matrix *s, const double *step)
{
    /* A steep column can make the parameter step tiny even far from a
     * minimum. Require residual orthogonality above the data noise floor. */
    for (size_t j = 0; j < fit->n_params; ++j) {
        if (fabs(step[j]) > 1e-11 * (1 + fabs(fit->params[j]))) return false;
        if (fit->rss > 1e-24 * s->observed_energy &&
            fabs(s->b[j]) > 1e-8 * sqrt(s->a[j][j]) * sqrt(fit->rss)) return false;
    }
    return true;
}

static bool improve(problem p, const system_matrix *s, double *lambda, zcal_fit *fit)
{
    for (; *lambda <= 1e12; *lambda *= 10) {
        double step[ZCAL_LM_MAX];
        if (!solve(*s, *lambda, step)) continue;
        zcal_fit trial = *fit;
        bool valid = true;
        for (size_t j = 0; j < p.m; ++j) {
            trial.params[j] += step[j];
            if (!bounded(trial.params[j])) valid = false;
        }
        if (valid && diagnostics(p, &trial) && trial.rss < fit->rss) {
            *fit = trial;
            *lambda = fmax(1e-15, *lambda * 0.25);
            return true;
        }
    }
    return false;
}

bool zcal_fit_lm(zcal_data d, zcal_model model, void *context,
                 const double *initial, size_t m, size_t limit, zcal_fit *out)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    problem p = {.data=d, .model=model, .context=context, .m=m};
    zcal_fit fit = {0};
    if (!model || !initial || m > ZCAL_LM_MAX || !prepare(p, &fit)) return false;
    for (size_t j = 0; j < m; ++j) {
        if (!bounded(initial[j])) return false;
        fit.params[j] = initial[j];
    }
    if (!diagnostics(p, &fit)) return false;
    double lambda = 1e-3;
    for (size_t i = 0; i < limit; ++i) {
        system_matrix s;
        double step[ZCAL_LM_MAX];
        /* Damping must never manufacture rank or a small convergence step. */
        if (!equations(p, &fit, &s) || !solve(s, 0, step)) return false;
        if (stationary(&fit, &s, step)) {
            fit.converged = true;
            fit.iterations = i + 1;
            *out = fit;
            return true;
        }
        if (!improve(p, &s, &lambda, &fit)) return false;
    }
    return false;
}

bool zcal_validate_point(const zcal_fit *fit, double x, zcal_point *out)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!fit || !fit->converged || !isfinite(x)) return false;
    zcal_envelope e = fit->evidence;
    if (!bounded(e.x_min) || !bounded(e.x_max) || e.x_min > e.x_max) return false;
    out->extrapolated = x < e.x_min || x > e.x_max;
    return true;
}

bool zcal_rom_poly_eval(const zcal_fit *fit, double x, zcal_point *out)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    zcal_point point;
    if (!zcal_validate_point(fit, x, &point) || !fit->polynomial || !bounded(x) ||
        fit->n_params < 2 || fit->n_params > ZCAL_DEGREE_MAX + 1) return false;
    problem p = {.data.x=&x, .m=fit->n_params};
    double row[ZCAL_LINEAR_MAX];
    if (!basis(p, fit, 0, row)) return false;
    for (size_t j = 0; j < p.m; ++j)
        if (!bounded(fit->params[j])) return false;
    point.value = dot(row, fit->params, p.m);
    *out = point;
    return true;
}

static bool sensitivity_rows(problem p, const zcal_fit *fit, double *out)
{
    for (size_t i = 0; i < p.data.n; ++i) {
        double x = p.data.x[i], *row = out + i*p.m;
        zcal_point point;
        if (!zcal_validate_point(fit, x, &point) || point.extrapolated) return false;
        double y = p.model(x, fit->params, p.context);
        if (!bounded(y) || fabs(y) < 1e-100 || !derivative(p, fit, x, row)) return false;
        for (size_t j = 0; j < p.m; ++j) row[j] *= fit->params[j] / y;
    }
    return true;
}

bool zcal_sensitivity(const zcal_fit *fit, zcal_model model, void *context,
                      const double *x, size_t n, double *out, size_t capacity)
{
    if (!out || capacity > SIZE_MAX / sizeof(double)) return false;
    memset(out, 0, capacity * sizeof(double));
    if (!fit || !model || !x || !n || !fit->n_params || fit->n_params > ZCAL_LM_MAX ||
        n > capacity / fit->n_params) return false;
    for (size_t j = 0; j < fit->n_params; ++j)
        if (!bounded(fit->params[j])) return false;
    problem p = {.data={.n=n, .x=x}, .model=model, .context=context, .m=fit->n_params};
    if (sensitivity_rows(p, fit, out)) return true;
    memset(out, 0, capacity * sizeof(double));
    return false;
}
