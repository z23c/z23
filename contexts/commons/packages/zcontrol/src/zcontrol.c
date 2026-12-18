/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontrol/zcontrol.h"

#include <float.h>
#include <math.h>
#include <stddef.h>

static bool positive(double x)
{
    return isfinite(x) && x > 0;
}

static double clamp(double x, double lo, double hi)
{
    return x < lo ? lo : x > hi ? hi : x;
}

bool zct_lpf_step(struct zct_lpf *f, double input, double dt, double *output)
{
    if (!output) return false;
    *output = 0;
    if (!f || !positive(f->hz) || !positive(dt) ||
        !isfinite(input) || !isfinite(f->value)) return false;
    double alpha = -expm1(-6.28318530717958647693 * (f->hz * dt));
    double next = (1 - alpha) * f->value + alpha * input;
    if (!isfinite(next)) return false;
    *output = f->value = next;
    return true;
}

static bool pid_bounds(const struct zct_pid *c)
{
    return isfinite(c->out_min) && isfinite(c->out_max) && c->out_min < c->out_max &&
           isfinite(c->integral_min) && isfinite(c->integral_max) &&
           c->integral_min <= 0 && c->integral_max >= 0 &&
           c->integral >= c->integral_min && c->integral <= c->integral_max;
}

static bool pid_config(const struct zct_pid *c)
{
    return c && pid_bounds(c) && positive(c->derivative_hz) && positive(c->tracking_rate) &&
           isfinite(c->kp) && isfinite(c->ki) && isfinite(c->kd) &&
           c->kp >= 0 && c->ki >= 0 && c->kd >= 0 &&
           isfinite(c->previous) && isfinite(c->derivative);
}

static bool regulate(struct zct_pid *c, double error, double dt, double *output)
{
    double base = c->kp * error - c->kd * c->derivative;
    double delta = c->ki * error * dt;
    double trial = c->integral + delta;
    if (!isfinite(base) || !isfinite(trial)) return false;
    double sum = clamp(trial, c->integral_min, c->integral_max);
    double raw = base + sum;
    if (!isfinite(raw)) return false;
    double limited = clamp(raw, c->out_min, c->out_max);
    c->saturated = raw != limited;
    if ((raw > limited && delta > 0) || (raw < limited && delta < 0)) {
        /* Integrate up to the rail, without accumulating the excess. */
        sum = clamp(limited - base, fmin(c->integral, sum), fmax(c->integral, sum));
    }
    /* Track the actuator without storing an opposite bias from a large P term. */
    double excess = base + sum - limited;
    if (!isfinite(excess)) return false;
    double correction = fmin(1, dt * c->tracking_rate) * excess;
    c->integral = sum - clamp(correction, fmin(0, sum), fmax(0, sum));
    *output = limited;
    return true;
}

bool zct_pid_step(struct zct_pid *c, double target, double measurement, double dt,
                  double *output)
{
    if (!output) return false;
    *output = 0;
    if (!pid_config(c) || !positive(dt) || !isfinite(target) || !isfinite(measurement))
        return false;
    struct zct_pid next = *c;
    struct zct_lpf d = {c->derivative_hz, c->derivative};
    double rate = c->initialized ? (measurement - c->previous) / dt : 0;
    if (!zct_lpf_step(&d, rate, dt, &next.derivative)) return false;
    next.previous = measurement;
    next.initialized = true;
    if (!regulate(&next, target - measurement, dt, output)) return false;
    *c = next;
    return true;
}

static double dot(unsigned n, const double *a, const double *b)
{
    double sum = 0;
    for (unsigned i = 0; i < n; ++i) sum += a[i] * b[i];
    return sum;
}

static bool dimensions(unsigned n, unsigned limit)
{
    return n > 0 && n <= limit;
}

static void clear_vector(double v[4])
{
    for (unsigned i = 0; i < 4; ++i) v[i] = 0;
}

bool zct_ss_step(struct zct_ss *s, const double u[4], double y[4])
{
    if (!y) return false;
    clear_vector(y);
    if (!s || !u || !dimensions(s->n, 8) || !dimensions(s->m, 4) ||
        !dimensions(s->p, 4)) return false;
    double x[8], result[4];
    for (unsigned i = 0; i < s->n; ++i) {
        x[i] = dot(s->n, s->A[i], s->x) + dot(s->m, s->B[i], u);
        if (!isfinite(x[i])) return false;
    }
    for (unsigned i = 0; i < s->p; ++i) {
        result[i] = dot(s->n, s->C[i], s->x) + dot(s->m, s->D[i], u);
        if (!isfinite(result[i])) return false;
    }
    for (unsigned i = 0; i < s->n; ++i) s->x[i] = x[i];
    for (unsigned i = 0; i < s->p; ++i) y[i] = result[i];
    return true;
}

typedef double matrix[6][6];

/* Lower Cholesky factor. A zero pivot permits a zero residual column in Q. */
static bool factor(unsigned n, const matrix a, matrix l, bool semidefinite)
{
    for (unsigned j = 0; j < n; ++j) {
        double pivot = a[j][j] - dot(j, l[j], l[j]);
        if (!isfinite(pivot) || pivot < 0 || (!semidefinite && pivot <= 16 * DBL_EPSILON * a[j][j])) return false;
        l[j][j] = sqrt(pivot);
        for (unsigned i = j + 1; i < n; ++i) {
            if (a[i][j] != a[j][i]) return false;
            double v = a[i][j] - dot(j, l[i], l[j]);
            if (pivot == 0 && v != 0) return false;
            l[i][j] = pivot == 0 ? 0 : v / l[j][j];
            if (!isfinite(l[i][j])) return false;
        }
    }
    return true;
}

static bool model(const struct zct_kf *k, matrix r)
{
    if (!k || !dimensions(k->n, 6) || !dimensions(k->m, 4)) return false;
    for (unsigned i = 0; i < k->m; ++i) {
        for (unsigned j = 0; j < k->m; ++j) r[i][j] = k->R[i][j];
        if (!isfinite(dot(k->n, k->H[i], k->x))) return false;
    }
    for (unsigned i = 0; i < k->n; ++i)
        if (!isfinite(dot(k->n, k->F[i], k->x))) return false;
    matrix l = {};
    return factor(k->n, k->P, l, false) && factor(k->n, k->Q, l, true) &&
           factor(k->m, r, l, false);
}

/* Accumulate A B A^T, mirroring each entry once. */
static void sandwich(unsigned rows, unsigned cols, const matrix a, const matrix b,
                     matrix out)
{
    for (unsigned i = 0; i < rows; ++i) {
        double v[6];
        for (unsigned j = 0; j < cols; ++j) v[j] = dot(cols, b[j], a[i]);
        for (unsigned j = 0; j <= i; ++j) {
            out[i][j] += dot(cols, v, a[j]);
            out[j][i] = out[i][j];
        }
    }
}

static bool commit(struct zct_kf *k, const double x[6], const matrix p)
{
    matrix l = {};
    if (!factor(k->n, p, l, false)) return false;
    for (unsigned i = 0; i < k->n; ++i)
        if (!isfinite(x[i])) return false;
    for (unsigned i = 0; i < k->n; ++i) {
        k->x[i] = x[i];
        for (unsigned j = 0; j < k->n; ++j) k->P[i][j] = p[i][j];
    }
    return true;
}

bool zct_kf_predict(struct zct_kf *k)
{
    matrix r = {}, p = {};
    if (!model(k, r)) return false;
    double x[6];
    for (unsigned i = 0; i < k->n; ++i) {
        x[i] = dot(k->n, k->F[i], k->x);
        for (unsigned j = 0; j < k->n; ++j) p[i][j] = k->Q[i][j];
    }
    sandwich(k->n, k->n, k->F, k->P, p);
    return commit(k, x, p);
}

static void solve(unsigned m, const matrix l, double v[6])
{
    for (unsigned i = 0; i < m; ++i)
        v[i] = (v[i] - dot(i, l[i], v)) / l[i][i];
    for (unsigned i = m; i-- > 0;) {
        for (unsigned j = i + 1; j < m; ++j) v[i] -= l[j][i] * v[j];
        v[i] /= l[i][i];
    }
}

static bool gain(const struct zct_kf *k, const matrix r, matrix g)
{
    matrix s = {}, h = {}, l = {};
    for (unsigned i = 0; i < k->m; ++i) {
        for (unsigned j = 0; j < k->m; ++j) s[i][j] = r[i][j];
        for (unsigned j = 0; j < k->n; ++j) h[i][j] = k->H[i][j];
    }
    sandwich(k->m, k->n, h, k->P, s);
    if (!factor(k->m, s, l, false)) return false;
    for (unsigned i = 0; i < k->n; ++i) {
        for (unsigned j = 0; j < k->m; ++j)
            g[i][j] = dot(k->n, k->P[i], h[j]);
        solve(k->m, l, g[i]);
    }
    return true;
}

bool zct_kf_update(struct zct_kf *k, const double z[4], double innovation[4])
{
    if (!innovation) return false;
    clear_vector(innovation);
    matrix r = {}, g = {}, a = {}, p = {};
    if (!z || !model(k, r) || !gain(k, r, g)) return false;
    double v[4], x[6];
    for (unsigned i = 0; i < k->m; ++i) {
        v[i] = z[i] - dot(k->n, k->H[i], k->x);
        if (!isfinite(v[i])) return false;
    }
    for (unsigned i = 0; i < k->n; ++i) {
        x[i] = k->x[i] + dot(k->m, g[i], v);
        for (unsigned j = 0; j < k->n; ++j) {
            a[i][j] = i == j;
            for (unsigned t = 0; t < k->m; ++t) a[i][j] -= g[i][t] * k->H[t][j];
        }
    }
    sandwich(k->n, k->n, a, k->P, p);
    sandwich(k->n, k->m, g, r, p);
    if (!commit(k, x, p)) return false;
    for (unsigned i = 0; i < k->m; ++i) innovation[i] = v[i];
    return true;
}
