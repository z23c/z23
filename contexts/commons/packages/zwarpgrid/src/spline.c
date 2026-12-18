/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>

static double kernel(zw_point a, zw_point b, int d)
{
    zw_point v = add(a,-1,b);
    double r2 = dot(v,v);
    if (d == 3) return sqrt(r2);
    return r2 == 0 ? 0 : 0.5*r2*log(r2);
}

static zw_point normalize(const zw_spline *s, zw_point p)
{
    return scale(add(p,-1,s->origin),1/s->scale);
}

static bool centers(zw_spline *s, const zw_point *p, const zw_point *q)
{
    s->origin = p[0];
    s->scale = 0;
    for (size_t i = 0; i < s->count; ++i) {
        if (!valid(p[i],s->dim) || !valid(q[i],s->dim)) return false;
        zw_point v = add(p[i],-1,p[0]);
        for (int j = 0; j < s->dim; ++j)
            s->scale = fmax(s->scale,fabs(v.v[j]));
    }
    if (!(s->scale >= DBL_MIN) || !isfinite(s->scale)) return false;
    for (size_t i = 0; i < s->count; ++i) {
        s->center[i] = normalize(s,p[i]);
        for (size_t j = 0; j < i; ++j) {
            zw_point v = add(s->center[i],-1,s->center[j]);
            if (dot(v,v) == 0) return false;
        }
    }
    return true;
}

/* The distance kernel is negative definite on the affine null space. */
static void assemble(zw_spline *s, const zw_point *q, double lambda)
{
    size_t n = s->count, end = n+1+s->dim;
    for (size_t i = 0; i < end; ++i)
        for (size_t j = 0; j < end+s->dim; ++j) s->system[i][j] = 0;
    for (size_t i = 0; i < n; ++i) {
        double *row = s->system[i];
        for (size_t j = 0; j < n; ++j)
            row[j] = kernel(s->center[i],s->center[j],s->dim);
        row[i] = lambda;
        row[n] = s->system[n][i] = 1;
        for (int j = 0; j < s->dim; ++j) {
            row[n+1+j] = s->system[n+1+j][i] = s->center[i].v[j];
            row[end+j] = q[i].v[j];
        }
    }
}

static bool eliminate(zw_spline *s, size_t end)
{
    for (size_t k = 0; k < end; ++k) {
        double *a = s->system[k], *best = a;
        for (size_t i = k+1; i < end; ++i)
            if (fabs(s->system[i][k]) > fabs(best[k])) best = s->system[i];
        if (!(fabs(best[k]) > 32*DBL_EPSILON)) return false;
        for (size_t j = k; j < end+s->dim; ++j) {
            double tmp = a[j];
            a[j] = best[j];
            best[j] = tmp;
        }
        for (size_t i = k+1; i < end; ++i) {
            double *b = s->system[i], factor = b[k]/a[k];
            for (size_t j = k+1; j < end+s->dim; ++j) b[j] -= factor*a[j];
        }
    }
    for (size_t i = end; i-- > 0;) {
        double *a = s->system[i];
        zw_point x = {};
        for (int j = 0; j < s->dim; ++j) x.v[j] = a[end+j];
        for (size_t j = i+1; j < end; ++j) x = add(x,-a[j],s->coeff[j]);
        s->coeff[i] = scale(x,1/a[i]);
        if (!valid(s->coeff[i],s->dim)) return false;
    }
    return true;
}

static double bending(const zw_spline *s)
{
    double sum = 0;
    for (size_t i = 0; i < s->count; ++i)
        for (size_t j = 0; j < i; ++j)
            sum += 2*dot(s->coeff[i],s->coeff[j])
                    *kernel(s->center[i],s->center[j],s->dim);
    return (s->dim == 3 ? -sum : sum/s->scale)/s->scale;
}

static bool fit_size(int d, size_t n, double lambda)
{
    return (d == 2 || d == 3) && n <= ZW_LANDMARKS && n > (size_t)d
        && isfinite(lambda) && lambda >= 0;
}

bool zw_fit(zw_spline *s, int d, size_t n, const zw_point *p,
            const zw_point *q, double lambda)
{
    if (!s || !p || !q || !fit_size(d,n,lambda)) return false;
    if (overlap(s,sizeof *s,p,n*sizeof *p) || overlap(s,sizeof *s,q,n*sizeof *q))
        return false;
    s->count = n;
    s->dim = d;
    if (!centers(s,p,q)) goto fail;
    lambda /= s->scale;
    assemble(s,q,d == 3 ? -lambda : lambda/s->scale);
    if (!eliminate(s,n+1+d)) goto fail;
    s->energy = bending(s);
    if (isfinite(s->energy)) return true;
fail:
    s->count = 0;
    return false;
}

bool zw_warp(const zw_spline *s, const zw_point *p, zw_point *out)
{
    if (!s || !p || !out || !s->count || s->count > ZW_LANDMARKS
        || (s->dim != 2 && s->dim != 3) || !valid(*p,s->dim)) return false;
    if (overlap(s,sizeof *s,out,sizeof *out) || overlap(p,sizeof *p,out,sizeof *out))
        return false;
    zw_point x = normalize(s,*p), y = s->coeff[s->count];
    for (int j = 0; j < s->dim; ++j)
        y = add(y,x.v[j],s->coeff[s->count+1+j]);
    for (size_t i = 0; i < s->count; ++i)
        y = add(y,kernel(x,s->center[i],s->dim),s->coeff[i]);
    if (!valid(y,s->dim)) return false;
    *out = y;
    return true;
}
