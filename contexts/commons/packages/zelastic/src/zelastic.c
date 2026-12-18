/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zelastic/zelastic.h"
#include "algebra.h"
#include <string.h>

static const double root23 = 0.81649658092772603273;

typedef struct {
    double shear2, bulk3, slope, intercept;
} moduli;

static bool positive(double x)
{
    return isfinite(x) && x > 0;
}

static bool nonnegative(double x)
{
    return isfinite(x) && x >= 0;
}

static bool configure(ze_material m, moduli *k)
{
    if (!positive(m.young) || !(m.poisson > -1 && m.poisson < 0.5))
        return false;
    if (!(m.friction >= 0 && m.friction < 1.5707963267948966) ||
        !nonnegative(m.cohesion) || !nonnegative(m.yield) ||
        !nonnegative(m.hardening)) return false;
    if (m.model != ZE_SAND && m.model != ZE_J2) return false;
    k->shear2 = m.young / (1 + m.poisson);
    k->bulk3 = m.young / (1 - 2*m.poisson);
    double s = sin(m.friction);
    k->slope = root23 * 2*s / (3-s);
    k->intercept = (6*root23*cos(m.friction)/(3-s)) * m.cohesion;
    return positive(k->shear2) && positive(k->bulk3) && isfinite(k->intercept);
}

static bool overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y-x < n : x-y < m;
}

static bool separate(const ze_material *m, const ze_mat *f,
                     const ze_state *s, const ze_result *r)
{
    return m && f && s && r &&
        !overlap(m,sizeof *m,f,sizeof *f) &&
        !overlap(m,sizeof *m,s,sizeof *s) &&
        !overlap(f,sizeof *f,s,sizeof *s) &&
        !overlap(r,sizeof *r,m,sizeof *m) &&
        !overlap(r,sizeof *r,f,sizeof *f) &&
        !overlap(r,sizeof *r,s,sizeof *s);
}

static double norm(const double d[3])
{
    return hypot(hypot(d[0],d[1]),d[2]);
}

static ze_mat spectral(ze_mat u, const double d[3], ze_mat v)
{
    for (int i=0; i<3; ++i) u.c[i] = scale(u.c[i],d[i]);
    return product(u,transpose(v));
}

static double radius(ze_material m, moduli k, double p, double accumulated)
{
    if (m.model == ZE_J2) return root23*(m.yield + m.hardening*accumulated);
    return k.intercept - (3*k.slope)*p;
}

static bool project(ze_material m, moduli k, double *mean, double d[3],
                    ze_result *r)
{
    double p = k.bulk3 * *mean;
    double limit = radius(m,k,p,r->state.accumulated);
    double length = norm(d), trial = k.shear2*length;
    if (!isfinite(p) || !isfinite(limit) || !isfinite(trial)) return false;
    if (limit < 0) {
        double apex = (k.intercept/(3*k.slope))/k.bulk3;
        r->state.accumulated += hypot(length,sqrt(3)*(*mean-apex));
        *mean = apex;
        d[0] = d[1] = d[2] = 0;
        r->branch = ZE_APEX;
    } else if (trial > limit) {
        double denom = k.shear2;
        if (m.model == ZE_J2) denom += (2.0/3)*m.hardening;
        if (!positive(denom)) return false;
        double gamma = (trial-limit)/denom;
        r->state.accumulated += m.model == ZE_J2 ? root23*gamma : gamma;
        double scale_d = radius(m,k,p,r->state.accumulated)/trial;
        for (int i=0; i<3; ++i) d[i] *= scale_d;
        r->branch = ZE_SHEAR;
    }
    return nonnegative(r->state.accumulated);
}

static double deviator_norm(ze_mat t, double p)
{
    t.c[0].x -= p;
    t.c[1].y -= p;
    t.c[2].z -= p;
    double n = 0;
    for (int i=0; i<3; ++i) {
        ze_vec v = t.c[i];
        n = hypot(n,hypot(v.x,hypot(v.y,v.z)));
    }
    return n;
}

static bool verify(ze_material m, moduli k, ze_result *r)
{
    ze_mat t = r->tau;
    double p = t.c[0].x/3 + t.c[1].y/3 + t.c[2].z/3;
    double limit = radius(m,k,p,r->state.accumulated);
    r->strength = m.model == ZE_J2 ? m.yield + m.hardening*r->state.accumulated
                                   : k.intercept;
    r->residual = deviator_norm(t,p)-limit;
    double tol = 128*DBL_EPSILON*fmax(1,fmax(fabs(p),r->strength));
    return isfinite(r->residual) && r->residual <= tol &&
           finite_matrix(r->fe) && finite_matrix(r->state.fp) &&
           positive(det(r->state.fp));
}

static bool solve(ze_material m, moduli k, ze_factors a, ze_result *r)
{
    double e[3], d[3], stress[3], stretch[3], plastic[3];
    for (int i=0; i<3; ++i) {
        double s = a.sigma[i];
        if (s < 1e-12) r->clamped = true;
        e[i] = fabs(s-1) <= 8*DBL_EPSILON ? 0 : log(fmax(s,1e-12));
    }
    double mean = (e[0]+e[1]+e[2])/3;
    if (e[0] == e[1] && e[1] == e[2]) mean = e[0];
    for (int i=0; i<3; ++i) d[i] = e[i]-mean;
    if (!project(m,k,&mean,d,r)) return false;
    for (int i=0; i<3; ++i) {
        r->strain[i] = mean+d[i];
        stress[i] = k.bulk3*mean + k.shear2*d[i];
        stretch[i] = exp(r->strain[i]);
        plastic[i] = exp(e[i]-r->strain[i]);
        if (!positive(stretch[i]) || !positive(plastic[i])) return false;
    }
    /* The isochoric increment has unit product even after log rounding. */
    if (m.model == ZE_J2 && r->branch == ZE_SHEAR) {
        plastic[2] = (1/plastic[0])/plastic[1];
        if (!positive(plastic[2])) return false;
    }
    r->tau = spectral(a.u,stress,a.u);
    r->fe = spectral(a.u,stretch,a.v);
    if (r->branch != ZE_ELASTIC)
        r->state.fp = product(spectral(a.v,plastic,a.v),r->state.fp);
    return verify(m,k,r);
}

bool ze_step(const ze_material *m, const ze_mat *trial,
             const ze_state *old, ze_result *out, size_t capacity)
{
    moduli k;
    ze_factors a;
    if (!capacity || capacity > SIZE_MAX/sizeof *out ||
        !separate(m,trial,old,out) || !configure(*m,&k) ||
        !nonnegative(old->accumulated) || !finite_matrix(old->fp) ||
        !positive(det(old->fp)) || !ze_svd(*trial,&a)) return false;
    ze_result r = {.state = *old};
    if (!solve(*m,k,a,&r)) return false;
    *out = r;
    return true;
}

static uint64_t mix(uint64_t h, double x)
{
    uint64_t bits;
    static_assert(sizeof bits == sizeof x);
    if (x == 0) x = 0;
    memcpy(&bits,&x,sizeof bits);
    for (int i=0; i<8; ++i) {
        h = (h ^ (bits & 255))*UINT64_C(1099511628211);
        bits >>= 8;
    }
    return h;
}

uint64_t ze_digest(const ze_result *r)
{
    if (!r) return 0;
    uint64_t h = mix(UINT64_C(14695981039346656037),r->branch);
    h = mix(mix(h,r->clamped),r->state.accumulated);
    h = mix(mix(h,r->strength),r->residual);
    const ze_mat *mat[] = {&r->fe,&r->tau,&r->state.fp};
    for (int i=0; i<3; ++i) {
        h = mix(h,r->strain[i]);
        for (int j=0; j<3; ++j) {
            ze_vec v = mat[i]->c[j];
            h = mix(mix(mix(h,v.x),v.y),v.z);
        }
    }
    return h;
}
