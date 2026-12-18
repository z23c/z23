/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static const double density_limit = 1.000001;

static double wall(double x, double v, double upper)
{
    if ((x <= 0 && v < 0) || (x >= upper && v > 0)) return 0;
    return v;
}

static double clamp(double x, double upper)
{
    return x < 0 ? 0 : x > upper ? upper : x;
}

static bool collide(zs_fluid f)
{
    for (size_t i = 0; i < f.n; ++i) {
        zs_particle *p = &f.p[i];
        if (!zs_bounded(p->x) || !zs_bounded(p->v)) return false;
        p->x.x = clamp(p->x.x,f.box.x);
        p->x.y = clamp(p->x.y,f.box.y);
        p->x.z = clamp(p->x.z,f.box.z);
        p->v.x = wall(p->x.x,p->v.x,f.box.x);
        p->v.y = wall(p->x.y,p->v.y,f.box.y);
        p->v.z = wall(p->x.z,p->v.z,f.box.z);
    }
    return true;
}

static zs_vec grad(zs_fluid f, size_t i, size_t j)
{
    zs_vec d = sub(f.p[i].x,f.p[j].x);
    return scale(zs_gradient(d,f.h),f.mass/f.rho0);
}

static double rate(zs_fluid f, size_t i)
{
    double result = 0;
    size_t j;
    EACH_NEIGHBOR(f,i,j)
        result += dot(sub(f.p[i].v,f.p[j].v),grad(f,i,j));
    return result;
}

/* Apply one row of the normalized density Jacobian transpose. */
static void correct(zs_fluid f, size_t i, double k)
{
    f.p[i].v = sub(f.p[i].v,scale(f.w[i].sum,k));
    size_t j;
    EACH_NEIGHBOR(f,i,j)
        f.p[j].v = add(f.p[j].v,scale(grad(f,i,j),k));
}


static double violation(zs_fluid f, size_t i, double dt)
{
    double error = rate(f,i);
    if (dt == 0) return error;
    error += (f.w[i].density/f.rho0-density_limit)/dt;
    return error > 0 ? error : 0;
}

/* Quadratic form of J P J^T. P keeps corrections tangent at wall contacts. */
static double product(zs_fluid f)
{
    for (size_t i = 0; i < f.n; ++i)
        f.w[i].delta = scale(f.w[i].sum,f.w[i].direction);
    for (size_t i = 0; i < f.n; ++i) {
        size_t j;
        EACH_NEIGHBOR(f,i,j)
            f.w[j].delta = sub(f.w[j].delta,scale(grad(f,i,j),f.w[i].direction));
    }
    double norm = 0;
    for (size_t i = 0; i < f.n; ++i) {
        zs_vec x = f.p[i].x, *d = &f.w[i].delta;
        if (x.x == 0 || x.x == f.box.x) d->x = 0;
        if (x.y == 0 || x.y == f.box.y) d->y = 0;
        if (x.z == 0 || x.z == f.box.z) d->z = 0;
        norm += dot(*d,*d);
    }
    return norm;
}

/* Preconditioned conjugate gradients for nearly dependent rows. */
static bool refine(zs_fluid f, double tolerance)
{
    if (!collide(f)) return false;
    double previous = 0;
    for (unsigned pass = 0; pass < 128; ++pass) {
        double norm = 0;
        bool done = true;
        for (size_t i = 0; i < f.n; ++i) {
            zs_work *w = &f.w[i];
            w->residual = rate(f,i);
            if (fabs(w->residual) > tolerance) done = false;
            norm += w->residual*w->residual*w->alpha;
        }
        if (done) return true;
        for (size_t i = 0; i < f.n; ++i) {
            zs_work *w = &f.w[i];
            double old = previous > 0 ? w->direction*(norm/previous) : 0;
            w->direction = w->alpha*w->residual+old;
        }
        double denom = product(f);
        if (!(denom > 0 && isfinite(denom))) return false;
        for (size_t i = 0; i < f.n; ++i)
            f.p[i].v = sub(f.p[i].v,scale(f.w[i].delta,norm/denom));
        if (!collide(f)) return false;
        previous = norm;
    }
    return false;
}

static bool project(zs_fluid f, double dt)
{
    double tolerance = dt > 0 ? 1e-5 : 1e-4;
    for (unsigned sweep = 0; sweep < 64; ++sweep) {
        if (!collide(f)) return false;
        size_t i = 0;
        while (i < f.n && fabs(violation(f,i,dt)) <= tolerance) ++i;
        if (i == f.n) return true;
        for (i = 0; i < f.n; ++i) {
            double error = violation(f,i,dt);
            if (error == 0) continue;
            if (!f.w[i].alpha) return false;
            correct(f,i,error*f.w[i].alpha);
        }
    }
    return dt == 0 && refine(f,tolerance);
}

bool zs_project(zs_fluid f)
{
    return zs_build(f) && project(f,0);
}

static double cohesion(double r, double h)
{
    double q = r/h, u = q*(1-q), c = u*u*u;
    if (q <= 0.5) c = 2*c-1.0/64;
    return 32*c/(3.14159265358979323846*h*h*h);
}

static zs_vec interaction(zs_fluid f, size_t i, size_t j, double dt)
{
    zs_vec d = sub(f.p[i].x,f.p[j].x), v = sub(f.p[i].v,f.p[j].v);
    double r2 = dot(d,d), r = sqrt(r2), approach = dot(d,v);
    double volume = 2*f.mass/(f.w[i].density+f.w[j].density);
    zs_vec dv = scale(v,-f.xsph*volume*zs_kernel(r,f.h));
    if (approach < 0) {
        double mu = f.h*approach/(r2+0.01*f.h*f.h);
        dv = add(dv,scale(zs_gradient(d,f.h),dt*volume*f.viscosity*mu));
    }
    if (r > 0 && f.cohesion > 0) {
        double a = -dt*f.cohesion*volume*f.rho0*cohesion(r,f.h);
        dv = add(dv,scale(scale(d,1/r),a));
    }
    return dv;
}

static bool predict(zs_fluid f, double dt)
{
    for (size_t i = 0; i < f.n; ++i)
        f.w[i].delta = scale(f.gravity,dt);
    for (size_t i = 0; i < f.n; ++i) {
        size_t j;
        EACH_NEIGHBOR(f,i,j) {
            if (j <= i) continue;
            zs_vec dv = interaction(f,i,j,dt);
            f.w[i].delta = add(f.w[i].delta,dv);
            f.w[j].delta = sub(f.w[j].delta,dv);
        }
    }
    for (size_t i = 0; i < f.n; ++i) {
        zs_vec v = add(f.p[i].v,f.w[i].delta);
        if (!zs_bounded(v) || dt*sqrt(dot(v,v)) > 0.2*f.h) return false;
    }
    return true;
}

/* Re-evaluate the nonlinear constraint after advection and wall contact.
   Freeze the grid for each simultaneous positional correction. */
static bool repair(zs_fluid f)
{
    for (unsigned pass = 0; pass < 64; ++pass) {
        if (!collide(f) || !zs_build(f)) return false;
        bool done = true;
        for (size_t i = 0; i < f.n; ++i) f.w[i].delta = (zs_vec){0};
        for (size_t i = 0; i < f.n; ++i) {
            double excess = f.w[i].density/f.rho0-1;
            if (excess <= density_limit-1) continue;
            if (!f.w[i].alpha) return false;
            done = false;
            double k = 0.25*excess*f.w[i].alpha;
            f.w[i].delta = sub(f.w[i].delta,scale(f.w[i].sum,k));
            size_t j;
            EACH_NEIGHBOR(f,i,j)
                f.w[j].delta = add(f.w[j].delta,scale(grad(f,i,j),k));
        }
        if (done) return true;
        for (size_t i = 0; i < f.n; ++i)
            f.p[i].x = add(f.p[i].x,f.w[i].delta);
    }
    return false;
}

static bool trial(zs_fluid f, double dt)
{
    if (!predict(f,dt)) return false;
    for (size_t i = 0; i < f.n; ++i) {
        zs_vec v = f.p[i].v;
        f.p[i].v = add(v,f.w[i].delta);
        f.w[i].delta = v;
    }
    bool ok = project(f,dt);
    for (size_t i = 0; i < f.n; ++i) {
        zs_vec v = f.p[i].v;
        if (dt*sqrt(dot(v,v)) > 0.2*f.h) ok = false;
    }
    if (!ok)
        for (size_t i = 0; i < f.n; ++i) f.p[i].v = f.w[i].delta;
    return ok;
}

static bool controls(zs_fluid f, double seconds)
{
    return seconds >= 1e-12 && seconds <= 1e6 &&
           f.xsph >= 0 && f.xsph <= 1 && f.viscosity >= 0 &&
           f.viscosity <= 1e8 && f.cohesion >= 0 && f.cohesion <= 1e8;
}

bool zs_step(zs_fluid f, double seconds)
{
    if (!controls(f,seconds) || !zs_build(f) || !repair(f)) return false;
    for (unsigned step = 0; step < 4096; ++step) {
        double dt = seconds;
        while (!trial(f,dt)) {
            dt *= 0.5;
            if (dt < 1e-14) return false;
        }
        for (size_t i = 0; i < f.n; ++i)
            f.p[i].x = add(f.p[i].x,scale(f.p[i].v,dt));
        if (!repair(f) || !project(f,0)) return false;
        seconds -= dt;
        if (seconds <= 0) return true;
    }
    return false;
}
