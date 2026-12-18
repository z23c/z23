/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "math3.h"

typedef struct {
    double error[6], factor[6][6];
} system6;

static bool valid_goal(const zik_goal *g)
{
    double w = g->orientation_weight;
    if (!bounded(g->position) || !(w >= 0 && w <= 1e6) ||
        !(g->bias >= 0 && g->bias <= 1) ||
        !(g->damping >= 1e-12 && g->damping <= 1e12)) return false;
    if (!w) return true;
    zik_quat q = g->orientation;
    return bounded(q.v) && fabs(q.w) <= 1e12 && q.w*q.w+dot(q.v,q.v) >= 1e-24;
}

static bool valid_arm(const zik_joint *a, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        const zik_joint *j = a+i;
        if (!bounded(j->axis) || !bounded(j->link) ||
            norm(j->axis) < 1e-12 || norm(j->link) < 1e-12) return false;
        if (!(j->low >= -ZIK_PI && j->low <= j->angle &&
              j->angle <= j->high && j->high <= ZIK_PI &&
              j->rest >= j->low && j->rest <= j->high)) return false;
    }
    return true;
}

static void triple(double *v, zik_vec a)
{
    v[0] = a.x;
    v[1] = a.y;
    v[2] = a.z;
}

static zik_vec rotation_error(zik_quat target, zik_quat current)
{
    zik_quat q = product(target,inverse(current));
    double s = norm(q.v);
    double angle = 2*atan2(s,fabs(q.w));
    return scale(unit(q.v,(zik_vec){0}),q.w < 0 ? -angle : angle);
}

static double evaluate(zik_joint *a, size_t n, const zik_goal *g, system6 *s)
{
    zik_vec tip = {0};
    zik_quat q = {.w=1};
    for (size_t i = 0; i < n; ++i) {
        zik_vec axis = unit(a[i].axis,(zik_vec){0});
        a[i].pivot = tip;
        a[i].world_axis = rotate(q,axis);
        q = product(q,turn(axis,a[i].angle));
        tip = add(tip,rotate(q,a[i].link));
    }
    double w = g->orientation_weight;
    zik_vec dp = sub(g->position,tip), dr = {0};
    if (w) dr = scale(rotation_error(g->orientation,q),w);
    triple(s->error,dp);
    triple(s->error+3,dr);
    for (size_t i = 0; i < n; ++i) {
        zik_vec axis = a[i].world_axis;
        triple(a[i].column,cross(axis,sub(tip,a[i].pivot)));
        triple(a[i].column+3,scale(axis,w));
    }
    return sqrt(dot(dp,dp)+dot(dr,dr));
}

/* Triangularize [lambda I | J] by plane rotations. */
static void factor(system6 *s, const zik_joint *a, size_t n, double lambda)
{
    double (*l)[6] = s->factor;
    memset(s->factor,0,sizeof s->factor);
    for (int r = 0; r < 6; ++r) l[r][r] = lambda;
    for (size_t i = 0; i < n; ++i) {
        double v[6];
        memcpy(v,a[i].column,sizeof v);
        for (int r = 0; r < 6; ++r) {
            double d = hypot(l[r][r],v[r]);
            double c = l[r][r]/d, t = v[r]/d;
            l[r][r] = d;
            for (int k = r+1; k < 6; ++k) {
                double old = l[k][r];
                l[k][r] = c*old+t*v[k];
                v[k] = c*v[k]-t*old;
            }
        }
    }
}

static void solve(const system6 *s, double x[6])
{
    const double (*l)[6] = s->factor;
    for (int r = 0; r < 6; ++r) {
        for (int k = 0; k < r; ++k) x[r] -= l[r][k]*x[k];
        x[r] /= l[r][r];
    }
    for (int r = 5; r >= 0; --r) {
        for (int k = r+1; k < 6; ++k) x[r] -= l[k][r]*x[k];
        x[r] /= l[r][r];
    }
}

/* Combine the task and posture terms as u + J+ (e - Ju). */
static double direction(zik_joint *a, size_t n, const system6 *s, double bias)
{
    double rhs[6], peak = 0;
    memcpy(rhs,s->error,sizeof rhs);
    for (size_t i = 0; i < n; ++i) {
        a[i].previous = a[i].angle;
        /* A negative internal mode seeds a projected bend at a stationary arm. */
        a[i].delta = bias < 0 ? (i == 0 ? 0.15 : 0) : bias*(a[i].rest-a[i].angle);
        for (int r = 0; r < 6; ++r) rhs[r] -= a[i].column[r]*a[i].delta;
    }
    solve(s,rhs);
    for (size_t i = 0; i < n; ++i) {
        for (int r = 0; r < 6; ++r) a[i].delta += a[i].column[r]*rhs[r];
        if (!isfinite(a[i].delta)) return 0;
        peak = fmax(peak,fabs(a[i].delta));
    }
    return peak;
}

static void move_arm(zik_joint *a, size_t n, double fraction)
{
    for (size_t i = 0; i < n; ++i)
        a[i].angle = clamp(a[i].previous+fraction*a[i].delta,a[i].low,a[i].high);
}

static double posture(const zik_joint *a, size_t n)
{
    double sum = 0;
    for (size_t i = 0; i < n; ++i) {
        double d = a[i].rest-a[i].angle;
        sum += d*d;
    }
    return sum;
}

/* Restore the task after moving along the tangent to a curved solution set. */
static double correct(zik_joint *a, size_t n, const zik_goal *g, system6 *s, double err)
{
    system6 trial = *s;
    for (int pass = 0; pass < 10 && err > 0; ++pass) {
        factor(&trial,a,n,g->damping);
        solve(&trial,trial.error);
        for (size_t i = 0; i < n; ++i) {
            double d = 0;
            for (int r = 0; r < 6; ++r) d += a[i].column[r]*trial.error[r];
            double lo = fmax(a[i].low,a[i].previous-0.2);
            double hi = fmin(a[i].high,a[i].previous+0.2);
            a[i].angle = clamp(a[i].angle+d,lo,hi);
        }
        double next = evaluate(a,n,g,&trial);
        if (next >= err) break;
        err = next;
    }
    return evaluate(a,n,g,s);
}

static bool advance(zik_joint *a, size_t n, const zik_goal *g, system6 *s,
                    double bias, double *error)
{
    double peak = direction(a,n,s,bias);
    if (peak < 1e-15) return false;
    double fraction = fmin(1,0.2/peak), before = posture(a,n);
    for (unsigned i = 0; i < 24; ++i) {
        move_arm(a,n,fraction);
        double next = evaluate(a,n,g,s);
        if (bias > 0 && *error <= g->tolerance && next > *error)
            next = correct(a,n,g,s,next);
        if (next < *error || (bias > 0 && next <= *error && posture(a,n) < before)) {
            *error = next;
            return true;
        }
        fraction *= 0.5;
    }
    move_arm(a,n,0);
    evaluate(a,n,g,s);
    return false;
}

static bool inputs(zik_joint *a, size_t n, size_t cap, const zik_goal *g, zik_result *out)
{
    if (!g || !valid_array(a,n,cap,sizeof *a,1,0,out)) return false;
    if (overlaps(a,cap*sizeof *a,g,sizeof *g) || overlaps(out,sizeof *out,g,sizeof *g))
        return false;
    return valid_array(a,n,cap,sizeof *a,g->steps,g->tolerance,out) &&
           valid_goal(g) && valid_arm(a,n);
}

bool zik_dls(zik_joint *a, size_t n, size_t cap, const zik_goal *g, zik_result *out)
{
    if (!inputs(a,n,cap,g,out)) return false;
    system6 s;
    double error = evaluate(a,n,g,&s);
    unsigned done = 0;
    while (done < g->steps && (error > g->tolerance || g->bias)) {
        factor(&s,a,n,g->damping);
        if (!advance(a,n,g,&s,g->bias,&error) &&
            (!g->bias || !advance(a,n,g,&s,0,&error)) &&
            (error <= g->tolerance || !advance(a,n,g,&s,-1,&error))) break;
        ++done;
    }
    uint64_t h = ZIK_OFFSET;
    for (size_t i = 0; i < n; ++i) h = mix(h,a[i].angle);
    *out = (zik_result){error,h,done};
    return true;
}
