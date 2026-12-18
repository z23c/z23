/* SPDX-License-Identifier: Apache-2.0 */
#include "zcam_internal.h"

bool zcam_spring_step(struct zcam_spring *state, double goal, double omega, double dt)
{
    if (!state || !isfinite(state->position) || !isfinite(state->velocity)
        || !isfinite(goal) || !zcam_positive(omega) || !zcam_positive(dt)) return false;
    long double d = (long double)state->position - goal;
    long double u = (long double)omega * dt;
    if (d == 0 || u > 4096) {
        *state = (struct zcam_spring){goal, 0};
        return true;
    }
    long double v = state->velocity;
    long double e = expl(-u);
    long double error = d*((1+u)*e) + v*(dt*e);
    long double speed = v*((1-u)*e) - d*(u*e)*omega;
    if (signbit(d) != signbit(error) || error == 0) {
        *state = (struct zcam_spring){goal,0};
        return true;
    }
    long double x = goal + error;
    if (u < 0.001L) {
        /* Avoid cancellation when the goal is far and the tick is short. */
        long double gain = u*u*(0.5L+u*(-1.0L/3+u*(0.125L+u*(-1.0L/30+u/144))));
        x = state->position - d*gain + v*(dt*e);
    }
    if (!(fabsl(x) <= DBL_MAX && fabsl(speed) <= DBL_MAX)) return false;
    *state = (struct zcam_spring){(double)x, (double)speed};
    return true;
}

struct ray { double p[3], dir[3]; };

/* Squared distance to a box is convex along a ray. Its derivative is twice
   the projection of the closest-point residual onto the ray. */
static double distance2(const struct ray *r, double t, const struct zcam_aabb *b,
                        double *projection)
{
    double lo[] = {b->min.x, b->min.y, b->min.z};
    double hi[] = {b->max.x, b->max.y, b->max.z};
    double sum = 0;
    *projection = 0;
    for (int i = 0; i < 3; ++i) {
        double x = fma(t, r->dir[i], r->p[i]);
        double delta = x - fmin(hi[i], fmax(lo[i], x));
        sum += delta*delta;
        *projection += delta*r->dir[i];
    }
    return sum;
}

static bool valid_box(const struct zcam_aabb *b)
{
    return zcam_finite(b->min) && zcam_finite(b->max) && b->min.x <= b->max.x
        && b->min.y <= b->max.y && b->min.z <= b->max.z;
}

static bool cast(const struct ray *r, const struct zcam_aabb *b, double radius2,
                 double *limit)
{
    if (!valid_box(b)) return false;
    double slope, lo = 0, hi = *limit;
    if (distance2(r, 0, b, &slope) < radius2) return false;
    if (slope >= 0) return true;
    /* Bisect the first contact or the minimum, whichever comes first.
       A rounded edge miss must leave the original limit unchanged. */
    bool hit = distance2(r, hi, b, &slope) < radius2;
    if (!hit && slope <= 0) return true;
    for (int i = 0; i < 320; ++i) {
        double mid = (lo + hi)*0.5;
        if (mid == lo || mid == hi) break;
        if (distance2(r, mid, b, &slope) < radius2) {
            hit = true;
            hi = mid;
        } else if (slope >= 0) hi = mid;
        else lo = mid;
    }
    if (hit) *limit = lo;
    return true;
}

static struct zcam_vec3 point(const struct ray *r, double t)
{
    return (struct zcam_vec3){(float)fma(t,r->dir[0],r->p[0]),
                              (float)fma(t,r->dir[1],r->p[1]),
                              (float)fma(t,r->dir[2],r->p[2])};
}

static bool clear(struct zcam_vec3 eye, const struct zcam_aabb *boxes,
                  size_t count, double radius2)
{
    struct ray r = {{eye.x,eye.y,eye.z},{0}};
    double slope;
    for (size_t i = 0; i < count; ++i)
        if (distance2(&r,0,&boxes[i],&slope) < radius2) return false;
    return true;
}

static bool extend(struct zcam_spring *next, const struct ray *r, double limit,
                   double omega, double dt, const struct zcam_aabb *boxes,
                   size_t count, double rr, struct zcam_vec3 *eye)
{
    double previous = next->position;
    if (!zcam_spring_step(next,limit,omega,dt)) return false;
    if (previous >= limit) *next = (struct zcam_spring){limit,0};
    if (next->position < 0) *next = (struct zcam_spring){0};
    struct zcam_vec3 p = point(r,next->position);
    if (!clear(p,boxes,count,rr)) {
        /* Retain a known clear float endpoint even at coarse world coordinates. */
        double lo = 0, hi = next->position;
        for (int i = 0; i < 54; ++i) {
            double mid = (lo + hi)*0.5;
            if (clear(point(r,mid),boxes,count,rr)) lo = mid;
            else hi = mid;
        }
        next->position = lo;
        p = point(r,lo);
    }
    *eye = p;
    return true;
}

bool zcam_boom_step(struct zcam_spring *arm, struct zcam_vec3 pivot,
                    struct zcam_vec3 desired_eye, const struct zcam_aabb *boxes,
                    size_t count, double probe_radius, double omega, double dt,
                    struct zcam_vec3 *eye)
{
    if (!eye) return false;
    *eye = (struct zcam_vec3){0};
    if (!arm || !(arm->position >= 0) || (count && !boxes)
        || !zcam_finite(pivot) || !zcam_finite(desired_eye)
        || !zcam_positive(probe_radius*probe_radius) || probe_radius < 0) return false;
    struct ray r = {{pivot.x,pivot.y,pivot.z},
                    {(double)desired_eye.x-pivot.x,(double)desired_eye.y-pivot.y,
                     (double)desired_eye.z-pivot.z}};
    double limit = hypot(hypot(r.dir[0],r.dir[1]),r.dir[2]);
    if (!limit) return false;
    for (int i = 0; i < 3; ++i) r.dir[i] /= limit;
    double rr = probe_radius*probe_radius;
    for (size_t i = 0; i < count; ++i)
        if (!cast(&r,&boxes[i],rr,&limit)) return false;
    struct zcam_spring next = *arm;
    if (!extend(&next,&r,limit,omega,dt,boxes,count,rr,eye)) return false;
    *arm = next;
    return true;
}
