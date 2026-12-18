/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmotionwarp/zmotionwarp.h"
#include <math.h>

static zmw_vec add(zmw_vec a, zmw_vec b)
{
    return (zmw_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static zmw_vec scale(zmw_vec a, double s)
{
    return (zmw_vec){a.x*s, a.y*s, a.z*s};
}

static zmw_vec sub(zmw_vec a, zmw_vec b)
{
    return add(a, scale(b, -1));
}

static zmw_vec cross(zmw_vec a, zmw_vec b)
{
    return (zmw_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static double length(zmw_vec v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

static bool valid(zmw_vec v)
{
    return fabs(v.x) <= 1e9 && fabs(v.y) <= 1e9 && fabs(v.z) <= 1e9;
}

static zmw_vec vector(zmw_quat q)
{
    return (zmw_vec){q.x, q.y, q.z};
}

static zmw_quat quat(double w, zmw_vec v)
{
    return (zmw_quat){w, v.x, v.y, v.z};
}

static bool pose_ok(const zmw_pose *p)
{
    if (!p || !valid(p->position) || !valid(p->velocity) || !valid(p->angular))
        return false;
    return fabs(hypot(p->rotation.w, length(vector(p->rotation))) - 1) < 1e-13;
}

static zmw_quat product(zmw_quat a, zmw_quat b)
{
    zmw_vec x = vector(a), y = vector(b);
    double w = a.w*b.w - x.x*y.x - x.y*y.y - x.z*y.z;
    zmw_vec v = add(cross(x,y), add(scale(x,b.w), scale(y,a.w)));
    double s = 1 / hypot(w, length(v));
    return quat(w*s, scale(v,s));
}

static zmw_vec rotate(zmw_quat q, zmw_vec v)
{
    zmw_vec x = vector(q);
    return add(v, scale(cross(x, add(scale(v,q.w), cross(x,v))), 2));
}

static zmw_vec logarithm(zmw_quat q)
{
    zmw_vec v = vector(q);
    double s = length(v);
    double factor = s < 1e-8 ? 2 : 2*atan2(s, fabs(q.w))/s;
    return scale(v, q.w < 0 ? -factor : factor);
}

static zmw_quat exponential(zmw_vec r)
{
    double t = length(r);
    return quat(cos(t/2), scale(r, t < 1e-8 ? 0.5 : sin(t/2)/t));
}

/* Left Jacobian of the rotation exponential and its inverse. */
static zmw_vec tangent(zmw_vec r, zmw_vec v, bool inverse)
{
    double t = length(r), a = 0.5, b = 1.0/6;
    if (inverse) {
        a = -0.5;
        b = t < 1e-4 ? 1.0/12 : (1 - (t/2)/tan(t/2))/(t*t);
    } else if (t >= 1e-4) {
        a = (1-cos(t))/(t*t);
        b = (t-sin(t))/(t*t*t);
    }
    zmw_vec c = cross(r,v);
    return add(v, add(scale(c,a), scale(cross(r,c),b)));
}

static void spring(zmw_vec *x, zmw_vec *v, double rate, double time)
{
    double decay = exp(-rate*time);
    zmw_vec slope = add(*v, scale(*x, rate));
    *x = scale(add(*x, scale(slope,time)), decay);
    *v = scale(sub(*v, scale(slope,rate*time)), decay);
}

bool zmw_blend(const zmw_pose *outgoing, const zmw_pose *incoming,
               const zmw_pose *current, double rate, double elapsed, zmw_pose *out)
{
    if (!out || !pose_ok(outgoing) || !pose_ok(incoming) || !pose_ok(current) ||
        !(rate > 0 && rate <= 1e6 && elapsed >= 0 && elapsed <= 1e6))
        return false;
    if (elapsed == 0) {
        *out = *outgoing;
        return true;
    }
    zmw_vec x = sub(outgoing->position, incoming->position);
    zmw_vec v = sub(outgoing->velocity, incoming->velocity);
    spring(&x, &v, rate, elapsed);

    zmw_quat q = incoming->rotation;
    zmw_quat delta = product(outgoing->rotation, quat(q.w,scale(vector(q),-1)));
    bool flip = delta.w < 0;
    zmw_vec r = logarithm(delta);
    zmw_vec w = sub(outgoing->angular, rotate(delta,incoming->angular));
    zmw_vec dr = tangent(r,w,true);
    spring(&r, &dr, rate, elapsed);
    delta = exponential(r);
    if (flip)
        delta = quat(-delta.w, scale(vector(delta), -1));
    *out = (zmw_pose){
        add(current->position,x), add(current->velocity,v),
        product(delta,current->rotation),
        add(tangent(r,dr,false), rotate(delta,current->angular))
    };
    return true;
}

static bool root_ok(const zmw_root *p)
{
    return p && valid(p->position) && fabs(p->yaw) <= 1e6;
}

bool zmw_warp(const zmw_root *start, const zmw_root *end, const zmw_root *target,
              const zmw_root *sample, double phase, zmw_root *out)
{
    if (!out || !root_ok(start) || !root_ok(end) || !root_ok(target) ||
        !root_ok(sample) || !(phase >= 0 && phase <= 1))
        return false;
    zmw_vec a = sub(end->position,start->position);
    zmw_vec b = sub(target->position,start->position);
    double s = phase*phase*(3-2*phase);
    double n = hypot(a.x,a.z), m = hypot(b.x,b.z);
    zmw_vec delta = scale(sub(target->position,end->position),s);
    /* Both transforms map the end to the target. Fade out the similarity
       between 2x and 4x stretch, before dividing by short travel. */
    if (n > 1e-8 && m < 4*n) {
        zmw_vec p = sub(sample->position,start->position);
        double stretch = m/n;
        double t = fmin(1, (4-stretch)/2);
        double tn = fmin(1, (n-1e-8)/1e-8);
        double weight = (tn*tn*(3-2*tn)) * (t*t*(3-2*t));
        double angle = s*atan2(a.x*b.z-a.z*b.x, a.x*b.x+a.z*b.z);
        double gain = 1 + s*(stretch - 1);
        double c = gain*cos(angle)-1, d = gain*sin(angle);
        delta.x = weight*(c*p.x-d*p.z) + (1-weight)*delta.x;
        delta.z = weight*(d*p.x+c*p.z) + (1-weight)*delta.z;
    }
    double yaw = target->yaw - end->yaw;
    double heading = sample->yaw + s*atan2(sin(yaw),cos(yaw));
    *out = (zmw_root){add(sample->position,delta),
                      atan2(sin(heading),cos(heading))};
    return true;
}
