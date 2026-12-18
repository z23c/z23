/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfootik/zfootik.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

typedef zfootik_vec vec;
typedef zfootik_quat quat;

static vec add(vec a, vec b)
{
    return (vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static vec scale(vec a, double s)
{
    return (vec){a.x*s, a.y*s, a.z*s};
}

static vec sub(vec a, vec b)
{
    return add(a, scale(b, -1));
}

static vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static double length(vec v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

static vec unit(vec v)
{
    return scale(v, 1/length(v));
}

static bool valid(vec v)
{
    return fabs(v.x) <= 1e100 && fabs(v.y) <= 1e100 && fabs(v.z) <= 1e100;
}

static bool bone(double x)
{
    return x >= 1e-100 && x <= 1e100;
}

static bool geometry(zfootik_limb l)
{
    return valid(l.root) && valid(l.target) && bone(l.upper) && bone(l.lower)
        && fmin(l.upper,l.lower) >= 1e-6 * fmax(l.upper,l.lower)
        && length(l.root) <= 1e6 * fmin(l.upper,l.lower);
}

static quat normalized(quat q)
{
    double n = hypot(hypot(q.w,q.x), hypot(q.y,q.z));
    return (quat){q.w/n,q.x/n,q.y/n,q.z/n};
}

/* Recover the largest quaternion component first from the frame columns. */
static quat frame(vec x, vec z)
{
    vec y = cross(z,x);
    double t = x.x+y.y+z.z;
    if (t > 0)
        return normalized((quat){1+t,y.z-z.y,z.x-x.z,x.y-y.x});
    if (x.x >= y.y && x.x >= z.z)
        return normalized((quat){y.z-z.y,1+x.x-y.y-z.z,x.y+y.x,x.z+z.x});
    if (y.y >= z.z)
        return normalized((quat){z.x-x.z,x.y+y.x,1+y.y-x.x-z.z,y.z+z.y});
    return normalized((quat){x.y-y.x,x.z+z.x,y.z+z.y,1+z.z-x.x-y.y});
}

static vec plane(vec axis, vec pole, bool *fallback)
{
    vec n = cross(axis,pole);
    *fallback = length(n) <= 64*DBL_EPSILON*length(pole) || length(n) < DBL_MIN;
    if (*fallback) {
        vec ref = fabs(axis.y) < .9 ? (vec){0,1,0} : (vec){0,0,1};
        n = cross(axis,ref);
    }
    return unit(n);
}

static double reach(zfootik_limb l, double d)
{
    double far = l.upper+l.lower;
    double start = far-l.soft;
    if (d <= start || l.soft == 0)
        return fmin(d,far);
    double x = d-start;
    return fmin(far,start+l.soft*(x/(x+l.soft)));
}

static zfootik_pose solve_one(zfootik_limb l)
{
    zfootik_pose p = {0};
    vec delta = sub(l.target,l.root);
    double d = length(delta);
    vec axis = d >= DBL_MIN ? unit(delta) : (vec){1,0,0};
    vec normal = plane(axis,sub(l.pole,l.root),&p.fallback);
    vec bend = unit(cross(normal,axis));
    normal = cross(axis,bend);
    double a = l.upper, b = l.lower;
    double near = fabs(a-b), far = a+b;
    double r = fmax(near,reach(l,d));
    double tolerance = DBL_EPSILON*(8*far + fabs(l.root.y));
    p.limited = d < near-tolerance || d > far+tolerance;
    /* Factored cosine rule and triangle altitude retain small bends. */
    double along = r == 0 ? 0 : .5*(r+(a-b)/r*far);
    double height = r == 0 ? a :
        .5*sqrt((far-r)*(far+r))*sqrt((r-near)/r*(1+near/r));
    vec upper = add(scale(axis,along),scale(bend,height));
    vec lower = sub(scale(axis,r),upper);
    p.joint = add(l.root,upper);
    p.end = r == d ? l.target : add(l.root,scale(axis,r));
    p.upper = frame(unit(upper),normal);
    p.lower = frame(unit(lower),normal);
    return p;
}

static bool overlaps(uintptr_t a, size_t m, uintptr_t b, size_t n)
{
    return a <= b ? b-a < m : a-b < n;
}

zfootik_status zfootik_solve(const zfootik_limb *limbs, size_t count,
                             zfootik_pose *poses, size_t capacity)
{
    if (!limbs || !poses || !count)
        return ZFOOTIK_INVALID;
    if (count > capacity || count > SIZE_MAX/sizeof *limbs ||
        capacity > SIZE_MAX/sizeof *poses)
        return ZFOOTIK_CAPACITY;
    if (overlaps((uintptr_t)limbs,count*sizeof *limbs,
                 (uintptr_t)poses,count*sizeof *poses))
        return ZFOOTIK_ALIAS;
    for (size_t i = 0; i < count; ++i) {
        zfootik_limb l = limbs[i];
        if (!geometry(l) || !valid(l.pole) ||
            !(l.soft >= 0 && l.soft <= 2*fmin(l.upper,l.lower)))
            return ZFOOTIK_INVALID;
    }
    zfootik_status status = ZFOOTIK_OK;
    for (size_t i = 0; i < count; ++i) {
        poses[i] = solve_one(limbs[i]);
        if (poses[i].limited)
            status = ZFOOTIK_LIMIT;
    }
    return status;
}

/* Intersect vertical reach intervals with the hips above both contacts. */
static bool interval(zfootik_limb l, double *lo, double *hi)
{
    vec v = sub(l.root,l.target);
    double h = hypot(v.x,v.z);
    double outer = l.upper+l.lower, inner = fabs(l.upper-l.lower);
    if (h > outer)
        return false;
    double high = sqrt((outer-h)*(outer+h));
    double low = h < inner ? sqrt((inner-h)*(inner+h)) : 0;
    *lo = fmax(*lo,v.y-high);
    *hi = fmin(*hi,v.y-low);
    return true;
}

zfootik_status zfootik_drop(zfootik_limb left, zfootik_limb right,
                            double max_drop, double *drop)
{
    if (!drop || !geometry(left) || !geometry(right) ||
        !(max_drop >= 0 && max_drop <= 1e100))
        return ZFOOTIK_INVALID;
    double lo = 0, hi = max_drop;
    if (!interval(left,&lo,&hi) || !interval(right,&lo,&hi) || lo > hi)
        return ZFOOTIK_LIMIT;
    *drop = lo;
    return ZFOOTIK_OK;
}

static double clamp(double x, double limit)
{
    return fmax(-limit,fmin(limit,x));
}

zfootik_status zfootik_contact(zfootik_foot *foot, bool plant,
                               vec point, vec normal, double pitch, double roll)
{
    double half_pi = acos(0);
    if (!foot || !valid(point) || !valid(normal) || normal.y <= 0 ||
        !(pitch >= 0 && pitch <= half_pi && roll >= 0 && roll <= half_pi))
        return ZFOOTIK_INVALID;
    if (plant && foot->locked)
        return ZFOOTIK_OK;
    double x = clamp(atan2(normal.x,normal.y),roll);
    double z = clamp(atan2(normal.z,normal.y),pitch);
    vec up = unit((vec){tan(x),1,tan(z)});
    quat tilt = normalized((quat){1+up.y,up.z,0,-up.x});
    *foot = (zfootik_foot){point,tilt,plant};
    return ZFOOTIK_OK;
}

/* Drift recapture follows CyKine FootLock::update (MIT, see README.md).
 * Keep the anchor separate so partial weights never feed back as drift. */
zfootik_status zfootik_blend(zfootik_foot *anchor, zfootik_foot *out,
                             vec point, vec normal, double pitch, double roll,
                             double weight, double unlock_distance)
{
    if (!anchor || !out || !(weight >= 0 && weight <= 1) ||
        !(unlock_distance >= 0 && unlock_distance <= 1e100))
        return ZFOOTIK_INVALID;
    if (anchor == out)
        return ZFOOTIK_ALIAS;
    zfootik_foot live = {0};
    if (zfootik_contact(&live,false,point,normal,pitch,roll) != ZFOOTIK_OK)
        return ZFOOTIK_INVALID;
    live.locked = weight > 0;
    if (!live.locked || !anchor->locked ||
        length(sub(point,anchor->point)) > unlock_distance) {
        *out = *anchor = live;
        return ZFOOTIK_OK;
    }
    if (weight == 1) {
        *out = *anchor;
        return ZFOOTIK_OK;
    }
    /* Upward normals produce shortest-arc tilts in one hemisphere. */
    quat a = anchor->tilt, b = live.tilt;
    double t = 1-weight;
    out->point = add(scale(point,t),scale(anchor->point,weight));
    out->tilt = normalized((quat){t*b.w+weight*a.w,t*b.x+weight*a.x,
                                  0,t*b.z+weight*a.z});
    out->locked = true;
    return ZFOOTIK_OK;
}
