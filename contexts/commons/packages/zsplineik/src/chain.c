/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool basis(vec p, vec tangent, vec normal, zsi_frame *out)
{
    vec t,b;
    if (!out || !valid(p) || !unit(tangent,&t) || !unit(cross(t,normal),&b)) return false;
    *out = (zsi_frame){p,t,cross(b,t),b};
    return true;
}

bool zsi_start(zsi_sample point, vec up, zsi_frame *out)
{
    return basis(point.p,point.d1,up,out);
}

static vec reflect(vec v, vec axis)
{
    return sub(v,mul(axis,2*dot(axis,v)));
}

bool zsi_transport(zsi_frame previous, zsi_sample next, zsi_frame *out)
{
    vec chord,t;
    if (!unit(sub(next.p,previous.p),&chord) || !unit(next.d1,&t)) return false;
    vec n = reflect(previous.n,chord);
    vec second = sub(t,reflect(previous.t,chord));
    if (!valid(second)) return false;
    if (unit(second,&second)) n = reflect(n,second);
    return basis(next.p,t,n,out);
}

bool zsi_twist(zsi_frame frame, double angle, zsi_frame *out)
{
    if (!isfinite(angle)) return false;
    vec n = add(mul(frame.n,cos(angle)),mul(frame.b,sin(angle)));
    return basis(frame.p,frame.t,n,out);
}

typedef struct {
    zsi_cubic c;
    vec center;
    double radius, hit;
    unsigned budget;
} search;

typedef struct { double u; zsi_sample sample; } endpoint;

/* If all four Bezier controls lie inside the sphere, so does the subarc. */
static bool inside(const search *s, endpoint a, endpoint b)
{
    double h = (b.u-a.u)/3;
    vec p = sub(a.sample.p,s->center), q = sub(b.sample.p,s->center);
    return norm(p) < s->radius && norm(q) < s->radius &&
           norm(add(p,mul(a.sample.d1,h))) < s->radius &&
           norm(sub(q,mul(b.sample.d1,h))) < s->radius;
}

enum result { MISS, HIT, INVALID };

static enum result crossing(search *s, endpoint a, endpoint b, unsigned depth)
{
    if (!s->budget) return INVALID;
    --s->budget;
    if (inside(s,a,b)) return MISS;
    if (!depth) {
        if (norm(sub(b.sample.p,s->center)) < s->radius) return MISS;
        s->hit = b.u;
        return HIT;
    }
    endpoint m = {.u = (a.u+b.u)*0.5};
    if (!zsi_eval(s->c,m.u,&m.sample)) return INVALID;
    enum result left = crossing(s,a,m,depth-1);
    if (left != MISS) return left;
    return crossing(s,m,b,depth-1);
}

static bool follow(const zsi_span *table, size_t n, zsi_joint *joint, double end)
{
    double start = joint->u;
    unsigned steps = (unsigned)ceil(16*(end-start));
    for (unsigned i = 1; i <= steps; ++i) {
        double u = i == steps ? end : start+(end-start)*i/steps;
        zsi_sample next;
        if (!zsi_at(table,n,u,&next) || !zsi_transport(joint->frame,next,&joint->frame))
            return false;
    }
    joint->u = end;
    return true;
}

static bool advance(const zsi_span *table, size_t n, double radius, zsi_joint *joint)
{
    search s = {.center = joint->frame.p, .radius = radius, .budget = 8192};
    for (size_t i = (size_t)joint->u; i < n; ++i) {
        s.c = table[i].curve;
        s.budget = 8192;
        endpoint a = {.u = joint->u-i}, b = {.u = 1};
        if (!zsi_eval(s.c,a.u,&a.sample) || !zsi_eval(s.c,1,&b.sample)) return false;
        enum result r = crossing(&s,a,b,54);
        if (r == INVALID) return false;
        double u = r == HIT ? i+s.hit : i+1;
        if (u <= joint->u || !follow(table,n,joint,u)) return false;
        if (r == HIT) {
            double d = norm(sub(joint->frame.p,s.center));
            return fabs(d-radius) <= 1e-11*radius;
        }
    }
    return false;
}

static bool buffers(const zsi_span *table, size_t n, const double *lengths,
                    size_t bones, zsi_joint *joints, size_t capacity)
{
    if (!bones || bones >= capacity || bones >= PTRDIFF_MAX/sizeof(*joints)) return false;
    size_t bytes = (bones+1)*sizeof(*joints);
    return table_ok(table,n,joints,bytes) &&
           separate(lengths,bones*sizeof(*lengths),joints,bytes) &&
           separate(lengths,bones*sizeof(*lengths),table,n*sizeof(*table));
}

bool zsi_chain(const zsi_span *table, size_t n, const double *lengths, size_t bones,
               vec up, double twist, zsi_joint *joints, size_t capacity)
{
    if (!buffers(table,n,lengths,bones,joints,capacity) || !isfinite(twist)) return false;
    double total = 0;
    for (size_t i = 0; i < bones; ++i) {
        if (!(lengths[i] > 0)) return false;
        total += lengths[i];
    }
    if (!isfinite(total)) return false;
    zsi_sample first;
    zsi_joint current = {0};
    if (!zsi_at(table,n,0,&first) || !zsi_start(first,up,&current.frame)) return false;
    joints[0] = current;
    double traveled = 0;
    for (size_t i = 0; i < bones; ++i) {
        if (!advance(table,n,lengths[i],&current)) return false;
        traveled += lengths[i];
        joints[i+1].u = current.u;
        if (!zsi_twist(current.frame,twist*(traveled/total),&joints[i+1].frame)) return false;
    }
    return true;
}
