/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspringbone/zspringbone.h"
#include <math.h>
#include <stdint.h>

typedef zsb_vec V;

static V add(V a, V b)
{
    return (V){a.x+b.x, a.y+b.y, a.z+b.z};
}

static V mul(V a, double s)
{
    return (V){a.x*s, a.y*s, a.z*s};
}

static V sub(V a, V b)
{
    return add(a, mul(b, -1));
}

static double dot(V a, V b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static V cross(V a, V b)
{
    return (V){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static double norm(V v)
{
    return sqrt(dot(v,v));
}

static V unit(V v, V fallback)
{
    double n = norm(v);
    return n > 1e-14 ? mul(v, 1/n) : fallback;
}

static V rotate(zsb_pose p, V v)
{
    V t = mul(cross(p.xyz, v), 2);
    return add(v, add(mul(t, p.w), cross(p.xyz, t)));
}

static bool bounded(V v)
{
    return fabs(v.x)<=1e5 && fabs(v.y)<=1e5 && fabs(v.z)<=1e5;
}

static bool pose_ok(zsb_pose p)
{
    return bounded(p.origin) && bounded(p.xyz) && fabs(p.w)<=1 &&
           fabs(dot(p.xyz,p.xyz)+p.w*p.w-1)<1e-12;
}

static bool bone_ok(zsb_bone b)
{
    return bounded(b.axis) && fabs(norm(b.axis)-1)<1e-12 &&
           b.length>=1e-5 && b.length<=1000 &&
           b.cone>=0 && b.cone<=3.141592653589793;
}

static bool overlap(const zsb_chain *c, const void *data, size_t size)
{
    uintptr_t a = (uintptr_t)c, b = (uintptr_t)data;
    return a<=b ? b-a<sizeof *c : a-b<size;
}

static V axis_of(zsb_pose pose, zsb_bone b)
{
    return unit(rotate(pose,b.axis), b.axis);
}

zsb_result zsb_init(zsb_chain *c, zsb_pose parent,
                    const zsb_bone *bones, size_t count)
{
    if (!c || !bones || !count || count>ZSB_MAX_BONES ||
        overlap(c,bones,count*sizeof *bones) || !pose_ok(parent))
        return ZSB_INVALID;
    zsb_chain next = {.parent=parent, .count=count};
    next.point[0] = next.previous[0] = parent.origin;
    for (size_t i=0; i<count; ++i) {
        zsb_bone b = bones[i];
        if (!bone_ok(b)) return ZSB_INVALID;
        next.bones[i] = b;
        V p = add(next.point[i], mul(axis_of(parent,b),b.length));
        if (!bounded(p)) return ZSB_INVALID;
        next.point[i+1] = next.previous[i+1] = p;
    }
    *c = next;
    return ZSB_OK;
}

static bool forces_ok(const zsb_frame *f)
{
    return bounded(f->gravity) && bounded(f->wind) &&
           fabs(f->time)<=1e9 && fabs(f->frequency)<=1e4 &&
           f->turbulence>=0 && f->turbulence<=1e4 &&
           f->stiffness>=0 && f->stiffness<=1e6 &&
           f->drag>=0 && f->drag<=1e4;
}

static bool frame_ok(const zsb_frame *f)
{
    return pose_ok(f->parent) && forces_ok(f) &&
           f->dt>=1e-6 && f->dt<=0.1 &&
           f->dt*f->dt*f->stiffness<=1 &&
           f->inertia>=0 && f->inertia<=1 &&
           f->max_lag>=0 && f->max_lag<=1e5;
}

static bool state_ok(const zsb_chain *c)
{
    if (c->last_dt!=0 && !(c->last_dt>=1e-6 && c->last_dt<=0.1)) return false;
    if (!c->count || c->count>ZSB_MAX_BONES || !pose_ok(c->parent))
        return false;
    for (size_t i=0; i<=c->count; ++i) {
        if (!bounded(c->point[i]) || !bounded(c->previous[i])) return false;
        if (i<c->count && !bone_ok(c->bones[i])) return false;
    }
    return true;
}

static bool bodies_ok(const zsb_body *b, size_t n)
{
    for (size_t i=0; i<n; ++i)
        if (!bounded(b[i].a) || !bounded(b[i].b) ||
            !(b[i].radius>0 && b[i].radius<=1e5)) return false;
    return true;
}

static V closest(zsb_body b, V p)
{
    V edge = sub(b.b,b.a);
    double d = dot(edge,edge);
    if (d<1e-28) return b.a;
    double t = dot(sub(p,b.a),edge)/d;
    return add(b.a,mul(edge,fmin(1,fmax(0,t))));
}

static bool clear(V p, const zsb_body *b, size_t n)
{
    for (size_t i=0; i<n; ++i)
        if (norm(sub(p,closest(b[i],p))) < b[i].radius-1e-11)
            return false;
    return true;
}

static V tangent(V normal, V desired)
{
    V seed = fabs(normal.x)<0.8 ? (V){1,0,0} : (V){0,1,0};
    V side = unit(cross(normal,seed),seed);
    return unit(cross(cross(normal,desired),normal),side);
}

static V circle(V normal, double cosine, double sine, V desired)
{
    return unit(add(mul(normal,cosine),mul(tangent(normal,desired),sine)),normal);
}

static double angle(V a, V b)
{
    return atan2(norm(cross(a,b)),dot(a,b));
}

/* Intersect the link sphere with the exclusion sphere at the nearest
   spine point. Recompute the spine point on subsequent passes. */
static V contact(V base, double length, V dir, V axis, double cone, zsb_body body)
{
    V p = add(base,mul(dir,length));
    V center = closest(body,p);
    if (norm(sub(p,center))>=body.radius) return dir;
    V offset = sub(center,base);
    double d = norm(offset);
    if (d<1e-14) return dir;
    V normal = mul(offset,1/d);
    double r = body.radius + 2e-12;
    double k = (length*length + (d-r)*(d+r))/(2*length*d);
    k = fmin(1,fmax(-1,k));
    if (norm(cross(dir,normal))<1e-13) {
        dir = axis;
        if (norm(cross(axis,normal))<1e-13)
            dir = cross(normal,sub(body.b,body.a));
    }
    double s = sqrt((1-k)*(1+k));
    V candidate = circle(normal,k,s,dir);
    if (angle(candidate,axis)<=cone) return candidate;
    double width = s*norm(cross(normal,axis));
    if (width<1e-14) return circle(normal,k,s,axis);
    double u = (cos(cone)-k*dot(normal,axis))/width;
    u = fmin(1,fmax(-1,u));
    V toward = tangent(normal,axis);
    V side = cross(normal,toward);
    double v = copysign(sqrt((1-u)*(1+u)),dot(side,dir));
    V arc = add(mul(toward,u),mul(side,v));
    return unit(add(mul(normal,k),mul(arc,s)),axis);
}

static bool project(V base, V target, V axis, zsb_bone bone,
                    const zsb_body *b, size_t n, V *out)
{
    V dir = unit(sub(target,base),axis);
    for (int pass=0; pass<64; ++pass) {
        if (angle(axis,dir)>bone.cone)
            dir = circle(axis,cos(bone.cone),sin(bone.cone),dir);
        for (size_t j=0; j<n; ++j)
            dir = contact(base,bone.length,dir,axis,bone.cone,b[j]);
        V p = add(base,mul(dir,bone.length));
        V delta = sub(p,base);
        if (bounded(p) && fabs(norm(delta)-bone.length)<9e-11 &&
            angle(axis,delta)<=bone.cone+5e-10 && clear(p,b,n)) {
            *out = p;
            return true;
        }
    }
    return false;
}

static V transport(V p, zsb_pose old, const zsb_frame *f)
{
    old.xyz = mul(old.xyz,-1);
    V local = rotate(old,sub(p,old.origin));
    V carried = add(f->parent.origin,rotate(f->parent,local));
    V lag = mul(sub(p,carried),f->inertia);
    double d = norm(lag);
    return add(carried,d>f->max_lag ? mul(lag,f->max_lag/d) : lag);
}

static V field(const zsb_frame *f, V p)
{
    double t = f->time*f->frequency;
    V noise = {sin(1.7*t+p.y),sin(2.3*t+p.z),sin(3.1*t+p.x)};
    return add(f->gravity,add(mul(f->wind,sin(t)),mul(noise,f->turbulence)));
}

static bool advance(zsb_chain *next, const zsb_chain *c, size_t i,
                    const zsb_frame *f, const zsb_body *b, size_t n)
{
    zsb_bone bone = c->bones[i-1];
    V axis = axis_of(f->parent,bone);
    V base = next->point[i-1];
    V p = transport(c->point[i],c->parent,f);
    V prev = transport(c->previous[i],c->parent,f);
    const double ratio = c->last_dt ? f->dt/c->last_dt : 1;
    V velocity = mul(sub(p,prev),ratio*exp(-f->drag*f->dt));
    V rest = add(base,mul(axis,bone.length));
    V force = add(field(f,p),mul(sub(rest,p),f->stiffness));
    V target = add(add(p,velocity),mul(force,f->dt*f->dt));
    next->previous[i] = p;
    return bounded(p) && project(base,target,axis,bone,b,n,&next->point[i]);
}

zsb_result zsb_step(zsb_chain *c, const zsb_frame *f,
                    const zsb_body *b, size_t n)
{
    if (!c || !f || n>ZSB_MAX_BODIES || (n && !b)) return ZSB_INVALID;
    if (overlap(c,f,sizeof *f) || (n && overlap(c,b,n*sizeof *b)))
        return ZSB_INVALID;
    if (!state_ok(c) || !frame_ok(f) || !bodies_ok(b,n)) return ZSB_INVALID;
    if (!clear(f->parent.origin,b,n)) return ZSB_BLOCKED;
    zsb_chain next = *c;
    next.parent = f->parent;
    next.last_dt = f->dt;
    next.point[0] = next.previous[0] = f->parent.origin;
    for (size_t i=1; i<=c->count; ++i)
        if (!advance(&next,c,i,f,b,n)) return ZSB_BLOCKED;
    *c = next;
    return ZSB_OK;
}
