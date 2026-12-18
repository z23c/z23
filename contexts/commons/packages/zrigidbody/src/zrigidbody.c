/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrigidbody/zrigidbody.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

static bool valid(zr_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool physical(zr_vec i)
{
    return valid(i) && i.x > 0 && i.y > 0 && i.z > 0 &&
           i.x + i.y >= i.z && i.y + i.z >= i.x && i.z + i.x >= i.y;
}

static zr_vec add(zr_vec a, double s, zr_vec b)
{
    return (zr_vec){a.x+s*b.x, a.y+s*b.y, a.z+s*b.z};
}

static zr_vec cross(zr_vec a, zr_vec b)
{
    return (zr_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static double dot(zr_vec a, zr_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zr_quat product(zr_quat a, zr_quat b)
{
    zr_vec u = {a.x,a.y,a.z}, v = {b.x,b.y,b.z};
    zr_vec r = add(add(cross(u,v),a.w,v),b.w,u);
    return (zr_quat){a.w*b.w-dot(u,v),r.x,r.y,r.z};
}

static bool normalize(zr_quat *q)
{
    double n = hypot(hypot(q->w,q->x),hypot(q->y,q->z));
    if (!isfinite(n) || n < DBL_MIN) return false;
    *q = (zr_quat){q->w/n,q->x/n,q->y/n,q->z/n};
    return true;
}

static zr_vec world(zr_quat q, zr_vec v)
{
    zr_vec u = {q.x,q.y,q.z};
    return add(v,2,cross(u,add(cross(u,v),q.w,v)));
}

bool zr_rotate(zr_quat q, zr_vec w, double dt, zr_quat *out)
{
    if (!out || !normalize(&q) || !valid(w) || !isfinite(dt)) return false;
    double n = hypot(w.x,hypot(w.y,w.z)), h = 0.5*dt*n;
    if (!isfinite(h)) return false;
    double s = fabs(h) < 1e-8 ? 0.5*dt : sin(h)/n;
    zr_quat r = product(q,(zr_quat){cos(h),s*w.x,s*w.y,s*w.z});
    if (!normalize(&r)) return false;
    *out = r;
    return true;
}

/* Cyclic plane rotations also sort the diagonal by quarter turns. */
static void plane(double a[3][3], int i, int j, zr_quat *q, bool sort)
{
    int k = 3-i-j;
    double b = a[i][j], d = a[j][j]-a[i][i];
    if (sort ? d >= 0 : b == 0) return;
    double t = sort ? 0 : 2*b/(d+copysign(hypot(d,2*b),d));
    double c = sort ? 0 : 1/hypot(1,t), s = sort ? 1 : c*t;
    double x = a[k][i], y = a[k][j];
    a[i][k] = a[k][i] = c*x-s*y;
    a[j][k] = a[k][j] = s*x+c*y;
    if (sort) {
        double tmp = a[i][i];
        a[i][i] = a[j][j];
        a[j][j] = tmp;
    } else {
        a[i][i] -= t*b;
        a[j][j] += t*b;
        a[i][j] = a[j][i] = 0;
    }
    double h = sqrt((1+c)/2), v[3] = {};
    v[k] = (j == i+1 ? -s : s)/(2*h);
    *q = product(*q,(zr_quat){h,v[0],v[1],v[2]});
}

bool zr_diagonalize(zr_tensor tensor, zr_principal *out)
{
    if (!out) return false;
    double (*a)[3] = tensor.a;
    for (int i=0; i<3; ++i)
        for (int j=i; j<3; ++j)
            if (!isfinite(a[i][j]) || a[i][j] != a[j][i] ||
                fabs(a[i][j]) > DBL_MAX/8) return false;
    zr_quat q = {1,0,0,0};
    for (int n=0; n<12; ++n) {
        plane(a,0,1,&q,false);
        plane(a,0,2,&q,false);
        plane(a,1,2,&q,false);
    }
    plane(a,0,1,&q,true);
    plane(a,1,2,&q,true);
    plane(a,0,1,&q,true);
    zr_vec m = {a[0][0],a[1][1],a[2][2]};
    if (!physical(m) || !normalize(&q)) return false;
    *out = (zr_principal){m,q};
    return true;
}

static bool intrinsic(zr_child p, double d[3])
{
    double r=p.size.x, y=p.size.y, h=p.size.z, rr=r*r;
    if (!valid(p.size)) return false;
    switch (p.shape) {
    case ZR_POINT:
        d[0]=d[1]=d[2]=0;
        return true;
    case ZR_BOX:
        d[0]=(y*y+h*h)/12;
        d[1]=(rr+h*h)/12;
        d[2]=(rr+y*y)/12;
        return r>0 && y>0 && h>0;
    case ZR_SPHERE:
        d[0]=d[1]=d[2]=0.4*rr;
        return r>0;
    case ZR_CYLINDER:
    case ZR_CAPSULE: {
        double f = p.shape == ZR_CAPSULE ? 4*r/(4*r+3*h) : 0;
        d[0]=d[1]=(1-f)*(rr/4+h*h/12)+f*(0.4*rr+h*h/4+0.375*h*r);
        d[2]=(1-f)*rr/2+f*0.4*rr;
        return r>0 && h>=0 && (h>0 || p.shape==ZR_CAPSULE);
    }
    default: return false;
    }
}

static bool accumulate(zr_compound *body, zr_child p)
{
    double d[3];
    if (!normalize(&p.rotation) || !intrinsic(p,d)) return false;
    zr_vec delta = add(p.center,-1,body->center);
    double u[] = {delta.x,delta.y,delta.z};
    for (int k=0; k<3; ++k) {
        zr_vec axis = world(p.rotation,(zr_vec){k==0,k==1,k==2});
        double v[] = {axis.x,axis.y,axis.z};
        for (int i=0; i<3; ++i)
            for (int j=i; j<3; ++j) {
                double shift = i==j ? (k==i ? 0 : u[k]*u[k]) : (k==0 ? -u[i]*u[j] : 0);
                double x = body->inertia.a[i][j]+p.mass*(d[k]*v[i]*v[j]+shift);
                if (!isfinite(x)) return false;
                body->inertia.a[j][i] = body->inertia.a[i][j] = x;
            }
    }
    return true;
}

bool zr_assemble(const zr_child *parts, size_t n, size_t capacity, zr_compound *out)
{
    if (!parts || !out || !n || n>capacity || n>SIZE_MAX/sizeof(*parts)) return false;
    uintptr_t a=(uintptr_t)parts, b=(uintptr_t)out;
    if (a<=b ? b-a<n*sizeof(*parts) : a-b<sizeof(*out)) return false;
    zr_compound body = {};
    for (size_t k=0; k<n; ++k) {
        double m = parts[k].mass;
        body.mass += m;
        if (!(m>0) || !isfinite(body.mass)) return false;
        body.center = add(body.center,m,parts[k].center);
    }
    body.center = add((zr_vec){},1/body.mass,body.center);
    if (!valid(body.center)) return false;
    for (size_t k=0; k<n; ++k)
        if (!accumulate(&body,parts[k])) return false;
    *out = body;
    return true;
}

/* Divide each Euler equation by its principal moment. */
static zr_vec residual(zr_vec w, zr_vec rhs, zr_vec a)
{
    return (zr_vec){w.x-rhs.x+a.x*w.y*w.z, w.y-rhs.y+a.y*w.z*w.x,
                    w.z-rhs.z+a.z*w.x*w.y};
}

static bool correction(zr_vec w, zr_vec a, zr_vec f, zr_vec *delta)
{
    zr_vec x={1,a.x*w.z,a.x*w.y}, y={a.y*w.z,1,a.y*w.x}, z={a.z*w.y,a.z*w.x,1};
    double det = dot(x,cross(y,z));
    if (!isfinite(det) || fabs(det)<DBL_MIN) return false;
    *delta = add(add(add((zr_vec){},f.x/det,cross(y,z)),f.y/det,cross(z,x)),
                 f.z/det,cross(x,y));
    return valid(*delta);
}

static double norm(zr_vec v)
{
    return hypot(v.x,hypot(v.y,v.z));
}

bool zr_implicit(zr_vec i, zr_vec w, zr_vec torque, double dt, zr_vec *out)
{
    if (!out || !physical(i) || !valid(w) || !valid(torque) ||
        !isfinite(dt) || dt<0) return false;
    zr_vec rhs = add(w,dt,(zr_vec){torque.x/i.x,torque.y/i.y,torque.z/i.z});
    zr_vec a = {dt*((i.z-i.y)/i.x),dt*((i.x-i.z)/i.y),dt*((i.y-i.x)/i.z)};
    double scale = norm(rhs);
    if (!isfinite(scale)) return false;
    w = rhs;
    for (int k=0; k<48; ++k) {
        zr_vec f = residual(w,rhs,a), delta;
        if (norm(f) <= 32*DBL_EPSILON*scale) {
            *out = w;
            return true;
        }
        if (!correction(w,a,f,&delta)) return false;
        w = add(w,-1,delta);
    }
    return false;
}

bool zr_step(zr_state *state, double mass, zr_vec i, zr_vec force,
             zr_vec torque, double dt)
{
    if (!state || !(mass>0) || !isfinite(mass)) return false;
    zr_state next = *state;
    if (!zr_implicit(i,next.omega,torque,dt,&next.omega) ||
        !zr_rotate(next.orientation,next.omega,dt,&next.orientation)) return false;
    next.velocity = add(next.velocity,dt/mass,force);
    next.position = add(next.position,dt,next.velocity);
    if (!valid(next.velocity) || !valid(next.position)) return false;
    *state = next;
    return true;
}

/* The midpoint satisfies the half-step implicit equation. Its Cayley
   rotation transports the final body momentum back to the initial one. */
bool zr_coast(zr_state *state, zr_vec i, double dt)
{
    zr_vec mid;
    if (!state || !zr_implicit(i,state->omega,(zr_vec){},dt/2,&mid)) return false;
    zr_state next = *state;
    double n = norm(mid), angle = 2*atan(0.5*dt*n);
    if (!zr_rotate(next.orientation,mid,n>0 ? angle/n : dt,&next.orientation)) return false;
    next.omega = add(mid,1,add(mid,-1,state->omega));
    next.position = add(next.position,dt,next.velocity);
    if (!valid(next.omega) || !valid(next.position)) return false;
    *state = next;
    return true;
}

bool zr_measure(zr_quat q, zr_vec i, zr_vec w, zr_diagnostics *out)
{
    if (!out || !physical(i) || !valid(w) || !normalize(&q)) return false;
    zr_vec l = {i.x*w.x,i.y*w.y,i.z*w.z};
    zr_diagnostics result = {world(q,l),0.5*dot(w,l)};
    if (!valid(result.momentum) || !isfinite(result.energy)) return false;
    *out = result;
    return true;
}
