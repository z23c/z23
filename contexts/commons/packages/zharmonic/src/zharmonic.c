/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zharmonic/zharmonic.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

typedef zh_vec V;
static const double sphere = 12.56637061435917295385;

static V add(V a, V b) { return (V){a.x+b.x, a.y+b.y, a.z+b.z}; }
static V sub(V a, V b) { return (V){a.x-b.x, a.y-b.y, a.z-b.z}; }
static V mul(V a, double s) { return (V){a.x*s, a.y*s, a.z*s}; }
static double dot(V a, V b) { return a.x*b.x + a.y*b.y + a.z*b.z; }
static V cross(V a, V b)
{
    return (V){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}
static double length(V v) { return hypot(hypot(v.x,v.y),v.z); }
static bool valid(V v) { return isfinite(v.x) && isfinite(v.y) && isfinite(v.z); }

static bool separate(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y-x >= na : x-y >= nb;
}

static bool check(zh_cage c, const void *out, size_t bytes)
{
    if (!out || !c.v || !c.f || c.nv < 4 || c.nf < 4) return false;
    if (c.nv > SIZE_MAX/sizeof(V) || c.nf > SIZE_MAX/sizeof(zh_face)) return false;
    if (!separate(out,bytes,c.v,c.nv*sizeof(V)) ||
        !separate(out,bytes,c.f,c.nf*sizeof(zh_face))) return false;
    for (size_t i=0; i<c.nv; ++i)
        if (!valid(c.v[i])) return false;
    for (size_t j=0; j<c.nf; ++j)
        for (int k=0; k<3; ++k)
            if (c.f[j].i[k] >= c.nv) return false;
    return true;
}

typedef struct {
    V r[3], edge[3], grad[3], n;
    double lambda[3], area, h;
} triangle;

/* Compare twice the area with the longest squared edge, independent of winding. */
static bool usable_face(V a, V b, V c, double area)
{
    double scale = fmax(dot(a,a),fmax(dot(b,b),dot(c,c)));
    return isfinite(area) && area > 1e-12*scale;
}

static bool prepare(triangle *t, zh_cage c, const size_t *id, V p)
{
    for (int i=0; i<3; ++i) {
        t->r[i] = sub(c.v[id[i]],p);
        t->edge[i] = sub(c.v[id[(i+2)%3]],c.v[id[(i+1)%3]]);
    }
    V normal = cross(t->edge[0],t->edge[1]);
    t->area = length(normal);
    if (!usable_face(t->edge[0],t->edge[1],t->edge[2],t->area)) return false;
    t->n = mul(normal,1/t->area);
    t->h = dot(t->r[0],t->n);
    for (int i=0; i<3; ++i) {
        t->grad[i] = mul(cross(t->n,t->edge[i]),1/t->area);
        t->lambda[i] = -dot(t->grad[i],t->r[(i+1)%3]);
    }
    return isfinite(t->h);
}

/* Integrate the direction over the spherical triangle by its boundary
   arcs. Resolve that vector in the three unnormalized vertex rays. */
static bool mean_face(const triangle *t, const size_t *id, double *w, size_t nv)
{
    double eps = 32*DBL_EPSILON;
    if (fabs(t->h) <= eps*length(t->edge[0])) {
        for (int i=0; i<3; ++i)
            if (t->lambda[i] < -eps) return false;
        for (size_t i=0; i<nv; ++i) w[i] = 0;
        for (int i=0; i<3; ++i)
            w[id[i]] = t->lambda[i] > eps ? t->lambda[i] : 0;
        return true;
    }
    V m = {0};
    for (int i=0; i<3; ++i) {
        V a = t->r[(i+1)%3], b = t->r[(i+2)%3];
        V axis = cross(a,t->edge[i]);
        double s = length(axis);
        if (s > 0) m = add(m,mul(axis,atan2(s,dot(a,b))/s));
    }
    double mass = dot(m,t->n)/t->h;
    for (int i=0; i<3; ++i)
        w[id[i]] += mass*t->lambda[i] + dot(t->grad[i],m);
    return false;
}

/* Split the solid angle at the normal pole. Rationalize the denominator
   when an edge subtends nearly half a circle. */
static double wedge(V a, V b, V n, double h, double det)
{
    V x = sub(a,mul(n,h)), y = sub(b,mul(n,h));
    double da = length(a), db = length(b), ab = dot(x,y);
    double den = da*db + ab;
    if (ab < 0)
        den = (det*det + h*h*(dot(x,x)+dot(y,y)+h*h))/(da*db-ab);
    return 2*atan2(det,den + fabs(h)*(da+db+fabs(h)));
}

/* Surface integration by parts reduces both potentials to edge
   integrals of inverse distance and the oriented solid angle. */
static bool green_face(const triangle *t, const size_t *id, double *w, double *psi)
{
    V flux = {0};
    double integral = 0, angle = 0;
    for (int i=0; i<3; ++i) {
        V a = t->r[(i+1)%3], b = t->r[(i+2)%3];
        double len = length(t->edge[i]);
        if (!(len > 0)) return false;
        V tangent = mul(t->edge[i],1/len);
        V out = cross(tangent,t->n);
        double dist = dot(out,a), rho = hypot(dist,t->h);
        if (!(rho > 0)) {
            if (dot(a,b) <= 0) return false;
            continue;
        }
        double line = asinh(dot(b,tangent)/rho) - asinh(dot(a,tangent)/rho);
        flux = add(flux,mul(out,line));
        integral += dist*line;
        angle += wedge(a,b,t->n,t->h,dist*len);
    }
    if (t->h < 0) angle = -angle;
    if (t->h == 0) angle = 0;
    *psi = (integral-t->h*angle)/sphere;
    for (int i=0; i<3; ++i)
        w[id[i]] += (angle*t->lambda[i]-t->h*dot(t->grad[i],flux))/sphere;
    return isfinite(*psi);
}

static bool normalize(double *w, size_t n, bool green)
{
    double sum = 0;
    for (size_t i=0; i<n; ++i) sum += w[i];
    if (!isfinite(sum) || sum == 0) return false;
    if (green) return fabs(sum-1) < 1e-10;
    for (size_t i=0; i<n; ++i) {
        w[i] /= sum;
        if (!isfinite(w[i])) return false;
    }
    return true;
}

static bool coordinates(zh_cage c, V p, double *w, size_t cap, bool green)
{
    if (!valid(p) || c.nv > SIZE_MAX-c.nf) return false;
    size_t n = c.nv + (green ? c.nf : 0);
    if (cap < n || n > SIZE_MAX/sizeof(double) || !check(c,w,n*sizeof(double)))
        return false;
    for (size_t i=0; i<c.nv; ++i) w[i] = 0;
    bool boundary = false;
    for (size_t j=0; j<c.nf; ++j) {
        triangle t;
        const size_t *id = c.f[j].i;
        if (!prepare(&t,c,id,p)) return false;
        if (boundary) continue;
        if (green) {
            if (!green_face(&t,id,w,w+c.nv+j)) return false;
        } else boundary = mean_face(&t,id,w,c.nv);
    }
    return normalize(w,c.nv,green);
}

bool zh_mvc(zh_cage c, V p, double *w, size_t cap)
{
    return coordinates(c,p,w,cap,false);
}

bool zh_green(zh_cage c, V p, double *w, size_t cap)
{
    return coordinates(c,p,w,cap,true);
}

bool zh_normals(zh_cage c, const V *pose, size_t nv, V *out, size_t cap)
{
    if (cap < c.nf || nv != c.nv || !pose || !check(c,out,c.nf*sizeof(V)))
        return false;
    if (!separate(out,c.nf*sizeof(V),pose,nv*sizeof(V))) return false;
    for (size_t i=0; i<nv; ++i)
        if (!valid(pose[i])) return false;
    for (size_t j=0; j<c.nf; ++j) {
        const size_t *id = c.f[j].i;
        V a = sub(c.v[id[1]],c.v[id[0]]), b = sub(c.v[id[2]],c.v[id[0]]);
        V u = sub(pose[id[1]],pose[id[0]]), v = sub(pose[id[2]],pose[id[0]]);
        V normal = cross(u,v);
        double area = length(cross(a,b)), size = length(normal);
        if (!usable_face(a,b,sub(b,a),area) || !usable_face(u,v,sub(v,u),size))
            return false;
        /* Root mean square of the two tangential singular values. */
        double len = length(a);
        V perpendicular = sub(mul(v,len),mul(u,dot(a,b)/len));
        double s = hypot(length(u)/len,length(perpendicular)/area)/sqrt(2);
        out[j] = mul(normal,s/size);
        if (!(s > 0) || !valid(out[j])) return false;
    }
    return true;
}

static bool vectors(const V *v, size_t n, V *out, size_t bytes)
{
    if (!v || n > SIZE_MAX/sizeof(V) || !separate(v,n*sizeof(V),out,bytes))
        return false;
    for (size_t i=0; i<n; ++i)
        if (!valid(v[i])) return false;
    return true;
}

static bool batch_size(size_t nv, size_t nf, const double *rows, size_t coefficients,
                       size_t count, V *out, size_t cap)
{
    if (!out || !rows || !count || count > cap || count > SIZE_MAX/sizeof(V))
        return false;
    if (!nv || nv > SIZE_MAX-nf || nv+nf > coefficients/count) return false;
    size_t total = count*(nv+nf);
    return total <= SIZE_MAX/sizeof(double) &&
           separate(rows,total*sizeof(double),out,count*sizeof(V));
}

bool zh_deform(const V *pose, size_t nv, const V *normals, size_t nf,
               const double *rows, size_t coefficients, size_t count,
               V *out, size_t cap)
{
    if (!batch_size(nv,nf,rows,coefficients,count,out,cap)) return false;
    if (!vectors(pose,nv,out,count*sizeof(V))) return false;
    if (nf && !vectors(normals,nf,out,count*sizeof(V))) return false;
    for (size_t k=0; k<count; ++k) {
        V p = {0};
        for (size_t i=0; i<nv; ++i) p = add(p,mul(pose[i],*rows++));
        for (size_t j=0; j<nf; ++j) p = add(p,mul(normals[j],*rows++));
        if (!valid(p)) return false;
        out[k] = p;
    }
    return true;
}
