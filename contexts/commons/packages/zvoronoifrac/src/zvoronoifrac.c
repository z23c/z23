/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvoronoifrac/zvoronoifrac.h"
#include <float.h>
#include <math.h>

typedef zvf_vec vec;
typedef zvf_face face;
typedef zvf_shard shard;

static vec add(vec a, vec b) { return (vec){a.x+b.x, a.y+b.y, a.z+b.z}; }
static vec sub(vec a, vec b) { return (vec){a.x-b.x, a.y-b.y, a.z-b.z}; }
static vec mul(vec a, double s) { return (vec){a.x*s, a.y*s, a.z*s}; }
static double dot(vec a, vec b) { return a.x*b.x + a.y*b.y + a.z*b.z; }
static double norm(vec a) { return sqrt(dot(a,a)); }
static vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static bool bounded(vec p)
{
    return fabs(p.x)<=1e40 && fabs(p.y)<=1e40 && fabs(p.z)<=1e40;
}

static bool overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y-x < n : x-y < m;
}

static bool valid(const zvf_body *b)
{
    if (!b || !bounded(b->low) || !bounded(b->high) || b->count>ZVF_PLANES)
        return false;
    vec d = sub(b->high,b->low);
    if (d.x<=0 || d.y<=0 || d.z<=0) return false;
    for (size_t i=0; i<b->count; ++i) {
        zvf_plane p = b->cuts[i];
        if (!bounded(p.point) || !bounded(p.normal) || norm(p.normal)==0) return false;
    }
    return true;
}

static bool inside(const zvf_body *b, vec p)
{
    vec l = sub(p,b->low), h = sub(b->high,p);
    if (l.x<0 || l.y<0 || l.z<0 || h.x<0 || h.y<0 || h.z<0) return false;
    for (size_t i=0; i<b->count; ++i)
        if (dot(sub(p,b->cuts[i].point),b->cuts[i].normal)>0) return false;
    return true;
}

static bool distinct(const vec *sites, size_t n, vec p)
{
    for (size_t i=0; i<n; ++i)
        if (norm(sub(p,sites[i]))==0) return false;
    return true;
}

static double sample(uint64_t *state)
{
    *state = *state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
    return (double)(*state >> 11) * 0x1p-53;
}

static bool valid_impact(double radius, double stress, double threshold)
{
    return radius>0 && radius<=1e40 && isfinite(stress) &&
           threshold>=0 && threshold<=stress;
}

size_t zvf_seed(const zvf_body *b, vec impact, double radius,
                double stress, double threshold, uint64_t seed,
                vec *sites, size_t capacity)
{
    if (!valid(b) || !sites || capacity>ZVF_SITES || !bounded(impact) ||
        !valid_impact(radius,stress,threshold) ||
        overlap(b,sizeof *b,sites,capacity*sizeof *sites)) return 0;
    size_t n = 0;
    for (size_t k=0; k<128*capacity && n<capacity; ++k) {
        double z = 2*sample(&seed)-1, angle = 6.283185307179586*sample(&seed);
        double r = sample(&seed), xy = sqrt(1-z*z);
        if (stress*(1-r*r)<threshold) continue;
        vec dir = {xy*cos(angle),xy*sin(angle),z};
        vec p = add(impact,mul(dir,radius*r*r));
        if (inside(b,p) && distinct(sites,n,p)) sites[n++] = p;
    }
    return n;
}

static void box(shard *s, vec d)
{
    static const int corners[6][4] = {
        {0,4,6,2}, {1,3,7,5}, {0,1,5,4}, {2,6,7,3}, {0,2,3,1}, {4,5,7,6}
    };
    s->count = 6;
    for (int i=0; i<6; ++i) {
        face *f = &s->face[i];
        f->neighbor = ZVF_WALL;
        f->count = 4;
        for (int j=0; j<4; ++j) {
            int v = corners[i][j];
            f->vertex[j] = (vec){v&1 ? d.x:0, v&2 ? d.y:0, v&4 ? d.z:0};
        }
    }
}

static bool append(face *f, vec p)
{
    if (f->count>=ZVF_FACES) return false;
    f->vertex[f->count++] = p;
    return true;
}

static double distance(vec v, zvf_plane p)
{
    vec a = sub(v,p.point), n = p.normal;
    double d = dot(a,n);
    double scale = fabs(a.x*n.x)+fabs(a.y*n.y)+fabs(a.z*n.z);
    return fabs(d)<=8*DBL_EPSILON*scale ? 0 : d;
}

static bool collect(face *cap, vec p)
{
    return !distinct(cap->vertex,cap->count,p) || append(cap,p);
}

static vec crossing(vec a, vec b, double da, double db)
{
    if (da>0) return add(b,mul(sub(a,b),db/(db-da)));
    return add(a,mul(sub(b,a),da/(da-db)));
}

static bool trim(face *f, face *cap, zvf_plane p)
{
    face next = {.neighbor=f->neighbor};
    vec a = f->vertex[f->count-1];
    double da = distance(a,p);
    for (int i=0; i<f->count; ++i) {
        vec b = f->vertex[i];
        double db = distance(b,p);
        if ((da<0 && db>0) || (da>0 && db<0)) {
            vec q = crossing(a,b,da,db);
            if (!append(&next,q)) return false;
            if (!collect(cap,q)) return false;
        }
        if (db==0 && !collect(cap,b)) return false;
        if (db<=0 && !append(&next,b)) return false;
        a = b;
        da = db;
    }
    *f = next;
    return true;
}

static void order(face *f, vec n)
{
    vec center = {0};
    for (int i=0; i<f->count; ++i) center = add(center,f->vertex[i]);
    center = mul(center,1.0/f->count);
    vec u = sub(f->vertex[0],center), v = cross(mul(n,1/norm(n)),u);
    double angles[ZVF_FACES];
    for (int i=0; i<f->count; ++i) {
        vec p = f->vertex[i], d = sub(p,center);
        double a = atan2(dot(v,d),dot(u,d));
        int j = i;
        while (j>0 && angles[j-1]>a) {
            angles[j] = angles[j-1];
            f->vertex[j] = f->vertex[j-1];
            --j;
        }
        angles[j] = a;
        f->vertex[j] = p;
    }
}

static bool clip(shard *s, zvf_plane p, int neighbor)
{
    face cap = {.neighbor=neighbor};
    int kept = 0;
    bool outside = false;
    for (int i=0; i<s->count; ++i) {
        face *f = &s->face[i];
        for (int j=0; j<f->count; ++j)
            if (distance(f->vertex[j],p)>0) outside = true;
        if (!trim(f,&cap,p)) return false;
        if (f->count>=3) s->face[kept++] = *f;
    }
    if (!outside) return true;
    if (cap.count<3 || kept>=ZVF_FACES || kept<3) return false;
    order(&cap,p.normal);
    s->face[kept] = cap;
    s->count = kept+1;
    return true;
}

static void outer(double q[3][3], vec p, double w)
{
    double x[3] = {p.x,p.y,p.z};
    for (int i=0; i<3; ++i)
        for (int j=i; j<3; ++j)
            q[i][j] += w*x[i]*x[j];
}

/* Integrate the tetrahedra from the interior reference to each face fan. */
static void integrate(shard *s, const face *f, vec ref, bool second)
{
    vec a = sub(f->vertex[0],ref);
    for (int k=2; k<f->count; ++k) {
        vec b = sub(f->vertex[k-1],ref), c = sub(f->vertex[k],ref);
        vec area = cross(sub(b,a),sub(c,a)), sum = add(add(a,b),c);
        double volume = dot(a,area)/6;
        if (second) {
            outer(s->inertia,sum,volume/20);
            outer(s->inertia,a,volume/20);
            outer(s->inertia,b,volume/20);
            outer(s->inertia,c,volume/20);
        } else {
            s->volume += volume;
            s->centroid = add(s->centroid,mul(sum,volume/4));
            if (f->neighbor>=0) s->area[f->neighbor] += norm(area)/2;
        }
    }
}

static bool positive(double a[3][3])
{
    if (!(a[0][0]>0)) return false;
    double x = a[0][1]/sqrt(a[0][0]), y = a[0][2]/sqrt(a[0][0]);
    double d = a[1][1]-x*x;
    if (!(d>0)) return false;
    double z = (a[1][2]-x*y)/sqrt(d);
    return a[2][2]-y*y-z*z>0 && isfinite(a[2][2]);
}

static bool properties(shard *s, vec ref, vec low)
{
    for (int i=0; i<s->count; ++i) integrate(s,&s->face[i],ref,false);
    if (!(s->volume>=DBL_MIN)) return false;
    vec center = add(ref,mul(s->centroid,1/s->volume));
    s->centroid = add(center,low);
    for (int i=0; i<s->count; ++i) {
        face *f = &s->face[i];
        integrate(s,f,center,true);
        for (int j=0; j<f->count; ++j) f->vertex[j] = add(f->vertex[j],low);
    }
    double (*a)[3] = s->inertia;
    double x = a[0][0], y = a[1][1], z = a[2][2];
    a[0][0] = y+z;
    a[1][1] = x+z;
    a[2][2] = x+y;
    for (int i=0; i<3; ++i)
        for (int j=i+1; j<3; ++j) a[j][i] = a[i][j] = -a[i][j];
    return positive(a);
}

static bool cell(const zvf_body *b, const vec *sites, size_t n, size_t i, shard *s)
{
    *s = (shard){0};
    box(s,sub(b->high,b->low));
    for (size_t j=0; j<b->count; ++j) {
        zvf_plane p = b->cuts[j];
        p.point = sub(p.point,b->low);
        if (!clip(s,p,ZVF_WALL)) return false;
    }
    vec ref = sub(sites[i],b->low);
    for (size_t j=0; j<n; ++j) {
        if (i==j) continue;
        vec mid = mul(add(ref,sub(sites[j],b->low)),0.5);
        if (!clip(s,(zvf_plane){mid,sub(sites[j],sites[i])},(int)j)) return false;
    }
    return properties(s,ref,b->low);
}

static bool valid_sites(const zvf_body *b, const vec *sites, size_t n)
{
    for (size_t i=0; i<n; ++i)
        if (!bounded(sites[i]) || !inside(b,sites[i]) ||
            !distinct(sites,i,sites[i])) return false;
    return true;
}

bool zvf_fracture(const zvf_body *b, const vec *sites, size_t n,
                  shard *out, size_t capacity)
{
    if (!valid(b) || !sites || !out || !n || n>ZVF_SITES || capacity<n ||
        capacity>SIZE_MAX/sizeof *out || overlap(b,sizeof *b,out,n*sizeof *out) ||
        overlap(sites,n*sizeof *sites,out,n*sizeof *out)) return false;
    if (!valid_sites(b,sites,n)) return false;
    for (size_t i=0; i<n; ++i) {
        if (!cell(b,sites,n,i,&out[i])) return false;
        for (size_t j=0; j<i; ++j) {
            double area = (out[i].area[j]+out[j].area[i])/2;
            out[i].area[j] = out[j].area[i] = area;
        }
    }
    return true;
}
