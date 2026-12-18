/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zptbake/zptbake.h"
#include <math.h>

typedef zpt_vec V;
typedef zpt_triangle Tri;
typedef zpt_texel Cell;
typedef struct { const Tri *mesh; size_t n, lights; } Scene;
typedef struct { V p, n; const Tri *face; } Hit;
typedef struct { uint64_t key; uint32_t index; uint64_t depth; } Stream;

static V add(V a, V b) { return (V){a.x+b.x,a.y+b.y,a.z+b.z}; }
static V mul(V a, double s) { return (V){a.x*s,a.y*s,a.z*s}; }
static V sub(V a, V b) { return add(a,mul(b,-1)); }
static double dot(V a, V b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static V cross(V a, V b)
{
    return (V){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}
static double length(V a) { return sqrt(dot(a,a)); }
static V unit(V a) { return mul(a,1/length(a)); }
static V edge(const Tri *t, int i) { return sub(t->p[i],t->p[0]); }
static V area_vector(const Tri *t) { return cross(edge(t,1),edge(t,2)); }
static V point(const Tri *t, double u, double v)
{
    return add(t->p[0],add(mul(edge(t,1),u),mul(edge(t,2),v)));
}

static Hit raster(Scene scene, double x, double y)
{
    for (size_t i=0; i<scene.n; ++i) {
        const Tri *t=scene.mesh+i;
        const zpt_uv *a=t->uv2;
        double b=a[1].u-a->u, c=a[1].v-a->v;
        double d=a[2].u-a->u, e=a[2].v-a->v;
        double det=b*e-c*d;
        if (fabs(det)<1e-24) continue;
        double u=((x-a->u)*e-(y-a->v)*d)/det;
        double v=((y-a->v)*b-(x-a->u)*c)/det;
        if (u>=0 && v>=0 && u+v<=1)
            return (Hit){point(t,u,v),unit(area_vector(t)),t};
    }
    return (Hit){0};
}

static double intersect(const Tri *t, V p, V dir)
{
    V a=edge(t,1), b=edge(t,2), h=cross(dir,b);
    double det=dot(a,h);
    if (fabs(det)<1e-20) return 0;
    V s=sub(p,t->p[0]), q=cross(s,a);
    double u=dot(s,h)/det, v=dot(dir,q)/det;
    if (u<0 || v<0 || u+v>1) return 0;
    return dot(b,q)/det;
}

static Hit trace(Scene s, Hit from, V dir, double limit)
{
    Hit hit={0};
    for (size_t i=0; i<s.n; ++i) {
        const Tri *t=s.mesh+i;
        if (t==from.face) continue;
        double distance=intersect(t,from.p,dir);
        if (distance<=1e-9 || distance>=limit) continue;
        limit=distance;
        V n=unit(area_vector(t));
        hit=(Hit){add(from.p,mul(dir,distance)),dot(dir,n)>0 ? mul(n,-1) : n,t};
    }
    return hit;
}

static uint64_t mix(uint64_t x)
{
    x=(x^(x>>30))*UINT64_C(0xbf58476d1ce4e5b9);
    x=(x^(x>>27))*UINT64_C(0x94d049bb133111eb);
    return x^(x>>31);
}
static double uniform(uint64_t key)
{
    return (double)(mix(key)>>11)*0x1p-53;
}

/* Independently shifted Halton dimensions at each vertex. */
static double sample(Stream s, unsigned dimension)
{
    static const unsigned primes[][5]={
        {2,3,5,7,11}, {13,17,19,23,29}, {31,37,41,43,47},
        {53,59,61,67,71}, {73,79,83,89,97}, {101,103,107,109,113},
        {127,131,137,139,149}, {151,157,163,167,173}
    };
    if (s.depth>=sizeof primes/sizeof primes[0])
        return uniform(s.key+mix((uint64_t)s.index*5+dimension+1));
    unsigned base=primes[s.depth][dimension];
    double x=uniform(s.key+base), f=1;
    for (uint32_t i=s.index; i; i/=base) {
        f/=base;
        x+=f*(i%base);
    }
    return x-floor(x);
}

static const double pi=3.14159265358979323846;
static V cosine(V n, Stream s)
{
    V axis=fabs(n.x)<0.8 ? (V){1,0,0} : (V){0,1,0};
    V u=unit(cross(axis,n)), v=cross(n,u);
    double r2=sample(s,0), phi=2*pi*sample(s,1);
    V disk=add(mul(u,cos(phi)),mul(v,sin(phi)));
    return add(mul(disk,sqrt(r2)),mul(n,sqrt(1-r2)));
}

/* Ratio of cosine density to uniform triangle sampling in solid angle. */
static double ratio(Scene s, Hit a, Hit b, V dir)
{
    V delta=sub(b.p,a.p);
    double projected=fabs(dot(area_vector(b.face),dir))*0.5;
    return fmax(0,dot(a.n,dir))*projected*(double)s.lights/(pi*dot(delta,delta));
}

static double direct(Scene s, Hit a, Stream stream)
{
    size_t k=(size_t)(sample(stream,2)*(double)s.lights);
    const Tri *t=s.mesh;
    while (t->emission==0 || k!=0) {
        if (t->emission>0) --k;
        ++t;
    }
    if (t==a.face) return 0;
    double u=sqrt(sample(stream,3)), v=sample(stream,4);
    Hit b={.p=point(t,u*(1-v),u*v),.face=t};
    V delta=sub(b.p,a.p);
    double distance=length(delta);
    if (distance<=1e-9) return 0;
    V dir=mul(delta,1/distance);
    if (trace(s,a,dir,INFINITY).face!=t) return 0;
    double r=ratio(s,a,b,dir);
    return t->emission*r/(1+r*r);
}

static double path(Scene s, Hit a, Stream stream)
{
    double result=a.face->emission, throughput=1;
    for (uint64_t depth=0; a.face->rho>0; ++depth) {
        stream.depth=depth;
        stream.key=mix(stream.key+UINT64_C(0x9e3779b97f4a7c15));
        throughput*=a.face->rho;
        if (depth>=2) {
            double keep=fmin(0.95,fmax(0.1,throughput));
            if (uniform(stream.key^mix(stream.index+UINT64_C(17)))>=keep) break;
            throughput/=keep;
        }
        if (s.lights) result+=throughput*direct(s,a,stream);
        V dir=cosine(a.n,stream);
        Hit b=trace(s,a,dir,INFINITY);
        if (!b.face) break;
        if (b.face->emission>0) {
            double r=ratio(s,a,b,dir);
            double w=s.lights ? r*r/(1+r*r) : 1;
            result+=throughput*b.face->emission*w;
        }
        a=b;
    }
    return result;
}

static bool bounded(V p)
{
    return fabs(p.x)<=1e10 && fabs(p.y)<=1e10 && fabs(p.z)<=1e10;
}
static bool valid(const Tri *t)
{
    if (!(t->rho>=0 && t->rho<=1 && t->emission>=0 && t->emission<=1e100))
        return false;
    for (int i=0; i<3; ++i)
        if (!bounded(t->p[i]) || !(fabs(t->uv2[i].u)<=1e6 && fabs(t->uv2[i].v)<=1e6))
            return false;
    return length(area_vector(t))>1e-20;
}

static bool fits(const Cell *a, size_t cap, size_t w, size_t h)
{
    return a && w && h && w<=cap/h && cap<=PTRDIFF_MAX/sizeof(Cell)
        && (uintptr_t)a<=UINTPTR_MAX-cap*sizeof(Cell);
}

static bool separate(const Tri *t, size_t n, Cell *a, size_t cap)
{
    uintptr_t x=(uintptr_t)t, y=(uintptr_t)a;
    return t && n && n<=PTRDIFF_MAX/sizeof(Tri) && x<=UINTPTR_MAX-n*sizeof(Tri)
        && (x+n*sizeof(Tri)<=y || y+cap*sizeof(Cell)<=x);
}

static bool region(zpt_job j)
{
    return j.w && j.h && j.count && j.first<=UINT32_MAX-j.count
        && j.x<j.width && j.w<=j.width-j.x
        && j.y<j.height && j.h<=j.height-j.y;
}

static bool clean(const Cell *a)
{
    return !a->gutter && isfinite(a->sum) && isfinite(a->correction)
        && bounded(a->position) && bounded(a->normal);
}

static Hit center(Scene s, zpt_job j, size_t x, size_t y)
{
    return raster(s,((double)x+0.5)/(double)j.width,((double)y+0.5)/(double)j.height);
}

static bool resume(Scene s, zpt_job j, const Cell *a)
{
    for (size_t y=j.y; y<j.y+j.h; ++y)
        for (size_t x=j.x; x<j.x+j.w; ++x) {
            const Cell *c=a+y*j.width+x;
            if (!clean(c) || c->samples!=(center(s,j,x,y).face ? j.first : 0))
                return false;
        }
    return true;
}

static void accumulate(Scene s, Hit hit, zpt_job j, size_t index, Cell *c)
{
    if (!j.first) *c=(Cell){.position=hit.p,.normal=hit.n};
    if (!hit.face) return;
    uint64_t key=mix(index+1)+mix(j.seed);
    for (uint32_t i=0; i<j.count; ++i) {
        double term=path(s,hit,(Stream){key,j.first+i,0})-c->correction;
        double next=c->sum+term;
        c->correction=(next-c->sum)-term;
        c->sum=next;
    }
    c->samples+=j.count;
}

bool zptbake(const Tri *mesh, size_t n, zpt_job j, Cell *a, size_t cap)
{
    if (!fits(a,cap,j.width,j.height) || !region(j) || !separate(mesh,n,a,cap))
        return false;
    Scene s={mesh,n,0};
    for (size_t i=0; i<n; ++i) {
        if (!valid(mesh+i)) return false;
        if (j.nee && mesh[i].emission>0) ++s.lights;
    }
    if (j.first && !resume(s,j,a)) return false;
    for (size_t y=j.y; y<j.y+j.h; ++y)
        for (size_t x=j.x; x<j.x+j.w; ++x) {
            size_t i=y*j.width+x;
            accumulate(s,center(s,j,x,y),j,i,a+i);
        }
    return true;
}

static bool expand(Cell *a, size_t w, size_t h, size_t i, uint32_t layer)
{
    size_t x=i%w, y=i/w;
    for (size_t v=y-(y>0); v<h && v<=y+1; ++v)
        for (size_t u=x-(x>0); u<w && u<=x+1; ++u) {
            Cell *b=a+v*w+u;
            if (b->samples && b->gutter<layer) {
                a[i]=*b;
                a[i].gutter=layer;
                return true;
            }
        }
    return false;
}

bool zptbake_dilate(Cell *a, size_t cap, size_t w, size_t h, uint32_t radius)
{
    if (!fits(a,cap,w,h)) return false;
    for (size_t i=0; i<w*h; ++i)
        if (!clean(a+i)) return false;
    for (uint32_t r=0; r<radius; ++r) {
        bool changed=false;
        for (size_t i=0; i<w*h; ++i)
            if (!a[i].samples) changed|=expand(a,w,h,i,r+1);
        if (!changed) break;
    }
    return true;
}
