/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zacousticray/zacousticray.h"
#include <math.h>

static zar_vec sub(zar_vec a, zar_vec b)
{
    return (zar_vec){a.x-b.x, a.y-b.y, a.z-b.z};
}

static zar_vec scale(zar_vec a, double s)
{
    return (zar_vec){a.x*s, a.y*s, a.z*s};
}

static double dot(zar_vec a, zar_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zar_vec cross(zar_vec a, zar_vec b)
{
    return (zar_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static double norm(zar_vec a)
{
    return sqrt(dot(a,a));
}

static bool bounded(zar_vec a)
{
    return fabs(a.x)<=1e9 && fabs(a.y)<=1e9 && fabs(a.z)<=1e9;
}

static bool bands(zar_energy e, double limit)
{
    for (int i=0; i<3; ++i)
        if (!(e.band[i]>=0 && e.band[i]<=limit)) return false;
    return true;
}

static bool separate(const void *a, size_t n, size_t s, void *b, size_t m, size_t t)
{
    uintptr_t x=(uintptr_t)a, y=(uintptr_t)b;
    if (!a || !b || !n || !m || n>SIZE_MAX/s || m>SIZE_MAX/t) return false;
    if (n*s>UINTPTR_MAX-x || m*t>UINTPTR_MAX-y) return false;
    return x+n*s<=y || y+m*t<=x;
}

static zar_energy reflect(zar_energy e, zar_energy absorption)
{
    for (int i=0; i<3; ++i) e.band[i]*=1-absorption.band[i];
    return e;
}

typedef struct {
    const zar_wall *walls;
    size_t count, used;
    zar_room room;
    zar_vec image[4];
    size_t index[3];
    zar_path *out;
} search;

static double side(zar_wall w, zar_vec p)
{
    return dot(w.normal,p)-w.offset;
}

static bool inside(const search *s, zar_vec p, double margin)
{
    for (size_t i=0; i<s->count; ++i)
        if (side(s->walls[i],p)>margin) return false;
    return true;
}

/* Unfold in reverse. Simultaneous orthogonal hits use ascending face order. */
static bool visible(const search *s, unsigned depth)
{
    zar_vec p=s->room.listener;
    for (unsigned j=depth; j>0; --j) {
        size_t k=s->index[j-1];
        zar_wall w=s->walls[k];
        double a=-side(w,p), b=side(w,s->image[j]);
        double tolerance=1e-10+2e-15*norm(p);
        if (b<=1e-12 || a < -tolerance) return false;
        if (a<=tolerance && j<depth) {
            size_t next=s->index[j];
            if (k>=next || fabs(dot(w.normal,s->walls[next].normal))>1e-12)
                return false;
        }
        p=sub(p,scale(sub(p,s->image[j]),fmax(0,a)/(fmax(0,a)+b)));
        if (!inside(s,p,1e-10+2e-15*norm(p))) return false;
    }
    return true;
}

static void record(search *s, unsigned depth, zar_energy e)
{
    if (s->out) {
        zar_vec v=s->image[depth];
        double d=norm(sub(v,s->room.listener));
        for (int i=0; i<3; ++i)
            e.band[i]*=exp(-s->room.air.band[i]*d)/(d*d);
        zar_path path={v,d,e,depth,{0}};
        for (unsigned i=0; i<depth; ++i) path.wall[i]=s->index[i];
        s->out[s->used]=path;
    }
    ++s->used;
}

static void enumerate(search *s, unsigned depth, zar_energy e)
{
    if (visible(s,depth)) record(s,depth,e);
    if (depth==s->room.order) return;
    for (size_t k=0; k<s->count; ++k) {
        zar_wall w=s->walls[k];
        double h=side(w,s->image[depth]);
        if (h>=0) continue;
        s->index[depth]=k;
        s->image[depth+1]=sub(s->image[depth],scale(w.normal,2*h/dot(w.normal,w.normal)));
        enumerate(s,depth+1,reflect(e,w.absorption));
    }
}

static bool valid_room(search *s)
{
    zar_room r=s->room;
    if (r.order>3 || !bounded(r.source) || !bounded(r.listener) ||
        norm(sub(r.source,r.listener))<1e-9 || !bands(r.air,1e9)) return false;
    for (size_t i=0; i<s->count; ++i) {
        zar_wall w=s->walls[i];
        if (!(fabs(norm(w.normal)-1)<1e-12) || !(fabs(w.offset)<=1e10) ||
            !bands(w.absorption,1)) return false;
    }
    return inside(s,r.source,-1e-9) && inside(s,r.listener,-1e-9);
}

size_t zar_images(zar_room room, const zar_wall *walls, size_t count,
                  zar_path *paths, size_t capacity)
{
    if (count<4 || count>1024 ||
        !separate(walls,count,sizeof *walls,paths,capacity,sizeof *paths)) return 0;
    search s={.walls=walls,.count=count,.room=room,.image={room.source}};
    if (!valid_room(&s)) return 0;
    zar_energy unit={{1,1,1}};
    enumerate(&s,0,unit);
    if (s.used>capacity) return 0;
    s.used=0;
    s.out=paths;
    enumerate(&s,0,unit);
    return s.used;
}

bool zar_rt60(double volume, double surface, double absorption, zar_times *times)
{
    if (!times || !(volume>0 && surface>0 && absorption>0 && absorption<1))
        return false;
    double q=0.161*volume/surface;
    zar_times t={q/absorption,q/-log1p(-absorption)};
    if (!isfinite(t.sabine) || !(t.eyring>0)) return false;
    *times=t;
    return true;
}

bool zar_head(double azimuth, double radius, double speed, double hz, zar_stereo *ears)
{
    if (!ears || !isfinite(azimuth) || !(radius>0 && speed>0 && hz>=0)) return false;
    double lateral=sin(azimuth), delay=radius/speed;
    if (fabs(lateral)<1e-15) lateral=0;
    double itd=delay*(asin(lateral)+lateral);
    double pole=2*acos(-1.0)*hz*delay*fabs(lateral);
    if (!(delay>0) || !isfinite(pole) || !isfinite(itd)) return false;
    double gain=1/hypot(1,pole);
    *ears=(zar_stereo){itd,lateral>0 ? gain : 1,lateral<0 ? gain : 1};
    return true;
}

double zar_loss_db(double before, double after, double height, double wavelength)
{
    if (!(before>0 && after>0 && wavelength>0) || !isfinite(before) ||
        !isfinite(after) || !isfinite(wavelength)) return NAN;
    double v=height*sqrt(2*(1/before+1/after)/wavelength);
    if (!isfinite(v)) return NAN;
    return v<=-0.78 ? 0 : fmax(0,6.9+20*asinh(v-0.1)/log(10));
}

static double uniform(uint64_t *seed)
{
    *seed=*seed*UINT64_C(6364136223846793005)+UINT64_C(1442695040888963407);
    return (double)(*seed>>11)*0x1p-53;
}

static zar_vec direction(uint64_t *seed)
{
    double z=2*uniform(seed)-1;
    double angle=2*acos(-1.0)*uniform(seed);
    double r=sqrt(1-z*z);
    return (zar_vec){r*cos(angle),r*sin(angle),z};
}

static zar_vec normal(zar_triangle t)
{
    return cross(sub(t.b,t.a),sub(t.c,t.a));
}

static double intersect(zar_triangle t, zar_vec p, zar_vec d)
{
    zar_vec u=sub(t.b,t.a), v=sub(t.c,t.a), w=sub(p,t.a);
    zar_vec h=cross(d,v), q=cross(w,u);
    double det=dot(u,h);
    if (fabs(det)<1e-14*norm(cross(u,v))) return INFINITY;
    double x=dot(w,h)/det, y=dot(d,q)/det;
    if (x<0 || y<0 || x+y>1) return INFINITY;
    double dist=dot(v,q)/det;
    return dist>1e-9 ? dist : INFINITY;
}

typedef struct {
    zar_vec point, dir;
    zar_energy energy;
    double distance;
    size_t bin, previous;
} ray;

static size_t nearest(const zar_triangle *mesh, size_t count, ray r, double *length)
{
    size_t hit=count;
    *length=INFINITY;
    for (size_t i=0; i<count; ++i) {
        if (i==r.previous) continue;
        double d=intersect(mesh[i],r.point,r.dir);
        if (d<*length) {
            hit=i;
            *length=d;
        }
    }
    return hit;
}

static void bounce(ray *r, zar_triangle face, double length)
{
    zar_vec n=normal(face);
    r->point=sub(r->point,scale(r->dir,-length));
    r->dir=sub(r->dir,scale(n,2*dot(n,r->dir)/dot(n,n)));
    r->dir=scale(r->dir,1/norm(r->dir));
    r->energy=reflect(r->energy,face.absorption);
    r->distance+=length;
}

static bool trace_one(zar_trace *t, const zar_triangle *mesh, size_t count,
                      zar_energy *curve, size_t bins)
{
    ray r={t->source,direction(&t->seed),{{1,1,1}},0,0,count};
    double step=t->speed*t->interval;
    for (unsigned j=0; ; ++j) {
        double length;
        size_t k=nearest(mesh,count,r,&length);
        if (k==count) return true;
        while (r.bin<bins && r.bin*step<r.distance+length) {
            for (int i=0; i<3; ++i)
                curve[r.bin].band[i]+=r.energy.band[i];
            ++r.bin;
        }
        if (r.bin==bins) return true;
        if (j==t->bounces) return false;
        bounce(&r,mesh[k],length);
        r.previous=k;
    }
}

static bool valid_trace(zar_trace t, const zar_triangle *mesh, size_t count, size_t bins)
{
    if (!bounded(t.source) || !bands(t.air,1e9) || !t.rays || !t.bounces ||
        !(t.speed>0 && t.interval>0) || !(t.speed*t.interval>0) ||
        !isfinite(t.speed*t.interval*bins)) return false;
    for (size_t i=0; i<count; ++i) {
        zar_triangle f=mesh[i];
        if (!bounded(f.a) || !bounded(f.b) || !bounded(f.c) ||
            norm(normal(f))<1e-18 || !bands(f.absorption,1)) return false;
    }
    return true;
}

bool zar_decay(zar_trace t, const zar_triangle *mesh, size_t count,
               zar_energy *curve, size_t bins)
{
    if (!separate(mesh,count,sizeof *mesh,curve,bins,sizeof *curve) ||
        !valid_trace(t,mesh,count,bins)) return false;
    for (size_t b=0; b<bins; ++b) curve[b]=(zar_energy){{0}};
    for (unsigned i=0; i<t.rays; ++i)
        if (!trace_one(&t,mesh,count,curve,bins)) return false;
    curve[0]=(zar_energy){{1,1,1}};
    for (size_t b=1; b<bins; ++b)
        for (int i=0; i<3; ++i)
            curve[b].band[i]*=exp(-t.air.band[i]*(t.speed*t.interval*b))/t.rays;
    return true;
}
