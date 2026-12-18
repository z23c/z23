/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static double sign_of(double a)
{
    return a < 0 ? -1 : 1;
}

bool zgi_encode(zgi_vec d, zgi_uv *uv)
{
    if (!uv || !bounded(d)) return false;
    double sum = fabs(d.x) + fabs(d.y) + fabs(d.z);
    if (sum == 0) return false;
    double x = d.x/sum, y = d.y/sum;
    if (d.z < 0) {
        double old = x;
        x = sign_of(x)*(1-fabs(y));
        y = sign_of(y)*(1-fabs(old));
    }
    *uv = (zgi_uv){(x+1)*0.5, (y+1)*0.5};
    return true;
}

bool zgi_decode(zgi_uv uv, zgi_vec *d)
{
    if (!d || !(uv.u >= 0 && uv.u <= 1 && uv.v >= 0 && uv.v <= 1)) return false;
    double x = 2*uv.u-1, y = 2*uv.v-1;
    double z = 1-fabs(x)-fabs(y);
    double fold = fmax(0, -z);
    zgi_vec p = {x-sign_of(x)*fold, y-sign_of(y)*fold, z};
    *d = scale(p, 1/sqrt(dot(p,p)));
    return true;
}

static bool zgi_separate(const zgi_grid *g, const void *p, size_t bytes)
{
    return p && !overlaps(g, sizeof *g, p, bytes) &&
           !overlaps(g->probes, g->count*sizeof(zgi_probe), p, bytes);
}

static size_t volume(size_t x, size_t y, size_t z)
{
    if (!x || !y || !z || x > SIZE_MAX/y || x*y > SIZE_MAX/z) return 0;
    size_t n = x*y*z;
    return n <= PTRDIFF_MAX/sizeof(zgi_probe) ? n : 0;
}

static bool zgi_valid(const zgi_grid *g)
{
    return g && g->probes && g->count && g->count == volume(g->nx,g->ny,g->nz)
        && bounded(g->origin) && g->spacing >= 1e-12 && g->spacing <= 1e30
        && !overlaps(g,sizeof *g,g->probes,g->count*sizeof(zgi_probe));
}

bool zgi_init(zgi_grid *g, zgi_probe *storage, size_t capacity,
              size_t nx, size_t ny, size_t nz, zgi_vec origin, double spacing)
{
    size_t n = volume(nx,ny,nz);
    zgi_grid next = {storage,nx,ny,nz,n,origin,spacing};
    if (!g || !zgi_valid(&next) || capacity < n ||
        overlaps(g,sizeof *g,storage,n*sizeof *storage)) return false;
    for (size_t i = 0; i < n; ++i) storage[i] = (zgi_probe){0};
    *g = next;
    return true;
}

bool zgi_position(const zgi_grid *g, size_t i, zgi_vec *out)
{
    if (!zgi_valid(g) || i >= g->count || !zgi_separate(g,out,sizeof *out)) return false;
    zgi_vec cell = {i%g->nx, i/g->nx%g->ny, i/g->nx/g->ny};
    *out = add(g->origin, add(scale(cell,g->spacing),g->probes[i].offset));
    return true;
}

static void gutter(zgi_vec a[8][8])
{
    for (int i = 1; i <= 6; ++i) {
        a[0][i] = a[1][7-i];
        a[7][i] = a[6][7-i];
        a[i][0] = a[7-i][1];
        a[i][7] = a[7-i][6];
    }
    a[0][0] = a[6][6];
    a[0][7] = a[6][1];
    a[7][0] = a[1][6];
    a[7][7] = a[1][1];
}

static zgi_vec texel(int x, int y, int width)
{
    zgi_vec d = {0};
    zgi_decode((zgi_uv){(x+0.5)/width,(y+0.5)/width}, &d);
    return d;
}

static zgi_vec integrate(const zgi_ray *r, const zgi_vec *dirs, zgi_vec n)
{
    double sum = 0;
    zgi_vec result = {0};
    for (int i = 0; i < 64; ++i) {
        zgi_vec d = dirs[i];
        double l = fabs(d.x)+fabs(d.y)+fabs(d.z);
        double w = fmax(0,dot(n,d))*l*l*l;
        sum += w;
        if (!r[i].backface) result = add(result,scale(r[i].radiance,w));
    }
    return scale(result,ZGI_PI/sum);
}

static void relocate(zgi_probe *p, int i, double distance, double spacing)
{
    zgi_vec step = scale(texel(i%8,i/8,8),distance+0.02*spacing);
    zgi_vec offset = add(p->offset,step);
    p->ready = false;
    p->state = ZGI_INSIDE;
    if (dot(offset,offset) <= 0.45*0.45*spacing*spacing) {
        p->offset = offset;
        p->state = ZGI_ACTIVE;
    }
}

static void blend(zgi_probe *p, const zgi_ray *r, double h)
{
    zgi_vec dirs[64];
    for (int i = 0; i < 64; ++i) {
        dirs[i] = texel(i%8,i/8,8);
        double d = r[i].distance;
        zgi_depth *m = &p->depth[i/8][i%8];
        m->mean = h*m->mean + (1-h)*d;
        m->mean2 = h*m->mean2 + (1-h)*d*d;
    }
    for (int y = 0; y < 6; ++y) {
        for (int x = 0; x < 6; ++x) {
            zgi_vec *v = &p->irradiance[y+1][x+1];
            zgi_vec e = integrate(r,dirs,texel(x,y,6));
            *v = add(scale(*v,h),scale(e,1-h));
        }
    }
    gutter(p->irradiance);
    p->ready = true;
}

static bool valid_batch(const zgi_grid *g, size_t index, const zgi_ray *r, size_t count, double h)
{
    return zgi_valid(g) && index < g->count && count == 64 &&
           zgi_separate(g,r,64*sizeof *r) && h >= 0 && h < 1;
}

bool zgi_update(zgi_grid *g, size_t index, const zgi_ray *r, size_t count, double h)
{
    if (!valid_batch(g,index,r,count,h)) return false;
    int backs = 0, closest = 0;
    double nearest = 1e31, front = 1e31;
    for (int i = 0; i < 64; ++i) {
        double d = r[i].distance;
        if (!(d >= 0 && d <= 1e30) || !color(r[i].radiance)) return false;
        if (!r[i].backface) {
            front = fmin(front,d);
        } else {
            ++backs;
            if (d < nearest) {
                nearest = d;
                closest = i;
            }
        }
    }
    zgi_probe *p = &g->probes[index];
    if (backs >= 16) {
        relocate(p,closest,nearest,g->spacing);
    } else if (backs == 0 || p->state != ZGI_INSIDE) {
        p->state = front > 2*g->spacing ? ZGI_ASLEEP : ZGI_ACTIVE;
        blend(p,r,p->ready ? h : 0);
    }
    return true;
}

typedef struct { int x, y; double u, v; } footprint;

static footprint taps(zgi_vec d, int width, int border)
{
    zgi_uv uv = {0};
    zgi_encode(d,&uv);
    double x = uv.u*width-0.5, y = uv.v*width-0.5;
    return (footprint){(int)floor(x)+border,(int)floor(y)+border,
                       x-floor(x),y-floor(y)};
}

static double weight(footprint f, int i)
{
    return (i&1 ? f.u : 1-f.u)*(i&2 ? f.v : 1-f.v);
}

static zgi_vec irradiance(const zgi_probe *p, zgi_vec normal)
{
    footprint f = taps(normal,6,1);
    zgi_vec sum = {0};
    for (int i = 0; i < 4; ++i) {
        zgi_vec v = p->irradiance[f.y+i/2][f.x+i%2];
        sum = add(sum,scale(v,weight(f,i)));
    }
    return sum;
}

static zgi_depth mirrored(const zgi_probe *p, int x, int y)
{
    if (x < 0 || x > 7) {
        x = x < 0 ? 0 : 7;
        y = 7-y;
    }
    if (y < 0 || y > 7) {
        y = y < 0 ? 0 : 7;
        x = 7-x;
    }
    return p->depth[y][x];
}

static double visibility(const zgi_probe *p, zgi_vec dir, double distance)
{
    footprint f = taps(dir,8,0);
    double mean = 0, mean2 = 0;
    for (int i = 0; i < 4; ++i) {
        zgi_depth m = mirrored(p,f.x+i%2,f.y+i/2);
        mean += m.mean*weight(f,i);
        mean2 += m.mean2*weight(f,i);
    }
    double gap = distance-mean;
    if (gap <= 0) return 1;
    double variance = fmax(0,mean2-mean*mean);
    double den = variance+gap*gap;
    return den > 0 ? variance/den : 0;
}

typedef struct { size_t base; double t; } axis;

static axis locate(double delta, double spacing, size_t n)
{
    double x = delta/spacing;
    if (x <= 0) return (axis){0,0};
    if (x >= (double)(n-1)) return (axis){n-1,0};
    size_t base = (size_t)x;
    return (axis){base,x-base};
}

static double influence(const zgi_grid *g, size_t i, zgi_vec pos, zgi_vec n)
{
    const zgi_probe *p = &g->probes[i];
    if (!p->ready || p->state == ZGI_INSIDE) return 0;
    zgi_vec probe;
    if (!zgi_position(g,i,&probe)) return 0;
    zgi_vec delta = add(probe,scale(pos,-1));
    double distance = sqrt(dot(delta,delta));
    if (distance == 0) return 1;
    zgi_vec toward = scale(delta,1/distance);
    double wrap = (1+dot(toward,n))*0.5;
    return wrap*wrap*visibility(p,scale(toward,-1),distance);
}

bool zgi_sample(const zgi_grid *g, zgi_vec pos, zgi_vec normal, zgi_vec *out)
{
    if (!zgi_valid(g) || !zgi_separate(g,out,sizeof *out) ||
        !bounded(pos) || !bounded(normal) || dot(normal,normal) == 0) return false;
    zgi_vec n = scale(normal,1/sqrt(dot(normal,normal)));
    zgi_vec q = add(pos,scale(g->origin,-1));
    axis x = locate(q.x,g->spacing,g->nx);
    axis y = locate(q.y,g->spacing,g->ny);
    axis z = locate(q.z,g->spacing,g->nz);
    zgi_vec sum = {0};
    double total = 0;
    for (int k = 0; k < 8; ++k) {
        size_t a = k%2, b = k/2%2, c = k/4;
        double w = (a ? x.t : 1-x.t)*(b ? y.t : 1-y.t)*(c ? z.t : 1-z.t);
        if (w == 0) continue;
        size_t i = x.base+a + g->nx*(y.base+b + g->ny*(z.base+c));
        w *= influence(g,i,pos,n);
        if (w == 0) continue;
        total += w;
        sum = add(sum,scale(irradiance(&g->probes[i],n),w));
    }
    *out = total > 1e-300 ? scale(sum,1/total) : (zgi_vec){0};
    return true;
}

bool zgi_feedback(const zgi_grid *g, zgi_vec hit, zgi_vec normal,
                  zgi_vec direct, double albedo, zgi_vec *radiance)
{
    zgi_vec e;
    if (!color(direct) || !(albedo >= 0 && albedo < 1) ||
        !zgi_sample(g,hit,normal,&e) || !zgi_separate(g,radiance,sizeof *radiance))
        return false;
    zgi_vec next = add(direct,scale(e,albedo/ZGI_PI));
    if (!color(next)) return false;
    *radiance = next;
    return true;
}
