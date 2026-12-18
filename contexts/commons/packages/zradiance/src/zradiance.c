/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zradiance/zradiance.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

static bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return n > UINTPTR_MAX - x || m > UINTPTR_MAX - y || (x < y+m && y < x+n);
}

static bool finite_vec(zr_vec p)
{
    return isfinite(p.x) && isfinite(p.y) && isfinite(p.z);
}

static bool light_ok(double x)
{
    return x >= 0 && x <= DBL_MAX / 16;
}

static bool valid(const zr_scene *s)
{
    return s && s->field && s->steps && s->angles >= 2 &&
           s->levels && s->levels <= 16 && s->nx && s->ny && s->nz &&
           ((s->dimension == 2 && s->nz == 1) || s->dimension == 3);
}

static bool geometry(const zr_scene *s)
{
    return s->spacing > 0 && s->spacing <= DBL_MAX / 0x1p96 &&
           s->length > 0 && s->length <= DBL_MAX / 0x1p40 &&
           finite_vec(s->origin) && light_ok(s->background);
}

static size_t half(size_t x)
{
    return x / 2 + x % 2;
}

static bool measure(zr_level *l)
{
    size_t max = PTRDIFF_MAX / sizeof(zr_ray);
    if (l->nx > max / l->ny || l->nx*l->ny > max / l->nz) return false;
    l->probes = l->nx*l->ny*l->nz;
    return l->directions <= (max - l->offset) / l->probes;
}

bool zr_layout(const zr_scene *s, unsigned c, zr_level *out)
{
    if (!valid(s) || !geometry(s) || !out || c >= s->levels ||
        overlaps(s, sizeof *s, out, sizeof *out)) return false;
    zr_level l = {s->nx,s->ny,s->nz,0,s->angles,0,s->spacing,0,s->length};
    if (s->dimension == 3) {
        if (l.directions > SIZE_MAX/4) return false;
        l.directions *= 4;
    }
    double width = s->length;
    for (unsigned i = 0; i < c; ++i) {
        if (!measure(&l) || l.directions > SIZE_MAX/4) return false;
        l.offset += l.probes*l.directions;
        l.nx = half(l.nx);
        l.ny = half(l.ny);
        l.nz = half(l.nz);
        l.directions *= 4;
        l.spacing *= 2;
        width *= 4;
        l.start = l.end;
        l.end += width;
    }
    if (!measure(&l)) return false;
    *out = l;
    return true;
}

size_t zr_capacity(const zr_scene *s)
{
    zr_level l;
    if (!s || !zr_layout(s, s->levels-1, &l)) return 0;
    return l.offset + l.probes*l.directions;
}

static double dot(zr_vec a, zr_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static bool sample_ok(zr_sample v)
{
    return v.step > 0 && isfinite(v.step) && light_ok(v.source) &&
           v.opacity >= 0 && v.opacity <= 1;
}

static double clipped_opacity(zr_sample v, double ds)
{
    if (ds >= v.step || v.opacity == 1) return v.opacity;
    return -expm1(log1p(-v.opacity)*(ds/v.step));
}

static bool march(const zr_scene *s, zr_vec p, zr_vec d, double start, double end,
                  zr_ray *out)
{
    zr_ray r = {0,1};
    /* Replay from the origin so a split keeps the same adaptive samples. */
    double t = 0;
    unsigned skipped = 0, used = 0;
    while (used < s->steps) {
        zr_vec q = {p.x+t*d.x, p.y+t*d.y, p.z+t*d.z};
        if (!finite_vec(q)) return false;
        zr_sample v = s->field(q,d,s->context);
        if (!sample_ok(v)) return false;
        double next = t+v.step;
        if (next <= t) return false;
        if (next <= start) {
            if (skipped == s->steps) return false;
            ++skipped;
            t = next;
            continue;
        }
        ++used;
        double ds = fmin(next,end)-fmax(t,start);
        double opacity = clipped_opacity(v,ds);
        r.light += r.transmission*opacity*v.source;
        r.transmission *= 1-opacity;
        if (!r.transmission || next >= end) {
            *out = r;
            return true;
        }
        t = next;
    }
    return false;
}

bool zr_trace(const zr_scene *s, zr_vec p, zr_vec d, double start, double end,
              zr_ray *out)
{
    if (!zr_capacity(s) || !out || overlaps(s,sizeof *s,out,sizeof *out) ||
        !finite_vec(p) || !finite_vec(d) || fabs(dot(d,d)-1) > 1e-12 ||
        (s->dimension == 2 && d.z != 0) || !(start >= 0 && start < end) ||
        !isfinite(end)) return false;
    return march(s,p,d,start,end,out);
}

/* Each base sector owns a contiguous tree of four equal-measure children. */
static zr_vec direction(unsigned dim, size_t k, size_t count, unsigned c)
{
    double z = 0;
    if (dim == 3) {
        size_t a = k >> (2*c+2), b = (k >> (2*c)) & 3;
        for (unsigned i = c; i > 0; --i) {
            size_t child = k >> (2*(i-1));
            a = 2*a + (child & 1);
            b = 2*b + ((child >> 1) & 1);
        }
        k = a;
        count >>= c+2;
        z = (2.0*b+1)/(4u<<c)-1;
    }
    double phi = 6.2831853071795864769*((k+0.5)/count);
    double radius = sqrt(1-z*z);
    return (zr_vec){radius*cos(phi),radius*sin(phi),z};
}

static size_t index_of(zr_level l, size_t x, size_t y, size_t z)
{
    return l.offset + ((z*l.ny+y)*l.nx+x)*l.directions;
}

static double weight(size_t i, unsigned high)
{
    if (i%2) return 0.5;
    return high ? 0 : 1;
}

static zr_ray interpolate(const zr_ray *r, zr_level l, size_t x, size_t y,
                          size_t z, size_t k)
{
    zr_ray sum = {0,0};
    for (unsigned j = 0; j < 8; ++j) {
        unsigned a = j&1, b = (j>>1)&1, h = j>>2;
        double w = weight(x,a)*weight(y,b)*weight(z,h)/4;
        if (!w) continue;
        size_t u = x/2+a, v = y/2+b, t = z/2+h;
        size_t base = index_of(l,u-(u==l.nx),v-(v==l.ny),t-(t==l.nz));
        for (unsigned m = 0; m < 4; ++m) {
            zr_ray far = r[base+4*k+m];
            sum.light += w*far.light;
            sum.transmission += w*far.transmission;
        }
    }
    return sum;
}

static bool solve_level(const zr_scene *s, zr_ray *r, unsigned c,
                        zr_level l, zr_level upper)
{
    for (size_t i = 0; i < l.probes; ++i) {
        size_t x = i%l.nx, y = i/l.nx%l.ny, z = i/l.nx/l.ny;
        zr_vec p = {s->origin.x+x*l.spacing, s->origin.y+y*l.spacing,
                    s->origin.z+z*l.spacing};
        for (size_t k = 0; k < l.directions; ++k) {
            zr_vec d = direction(s->dimension,k,l.directions,c);
            zr_ray near;
            if (!march(s,p,d,l.start,l.end,&near)) return false;
            zr_ray far = {s->background,1};
            if (c+1 < s->levels && near.transmission)
                far = interpolate(r,upper,x,y,z,k);
            near.light += near.transmission*far.light;
            near.transmission *= far.transmission;
            r[l.offset+i*l.directions+k] = near;
        }
    }
    return true;
}

static bool buffer(const zr_scene *s, const zr_ray *r, size_t n)
{
    size_t need = zr_capacity(s);
    return need && r && n >= need && n <= PTRDIFF_MAX/sizeof *r &&
           !overlaps(s,sizeof *s,r,n*sizeof *r);
}

bool zr_solve(const zr_scene *s, zr_ray *r, size_t n)
{
    if (!buffer(s,r,n)) return false;
    zr_level upper = {0};
    for (unsigned c = s->levels; c > 0; --c) {
        zr_level l;
        if (!zr_layout(s,c-1,&l) || !solve_level(s,r,c-1,l,upper)) return false;
        upper = l;
    }
    return true;
}

static bool probe_mean(unsigned dim, unsigned c, const zr_ray *probe,
                       size_t count, zr_vec normal, double *out)
{
    double mean = 0, total = 0;
    bool flat = !normal.x && !normal.y && !normal.z;
    for (size_t k = 0; k < count; ++k) {
        zr_vec d = direction(dim,k,count,c);
        double w = flat ? 1 : fmax(0,dot(normal,d));
        double v = probe[k].light;
        if (!isfinite(v) || v < 0) return false;
        if (!w) continue;
        total += w;
        mean += (v-mean)*(w/total);
    }
    if (!(total > 0) || !isfinite(total) || !isfinite(mean)) return false;
    *out = mean;
    return true;
}

bool zr_integrate(const zr_scene *s, const zr_ray *r, size_t n,
                  unsigned c, size_t i, zr_vec normal, double *out)
{
    zr_level l;
    if (!buffer(s,r,n) || !zr_layout(s,c,&l) || i >= l.probes ||
        !finite_vec(normal) || !out || overlaps(out,sizeof *out,s,sizeof *s) ||
        overlaps(out,sizeof *out,r,n*sizeof *r)) return false;
    return probe_mean(s->dimension,c,r+l.offset+i*l.directions,l.directions,normal,out);
}
