/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbrdfmap/zbrdfmap.h"
#include <math.h>

static const double pi = 3.14159265358979323846;

static bool unit(double x)
{
    return x >= 0 && x <= 1;
}

zbrdfmap_point zbrdfmap_hammersley(uint32_t i, uint32_t count)
{
    if (i >= count) return (zbrdfmap_point){NAN, NAN};
    uint32_t reversed = 0;
    for (unsigned k = 0; k < 32; ++k)
        reversed = (reversed << 1) | ((i >> k) & 1u);
    return (zbrdfmap_point){(double)i / count, reversed * 0x1p-32};
}

zbrdfmap_point zbrdfmap_sobol(uint32_t i)
{
    uint32_t x = 0, y = 0, dx = UINT32_C(1) << 31, dy = dx;
    for (uint32_t g = i ^ (i >> 1); g; g >>= 1) {
        if (g & 1u) { x ^= dx; y ^= dy; }
        dx >>= 1;
        dy ^= dy >> 1;
    }
    return (zbrdfmap_point){x * 0x1p-32, y * 0x1p-32};
}

static double schlick(double cosine)
{
    double t = 1 - fmin(1, cosine);
    return t*t*t*t*t;
}

/* Sample D(h) N.H. The reflection Jacobian leaves G2 V.H / (N.V N.H).
   Cancel N.V analytically before evaluating the correlated Smith term. */
static void accumulate(zbrdfmap_point p, double nv, double alpha, zbrdfmap_dfg *sum)
{
    double slope = alpha * sqrt(p.v / (1 - p.v));
    double nh = 1 / sqrt(1 + slope*slope);
    double vh = nh * (nv + sqrt(1 - nv*nv) * slope * cos(2*pi*p.u));
    double nl = 2*vh*nh - nv;
    if (nl <= 0) return;
    double a2 = alpha*alpha;
    double sv = sqrt(a2 + (1-a2)*nv*nv);
    double sl = sqrt(a2 + (1-a2)*nl*nl);
    double w = (2*nl / (nl*sv + nv*sl)) * (vh/nh);
    double f = schlick(vh);
    sum->a += w * (1-f);
    sum->b += w * f;
}

bool zbrdfmap_integrate(double nv, double roughness, uint32_t samples, zbrdfmap_dfg *out)
{
    if (!out || !samples || !unit(nv) || !unit(roughness)) return false;
    double alpha = roughness*roughness;
    if (alpha < 1e-15) {
        double f = schlick(nv);
        *out = (zbrdfmap_dfg){1-f, f};
        return true;
    }
    zbrdfmap_dfg s = {0};
    for (uint32_t i = 0; i < samples; ++i)
        accumulate(zbrdfmap_hammersley(i, samples), fmax(nv, 1e-15), alpha, &s);
    /* Preserve the Fresnel split when quadrature overshoots unity. */
    double divisor = fmax(samples, s.a + s.b);
    double a = s.a / divisor;
    *out = (zbrdfmap_dfg){a, fmin(1-a, s.b / divisor)};
    return true;
}

bool zbrdfmap_lut(size_t width, size_t height, uint32_t samples,
                  zbrdfmap_dfg *out, size_t capacity)
{
    if (!out || !samples || width < 2 || height < 2 ||
        width > SIZE_MAX / sizeof(*out) / height || width*height > capacity) return false;
    for (size_t y = 0; y < height; ++y)
        for (size_t x = 0; x < width; ++x)
            zbrdfmap_integrate((double)x/(width-1), (double)y/(height-1),
                               samples, &out[y*width+x]);
    return true;
}

double zbrdfmap_compensation(zbrdfmap_dfg d)
{
    double e = d.a + d.b;
    return unit(d.a) && unit(d.b) && e > 0 && e <= 1 ? 1/e : NAN;
}

double zbrdfmap_ibl(zbrdfmap_dfg d, double f0, double radiance)
{
    if (!unit(f0) || !isfinite(radiance) || radiance < 0 ||
        !isfinite(zbrdfmap_compensation(d))) return NAN;
    double single = f0*d.a + d.b;
    /* single * (1 + F0 * (1/E - 1)), grouped for exact unit reflectance. */
    return radiance * ((1-f0)*single + f0*(single/(d.a+d.b)));
}

uint64_t zbrdfmap_digest(const zbrdfmap_dfg *lut, size_t count)
{
    if (!lut || count > SIZE_MAX / sizeof(*lut)) return 0;
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count; ++i) {
        double furnace = zbrdfmap_ibl(lut[i], 1, 1);
        if (!isfinite(furnace)) return 0;
        double values[] = {lut[i].a, lut[i].b, furnace};
        for (unsigned j = 0; j < 3; ++j) {
            uint32_t word = (uint32_t)(values[j]*1e9 + 0.5);
            for (unsigned k = 0; k < 4; ++k) {
                h = (h ^ (word & 255u)) * UINT64_C(1099511628211);
                word >>= 8;
            }
        }
    }
    return h;
}

static zbrdfmap_vec ray(unsigned face, double u, double v)
{
    zbrdfmap_vec rays[] = {{1,-v,-u}, {-1,-v,u}, {u,1,v},
                           {u,-1,-v}, {u,-v,1}, {-u,-v,-1}};
    return rays[face];
}

zbrdfmap_vec zbrdfmap_direction(unsigned face, double u, double v)
{
    if (face >= 6 || !unit(fabs(u)) || !unit(fabs(v)))
        return (zbrdfmap_vec){NAN,NAN,NAN};
    zbrdfmap_vec d = ray(face,u,v);
    double s = sqrt(1+u*u+v*v);
    return (zbrdfmap_vec){d.x/s,d.y/s,d.z/s};
}

static unsigned project(zbrdfmap_vec d, double *u, double *v)
{
    double x = fabs(d.x), y = fabs(d.y), z = fabs(d.z);
    if (x >= y && x >= z) {
        *u = -d.z/d.x;
        *v = -d.y/x;
        return d.x < 0;
    }
    if (y >= z) {
        *u = d.x/y;
        *v = d.z/d.y;
        return 2 + (d.y < 0);
    }
    *u = d.x/d.z;
    *v = -d.y/z;
    return 4 + (d.z < 0);
}

static size_t pixels(size_t n)
{
    return n && n <= SIZE_MAX/sizeof(double)/6/n ? 6*n*n : 0;
}

static double nearest(zbrdfmap_cube c, zbrdfmap_vec d)
{
    double u, v;
    unsigned face = project(d,&u,&v);
    size_t x = (size_t)fmin(c.side-1,(u+1)*0.5*c.side);
    size_t y = (size_t)fmin(c.side-1,(v+1)*0.5*c.side);
    return c.data[(face*c.side+y)*c.side+x];
}

static double tap(zbrdfmap_cube c, unsigned face, double x, double y)
{
    double n = c.side;
    double u = (2*x+1)/n-1, v = (2*y+1)/n-1;
    if (fabs(u) <= 1 || fabs(v) <= 1) return nearest(c,ray(face,u,v));
    /* At a vertex the fourth bilinear tap shares all three face corners. */
    double a = copysign(1-1/n,u), b = copysign(1-1/n,v);
    return nearest(c,ray(face,a,b))/3 + nearest(c,ray(face,u,b))/3
           + nearest(c,ray(face,a,v))/3;
}

static double mix(double a, double b, double t)
{
    return a + t*(b-a);
}

double zbrdfmap_sample(zbrdfmap_cube c, zbrdfmap_vec d)
{
    if (!c.data || !pixels(c.side) || c.capacity < pixels(c.side) ||
        !isfinite(d.x) || !isfinite(d.y) || !isfinite(d.z) ||
        (d.x == 0 && d.y == 0 && d.z == 0)) return NAN;
    double u, v;
    unsigned face = project(d,&u,&v);
    double x = (u+1)*0.5*c.side-0.5, y = (v+1)*0.5*c.side-0.5;
    double i = floor(x), j = floor(y);
    return mix(mix(tap(c,face,i,j),tap(c,face,i+1,j),x-i),
               mix(tap(c,face,i,j+1),tap(c,face,i+1,j+1),x-i),y-j);
}

static double corner(double u, double v)
{
    return atan2(u*v,sqrt(1+u*u+v*v));
}

double zbrdfmap_area(size_t side, size_t x, size_t y)
{
    if (!pixels(side) || x >= side || y >= side) return NAN;
    double h = 2.0/side, u = x*h-1, v = y*h-1;
    return corner(u+h,v+h)-corner(u,v+h)-corner(u+h,v)+corner(u,v);
}

static zbrdfmap_vec center(size_t side, size_t i)
{
    return zbrdfmap_direction((unsigned)(i/side/side),
            (2.0*(i%side)+1)/side-1, (2.0*(i/side%side)+1)/side-1);
}

/* V=N gives N.H squared = (1+N.L)/2 and reflected density D/4.
   Integrate this density times N.L over source texel solid angles. */
static double convolve(zbrdfmap_cube c, zbrdfmap_vec n, double r)
{
    if (r == 0) return zbrdfmap_sample(c,n);
    double a2 = r*r*r*r, total = 0, mean = 0;
    for (size_t i = 0; i < pixels(c.side); ++i) {
        zbrdfmap_vec l = center(c.side,i);
        double nl = fmin(1,n.x*l.x+n.y*l.y+n.z*l.z);
        if (nl <= 0) continue;
        double t = 0.5*((1-nl)+a2*(1+nl));
        double pdf = a2/(4*pi*t*t);
        double w = pdf*nl*zbrdfmap_area(c.side,i%c.side,i/c.side%c.side);
        total += w;
        mean += (c.data[i]-mean)*(w/total);
    }
    return mean;
}

static bool valid(zbrdfmap_cube c, double *out, size_t cap, size_t needed)
{
    size_t count = pixels(c.side);
    if (!count || !c.data || count > c.capacity || !out || !needed || needed > cap)
        return false;
    uintptr_t a = (uintptr_t)c.data, b = (uintptr_t)out;
    if (a <= b ? b-a < count*sizeof(double) : a-b < needed*sizeof(double)) return false;
    for (size_t i = 0; i < count; ++i)
        if (!isfinite(c.data[i]) || c.data[i] < 0) return false;
    return true;
}

static void bake(zbrdfmap_cube c, double r, size_t side, double *out)
{
    for (size_t i = 0; i < pixels(side); ++i)
        out[i] = r < 1e-8 && side == c.side ? c.data[i]
               : convolve(c,center(side,i),r < 1e-8 ? 0 : r);
}

bool zbrdfmap_filter(zbrdfmap_cube c, double r, size_t side, double *out, size_t capacity)
{
    if (!unit(r) || !valid(c,out,capacity,pixels(side))) return false;
    bake(c,r,side,out);
    return true;
}

bool zbrdfmap_mips(zbrdfmap_cube c, double *out, size_t capacity)
{
    if (!pixels(c.side)) return false;
    size_t count = 0, levels = 0;
    for (size_t n = c.side; n; n /= 2) {
        if (pixels(n) > SIZE_MAX/sizeof(double)-count) return false;
        count += pixels(n);
        ++levels;
    }
    if (!valid(c,out,capacity,count)) return false;
    size_t level = 0;
    for (size_t n = c.side; n; n /= 2) {
        bake(c,level ? (double)level/(levels-1) : 0,n,out);
        out += pixels(n);
        ++level;
    }
    return true;
}
