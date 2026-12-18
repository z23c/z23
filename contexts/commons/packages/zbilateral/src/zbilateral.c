/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zbilateral/zbilateral.h"
#include <math.h>
#include <string.h>

static const double eps = 1e-8;

zb_config zb_defaults(size_t width, size_t height)
{
    return (zb_config){width, height, 5, 0.01, 0.9, 1.0, 128.0, 12.0};
}

static size_t area(zb_config c, size_t capacity)
{
    if (!c.width || !c.height || c.width > PTRDIFF_MAX / sizeof(zb_pixel) / c.height)
        return 0;
    size_t n = c.width * c.height;
    return n <= capacity && c.levels <= 5 ? n : 0;
}

static bool settings(zb_config c)
{
    return c.depth_limit >= 0 && c.depth_limit <= 1 &&
           c.normal_limit >= 0 && c.normal_limit <= 1 &&
           c.phi_z > 0 && c.phi_z <= 1e10 && c.phi_n > 0 && c.phi_n <= 1e10 &&
           c.phi_l > 0 && c.phi_l <= 1e10;
}

struct span { const void *ptr; size_t len; };

static bool separate(const struct span *a, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uintptr_t p = (uintptr_t)a[i].ptr;
        if (!p || a[i].len > UINTPTR_MAX - p)
            return false;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t q = (uintptr_t)a[j].ptr;
            if (p < q + a[j].len && q < p + a[i].len)
                return false;
        }
    }
    return true;
}

static double dot(zb_vec a, zb_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static double luma(zb_vec v)
{
    return dot(v, (zb_vec){0.2126, 0.7152, 0.0722});
}

static zb_vec delta(zb_vec a, zb_vec b)
{
    return (zb_vec){a.x-b.x, a.y-b.y, a.z-b.z};
}

static zb_vec add_scaled(zb_vec a, zb_vec b, double s)
{
    return (zb_vec){a.x+s*b.x, a.y+s*b.y, a.z+s*b.z};
}

static bool color(zb_vec v)
{
    return fabs(v.x) <= 1e100 && fabs(v.y) <= 1e100 && fabs(v.z) <= 1e100;
}

static bool surface(zb_vec n, double z)
{
    return z > 0 && z <= 1e100 && color(n) && fabs(dot(n,n)-1) <= 1e-6;
}

static bool valid(zb_sample s, const zb_pixel *p)
{
    if (!surface(s.normal, s.depth) || !color(s.rgb) || !isfinite(s.dx) || !isfinite(s.dy))
        return false;
    return !p || (p->count && surface(p->normal, p->depth) && color(p->mean) &&
                  fabs(p->mu1) <= 2e100 && p->mu2 >= 0 && p->mu2 <= 4e200);
}

static bool matches(zb_config c, const zb_pixel *p, zb_vec normal, double z)
{
    return dot(normal,p->normal) >= c.normal_limit &&
           fabs(z-p->depth) <= c.depth_limit*z;
}

static const zb_pixel *project(zb_config c, size_t i, zb_sample s, const zb_pixel *prev)
{
    double x = round((double)(i%c.width) + s.dx);
    double y = round((double)(i/c.width) + s.dy);
    if (!prev || x < 0 || y < 0 || x >= c.width || y >= c.height)
        return NULL;
    const zb_pixel *p = prev + (size_t)y*c.width + (size_t)x;
    return matches(c,p,s.normal,s.depth) ? p : NULL;
}

static zb_pixel temporal(zb_sample s, const zb_pixel *p)
{
    double l = luma(s.rgb);
    zb_pixel r = {.normal=s.normal, .depth=s.depth, .count=1,
                  .mean=s.rgb, .mu1=l, .mu2=l*l};
    if (p) {
        r.count = p->count < UINT32_MAX ? p->count+1 : UINT32_MAX;
        double a = 1.0/r.count;
        r.mean = add_scaled(p->mean, delta(s.rgb,p->mean), a);
        r.mu1 = p->mu1 + a*(l-p->mu1);
        r.mu2 = p->mu2 + a*(l*l-p->mu2);
    }
    r.band[0].rgb = r.mean;
    return r;
}

static size_t neighbor(zb_config c, size_t i, int dx, int dy)
{
    ptrdiff_t x = (ptrdiff_t)(i%c.width)+dx;
    ptrdiff_t y = (ptrdiff_t)(i/c.width)+dy;
    if (x < 0 || y < 0 || (size_t)x >= c.width || (size_t)y >= c.height)
        return SIZE_MAX;
    return (size_t)y*c.width+(size_t)x;
}

static double variance(zb_config c, const zb_pixel *a, size_t i)
{
    const zb_pixel *p = a+i;
    double t = fmax(0, p->mu2-p->mu1*p->mu1);
    if (p->count >= 4)
        return t;
    double mean = 0, sum = 0, n = 0;
    for (int y = -1; y <= 1; ++y) {
        for (int x = -1; x <= 1; ++x) {
            size_t j = neighbor(c,i,x,y);
            if (j == SIZE_MAX || !matches(c,a+j,p->normal,p->depth))
                continue;
            double d = a[j].mu1-mean;
            mean += d/++n;
            sum += d*(a[j].mu1-mean);
        }
    }
    double spatial = n ? fmax(0,sum/n) : 0;
    return ((4-p->count)*spatial + (p->count-1)*t)/3;
}

static double slope(zb_config c, const zb_pixel *a, size_t i, int x, int y)
{
    size_t left = neighbor(c,i,-x,-y), right = neighbor(c,i,x,y);
    double l = left == SIZE_MAX ? 0 : a[i].depth-a[left].depth;
    double r = right == SIZE_MAX ? 0 : a[right].depth-a[i].depth;
    if (left == SIZE_MAX)
        return r;
    return right == SIZE_MAX || fabs(l) < fabs(r) ? l : r;
}

static zb_band wavelet(zb_config c, const zb_pixel *a, size_t i, unsigned level)
{
    static const double kernel[] = {1,4,6,4,1};
    const zb_pixel *p = a+i;
    zb_band b = p->band[level%2];
    double gx = slope(c,a,i,1,0), gy = slope(c,a,i,0,1);
    double scale = c.phi_l*sqrt(b.variance)+eps;
    int step = 1 << level;
    double total = 0, var = 0;
    zb_vec diff = {0};
    for (int y = -2; y <= 2; ++y) {
        for (int x = -2; x <= 2; ++x) {
            size_t j = neighbor(c,i,x*step,y*step);
            if (j == SIZE_MAX)
                continue;
            const zb_pixel *q = a+j;
            zb_band v = q->band[level%2];
            double dz = fabs(gx*x+gy*y)*step;
            double wz = exp(-fabs(p->depth-q->depth)/(c.phi_z*dz+eps));
            double wn = pow(fmin(1,fmax(0,dot(p->normal,q->normal))),c.phi_n);
            double wl = exp(-fabs(luma(b.rgb)-luma(v.rgb))/scale);
            double w = kernel[x+2]*kernel[y+2]*wz*wl*(i == j ? 1 : wn);
            diff = add_scaled(diff,delta(v.rgb,b.rgb),w);
            var += w*w*v.variance;
            total += w;
        }
    }
    return (zb_band){add_scaled(b.rgb,diff,1/total),var/(total*total)};
}

bool zb_filter(zb_config c, size_t capacity, const zb_sample *input,
               const zb_pixel *previous, zb_pixel *out)
{
    size_t n = area(c,capacity);
    struct span spans[] = {{input,n*sizeof *input}, {out,n*sizeof *out},
                           {previous,n*sizeof *previous}};
    if (!n || !settings(c) || !separate(spans,previous ? 3 : 2))
        return false;
    for (size_t i = 0; i < n; ++i)
        if (!valid(input[i],previous ? previous+i : NULL))
            return false;
    for (size_t i = 0; i < n; ++i)
        out[i] = temporal(input[i],project(c,i,input[i],previous));
    for (size_t i = 0; i < n; ++i)
        out[i].band[0].variance = variance(c,out,i);
    for (unsigned k = 0; k < c.levels; ++k)
        for (size_t i = 0; i < n; ++i)
            out[i].band[(k+1)%2] = wavelet(c,out,i,k);
    return true;
}

static uint64_t mix(uint64_t hash, double x)
{
    uint64_t bits;
    static_assert(sizeof bits == sizeof x);
    memcpy(&bits,&x,sizeof bits);
    for (unsigned k = 0; k < 8; ++k) {
        hash = (hash ^ (bits & 255))*UINT64_C(1099511628211);
        bits >>= 8;
    }
    return hash;
}

static void accumulate(double x, double n, double *mean, double *sum)
{
    double d = x-*mean;
    *mean += d/n;
    *sum += d*(x-*mean);
}

bool zb_measure(zb_config c, size_t capacity, const zb_sample *input,
                const zb_pixel *out, const zb_vec *reference, zb_metrics *result)
{
    size_t n = area(c,capacity);
    struct span spans[] = {{input,n*sizeof *input}, {out,n*sizeof *out},
                           {reference,n*sizeof *reference}, {result,sizeof *result}};
    if (!n || !separate(spans,4))
        return false;
    zb_metrics m = {.digest=UINT64_C(14695981039346656037)};
    double before = 0, after = 0;
    for (size_t i = 0; i < n; ++i) {
        zb_vec v = out[i].band[c.levels%2].rgb;
        if (!color(v) || !color(input[i].rgb) || !color(reference[i]))
            return false;
        zb_vec error = delta(v,reference[i]);
        m.rmse += dot(error,error);
        accumulate(luma(input[i].rgb),i+1,&before,&m.input_variance);
        accumulate(luma(v),i+1,&after,&m.output_variance);
        m.digest = mix(mix(mix(m.digest,v.x),v.y),v.z);
    }
    m.rmse = sqrt(m.rmse/(3.0*n));
    m.input_variance /= n;
    m.output_variance /= n;
    *result = m;
    return true;
}
