/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zoptflow/zoptflow.h"
#include <math.h>
#include <stdint.h>

typedef zoptflow_vector vector;
typedef zoptflow_pair pair;
typedef struct { const void *base; size_t bytes; } span;

static bool separate(const span *s, int count)
{
    for (int i = 0; i < count; ++i) {
        uintptr_t a = (uintptr_t)s[i].base;
        if (!a || s[i].bytes > UINTPTR_MAX - a) return false;
        for (int j = 0; j < i; ++j) {
            uintptr_t b = (uintptr_t)s[j].base;
            if (a < b + s[j].bytes && b < a + s[i].bytes) return false;
        }
    }
    return true;
}

size_t zoptflow_workspace(int w, int h)
{
    if (w < 2 || h < 2 || w > 1000000 || h > 1000000) return 0;
    if ((size_t)w > PTRDIFF_MAX / sizeof(vector) / h) return 0;
    return 2 * (size_t)w * h;
}

static bool images_ok(pair p, vector *v, size_t count, span extra)
{
    size_t n = zoptflow_workspace(p.width, p.height) / 2;
    if (!n || count < n || p.capacity < n) return false;
    span buffers[] = {{p.first, n * sizeof(double)}, {p.second, n * sizeof(double)},
                      {v, n * sizeof *v}, extra};
    if (!separate(buffers, 4)) return false;
    for (size_t i = 0; i < n; ++i)
        if (!(fabs(p.first[i]) <= 1e12 && fabs(p.second[i]) <= 1e12)) return false;
    return true;
}

static bool valid(const vector *v, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (!(fabs(v[i].dx) <= 1e60 && fabs(v[i].dy) <= 1e60 &&
              isfinite(v[i].confidence))) return false;
    return true;
}

static size_t at(int w, int h, int x, int y)
{
    if (x < 0) x = 0;
    if (x >= w) x = w - 1;
    if (y < 0) y = 0;
    if (y >= h) y = h - 1;
    return (size_t)y * w + x;
}

static double mix(double a, double b, double t)
{
    return a + t * (b - a);
}

static double sample(const double *a, int w, int h, double x, double y)
{
    int i = (int)floor(x), j = (int)floor(y);
    double top = mix(a[at(w,h,i,j)], a[at(w,h,i+1,j)], x-i);
    double bottom = mix(a[at(w,h,i,j+1)], a[at(w,h,i+1,j+1)], x-i);
    return mix(top, bottom, y-j);
}

/* The two equal Gaussian taps place each output center between input samples. */
static void reduce(const double *a, int w, int h, double *out)
{
    for (int y = 0; y < h / 2; ++y)
        for (int x = 0; x < w / 2; ++x)
            *out++ = sample(a,w,h,2*x+0.5,2*y+0.5);
}

typedef struct { double xx, xy, yy, xt, yt; int n; } tensor;

static tensor window(pair p, int x, int y, int r, vector d)
{
    int w = p.width, h = p.height;
    tensor t = {0};
    for (int j = y-r; j <= y+r; ++j) {
        for (int i = x-r; i <= x+r; ++i) {
            if (i < 1 || j < 1 || i >= w-1 || j >= h-1) continue;
            double u = i+d.dx, v = j+d.dy;
            if (u < 0 || v < 0 || u > w-1 || v > h-1) continue;
            const double *a = p.first + at(w,h,i,j);
            double gx = (a[1]-a[-1])*0.5, gy = (a[w]-a[-w])*0.5;
            double dt = sample(p.second,w,h,u,v) - *a;
            t.xx += gx*gx;
            t.xy += gx*gy;
            t.yy += gy*gy;
            t.xt += gx*dt;
            t.yt += gy*dt;
            ++t.n;
        }
    }
    return t;
}

static vector track(pair p, int x, int y, zoptflow_options o, vector d)
{
    for (int k = 0; k < o.iterations; ++k) {
        tensor t = window(p,x,y,o.radius,d);
        double largest = (t.xx+t.yy+hypot(t.xx-t.yy,2*t.xy))*0.5;
        double det = t.xx*t.yy-t.xy*t.xy;
        if (det <= 1e-14*largest*largest || largest < 1e-140) return (vector){0};
        d.confidence = det / largest / t.n;
        if (d.confidence < o.min_eigenvalue) return (vector){0};
        double dx = (t.xy*t.yt-t.yy*t.xt)/det;
        double dy = (t.xy*t.xt-t.xx*t.yt)/det;
        double scale = fmax(1, hypot(dx,dy));
        d.dx += dx/scale;
        d.dy += dy/scale;
        if (dx*dx+dy*dy < 1e-14) break;
    }
    return d;
}

static void solve_level(pair p, zoptflow_options o, vector *v, double *scratch,
                        bool has_coarser)
{
    int w = p.width, h = p.height;
    size_t n = (size_t)(w/2) * (h/2);
    if (has_coarser) {
        for (size_t i = 0; i < n; ++i) {
            scratch[i] = v[i].dx;
            scratch[n+i] = v[i].dy;
        }
    }
    for (int y = 0; y < h; ++y) {
        for (int x = 0; x < w; ++x) {
            vector d = {0};
            if (has_coarser) {
                double u = (x-0.5)*0.5, b = (y-0.5)*0.5;
                d.dx = 2*sample(scratch,w/2,h/2,u,b);
                d.dy = 2*sample(scratch+n,w/2,h/2,u,b);
            }
            v[at(w,h,x,y)] = track(p,x,y,o,d);
        }
    }
}

bool zoptflow_lk(pair p, zoptflow_options o, vector *v, size_t count,
                 double *work, size_t length)
{
    size_t need = zoptflow_workspace(p.width,p.height);
    if (length < need || !images_ok(p,v,count,(span){work,need*sizeof *work})) return false;
    if (o.levels < 1 || o.levels > 20 || o.radius < 1 || o.radius > 64 ||
        o.iterations < 1 || o.iterations > 1000 || !isfinite(o.min_eigenvalue) ||
        o.min_eigenvalue < 0) return false;
    pair levels[20] = {p};
    double *a = work, *b = work + need/4;
    for (int i = 1; i < o.levels; ++i) {
        pair q = levels[i-1];
        int w = q.width/2, h = q.height/2;
        if (w < 3 || h < 3) return false;
        reduce(q.first,q.width,q.height,a);
        reduce(q.second,q.width,q.height,b);
        levels[i] = (pair){w,h,a,b,(size_t)w*h};
        a += levels[i].capacity;
        b += levels[i].capacity;
    }
    for (int i = o.levels-1; i >= 0; --i)
        solve_level(levels[i],o,v,work+need/2,i+1 < o.levels);
    return true;
}

typedef struct { double x, y, t; } gradient;

static gradient derivatives(pair p, int x, int y)
{
    int w = p.width, h = p.height;
    size_t i = at(w,h,x,y);
    return (gradient){
        (p.first[at(w,h,x+1,y)]-p.first[at(w,h,x-1,y)])*0.5,
        (p.first[at(w,h,x,y+1)]-p.first[at(w,h,x,y-1)])*0.5,
        p.second[i]-p.first[i]
    };
}

static double residual(gradient g, vector d)
{
    return g.x*d.dx + g.y*d.dy + g.t;
}

/* Minimize the local quadratic exactly with the other sites held fixed. */
static void relax_site(pair p, vector *v, int x, int y, double weight)
{
    int w = p.width, h = p.height;
    size_t i = at(w,h,x,y), adj[4];
    int n = 0;
    if (x) adj[n++] = i-1;
    if (y) adj[n++] = i-w;
    if (x+1 < w) adj[n++] = i+1;
    if (y+1 < h) adj[n++] = i+w;
    vector avg = {0};
    for (int j = 0; j < n; ++j) {
        avg.dx += v[adj[j]].dx/n;
        avg.dy += v[adj[j]].dy/n;
    }
    gradient g = derivatives(p,x,y);
    double step = residual(g,avg)/(n*weight + g.x*g.x + g.y*g.y);
    v[i] = (vector){avg.dx-step*g.x, avg.dy-step*g.y, 1};
}

static double distance2(vector a, vector b)
{
    double dx = a.dx-b.dx, dy = a.dy-b.dy;
    return dx*dx + dy*dy;
}

static double functional(pair p, const vector *v, double weight)
{
    double sum = 0;
    for (int y = 0; y < p.height; ++y) {
        for (int x = 0; x < p.width; ++x) {
            size_t i = at(p.width,p.height,x,y);
            double r = residual(derivatives(p,x,y),v[i]);
            sum += r*r;
            if (x) sum += weight*distance2(v[i],v[i-1]);
            if (y) sum += weight*distance2(v[i],v[i-p.width]);
        }
    }
    return sum;
}

bool zoptflow_hs(pair p, double alpha, int sweeps, vector *v, size_t count, double *energy)
{
    if (!(alpha >= 1e-12 && alpha <= 1e12) || sweeps < 0 || sweeps > 1000000) return false;
    if (!images_ok(p,v,count,(span){energy,sizeof *energy}) ||
        !valid(v,(size_t)p.width*p.height)) return false;
    for (int k = 0; k < sweeps; ++k)
        for (int y = 0; y < p.height; ++y)
            for (int x = 0; x < p.width; ++x)
                relax_site(p,v,x,y,alpha*alpha);
    *energy = functional(p,v,alpha*alpha);
    return true;
}

static vector blend(vector a, vector b, double t)
{
    if (t == 0) return a;
    double confidence = fmin(a.confidence,b.confidence);
    return (vector){mix(a.dx,b.dx,t),mix(a.dy,b.dy,t),confidence};
}

static bool inconsistent(int w, int h, double x, double y, vector d,
                         const vector *b, double tolerance)
{
    if (d.confidence <= 0) return true;
    x += d.dx;
    y += d.dy;
    if (x < 0 || y < 0 || x > w-1 || y > h-1) return true;
    int i = (int)x, j = (int)y;
    vector top = blend(b[at(w,h,i,j)],b[at(w,h,i+1,j)],x-i);
    vector bottom = blend(b[at(w,h,i,j+1)],b[at(w,h,i+1,j+1)],x-i);
    vector reverse = blend(top,bottom,y-j);
    return reverse.confidence <= 0 || hypot(d.dx+reverse.dx,d.dy+reverse.dy) > tolerance;
}

bool zoptflow_check(int w, int h, const vector *f, const vector *b, size_t count,
                    double tolerance, unsigned char *mask, size_t length)
{
    size_t n = zoptflow_workspace(w,h)/2;
    if (!n || count < n || length < n || !isfinite(tolerance) || tolerance < 0) return false;
    span arrays[] = {{f,n*sizeof *f},{b,n*sizeof *b},{mask,n}};
    if (!separate(arrays,3) || !valid(f,n) || !valid(b,n)) return false;
    for (int y = 0; y < h; ++y)
        for (int x = 0; x < w; ++x) {
            size_t i = at(w,h,x,y);
            mask[i] = inconsistent(w,h,x,y,f[i],b,tolerance);
        }
    return true;
}
