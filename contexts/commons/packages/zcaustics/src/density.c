/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

typedef struct {
    const zc_image *im;
    const zc_hit *hits;
    zc_grid *grid;
    zc_pixel *pixels;
    double pitch;
} frame;

static bool separate(const frame *f, size_t count)
{
    size_t n = count*sizeof(zc_hit), m = f->im->side*f->im->side*sizeof(zc_pixel);
    return !overlap(f->grid, sizeof *f->grid, f->hits, n) &&
           !overlap(f->grid, sizeof *f->grid, f->pixels, m) &&
           !overlap(f->grid, sizeof *f->grid, f->im, sizeof *f->im) &&
           !overlap(f->pixels, m, f->hits, n) &&
           !overlap(f->pixels, m, f->im, sizeof *f->im) &&
           !overlap(f->hits, n, f->im, sizeof *f->im);
}

static bool valid_hits(const zc_hit *hits, size_t count, double half)
{
    for (size_t i = 0; i < count; ++i) {
        zc_hit h = hits[i];
        if (!within(h.nm, 380, 780) || !within(h.flux, 0, 1e60)) return false;
        if (!within(h.x, -half, half) || !within(h.y, -half, half)) return false;
    }
    return true;
}

static int cell(double x, double half)
{
    return (int)fmin(ZC_SIDE-1, (1 + x/half)*(.5*ZC_SIDE));
}

static void index_hits(frame *f, size_t count)
{
    double half = f->im->half_width;
    memset(f->grid->head, 0, sizeof f->grid->head);
    for (size_t i = 0; i < count; ++i) {
        zc_hit h = f->hits[i];
        if (!h.flux) continue;
        int id = cell(h.x, half) + ZC_SIDE*cell(h.y, half);
        f->grid->next[i] = f->grid->head[id];
        f->grid->head[id] = i+1;
    }
}

typedef struct { double d2[ZC_K]; size_t used; } nearest;

static void insert(nearest *q, size_t k, double d2)
{
    if (q->used == k && d2 >= q->d2[k-1]) return;
    if (q->used < k) ++q->used;
    size_t j = q->used-1;
    while (j && d2 < q->d2[j-1]) {
        q->d2[j] = q->d2[j-1];
        --j;
    }
    q->d2[j] = d2;
}

static void visit(const frame *f, size_t i, int x, int y, nearest *q)
{
    if ((unsigned)x >= ZC_SIDE || (unsigned)y >= ZC_SIDE) return;
    size_t link = f->grid->head[y*ZC_SIDE + x];
    while (link) {
        size_t j = link-1;
        if (i != j) {
            double dx = f->hits[i].x - f->hits[j].x;
            double dy = f->hits[i].y - f->hits[j].y;
            insert(q, f->im->k, dx*dx + dy*dy);
        }
        link = f->grid->next[j];
    }
}

static double bandwidth(const frame *f, size_t i)
{
    double half = f->im->half_width;
    int x = cell(f->hits[i].x, half), y = cell(f->hits[i].y, half);
    nearest q = {0};
    visit(f, i, x, y, &q);
    for (int r = 1; r < ZC_SIDE; ++r) {
        for (int j = -r; j < r; ++j) {
            visit(f, i, x+j, y-r, &q);
            visit(f, i, x+r, y+j, &q);
            visit(f, i, x-j, y+r, &q);
            visit(f, i, x-r, y-j, &q);
        }
        /* All unvisited cells are at least r cell widths away. */
        double bound = r*2*half/ZC_SIDE;
        if (q.used == f->im->k && q.d2[q.used-1] < bound*bound) break;
    }
    return q.used ? fmax(1, sqrt(q.d2[q.used-1])/f->pitch) : 1;
}

/* Asymmetric Gaussian fits to the 1931 two-degree matching functions. */
static double bell(double nm, double center, double left, double right)
{
    double t = (nm-center)*(nm < center ? left : right);
    return exp(-.5*t*t);
}

static zc_pixel spectrum(double nm)
{
    double x = .362*bell(nm,442,.0624,.0374) + 1.056*bell(nm,599.8,.0264,.0323)
               - .065*bell(nm,501.1,.049,.0382);
    double y = .821*bell(nm,568.8,.0213,.0247) + .286*bell(nm,530.9,.0613,.0322);
    double z = 1.217*bell(nm,437,.0845,.0278) + .681*bell(nm,459,.0385,.0725);
    return (zc_pixel){1, 3.2406*x-1.5372*y-.4986*z, -.9689*x+1.8758*y+.0415*z,
                      .0557*x-.2040*y+1.057*z};
}

typedef struct {
    double x, y, radius;
    zc_pixel color;
} footprint;

static double raster(const frame *f, footprint p, double scale)
{
    int last = (int)f->im->side-1;
    int x0 = (int)fmax(0, ceil(p.x-p.radius)), x1 = (int)fmin(last, p.x+p.radius);
    int y0 = (int)fmax(0, ceil(p.y-p.radius)), y1 = (int)fmin(last, p.y+p.radius);
    double sum = 0;
    for (int y = y0; y <= y1; ++y) {
        for (int x = x0; x <= x1; ++x) {
            double dx = x-p.x, dy = y-p.y;
            double q = (dx*dx+dy*dy)/(p.radius*p.radius);
            if (q >= 1) continue;
            double w = 1 - (f->im->filter == ZC_CONE ? sqrt(q) : q);
            sum += w;
            if (!scale) continue;
            zc_pixel *pixel = &f->pixels[y*f->im->side+x];
            pixel->irradiance += w*scale;
            pixel->r += w*scale*p.color.r;
            pixel->g += w*scale*p.color.g;
            pixel->b += w*scale*p.color.b;
        }
    }
    return sum;
}

static void deposit(const frame *f, size_t i)
{
    zc_hit h = f->hits[i];
    double mid = ((double)f->im->side-1)*.5;
    footprint p = {mid+h.x/f->pitch, mid+h.y/f->pitch, bandwidth(f,i), spectrum(h.nm)};
    double weight = raster(f, p, 0);
    raster(f, p, h.flux/(weight*f->pitch*f->pitch));
}

static bool valid_image(const zc_image *im, size_t capacity)
{
    return im->side && im->side <= 1024 && capacity >= im->side*im->side &&
           within(im->half_width, 1e-12, 1e12) && im->k && im->k <= ZC_K &&
           (unsigned)im->filter <= ZC_CONE;
}

bool zc_render(const zc_image *im, const zc_hit *hits, size_t count,
               zc_grid *grid, zc_pixel *pixels, size_t capacity)
{
    if (!im || !hits || !grid || !pixels || !count || count > ZC_LIMIT) return false;
    if (!valid_image(im, capacity)) return false;
    frame f = {im, hits, grid, pixels, 2*im->half_width/im->side};
    if (!separate(&f, count) || !valid_hits(hits, count, im->half_width)) return false;
    index_hits(&f, count);
    memset(pixels, 0, im->side*im->side*sizeof *pixels);
    for (size_t i = 0; i < count; ++i)
        if (hits[i].flux) deposit(&f, i);
    return true;
}
