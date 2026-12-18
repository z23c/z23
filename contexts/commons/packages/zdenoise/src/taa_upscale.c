/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

static float radical(uint64_t n, unsigned base)
{
    double value = 0, factor = 1;
    while (n) {
        factor /= base;
        value += factor * (n % base);
        n /= base;
    }
    return (float)(value - .5);
}

struct zdn_jitter zdn_halton_jitter(uint32_t frame_index)
{
    uint64_t n = (uint64_t)frame_index + 1;
    return (struct zdn_jitter){radical(n, 2), radical(n, 3)};
}

struct image {
    uint32_t w, h;
    const float *rgb;
    const struct zdn_taa_pixel *history;
};

/* Merge the two inner cubic coefficients into one linear sample per axis. */
struct axis { double pos[3], weight[3]; };

static struct axis cubic(double x)
{
    double p = floor(x), t = x - p;
    double left = -.5*t*(1-t)*(1-t), right = -.5*t*t*(1-t);
    double mid = 1 - left - right;
    double inner = t*(.5 + t*(2 - 1.5*t));
    return (struct axis){{p-1, p + inner/mid, p+2}, {left, mid, right}};
}

static bool compatible(const struct zdn_taa_pixel *a, const struct zdn_taa_pixel *b)
{
    return fabs((double)a->depth - b->depth) <= .03*a->depth &&
           cosine(a->normal, b->normal) >= .9;
}

static bool reconstruct(struct image im, double x, double y, double color[3],
                        const struct zdn_taa_pixel *surface)
{
    struct axis u = cubic(x), v = cubic(y);
    double sum = 0;
    const int dx[] = {1,0,2,1,1}, dy[] = {1,1,1,0,2};
    for (int i = 0; i < 5; ++i) {
        double weight = u.weight[dx[i]] * v.weight[dy[i]];
        if (!weight)
            continue;
        struct footprint f = bilinear(u.pos[dx[i]], v.pos[dy[i]], im.w, im.h);
        for (int j = 0; j < 4; ++j) {
            size_t k = f.sample[j];
            if (!f.weight[j] || (surface && !compatible(surface, im.history+k)))
                continue;
            sum += weight * f.weight[j];
            const float *p = im.history ? im.history[k].rgb : im.rgb + 3*k;
            for (int c = 0; c < 3; ++c)
                color[c] += weight * f.weight[j] * p[c];
        }
    }
    if (sum < .125) {
        memset(color, 0, 3*sizeof *color);
        return false;
    }
    for (int c = 0; c < 3; ++c)
        color[c] /= sum;
    return true;
}

static void transform(double r, double g, double b, double v[3])
{
    v[0] = .25*(r + 2*g + b);
    v[1] = .5*(r - b);
    v[2] = .25*(2*g - r - b);
}

static void clip(struct image im, int64_t x, int64_t y, double history[3])
{
    double mean[3] = {0}, sq[3] = {0}, lo[3], hi[3], v[3];
    transform(history[0], history[1], history[2], history);
    for (int j = -1; j <= 1; ++j)
        for (int i = -1; i <= 1; ++i) {
            const float *p = im.rgb + 3*index_at(x+i, y+j, im.w, im.h);
            transform(p[0], p[1], p[2], v);
            for (int c = 0; c < 3; ++c) {
                if (i == -1 && j == -1)
                    lo[c] = hi[c] = v[c];
                lo[c] = fmin(lo[c], v[c]);
                hi[c] = fmax(hi[c], v[c]);
                mean[c] += v[c]/9;
                sq[c] += v[c]*v[c]/9;
            }
        }
    for (int c = 0; c < 3; ++c) {
        double radius = 1.5 * sqrt(fmax(0, sq[c] - mean[c]*mean[c]));
        v[c] = clamp(clamp(history[c], mean[c]-radius, mean[c]+radius), lo[c], hi[c]);
    }
    history[0] = v[0] + v[1] - v[2];
    history[1] = v[0] + v[2];
    history[2] = v[0] - v[1] - v[2];
}

static double reproject(struct image prev, double x, double y,
                        const struct zdn_taa_pixel *p, double color[3])
{
    if (!prev.history || x < 0 || y < 0 || x > prev.w-1 || y > prev.h-1)
        return 0;
    size_t k = index_at(x+.5, y+.5, prev.w, prev.h);
    const struct zdn_taa_pixel *old = prev.history + k;
    if (!compatible(p, old) || !reconstruct(prev, x, y, color, p))
        return 0;
    return old->weight;
}

static void resolve(struct image im, struct image prev, const struct zdn_gbuffer *g,
                    struct zdn_jitter jitter, size_t k, struct zdn_taa_pixel *p)
{
    double sx = (double)prev.w/im.w, sy = (double)prev.h/im.h;
    double x = k%prev.w, y = k/prev.w;
    double u = (x+.5)/sx - .5 - jitter.x, v = (y+.5)/sy - .5 - jitter.y;
    int64_t i = floor(u+.5), j = floor(v+.5);
    size_t q = index_at(i, j, im.w, im.h);
    p->depth = g->depth[q];
    memcpy(p->normal, g->normal + 3*q, sizeof p->normal);
    double now[3] = {0}, old[3] = {0};
    reconstruct(im, u, v, now, NULL);
    double weight = reproject(prev, x + sx*g->motion_xy[2*q], y + sy*g->motion_xy[2*q+1],
                              p, old);
    if (weight) {
        clip(im, i, j, old);
        /* A moving light can change abruptly on unchanged geometry. */
        double a = now[0] + 2*now[1] + now[2];
        double b = old[0] + 2*old[1] + old[2];
        if (fabs(a-b) > .8*fmax(fabs(a), fabs(b)) + 1e-6)
            weight = 0;
    }
    double confidence = exp(-4*((u-i)*(u-i) + (v-j)*(v-j)));
    for (int c = 0; c < 3; ++c) {
        double value = (now[c]*confidence + old[c]*weight)/(confidence + weight);
        p->rgb[c] = (float)clamp(value, -FLT_MAX, FLT_MAX);
    }
    p->weight = (float)fmin(4, confidence + weight);
}

static bool valid_history(const struct zdn_taa_pixel *p, size_t n)
{
    for (size_t i = 0; i < n; ++i, ++p)
        if (!finite_plane(p->rgb, 3, false) || !finite_plane(p->normal, 3, false) ||
            !dot(p->normal, p->normal) || !isfinite(p->depth) || p->depth < 0 ||
            !(p->weight > 0 && p->weight <= 4))
            return false;
    return true;
}

bool zdn_taa_upscale(const float *rgb, const struct zdn_gbuffer *g, struct zdn_jitter jitter,
                     uint32_t w, uint32_t h, const struct zdn_taa_pixel *previous,
                     struct zdn_taa_pixel *out)
{
    size_t n = count(g), m = pixels(w,h);
    if (!m || m > PTRDIFF_MAX/sizeof *out)
        return false;
    if (!n)
        return clear_output(out, m*sizeof *out);
    size_t b = n*sizeof(float), bytes = m*sizeof *out;
    struct span s[] = {{out, bytes}, {g, sizeof *g}, {rgb, 3*b}, {g->depth, b},
                       {g->normal, 3*b}, {g->motion_xy, 2*b}, {previous, bytes}};
    if (!layout(s, previous ? 7 : 6, 1) || !geometry(g,n) || !finite_plane(rgb,3*n,false) ||
        !(fabs(jitter.x) <= .5 && fabs(jitter.y) <= .5) || (previous && !valid_history(previous,m)))
        return clear_output(out, bytes);
    struct image im = {g->width,g->height,rgb,NULL}, prev = {w,h,NULL,previous};
    for (size_t k = 0; k < m; ++k)
        resolve(im, prev, g, jitter, k, out+k);
    return true;
}
