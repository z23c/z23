/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhzbcull/zhzbcull.h"
#include <math.h>
#include <float.h>

static uint32_t half(uint32_t n)
{
    return n > 1 ? n / 2 : 1;
}

size_t zhzbcull_size(uint32_t w, uint32_t h)
{
    size_t total = 0;
    if (!w || !h) return 0;
    for (;;) {
        if (w > (SIZE_MAX / sizeof(float) - total) / h) return 0;
        total += (size_t)w * h;
        if (w == 1 && h == 1) return total;
        w = half(w);
        h = half(h);
    }
}

static bool separate(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (na > UINTPTR_MAX - x || nb > UINTPTR_MAX - y) return false;
    return x + na <= y || y + nb <= x;
}

static bool depth(double z)
{
    return z >= 0 && z <= 1;
}

static float reduce(const float *p, uint32_t w, uint32_t h)
{
    uint32_t nx = w == 1 ? 1 : 2 + w % 2;
    uint32_t ny = h == 1 ? 1 : 2 + h % 2;
    float minimum = 1;
    for (uint32_t y = 0; y < ny; ++y)
        for (uint32_t x = 0; x < nx; ++x) {
            float v = p[(size_t)y * w + x];
            if (v < minimum) minimum = v;
        }
    return minimum;
}

bool zhzbcull_build(zhzbcull_image pyramid, const float *base, size_t count)
{
    uint32_t w = pyramid.width, h = pyramid.height;
    size_t need = zhzbcull_size(w, h);
    if (!need) return false;
    size_t n = (size_t)w * h;
    float *p = pyramid.data;
    if (!p || !base || pyramid.count < need || count < n) return false;
    if (!separate(p, need * sizeof(float), base, n * sizeof(float))) return false;
    for (size_t i = 0; i < n; ++i)
        if (!depth(base[i])) return false;
    for (size_t i = 0; i < n; ++i) p[i] = base[i];
    while (w > 1 || h > 1) {
        float *next = p + (size_t)w * h;
        for (uint32_t y = 0; y < half(h); ++y)
            for (uint32_t x = 0; x < half(w); ++x)
                next[(size_t)y * half(w) + x] = reduce(p + (size_t)(2*y) * w + 2*x, w, h);
        p = next;
        w = half(w);
        h = half(h);
    }
    return true;
}

static double clamp(double v, double lo, double hi)
{
    return v < lo ? lo : v > hi ? hi : v;
}

/* Grow an expansion of four terms, retaining each addition's low part
   so that later cancellation can expose it again. */
static double transform(const float *row, const double xyz[3])
{
    double parts[4] = {row[3]};
    for (unsigned j = 0; j < 3; ++j) {
        double term = xyz[j] * row[j];
        for (unsigned k = 0; k <= j; ++k) {
            double v = parts[k], sum = v + term;
            double high = sum - v;
            parts[k] = (v - (sum - high)) + (term - high);
            term = sum;
        }
        parts[j + 1] = term;
    }
    return parts[0] + parts[1] + parts[2] + parts[3];
}

static void box_corner(double xyz[3], const zhzbcull_box *b, unsigned mask)
{
    for (unsigned j = 0; j < 3; ++j)
        xyz[j] = (mask & (1u << j)) ? b->hi[j] : b->lo[j];
}

static bool corner(zhzbcull_rect *r, const float *m, const zhzbcull_box *b, unsigned mask)
{
    double xyz[3], clip[4];
    box_corner(xyz, b, mask);
    for (unsigned i = 0; i < 4; ++i) {
        clip[i] = transform(m + 4*i, xyz);
        if (!isfinite(clip[i])) return false;
    }
    if (clip[3] <= 0 || clip[2] >= clip[3]) return false;
    double x = clip[0] / clip[3], y = clip[1] / clip[3], z = clip[2] / clip[3];
    if (x < r->left) r->left = x;
    if (x > r->right) r->right = x;
    if (y < r->bottom) r->bottom = y;
    if (y > r->top) r->top = y;
    if (z > r->nearest) r->nearest = z;
    return true;
}

zhzbcull_rect zhzbcull_project(const float m[16], const zhzbcull_box *b)
{
    zhzbcull_rect r = {1, 1, -1, -1, -1, false};
    if (!m || !b) return (zhzbcull_rect){0};
    for (unsigned j = 0; j < 3; ++j)
        if (!(b->lo[j] <= b->hi[j])) return (zhzbcull_rect){0};
    for (unsigned i = 0; i < 8; ++i)
        if (!corner(&r, m, b, i)) return (zhzbcull_rect){0};
    r.left = clamp(r.left, -1, 1);
    r.bottom = clamp(r.bottom, -1, 1);
    r.right = clamp(r.right, -1, 1);
    r.top = clamp(r.top, -1, 1);
    r.valid = r.nearest >= 0 && r.left < r.right && r.bottom < r.top;
    return r.valid ? r : (zhzbcull_rect){0};
}

static uint32_t pixel(double v, uint32_t n, double direction)
{
    double p = (v + 1 + direction * 8 * DBL_EPSILON) * (0.5 * n);
    if (p <= 0) return 0;
    return p >= n ? n - 1 : (uint32_t)p;
}

static uint32_t parent(uint32_t x, uint32_t n)
{
    return x / 2 < n ? x / 2 : n - 1;
}

static bool interval(double a, double b)
{
    return -1 <= a && a < b && b <= 1;
}

static bool hides(float sample, double nearest)
{
    /* Allow for rounding both clip sums and the perspective divide. */
    return sample <= 1 && sample > nearest + 8 * DBL_EPSILON;
}

bool zhzbcull_occluded(zhzbcull_image pyramid, zhzbcull_rect r)
{
    uint32_t w = pyramid.width, h = pyramid.height;
    size_t need = zhzbcull_size(w, h);
    const float *p = pyramid.data;
    if (!p || !need || pyramid.count < need || !r.valid || !depth(r.nearest)) return false;
    if (!interval(r.left, r.right) || !interval(r.bottom, r.top)) return false;
    uint32_t x0 = pixel(r.left, w, -1), x1 = pixel(r.right, w, 1);
    uint32_t y0 = pixel(r.bottom, h, -1), y1 = pixel(r.top, h, 1);
    while (x1 - x0 > 1 || y1 - y0 > 1) {
        p += (size_t)w * h;
        w = half(w);
        h = half(h);
        x0 = parent(x0, w);
        x1 = parent(x1, w);
        y0 = parent(y0, h);
        y1 = parent(y1, h);
    }
    const float *a = p + (size_t)y0 * w, *b = p + (size_t)y1 * w;
    return hides(a[x0], r.nearest) && hides(a[x1], r.nearest)
        && hides(b[x0], r.nearest) && hides(b[x1], r.nearest);
}

static double edge(zhzbcull_vertex a, zhzbcull_vertex b, double x, double y)
{
    return ((double)b.x - a.x) * (y - a.y) - ((double)b.y - a.y) * (x - a.x);
}

static double corner_depth(const zhzbcull_vertex *v, double area, double x, double y)
{
    double a = edge(v[1], v[2], x, y);
    double b = edge(v[2], v[0], x, y);
    double c = edge(v[0], v[1], x, y);
    if (area > 0 ? (a < 0 || b < 0 || c < 0) : (a > 0 || b > 0 || c > 0))
        return 0;
    double sum = a + b + c;
    if (sum == 0) return 0;
    return (a*v[0].z + b*v[1].z + c*v[2].z) / sum;
}

static void shade(float *p, const zhzbcull_vertex *v, double area, double x, double y)
{
    double z = 1;
    for (unsigned i = 0; i < 4; ++i) {
        double d = corner_depth(v, area, x + (i & 1), y + (i >> 1));
        if (d <= 0) return;
        if (d < z) z = d;
    }
    float fz = (float)z;
    if ((double)fz > z) fz = nextafterf(fz, 0.0f);
    if (fz > *p) *p = fz;
}

/* Half-open bounds for complete unit intervals, clipped before conversion. */
static void bounds(double a, double b, double c, uint32_t n, uint32_t *lo, uint32_t *hi)
{
    *lo = (uint32_t)ceil(clamp(fmin(a, fmin(b, c)), 0, n));
    *hi = (uint32_t)clamp(fmax(a, fmax(b, c)), 0, n);
}

static bool valid_vertices(const zhzbcull_vertex *v)
{
    for (unsigned i = 0; i < 3; ++i)
        if (!isfinite(v[i].x) || !isfinite(v[i].y) || !depth(v[i].z)) return false;
    return true;
}

bool zhzbcull_triangle(zhzbcull_image image, const zhzbcull_vertex v[3])
{
    uint32_t w = image.width, h = image.height;
    if (!v || !image.data || !zhzbcull_size(w, h)) return false;
    size_t n = (size_t)w * h;
    if (image.count < n) return false;
    if (!separate(image.data, n * sizeof(float), v, 3 * sizeof(*v))) return false;
    if (!valid_vertices(v)) return false;
    double area = edge(v[0], v[1], v[2].x, v[2].y);
    if (area == 0) return false;
    uint32_t x0, x1, y0, y1;
    bounds(v[0].x, v[1].x, v[2].x, w, &x0, &x1);
    bounds(v[0].y, v[1].y, v[2].y, h, &y0, &y1);
    for (uint32_t y = y0; y < y1; ++y)
        for (uint32_t x = x0; x < x1; ++x)
            shade(image.data + (size_t)y*w + x, v, area, x, y);
    return true;
}

/* Adapted from nim442/cdmx-eagle 94d5096d864e3847968b1efdf0bc9f74d928d27a
 * src/native/visibility.js and src/native/shaders/depth-field.wgsl
 * MIT, Copyright (c) 2026 nim442. See LICENSE. */
typedef struct { double x, y, z; } point;

static bool interior_points(point v[8], const float *m, const zhzbcull_box *box)
{
    double lo[3], hi[3];
    for (unsigned j = 0; j < 3; ++j) {
        double a = box->lo[j], b = box->hi[j];
        lo[j] = (float)(a + (b - a) / 32);
        hi[j] = (float)(b - (b - a) / 32);
        if (!(a < lo[j] && lo[j] < hi[j] && hi[j] < b)) return false;
    }
    for (unsigned i = 0; i < 8; ++i) {
        double p[] = {i & 1 ? hi[0] : lo[0], i & 2 ? hi[1] : lo[1], i & 4 ? hi[2] : lo[2]};
        double outer[3];
        box_corner(outer, box, i);
        double eye = transform(m + 12, outer);
        if (!(eye > 0 && transform(m + 8, outer) < eye)) return false;
        double w = transform(m + 12, p);
        if (!(w > 0)) return false;
        v[i] = (point){transform(m, p)/w, transform(m + 4, p)/w, transform(m + 8, p)/w};
        if (!(v[i].z > 0 && v[i].z < 1)) return false;
    }
    return true;
}

/* Test the least covered corner against each oriented edge. A whole quad
 * avoids cracks along the diagonal. Reject grazing edges in either winding. */
static bool covered(const point q[4], double x, double y)
{
    int winding = 0;
    for (unsigned i = 0; i < 4; ++i) {
        point a = q[i], b = q[(i + 1) % 4];
        double dx = b.x - a.x, dy = b.y - a.y;
        double cross = dx * (y - a.y) - dy * (x - a.x);
        double radius = 0.5 * (fabs(dx) + fabs(dy));
        double scale = 1 + fabs(x) + fabs(y) + fabs(a.x) + fabs(a.y) + fabs(dx) + fabs(dy);
        if (fabs(cross) <= radius + 64 * DBL_EPSILON * scale * scale) return false;
        winding += cross > 0 ? 1 : -1;
    }
    return winding == 4 || winding == -4;
}

static void face(zhzbcull_image image, const point v[8], const unsigned indices[4])
{
    point q[4];
    double left = image.width, right = 0, bottom = image.height, top = 0, far = 1;
    for (unsigned i = 0; i < 4; ++i) {
        point p = v[indices[i]];
        p.x = (p.x + 1) * (0.5 * image.width);
        p.y = (p.y + 1) * (0.5 * image.height);
        left = fmin(left, p.x);
        right = fmax(right, p.x);
        bottom = fmin(bottom, p.y);
        top = fmax(top, p.y);
        far = fmin(far, p.z);
        q[i] = p;
    }
    float z = nextafterf((float)far, 0);
    uint32_t x0 = (uint32_t)ceil(fmax(left, 0)), y0 = (uint32_t)ceil(fmax(bottom, 0));
    uint32_t x1 = (uint32_t)fmin(right, image.width), y1 = (uint32_t)fmin(top, image.height);
    for (uint32_t y = y0; y < y1; ++y)
        for (uint32_t x = x0; x < x1; ++x) {
            float *d = image.data + (size_t)y * image.width + x;
            if (*d < z && covered(q, x + 0.5, y + 0.5)) *d = z;
        }
}

static bool valid_target(zhzbcull_image base, const float m[16],
                         const zhzbcull_box *solids, size_t count)
{
    if (!base.data || !m || !zhzbcull_size(base.width, base.height)) return false;
    size_t n = (size_t)base.width * base.height;
    if (base.count < n || count > SIZE_MAX / sizeof(*solids)) return false;
    if (count && (!solids || !separate(base.data, n*sizeof(float), solids, count*sizeof(*solids))))
        return false;
    if (!separate(base.data, n*sizeof(float), m, 16*sizeof(float))) return false;
    for (unsigned i = 0; i < 16; ++i)
        if (!isfinite(m[i])) return false;
    return true;
}

bool zhzbcull_interiors(zhzbcull_image base, const float m[16],
                         const zhzbcull_box *solids, size_t count)
{
    static const unsigned faces[][4] = {
        {0,1,3,2}, {4,6,7,5}, {0,2,6,4}, {1,5,7,3}, {0,4,5,1}, {2,3,7,6}
    };
    if (!valid_target(base, m, solids, count)) return false;
    size_t n = (size_t)base.width * base.height;
    for (size_t i = 0; i < n; ++i) base.data[i] = 0;
    for (size_t i = 0; i < count; ++i) {
        point v[8];
        if (!interior_points(v, m, solids + i)) continue;
        for (unsigned j = 0; j < 6; ++j) face(base, v, faces[j]);
    }
    return true;
}
