/* SPDX-License-Identifier: Apache-2.0 */
#include "zlm_internal.h"

zlm_texel zlm_surface(const tri *t, size_t id, double u, double v)
{
    const zlm_vertex *a = t->vertex;
    vec p = add(a[0].pos, add(scale(edge(t, 1), u), scale(edge(t, 2), v)));
    vec n = add(scale(a[0].normal, fmax(0, 1 - u - v)),
                add(scale(a[1].normal, u), scale(a[2].normal, v)));
    if (dot(n, n) < 1e-30 || dot(n, face(t)) <= 0)
        n = face(t);
    return (zlm_texel){p, unit(face(t)), unit(n), t->albedo, id, 1};
}

typedef struct {
    double c[2];
} point;
static double orient(point a, point b, point p)
{
    return (b.c[0] - a.c[0]) * (p.c[1] - a.c[1]) - (b.c[1] - a.c[1]) * (p.c[0] - a.c[0]);
}
/* A triangle clipped against four half planes has at most seven vertices. */
static int clip(point *in, int count, point *out, int axis, double sign)
{
    int n = 0;
    point a = in[count - 1];
    for (int i = 0; i < count; i++) {
        point b = in[i];
        double da = 0.5 - sign * a.c[axis], db = 0.5 - sign * b.c[axis];
        if ((da < 0 && db > 0) || (da > 0 && db < 0)) {
            double f = da / (da - db);
            point q = a;
            q.c[axis] = sign * 0.5;
            q.c[1 - axis] += f * (b.c[1 - axis] - a.c[1 - axis]);
            out[n++] = q;
        }
        if (db >= 0)
            out[n++] = b;
        a = b;
    }
    return n;
}
static bool interior(point *p, point *q)
{
    point buf[2][8];
    for (int i = 0; i < 3; i++)
        buf[0][i] = p[i];
    int n = 3;
    for (int i = 0; i < 4; i++) {
        n = clip(buf[i % 2], n, buf[1 - i % 2], i / 2, i % 2 ? 1 : -1);
        if (n < 3)
            return false;
    }
    double area = 0;
    for (int i = 0; i < n; i++) {
        area += orient(buf[0][0], buf[0][i], buf[0][(i + 1) % n]);
        for (int k = 0; k < 2; k++)
            q->c[k] += buf[0][i].c[k] / n;
    }
    return area != 0;
}
static int sample_uv(point *p, double *u, double *v)
{
    double d = orient(p[0], p[1], p[2]);
    if (fabs(d) < 1e-18)
        return 0;
    point q = {{0, 0}};
    int rank = 2;
    if (orient(p[1], p[2], q) / d < 0 || orient(p[2], p[0], q) / d < 0 ||
        orient(p[0], p[1], q) / d < 0) {
        if (!interior(p, &q))
            return 0;
        rank = 1;
    }
    *u = fmin(1, fmax(0, orient(p[2], p[0], q) / d));
    *v = fmin(1 - *u, fmax(0, orient(p[0], p[1], q) / d));
    return rank;
}
zlm_texel zlm_at(zlm_scene s, zlm_tile t, uint32_t x, uint32_t y)
{
    zlm_texel result = {0};
    for (size_t i = 0; i < s.count; i++) {
        const tri *a = s.triangles + i;
        point p[3];
        for (int k = 0; k < 3; k++)
            p[k] = (point){
                {a->vertex[k].u * t.width - (x + 0.5), a->vertex[k].v * t.height - (y + 0.5)}};
        double u, v;
        int rank = sample_uv(p, &u, &v);
        if (rank == 2)
            return zlm_surface(a, i, u, v);
        if (rank && !result.coverage)
            result = zlm_surface(a, i, u, v);
    }
    return result;
}
bool zlm_rasterize(zlm_scene s, zlm_tile t, zlm_texel *out, size_t capacity)
{
    if (!zlm_check(s, t, out, capacity, sizeof *out))
        return false;
    for (uint32_t y = t.y0; y < t.y1; y++)
        for (uint32_t x = t.x0; x < t.x1; x++)
            *out++ = zlm_at(s, t, x, y);
    return true;
}

static bool fill(zlm_pixel *p, size_t i, size_t w, size_t n)
{
    size_t x = i % w;
    for (size_t j = i >= w ? i - w : i; j < n && j <= i + w; j += w) {
        for (size_t k = j - (x > 0); k <= j + (x + 1 < w); k++) {
            if (p[k].valid == 1) {
                p[i] = (zlm_pixel){p[k].rgb, 2};
                return true;
            }
        }
    }
    return false;
}
static bool valid_pixels(const zlm_pixel *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        vec a = p[i].rgb;
        if (p[i].valid > 1 || !isfinite(a.x) || !isfinite(a.y) || !isfinite(a.z))
            return false;
    }
    return true;
}
bool zlm_dilate_gutters(zlm_tile t, zlm_pixel *p, size_t capacity, uint32_t radius)
{
    size_t n = zlm_size(t);
    if (!n || !p || capacity < n || !valid_pixels(p, n))
        return false;
    while (radius--) {
        bool changed = false;
        for (size_t i = 0; i < n; i++)
            if (!p[i].valid && fill(p, i, t.x1 - t.x0, n))
                changed = true;
        if (!changed)
            break;
        for (size_t i = 0; i < n; i++)
            if (p[i].valid == 2)
                p[i].valid = 1;
    }
    return true;
}
