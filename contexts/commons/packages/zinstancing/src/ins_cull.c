// SPDX-License-Identifier: Apache-2.0
#include "zins_internal.h"
#include <string.h>

static float minimum(float a, float b)
{
    return a < b ? a : b;
}

static bool pyramid(const float *p, uint32_t side, float *build)
{
    size_t offset = 0;
    while (side > 1) {
        size_t next = offset + (size_t)side * side;
        for (uint32_t y = 0; y < side; y += 2) {
            for (uint32_t x = 0; x < side; x += 2) {
                const float *q = p + offset + (size_t)y * side + x;
                float d = minimum(minimum(q[0], q[1]), minimum(q[side], q[side+1]));
                size_t i = next + (size_t)(y/2) * (side/2) + x/2;
                if (build)
                    build[i] = d;
                else if (p[i] != d)
                    return false;
            }
        }
        offset = next;
        side /= 2;
    }
    return true;
}

bool zins_depth(const float *p, size_t samples, uint32_t side, float *build)
{
    if (!p || !side || (side & (side-1)) || side > SIZE_MAX / sizeof(float) / side)
        return false;
    size_t n = (size_t)side * side;
    if (samples != n + (n-1)/3)
        return false;
    for (size_t i = 0; i < n; ++i)
        if (!(p[i] >= 0 && p[i] <= 1))
            return false;
    return pyramid(p, side, build);
}

bool zins_build_hiz(float *levels, size_t samples, uint32_t side)
{
    return zins_depth(levels, samples, side, levels);
}

static bool camera(const zins_view *v)
{
    for (unsigned i = 0; i < 6; ++i) {
        zins_plane p = v->plane[i];
        if (!isfinite(p.x) || !isfinite(p.y) || !isfinite(p.z) || !isfinite(p.d) ||
            !(p.x || p.y || p.z))
            return false;
    }
    return isfinite(v->x) && isfinite(v->y) && isfinite(v->z) &&
           isfinite(v->near_z) && v->near_z > 0 &&
           isfinite(v->focal_pixels) && v->focal_pixels > 0;
}

static bool valid(const zins_world *w, const zins_view *v, zins_output *o)
{
    zins_ranges r = {0};
    if (!zins_validate(&r, w) || !zins_buffers(&r, o) ||
        o->capacity < w->count || o->buckets < w->meshes * w->materials * 4 ||
        !zins_add(&r, v, 1, sizeof *v) ||
        !zins_add(&r, v->hiz, v->samples, sizeof(float)))
        return false;
    return camera(v) && isfinite(v->lod_pixels[0]) &&
           v->lod_pixels[0] > v->lod_pixels[1] &&
           v->lod_pixels[1] > v->lod_pixels[2] && v->lod_pixels[2] > 0 &&
           zins_depth(v->hiz, v->samples, v->side, NULL);
}

typedef struct { double x, y, z, r; } bounds;

static bool outside(const zins_view *v, bounds b)
{
    for (unsigned i = 0; i < 6; ++i) {
        zins_plane p = v->plane[i];
        double x = p.x, y = p.y, z = p.z;
        double d = x*b.x + y*b.y + z*b.z + p.d;
        if (d < 0 && d*d > b.r*b.r * (x*x + y*y + z*z))
            return true;
    }
    return false;
}

// Project the extreme corners of the enclosing box at both depth extremes.
// Retain a small outward rounding margin at pixel boundaries.
static uint32_t pixel(const zins_view *v, double a, double z, double pad)
{
    double u = v->side * 0.5 + v->focal_pixels * a / z + pad;
    if (u <= 0)
        return 0;
    return u >= v->side ? v->side-1 : (uint32_t)u;
}

static bool occluded(const zins_view *v, bounds b)
{
    double n = b.z - b.r, f = b.z + b.r;
    if (n <= v->near_z)
        return false;
    uint32_t x0 = pixel(v, b.x-b.r, b.x < b.r ? n : f, -0.001);
    uint32_t x1 = pixel(v, b.x+b.r, b.x > -b.r ? n : f, 0.001);
    uint32_t y0 = pixel(v, b.y-b.r, b.y < b.r ? n : f, -0.001);
    uint32_t y1 = pixel(v, b.y+b.r, b.y > -b.r ? n : f, 0.001);
    const float *p = v->hiz;
    uint32_t side = v->side;
    while (x1-x0 > 1 || y1-y0 > 1) {
        p += (size_t)side * side;
        side /= 2;
        x0 /= 2;
        x1 /= 2;
        y0 /= 2;
        y1 /= 2;
    }
    double closest = v->near_z / n;
    for (uint32_t y = y0; y <= y1; ++y)
        for (uint32_t x = x0; x <= x1; ++x)
            if (p[(size_t)y * side + x] <= closest + 1e-7)
                return false;
    return true;
}

static bounds relative(const zins_view *v, zins_sphere s)
{
    return (bounds){(double)s.x-v->x, (double)s.y-v->y, (double)s.z-v->z, s.radius};
}

static void collect(const zins_world *w, const zins_view *v, zins_output *o, uint32_t c)
{
    for (uint32_t i = w->start[c]; i < w->start[c+1]; ++i) {
        ++o->tested;
        bounds b = relative(v, (zins_sphere){w->x[i], w->y[i], w->z[i], w->radius[i]});
        if (outside(v, b) || occluded(v, b))
            continue;
        double diameter = 2 * b.r * v->focal_pixels / (b.z > v->near_z ? b.z : v->near_z);
        unsigned lod = 0;
        while (lod < 3 && diameter < v->lod_pixels[lod])
            ++lod;
        uint32_t key = (w->mesh_id[i] * w->materials + w->material_id[i]) * 4 + lod;
        ++o->cursor[key];
        o->items[o->visible++] = (struct zins_item){i, key};
    }
}

bool zins_cull(const zins_world *w, const zins_view *v, zins_output *o)
{
    if (!valid(w, v, o))
        return false;
    memset(o->cursor, 0, w->meshes * w->materials * 4 * sizeof *o->cursor);
    o->visible = o->tested = o->clusters_skipped = 0;
    o->authored_triangles = 0;
    for (uint32_t i = 0; i < w->count; ++i)
        o->authored_triangles += w->geometry[w->mesh_id[i]*4].index_count / 3;
    for (uint32_t c = 0; c < w->clusters; ++c) {
        bounds b = relative(v, w->cluster_sphere[c]);
        if (outside(v, b) || occluded(v, b))
            ++o->clusters_skipped;
        else
            collect(w, v, o, c);
    }
    zins_compact(w, o);
    return true;
}
