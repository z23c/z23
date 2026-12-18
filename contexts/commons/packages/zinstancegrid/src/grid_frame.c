/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "grid_internal.h"

#include <float.h>
#include <math.h>
#include <string.h>

typedef struct { double x, y, z; } vec3;
typedef struct {
    vec3 origin, forward;
    double plane_length[6], range;
} camera;

static double dot(vec3 a, vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static vec3 relative(struct zcol_vec3 p, vec3 origin)
{
    return (vec3){p.x - origin.x, p.y - origin.y, p.z - origin.z};
}

static bool finite_vec(struct zcol_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool projection_valid(const zigrid_view *v)
{
    return isfinite(v->max_distance) && v->max_distance > 0 &&
           isfinite(v->focal_pixels) && v->focal_pixels > 0 &&
           isfinite(v->near_z) && v->near_z > 0 &&
           isfinite(v->lod_pixels[0]) && v->lod_pixels[0] > v->lod_pixels[1] &&
           v->lod_pixels[1] > v->lod_pixels[2] && v->lod_pixels[2] > 0 &&
           isfinite(v->min_pixels) && v->min_pixels >= 0 && v->min_pixels <= v->lod_pixels[2];
}

static bool setup_camera(const zigrid_view *v, camera *c)
{
    if (!projection_valid(v) || !finite_vec(v->origin) || !finite_vec(v->forward))
        return false;
    vec3 f = relative(v->forward, (vec3){0});
    double length = sqrt(dot(f, f));
    if (!length)
        return false;
    c->forward = (vec3){f.x / length, f.y / length, f.z / length};
    c->origin = relative(v->origin, (vec3){0});
    c->range = v->max_distance;
    for (unsigned i = 0; i < 6; ++i) {
        zins_plane p = v->plane[i];
        vec3 n = {p.x, p.y, p.z};
        c->plane_length[i] = sqrt(dot(n, n));
        if (!isfinite(p.d) || !isfinite(c->plane_length[i]) || c->plane_length[i] == 0)
            return false;
    }
    return true;
}

static bool outside_plane(zins_plane p, vec3 b, double extent)
{
    double x = p.x * b.x, y = p.y * b.y, z = p.z * b.z;
    double distance = x + y + z + p.d + extent;
    double margin = (fabs(x) + fabs(y) + fabs(z) + fabs(p.d) + extent) * (8 * DBL_EPSILON);
    return distance < -margin;
}

static vec3 support(vec3 lo, vec3 hi, zins_plane p)
{
    return (vec3){p.x >= 0 ? hi.x : lo.x, p.y >= 0 ? hi.y : lo.y, p.z >= 0 ? hi.z : lo.z};
}

static double nearest(double lo, double hi)
{
    return fmax(0, fmax(lo, -hi));
}

/* A negative mask rejects the page. Remaining bits identify straddled planes. */
static int cell_mask(struct zcol_aabb a, const zigrid_view *v, const camera *c)
{
    vec3 lo = relative(a.min, c->origin), hi = relative(a.max, c->origin);
    vec3 near = {nearest(lo.x, hi.x), nearest(lo.y, hi.y), nearest(lo.z, hi.z)};
    if (dot(near, near) > c->range * c->range * (1 + 8 * DBL_EPSILON))
        return -1;
    int mask = 0;
    for (unsigned i = 0; i < 6; ++i) {
        zins_plane p = v->plane[i];
        if (outside_plane(p, support(lo, hi, p), 0))
            return -1;
        zins_plane inverse = {-p.x, -p.y, -p.z, -p.d};
        if (!outside_plane(inverse, support(lo, hi, inverse), 0))
            mask |= 1 << i;
    }
    return mask;
}

static double depth_error(vec3 rel, vec3 forward)
{
    return (fabs(rel.x * forward.x) + fabs(rel.y * forward.y) + fabs(rel.z * forward.z))
           * (8 * DBL_EPSILON);
}

static unsigned instance_lod(const zigrid_instance *i, const zigrid_view *v,
                             const camera *c, int mask)
{
    vec3 rel = relative(i->position, c->origin);
    double r = (double)i->radius * i->scale;
    double reach = c->range + r;
    if (dot(rel, rel) > reach * reach * (1 + 8 * DBL_EPSILON))
        return ZIGRID_LODS;
    for (unsigned j = 0; j < 6; ++j)
        if ((mask & (1 << j)) && outside_plane(v->plane[j], rel, r * c->plane_length[j]))
            return ZIGRID_LODS;
    double depth = dot(rel, c->forward);
    double projected = 2 * r * v->focal_pixels;
    double diameter = projected / fmax(v->near_z, depth);
    if (projected < v->min_pixels * fmax(v->near_z, depth - depth_error(rel, c->forward)))
        return ZIGRID_LODS;
    unsigned lod = ZIGRID_HERO;
    while (lod < ZIGRID_IMPOSTOR && diameter < v->lod_pixels[lod])
        ++lod;
    return lod;
}

static void collect(const zigrid *g, const zigrid_view *v, const camera *c,
                    zins_output *out, zigrid_stats *s)
{
    for (uint32_t p = g->active; p != ZIGRID_NONE; p = g->storage.pages[p].next) {
        const zigrid_page *page = &g->storage.pages[p];
        if (!page->count)
            continue;
        ++s->cells_tested;
        int mask = cell_mask(page->bounds, v, c);
        if (mask < 0) {
            ++s->cells_culled;
            continue;
        }
        uint32_t before = s->visible_count;
        s->instances_tested += page->count;
        const zigrid_entry *rows = &g->storage.entries[zi_base(g, p)];
        for (uint32_t j = 0; j < page->count; ++j) {
            const zigrid_instance *i = &rows[j].instance;
            unsigned lod = instance_lod(i, v, c, mask);
            if (lod == ZIGRID_LODS)
                continue;
            uint32_t key = (i->mesh * g->storage.materials + i->material) * ZIGRID_LODS + lod;
            uint32_t slot = zcontract_handle_unpack(rows[j].handle).index;
            out->items[s->visible_count++] = (struct zins_item){slot, key};
            ++out->cursor[key];
        }
        s->cells_visible += s->visible_count != before;
    }
}

/* Same bucket and indirect stream layout as the instancing interface. */
static void pack(const zigrid *g, const zins_geometry *geometry, zins_output *out)
{
    uint32_t base = 0;
    out->draws = 0;
    out->submitted_triangles = 0;
    for (uint32_t key = 0; key < zi_key_count(g); ++key) {
        uint32_t count = out->cursor[key];
        if (!count)
            continue;
        uint32_t mesh = key / ZIGRID_LODS / g->storage.materials;
        zins_geometry geo = geometry[mesh * ZIGRID_LODS + key % ZIGRID_LODS];
        out->draw_key[out->draws] = key;
        out->draw[out->draws++] = (zins_draw_indirect){
            geo.index_count, count, geo.first_index, geo.vertex_offset, base
        };
        out->submitted_triangles += (uint64_t)count * (geo.index_count / 3);
        out->cursor[key] = base;
        base += count;
    }
    for (uint32_t i = 0; i < base; ++i) {
        struct zins_item item = out->items[i];
        out->ids[out->cursor[item.key]++] = item.id;
    }
}

static bool valid_output(const zins_output *out)
{
    return out && out->ids && out->items && out->cursor && out->draw_key && out->draw;
}

static bool valid_geometry(const zigrid *g, const zins_geometry *geometry)
{
    if (!zi_array_fits(g->storage.meshes * ZIGRID_LODS, sizeof(*geometry)))
        return false;
    for (uint32_t i = 0; i < g->storage.meshes * ZIGRID_LODS; ++i) {
        zins_geometry geo = geometry[i];
        if (!geo.index_count || geo.index_count % 3 ||
            geo.first_index > UINT32_MAX - geo.index_count)
            return false;
    }
    return true;
}

static bool frame_capacity(const zigrid *g, const zins_output *out)
{
    return out->capacity >= g->resident_count && out->buckets >= zi_key_count(g) &&
           zi_array_fits(out->capacity, sizeof(*out->items)) &&
           zi_array_fits(out->buckets, sizeof(*out->draw));
}

enum zcontract_err zigrid_frame(const zigrid *g, const zigrid_view *v,
                               const zins_geometry *geometry, zins_output *out,
                               zigrid_stats *stats)
{
    camera c;
    if (!g || !v || !geometry || !stats || !valid_output(out) || !setup_camera(v, &c))
        return ZCONTRACT_INVALID_ARG;
    if (!frame_capacity(g, out))
        return ZCONTRACT_CAPACITY;
    if (!valid_geometry(g, geometry))
        return ZCONTRACT_INVALID_ARG;

    zigrid_stats s = {.authored_total = g->authored_total, .resident_count = g->resident_count};
    memset(out->cursor, 0, zi_key_count(g) * sizeof *out->cursor);
    collect(g, v, &c, out, &s);
    pack(g, geometry, out);
    out->visible = s.visible_count;
    out->clusters_skipped = s.cells_culled;
    out->tested = s.instances_tested;
    /* The source descriptors carry counts only. Draw triangles are exact. */
    out->authored_triangles = 0;
    s.draw_batches = out->draws;
    *stats = s;
    return ZCONTRACT_OK;
}
