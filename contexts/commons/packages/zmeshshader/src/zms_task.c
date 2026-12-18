/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmeshshader/zmeshshader.h"

#include <math.h>

typedef struct { double lo, hi; } interval;
typedef struct { double sphere[4]; interval clip[4]; } bounds;
typedef struct { uint32_t x0, y0, x1, y1; } rect;

static bool finite_vec(zms_vec3 p)
{
    return isfinite(p.x) && isfinite(p.y) && isfinite(p.z);
}

static bool hiz_layout(const zms_view *v)
{
    if (v->hiz_levels > ZMS_MAX_HIZ_LEVELS || (v->hiz_levels && !v->hiz)) return false;
    uint32_t w = 0, h = 0;
    for (uint32_t i = 0; i < v->hiz_levels; ++i) {
        const zms_hiz_level *l = &v->hiz[i];
        if (!l->depth || !l->width || !l->height ||
            l->width > SIZE_MAX / sizeof(float) / l->height) return false;
        if (i && (l->width != w || l->height != h)) return false;
        w = l->width / 2 + l->width % 2;
        h = l->height / 2 + l->height % 2;
    }
    return true;
}

static bool view_valid(const zms_view *v)
{
    if (!v || !finite_vec(v->camera) || !isfinite(v->proj_scale) || v->proj_scale < 0 ||
        !isfinite(v->max_pixel_error) || v->max_pixel_error < 0) return false;
    for (unsigned r = 0; r < 4; ++r)
        for (unsigned c = 0; c < 4; ++c)
            if (!isfinite(v->clip_from_world[r][c])) return false;
    return hiz_layout(v);
}

static bool scene_valid(const zms_scene *s)
{
    if (!s) return false;
#if SIZE_MAX <= UINT32_MAX
    if (s->meshlet_count > SIZE_MAX / sizeof(zms_meshlet_desc) ||
        s->instance_count > SIZE_MAX / sizeof(zms_instance)) return false;
#endif
    return (!s->meshlet_count || s->meshlets) && (!s->instance_count || s->instances);
}

static bool instance_valid(const zms_scene *s, const zms_instance *i)
{
    return finite_vec(i->translation) && finite_vec(i->lod_center) &&
           isfinite(i->scale) && i->scale > 0 && i->first_meshlet <= s->meshlet_count &&
           i->meshlet_count <= s->meshlet_count - i->first_meshlet;
}

static bool meshlet_valid(const zms_meshlet_desc *d)
{
    return isfinite(d->sphere[0]) && isfinite(d->sphere[1]) && isfinite(d->sphere[2]) &&
           isfinite(d->sphere[3]) && d->sphere[3] >= 0 && d->vertex_count &&
           d->vertex_count <= ZMS_MAX_VERTICES && d->triangle_count &&
           d->triangle_count <= ZMS_MAX_TRIANGLES && isfinite(d->lod_error) &&
           d->lod_error >= 0 && d->parent_error >= d->lod_error;
}

static interval project(const double sphere[4], const double plane[4])
{
    double x = sphere[0]*plane[0], y = sphere[1]*plane[1], z = sphere[2]*plane[2];
    double mid = x + y + z + plane[3];
    double radius = sphere[3] * sqrt(plane[0]*plane[0] + plane[1]*plane[1] + plane[2]*plane[2]);
    double pad = 32 * DBL_EPSILON * (fabs(x) + fabs(y) + fabs(z) + fabs(plane[3]) + radius);
    return (interval){mid - radius - pad, mid + radius + pad};
}

static bool frustum_reject(const zms_view *v, const double sphere[4])
{
    /* Apply w +/- x, w +/- y, z, and w - z directly to the world sphere. */
    for (unsigned p = 0; p < 6; ++p) {
        double plane[4], magnitude = 0;
        double sign = p % 2 ? -1 : 1;
        for (unsigned j = 0; j < 4; ++j) {
            double w = p == 4 ? 0 : v->clip_from_world[3][j];
            double a = v->clip_from_world[p / 2][j];
            double extent = j == 3 ? 1 : fabs(sphere[j]) + sphere[3];
            plane[j] = w + sign * a;
            magnitude += (fabs(w) + fabs(a))*extent;
        }
        if (project(sphere, plane).hi < -128 * DBL_EPSILON * magnitude) return true;
    }
    return false;
}

static double component(uint32_t packed)
{
    unsigned byte = packed & 255u;
    return byte < 128u ? (double)byte : (double)byte - 256;
}

static bool cone_reject(const zms_view *v, const zms_instance *i, const zms_meshlet_desc *d)
{
    unsigned cutoff = d->cone >> 24;
    if (cutoff == 255 || !v->backface_cull) return false;
    double x = component(d->cone), y = component(d->cone >> 8), z = component(d->cone >> 16);
    double axis_len = sqrt(x*x + y*y + z*z);
    if (!axis_len) return false;
    double ax = ((double)i->translation.x - v->camera.x)/(double)i->scale;
    double ay = ((double)i->translation.y - v->camera.y)/(double)i->scale;
    double az = ((double)i->translation.z - v->camera.z)/(double)i->scale;
    double dx = ax + d->sphere[0], dy = ay + d->sphere[1], dz = az + d->sphere[2];
    double threshold = cutoff / 255.0 + 1e-6;
    double slack = 64 * DBL_EPSILON * (fabs(ax) + fabs(ay) + fabs(az) + fabs(dx) + fabs(dy) + fabs(dz));
    double facing = (dx*x + dy*y + dz*z) / axis_len;
    if (facing > threshold * sqrt(dx*dx + dy*dy + dz*dz) + d->sphere[3] + slack)
        return true;
    dx = ax + d->apex[0];
    dy = ay + d->apex[1];
    dz = az + d->apex[2];
    slack += 64 * DBL_EPSILON * (fabs(dx) + fabs(dy) + fabs(dz));
    facing = (dx*x + dy*y + dz*z) / axis_len;
    return facing > threshold * sqrt(dx*dx + dy*dy + dz*dz) + slack;
}

static interval divide(interval axis, interval w)
{
    double lo = fmin(axis.lo / w.lo, axis.lo / w.hi);
    double hi = fmax(axis.hi / w.lo, axis.hi / w.hi);
    return (interval){nextafter(lo, -INFINITY), nextafter(hi, INFINITY)};
}

static uint32_t pixel(double ndc, uint32_t dimension)
{
    double unit = fmin(1, fmax(0, ndc * 0.5 + 0.5));
    double p = unit * dimension;
    return p >= dimension ? dimension - 1 : (uint32_t)p;
}

static bool covered(const zms_hiz_level *l, rect r, double nearest)
{
    for (uint32_t y = r.y0; y <= r.y1; ++y)
        for (uint32_t x = r.x0; x <= r.x1; ++x) {
            float depth = l->depth[(size_t)y*l->width + x];
            if (!(depth >= 0 && depth < nearest)) return false;
        }
    return true;
}

static bool hiz_reject(const zms_view *v, bounds *b)
{
    if (!v->hiz_levels) return false;
    for (unsigned j = 0; j < 4; ++j) {
        const float *row = v->clip_from_world[j];
        const double plane[] = {row[0], row[1], row[2], row[3]};
        b->clip[j] = project(b->sphere, plane);
    }
    interval w = b->clip[3];
    if (!(w.lo > 0) || b->clip[2].lo <= 0) return false;
    double nearest = divide(b->clip[2], w).lo - 2e-6;
    if (!(nearest > 0 && nearest <= 1)) return false;
    interval x = divide(b->clip[0], w), y = divide(b->clip[1], w);
    uint32_t width = v->hiz[0].width, height = v->hiz[0].height;
    rect r = {pixel(x.lo - 1e-7, width), pixel(y.lo - 1e-7, height),
              pixel(x.hi + 1e-7, width), pixel(y.hi + 1e-7, height)};
    uint32_t level = 0;
    while (level + 1 < v->hiz_levels && (r.x1-r.x0 > 1 || r.y1-r.y0 > 1)) {
        r = (rect){r.x0/2, r.y0/2, r.x1/2, r.y1/2};
        ++level;
    }
    return covered(&v->hiz[level], r, nearest);
}

static bool lod_reject(const zms_view *v, const zms_instance *i, const zms_meshlet_desc *d)
{
    if (!v->proj_scale) return false;
    double x = (double)i->translation.x - v->camera.x + (double)i->scale*i->lod_center.x;
    double y = (double)i->translation.y - v->camera.y + (double)i->scale*i->lod_center.y;
    double z = (double)i->translation.z - v->camera.z + (double)i->scale*i->lod_center.z;
    double limit = (double)v->max_pixel_error * sqrt(x*x + y*y + z*z);
    double scale = (double)v->proj_scale * i->scale;
    return d->lod_error * scale > limit || d->parent_error * scale <= limit;
}

static bool survives(const zms_view *v, const zms_instance *i,
                     const zms_meshlet_desc *d, zms_cull_stats *s)
{
    bounds b = {.sphere = {
        (double)i->scale*d->sphere[0] + i->translation.x,
        (double)i->scale*d->sphere[1] + i->translation.y,
        (double)i->scale*d->sphere[2] + i->translation.z,
        (double)i->scale*d->sphere[3]
    }};
    /* Bound roundoff in the world center, including large cancelling translations. */
    b.sphere[3] += 8 * DBL_EPSILON * (fabs((double)i->scale*d->sphere[0]) +
        fabs((double)i->scale*d->sphere[1]) + fabs((double)i->scale*d->sphere[2]) +
        fabs(i->translation.x) + fabs(i->translation.y) + fabs(i->translation.z));
    if (frustum_reject(v, b.sphere)) ++s->frustum_culled;
    else if (cone_reject(v, i, d)) ++s->cone_culled;
    else if (hiz_reject(v, &b)) ++s->hiz_culled;
    else if (lod_reject(v, i, d)) ++s->lod_culled;
    else {
        ++s->emitted_meshlets;
        s->emitted_triangles += d->triangle_count;
        return true;
    }
    return false;
}

static zms_status cull(const zms_view *v, const zms_scene *scene, uint32_t id,
                       uint32_t base, uint32_t count, zms_task_payload *out, zms_cull_stats *stats)
{
    const zms_instance *i = &scene->instances[id];
    zms_task_payload payload = {.base_meshlet = base, .instance_id = id, .lod_level = i->lod_level};
    zms_cull_stats s = {0};
    for (uint32_t j = 0; j < count; ++j) {
        const zms_meshlet_desc *d = &scene->meshlets[base + j];
        if (!meshlet_valid(d)) return ZMS_INVALID;
        if (survives(v, i, d, &s)) payload.delta[payload.surviving_count++] = (uint8_t)j;
    }
    *out = payload;
    *stats = s;
    return ZMS_OK;
}

zms_status zms_task_cull_wave(const zms_view *view, const zms_scene *scene,
    uint32_t instance_id, uint32_t base_meshlet, uint32_t count,
    zms_task_payload *payload, zms_cull_stats *stats)
{
    if (!payload || !stats) return ZMS_INVALID;
    *payload = (zms_task_payload){0};
    *stats = (zms_cull_stats){0};
    if (!view_valid(view) || !scene_valid(scene) || instance_id >= scene->instance_count ||
        count > ZMS_WAVE_SIZE) return ZMS_INVALID;
    const zms_instance *i = &scene->instances[instance_id];
    if (!instance_valid(scene, i) || base_meshlet < i->first_meshlet) return ZMS_INVALID;
    uint32_t offset = base_meshlet - i->first_meshlet;
    if (offset > i->meshlet_count || count > i->meshlet_count - offset) return ZMS_INVALID;
    return cull(view, scene, instance_id, base_meshlet, count, payload, stats);
}

static void accumulate(zms_cull_stats *total, zms_cull_stats s)
{
    total->frustum_culled += s.frustum_culled;
    total->cone_culled += s.cone_culled;
    total->hiz_culled += s.hiz_culled;
    total->lod_culled += s.lod_culled;
    total->emitted_meshlets += s.emitted_meshlets;
    total->emitted_triangles += s.emitted_triangles;
}

static zms_status dispatch_instance(const zms_view *v, const zms_scene *scene,
                                    uint32_t id, zms_dispatch *out)
{
    const zms_instance *i = &scene->instances[id];
    if (!instance_valid(scene, i)) return ZMS_INVALID;
    uint32_t base = i->first_meshlet, remaining = i->meshlet_count;
    while (remaining) {
        uint32_t count = remaining < ZMS_WAVE_SIZE ? remaining : ZMS_WAVE_SIZE;
        zms_task_payload p;
        zms_cull_stats stats;
        zms_status status = cull(v, scene, id, base, count, &p, &stats);
        if (status != ZMS_OK) return status;
        if (stats.emitted_triangles > UINT64_MAX - out->stats.emitted_triangles) return ZMS_CAPACITY;
        if (p.surviving_count) {
            if (out->count == out->capacity) return ZMS_CAPACITY;
            out->payloads[out->count] = p;
            out->commands[out->count++] = (zms_draw_mesh_tasks_indirect_cmd){1, 1, 1};
        }
        accumulate(&out->stats, stats);
        base += count;
        remaining -= count;
    }
    return ZMS_OK;
}

/* Package-private wave producer used by the transactional scene entry point. */
zms_status zms_task_dispatch(const zms_view *view, const zms_scene *scene, zms_dispatch *out)
{
    if (!view_valid(view) || !scene_valid(scene)) return ZMS_INVALID;
    for (uint32_t id = 0; id < scene->instance_count; ++id) {
        zms_status status = dispatch_instance(view, scene, id, out);
        if (status != ZMS_OK) return status;
    }
    return ZMS_OK;
}
