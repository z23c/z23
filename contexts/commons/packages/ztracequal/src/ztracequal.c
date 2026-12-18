/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ztracequal/ztracequal.h"

#include "zcamera/zcamera.h"
#include "zmaterial/zmaterial.h"
#include "zmesh/zmesh.h"
#include "zpathtrace/zpathtrace.h"

#include <math.h>
#include <string.h>

enum { FLOOR = 0, BOX = 1, TRIANGLES = 14, CHANNELS = 3 * ZTQ_PIXELS, RUNS = 8 };

struct fixture {
    zmat_pbr surface[2];
    zrt_triangle ray[TRIANGLES];
    struct zpt_tri path[TRIANGLES];
    struct zpt_material material[2];
    struct zpt_camera camera;
};

static bool geometry(struct fixture *f, unsigned id, zmat_preset preset)
{
    zmesh_vertex vertices[24];
    uint32_t indices[36];
    zmesh_buf mesh = {.verts = vertices, .vert_cap = 24, .indices = indices, .index_cap = 36};
    int rc = id == FLOOR ? zmesh_gen_plane(&mesh, 16, 16, 1, 1)
                         : zmesh_gen_box(&mesh, 2, 2, 2);
    zmat_pbr *m = &f->surface[id];
    if (rc || mesh.index_count != (id == FLOOR ? 6u : 36u) ||
        !zmat_pbr_preset(preset, m) || !zmat_pbr_validate(m))
        return false;
    struct zpt_material *p = &f->material[id];
    p->metallic = m->metallic;
    p->roughness = m->roughness;
    memcpy(p->albedo, m->base_color, sizeof p->albedo);
    memcpy(p->emission, m->emissive, sizeof p->emission);

    for (unsigned i = 0; i < mesh.index_count; i += 3) {
        unsigned index = (id == FLOOR ? 0 : 2) + i / 3;
        zrt_triangle *r = &f->ray[index];
        double *corner[] = {r->a, r->b, r->c};
        struct zpt_vec3 v[3];
        for (unsigned j = 0; j < 3; ++j) {
            if (indices[i+j] >= mesh.vert_count || indices[i+j] >= mesh.vert_cap)
                return false;
            const float *a = vertices[indices[i+j]].pos;
            v[j] = (struct zpt_vec3){a[0], a[1] + (id == BOX), a[2]};
            corner[j][0] = v[j].x;
            corner[j][1] = v[j].y;
            corner[j][2] = v[j].z;
            r->rgb[j] = m->base_color[j];
        }
        r->f0 = m->metallic;
        f->path[index] = (struct zpt_tri){v[0], v[1], v[2], id};
    }
    return true;
}

static bool pinhole(struct zpt_camera *cam)
{
    struct zcam_vec3 eye = {0,4,0}, target = {0}, up = {0,0,-1};
    struct zcam_mat4 view, lens;
    if (!zcam_look_at(eye, target, up, &view) ||
        !zcam_perspective(1.57079633f, 1, 0.01f, 32, &lens))
        return false;
    const float *v = view.m;
    cam->origin = (struct zpt_vec3){eye.x, eye.y, eye.z};
    cam->look_at = (struct zpt_vec3){eye.x-v[2], eye.y-v[6], eye.z-v[10]};
    cam->up = (struct zpt_vec3){v[1], v[5], v[9]};
    cam->fov_y_deg = (float)(360 * atan(1.0 / lens.m[5]) / acos(-1.0));
    return true;
}

static bool primary(const zrt_bvh *tree, const struct zpt_camera *cam,
                    int side, zrt_hit *hit)
{
    zrt_ray r = {.origin = {cam->origin.x, cam->origin.y, cam->origin.z},
                 .dir = {side * 0.6, side ? -0.8 : -1, 0}, .t_max = 32};
    if (!zrt_trace_closest(tree, &r, hit))
        return false;
    return fabs(hit->t - (side ? 5 : 2)) < 1e-12 &&
           (hit->tri_idx < 2) == (side != 0) &&
           hit->normal[0] == 0 && hit->normal[1] == 1 && hit->normal[2] == 0;
}

static bool floor_probe(const struct fixture *f, const zrt_bvh *tree,
                        int side, ztq_report *out)
{
    zrt_hit h, blocker;
    if (!primary(tree, &f->camera, side, &h))
        return false;
    /* From x=3 the ray crosses x=1 at y=1.5, strictly below the box top. */
    zrt_ray light = {.origin = {h.pos[0], h.pos[1], h.pos[2]},
                     .dir = {-0.8, 0.6, 0}, .t_min = 1e-6, .t_max = 32};
    bool blocked = zrt_trace_any_hit(tree, &light);
    if (blocked != (side > 0) || zrt_trace_closest(tree, &light, &blocker) != blocked)
        return false;
    if (blocked) {
        if (fabs(blocker.t - 2.5) > 1e-12 || blocker.tri_idx < 2 ||
            blocker.normal[0] != 1 || blocker.normal[1] != 0 || blocker.normal[2] != 0)
            return false;
        out->blocker_distance = blocker.t;
    }
    const float n[] = {0,1,0}, l[] = {-0.8f,0.6f,0}, v[] = {-side*0.6f,0.8f,0};
    const float white[] = {1,1,1};
    float rgb[3];
    if (!zmat_eval_pbr_direct(&f->surface[FLOOR], n, l, v, white, blocked ? 0 : 1, rgb))
        return false;
    double y = 0.2126*rgb[0] + 0.7152*rgb[1] + 0.0722*rgb[2];
    if (blocked) out->shadow = y;
    else out->lit = y;
    out->floor_distance = h.t;
    return isfinite(y) && y >= 0;
}

static bool furnace(struct zpt_scene scene, const struct zpt_camera *cam, ztq_report *out)
{
    /* Every primary sees concrete. Its first diffuse bounce sees only white sky. */
    scene.tri_count = 2;
    float sum[CHANNELS] = {0};
    uint32_t counts[ZTQ_PIXELS] = {0};
    if (!zpt_render_tile(&scene, cam, ZTQ_SIDE, ZTQ_SIDE, 0, 0, ZTQ_SIDE, ZTQ_SIDE,
                         16, 373, sum, counts))
        return false;
    for (int i = 0; i < CHANNELS; ++i) {
        if (counts[i/3] != 16 || !isfinite(sum[i]))
            return false;
        double err = fabs(sum[i] / 16.0 - scene.materials[FLOOR].albedo[i%3]);
        out->furnace_error = fmax(out->furnace_error, err);
    }
    return out->furnace_error <= 1e-6;
}

struct moments {
    double mean[CHANNELS], m2;
};

static bool observe(struct moments *m, unsigned run, unsigned spp,
                    const float *sum, const uint32_t *counts)
{
    /* Welford per pixel and channel, pooling only the residual sums. */
    for (int i = 0; i < CHANNELS; ++i) {
        double x = (double)sum[i] / spp;
        if (counts[i/3] != spp || !(x >= 0 && x <= 1))
            return false;
        double delta = x - m->mean[i];
        m->mean[i] += delta / (run + 1);
        m->m2 += delta * (x - m->mean[i]);
    }
    return true;
}

static bool advance(const struct zpt_scene *scene, const struct zpt_camera *cam,
                    unsigned seed, unsigned target, float *sum, uint32_t *counts,
                    ztq_report *out)
{
    /* Inspect each path before averaging can hide an energy spike. */
    for (unsigned n = counts[0]; n < target; ++n) {
        float before[CHANNELS];
        memcpy(before, sum, sizeof before);
        if (!zpt_render_tile(scene, cam, ZTQ_SIDE, ZTQ_SIDE, 0, 0, ZTQ_SIDE, ZTQ_SIDE,
                             1, seed, sum, counts))
            return false;
        for (int i = 0; i < CHANNELS; ++i) {
            double sample = (double)sum[i] - before[i];
            if (!(sample >= 0 && sample <= 1))
                return false;
            out->peak = fmax(out->peak, sample);
        }
    }
    return true;
}

static bool convergence(const struct zpt_scene *scene, const struct zpt_camera *cam,
                        ztq_report *out)
{
    struct moments stats[3] = {0};
    const unsigned spp[] = {1, 8, 64};
    for (unsigned run = 0; run < RUNS; ++run) {
        float sum[CHANNELS] = {0};
        uint32_t counts[ZTQ_PIXELS] = {0};
        for (int k = 0; k < 3; ++k) {
            if (!advance(scene, cam, 373 + run, spp[k], sum, counts, out) ||
                !observe(&stats[k], run, spp[k], sum, counts))
                return false;
        }
        if (!run && !zpt_resolve_rgba8(sum, counts, ZTQ_SIDE, ZTQ_SIDE, 1,
                                       out->rgba, sizeof out->rgba))
            return false;
    }
    for (int k = 0; k < 3; ++k)
        out->variance[k] = stats[k].m2 / ((RUNS - 1) * CHANNELS);
    return out->variance[0] > out->variance[1] &&
           out->variance[1] > out->variance[2] && out->variance[2] > 0;
}

static bool qualify(struct fixture *f, zrt_bvh *tree, ztq_report *out)
{
    zrt_hit top;
    if (!geometry(f, FLOOR, ZMAT_PRESET_CONCRETE) || !geometry(f, BOX, ZMAT_PRESET_GOLD) ||
        !pinhole(&f->camera) || !zrt_bvh_build(tree, f->ray, TRIANGLES) ||
        !primary(tree, &f->camera, 0, &top))
        return false;
    out->box_distance = top.t;
    if (!floor_probe(f, tree, -1, out) || !floor_probe(f, tree, 1, out) ||
        !(out->shadow < out->lit))
        return false;
    struct zpt_scene scene = {.tris = f->path, .tri_count = TRIANGLES,
        .materials = f->material, .material_count = 2, .sky_color = {1,1,1}, .max_bounces = 6};
    return furnace(scene, &f->camera, out) && convergence(&scene, &f->camera, out);
}

bool ztq_qualify_all(zrt_bvh *scratch, ztq_report *out)
{
    struct fixture f = {0};
    ztq_report result = {0};
    bool ok = scratch && out && qualify(&f, scratch, &result);
    if (scratch) memset(scratch, 0, sizeof *scratch);
    if (!ok) {
        if (out) memset(out, 0, sizeof *out);
        return false;
    }
    result.digest = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof result.rgba; ++i)
        result.digest = (result.digest ^ result.rgba[i]) * UINT64_C(1099511628211);
    *out = result;
    return true;
}
