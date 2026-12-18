/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zrenderqual/zrenderqual.h"
#include "zcamera/zcamera.h"
#include "zmesh/zmesh.h"
#include "zrender/zrender.h"
#include <math.h>
#include <string.h>

typedef struct zcam_vec3 vec;
typedef struct zcam_mat4 matrix;

struct shape {
    zmesh_vertex vertices[24];
    uint32_t indices[36];
    zmesh_buf mesh;
    zmesh_bounds bounds;
};

struct object {
    const struct shape *shape;
    vec center;
};

enum { BOX, BACKDROP, BEHIND, OUTSIDE, OBJECTS };

struct scene {
    struct shape box, plane;
    struct object objects[OBJECTS];
    matrix vp;
    vec axis;
    uint8_t coverage[ZRQ_PIXELS * 4];
};

static bool valid_vertex(const zmesh_vertex *v, const zmesh_bounds *b)
{
    float length2 = 0;
    for (unsigned k = 0; k < 3; ++k) {
        if (!(b->aabb_min[k] <= v->pos[k] && v->pos[k] <= b->aabb_max[k]))
            return false;
        length2 += v->nrm[k] * v->nrm[k];
    }
    return fabsf(length2 - 1) < 0.0001f;
}

static bool valid_shape(struct shape *s)
{
    zmesh_buf *m = &s->mesh;
    zmesh_bounds *b = &s->bounds;
    if (!zmesh_triangle_count(m) || m->index_count % 3 || zmesh_compute_bounds(m, b))
        return false;
    if (!isfinite(b->radius) || b->radius <= 0)
        return false;
    for (unsigned k = 0; k < 3; ++k)
        if (!isfinite(b->aabb_min[k]) || !isfinite(b->aabb_max[k]) || b->center[k] != 0)
            return false;
    for (uint32_t i = 0; i < m->vert_count; ++i)
        if (!valid_vertex(&m->verts[i], b))
            return false;
    for (uint32_t i = 0; i < m->index_count; ++i)
        if (m->indices[i] >= m->vert_count)
            return false;
    return true;
}

static zmesh_buf buffer(struct shape *s)
{
    return (zmesh_buf){s->vertices, 24, 0, s->indices, 36, 0};
}

static bool generate(struct scene *s, struct zrq_frame *out)
{
    s->box.mesh = buffer(&s->box);
    s->plane.mesh = buffer(&s->plane);
    if (zmesh_gen_box(&s->box.mesh, 3, 2, 2) ||
        zmesh_gen_plane(&s->plane.mesh, 6, 6, 1, 1) ||
        !valid_shape(&s->box) || !valid_shape(&s->plane))
        return false;
    out->triangles = zmesh_triangle_count(&s->box.mesh) + zmesh_triangle_count(&s->plane.mesh);
    return true;
}

static vec scale(vec a, float k)
{
    return (vec){a.x * k, a.y * k, a.z * k};
}

static matrix product(const matrix *a, const matrix *b)
{
    matrix result = {0};
    for (unsigned col = 0; col < 4; ++col)
        for (unsigned row = 0; row < 4; ++row)
            for (unsigned k = 0; k < 4; ++k)
                result.m[4*col + row] += a->m[4*k + row] * b->m[4*col + k];
    return result;
}

static bool cull(struct scene *s, struct zrq_frame *out, unsigned view)
{
    static const vec axes[] = {{0,0,1}, {1,0,0}, {0,0,-1}, {-1,0,0}};
    vec axis = axes[view];
    s->axis = axis;
    s->objects[BOX] = (struct object){&s->box, {0,0,0}};
    s->objects[BACKDROP] = (struct object){&s->plane, scale(axis, -3)};
    s->objects[BEHIND] = (struct object){&s->box, scale(axis, 12)};
    s->objects[OUTSIDE] = (struct object){&s->box, {0,10,0}};

    matrix v, p;
    struct zcam_frustum f;
    if (!zcam_look_at(scale(axis, 8), (vec){0}, (vec){0,1,0}, &v) ||
        !zcam_ortho(-4, 4, -4, 4, 1, 17, &p))
        return false;
    s->vp = product(&p, &v);
    if (!zcam_frustum_from_vp(&s->vp, &f))
        return false;
    for (unsigned i = 0; i < OBJECTS; ++i) {
        const struct object *o = &s->objects[i];
        bool visible;
        if (!zcam_frustum_test_sphere(&f, o->center, o->shape->bounds.radius, &visible))
            return false;
        if (visible)
            out->visible_mask |= 1u << i;
    }
    return true;
}

struct point { int x, y; uint16_t depth; };

static bool project(const struct scene *s, unsigned id, const float pos[3], struct point *q)
{
    vec c = s->objects[id].center;
    vec p = {pos[0], pos[1], pos[2]};
    /* Rotate the XZ plane upright to face the current camera. */
    if (id == BACKDROP)
        p = (vec){pos[0] * s->axis.z, pos[2], -pos[0] * s->axis.x};
    float clip[3];
    const float *m = s->vp.m;
    for (unsigned k = 0; k < 3; ++k) {
        clip[k] = m[k]*(p.x+c.x) + m[k+4]*(p.y+c.y) + m[k+8]*(p.z+c.z) + m[k+12];
        if (!(clip[k] >= -1 && clip[k] <= 1))
            return false;
    }
    q->x = (int)((1 + clip[0]) * (ZRQ_SIDE / 2));
    q->y = (int)((1 - clip[1]) * (ZRQ_SIDE / 2));
    q->depth = (uint16_t)((1 + clip[2]) * 128);
    return true;
}

static bool triangle(struct scene *s, struct zrq_frame *out, unsigned id,
                     struct point a, struct point b, struct point c, const float n[3])
{
    zrender_fb mask = {s->coverage, ZRQ_SIDE, ZRQ_SIDE};
    uint8_t red = id == BACKDROP ? 32 : (uint8_t)(160 + 64*n[0] + 32*n[2]);
    if (!zrender_raster_clear(&mask, 0, 0, 0, 0) ||
        !zrender_raster_triangle_2d(&mask, a.x,a.y, b.x,b.y, c.x,c.y, red,128,192,255))
        return false;
    for (unsigned i = 0; i < ZRQ_PIXELS; ++i) {
        if (!s->coverage[4*i + 3])
            continue;
        /* In these cardinal views every non-edge-on face has constant Z. */
        if (a.depth != b.depth || b.depth != c.depth)
            return false;
        if (a.depth < out->depth[i]) {
            out->depth[i] = a.depth;
            memcpy(out->rgba + 4*i, s->coverage + 4*i, 4);
        } else if (id == BACKDROP && a.depth > out->depth[i]) {
            ++out->far_rejected;
        }
    }
    return true;
}

static bool raster(struct scene *s, struct zrq_frame *out)
{
    memset(out->depth, 0xff, sizeof out->depth);
    for (unsigned id = 0; id < OBJECTS; ++id) {
        if (!(out->visible_mask & (1u << id)))
            continue;
        const zmesh_buf *m = &s->objects[id].shape->mesh;
        for (uint32_t i = 0; i < m->index_count; i += 3) {
            struct point q[3];
            for (unsigned k = 0; k < 3; ++k)
                if (!project(s, id, m->verts[m->indices[i+k]].pos, &q[k]))
                    return false;
            if (!triangle(s, out, id, q[0], q[1], q[2], m->verts[m->indices[i]].nrm))
                return false;
        }
        out->drawn_mask |= 1u << id;
    }
    out->digest = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof out->rgba; ++i)
        out->digest = (out->digest ^ out->rgba[i]) * UINT64_C(1099511628211);
    return true;
}

static bool run(struct zrq_frame *out, unsigned view, zrq_clock clock, void *ctx)
{
    struct scene scene;
    struct zprof_ctx *p = &out->profile;
    struct zprof_mem_track *mem = &out->memory;
    zprof_init(p);
    zprof_mem_init(mem);
    uint32_t tag = zprof_mem_tag(mem, "scene", sizeof scene);
    if (!zprof_mem_alloc(mem, tag, sizeof scene))
        return false;
    uint64_t start = clock(ctx);
    if (zprof_begin_scope(p, "mesh_gen", start) == ZPROF_NO_PARENT || !generate(&scene, out))
        return false;
    uint64_t t = clock(ctx);
    if (!zprof_end_scope(p, t) || zprof_begin_scope(p, "cull", t) == ZPROF_NO_PARENT ||
        !cull(&scene, out, view))
        return false;
    t = clock(ctx);
    if (!zprof_end_scope(p, t) || zprof_begin_scope(p, "raster", t) == ZPROF_NO_PARENT ||
        !raster(&scene, out))
        return false;
    t = clock(ctx);
    uint64_t scratch;
    return zprof_end_scope(p, t) && zprof_frame_push(p, t - start) &&
           zprof_frame_stats(p, &scratch, 1, &out->stats) &&
           zprof_mem_free(mem, tag, sizeof scene);
}

bool zrq_render_frame(struct zrq_frame *out, unsigned view, zrq_clock clock,
                      void *context, uint64_t budget_ns)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!clock || view >= ZRQ_VIEWS || !run(out, view, clock, context)) {
        memset(out, 0, sizeof *out);
        return false;
    }
    out->within_budget = out->stats.max_ns <= budget_ns;
    return true;
}
