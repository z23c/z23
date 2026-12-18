/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmeshshader/zmeshshader.h"

#include <math.h>
#include <string.h>

enum { CLIP_VERTICES = 12 };
typedef struct { double v[4]; } clip_vertex;

typedef struct {
    const zms_view *view;
    const zms_indexed_mesh *mesh;
    const zms_meshlet_buffer *buffer;
    const zms_instance *instance;
    uint8_t *seen;
    const uint8_t *enabled;
    zms_mesh_result result;
} stage;

static uint64_t hash_word(uint64_t hash, uint32_t value)
{
    for (unsigned j = 0; j < 4; ++j) {
        hash = (hash ^ (value & 255u)) * UINT64_C(1099511628211);
        value >>= 8;
    }
    return hash;
}

static bool transform(const stage *s, uint32_t id, clip_vertex *out)
{
    if (id >= s->mesh->position_count) return false;
    zms_vec3 p = s->mesh->positions[id];
    const zms_instance *i = s->instance;
    double x = (double)p.x*i->scale + i->translation.x;
    double y = (double)p.y*i->scale + i->translation.y;
    double z = (double)p.z*i->scale + i->translation.z;
    for (unsigned j = 0; j < 4; ++j) {
        const float *r = s->view->clip_from_world[j];
        out->v[j] = r[0]*x + r[1]*y + r[2]*z + r[3];
        if (!(fabs(out->v[j]) <= FLT_MAX)) return false;
    }
    return true;
}

static bool front_face(const stage *s, const uint32_t ids[3])
{
    if (!s->view->backface_cull) return true;
    const zms_vec3 *p = s->mesh->positions;
    zms_vec3 a = p[ids[0]], b = p[ids[1]], c = p[ids[2]], eye = s->view->camera;
    const zms_instance *i = s->instance;
    double x = ((double)eye.x - i->translation.x)/i->scale - a.x;
    double y = ((double)eye.y - i->translation.y)/i->scale - a.y;
    double z = ((double)eye.z - i->translation.z)/i->scale - a.z;
    double ux = (double)b.x-a.x, uy = (double)b.y-a.y, uz = (double)b.z-a.z;
    double vx = (double)c.x-a.x, vy = (double)c.y-a.y, vz = (double)c.z-a.z;
    double facing = (uy*vz-uz*vy)*x + (uz*vx-ux*vz)*y + (ux*vy-uy*vx)*z;
    double magnitude = (fabs(uy*vz)+fabs(uz*vy))*fabs(x) +
        (fabs(uz*vx)+fabs(ux*vz))*fabs(y) + (fabs(ux*vy)+fabs(uy*vx))*fabs(z);
    return facing >= -32 * DBL_EPSILON * magnitude;
}

static double plane_distance(clip_vertex p, unsigned plane)
{
    double w = plane == 4 ? 0 : p.v[3];
    double a = p.v[plane / 2];
    return w + (plane % 2 ? -a : a) + 32 * DBL_EPSILON * (fabs(w) + fabs(a));
}

static clip_vertex intersection(clip_vertex a, clip_vertex b, double u, double v)
{
    double t = u / (u - v);
    clip_vertex p;
    for (unsigned j = 0; j < 4; ++j) p.v[j] = a.v[j] + t*(b.v[j] - a.v[j]);
    return p;
}

static unsigned clip_plane(const clip_vertex *in, unsigned count, unsigned plane, clip_vertex *out)
{
    unsigned n = 0;
    clip_vertex a = in[count-1];
    double u = plane_distance(a, plane);
    for (unsigned j = 0; j < count; ++j) {
        clip_vertex b = in[j];
        double v = plane_distance(b, plane);
        if ((u < 0) != (v < 0)) {
            if (n == CLIP_VERTICES) return CLIP_VERTICES + 1;
            out[n++] = intersection(a, b, u, v);
        }
        if (v >= 0) {
            if (n == CLIP_VERTICES) return CLIP_VERTICES + 1;
            out[n++] = b;
        }
        a = b;
        u = v;
    }
    return n;
}

static uint32_t cell(double a, uint32_t size)
{
    double p = ((a + 1) * 0.5) * size;
    if (p <= 0) return 0;
    if (p >= size) return size - 1;
    return (uint32_t)p;
}

/* The reference deliberately walks level zero and bounds each clipped
 * primitive, independently of the task shader's meshlet/mip tests. */
static bool visible_at_base(const zms_hiz_level *l, const clip_vertex *poly, unsigned n)
{
    double x0 = INFINITY, x1 = -INFINITY, y0 = INFINITY, y1 = -INFINITY, z0 = INFINITY;
    for (unsigned j = 0; j < n; ++j) {
        const double *a = poly[j].v;
        if (!(a[3] > 0)) return true;
        double x = a[0]/a[3], y = a[1]/a[3];
        x0 = fmin(x0, x); x1 = fmax(x1, x);
        y0 = fmin(y0, y); y1 = fmax(y1, y);
        z0 = fmin(z0, a[2]/a[3]);
    }
    double nearest = z0 - 1e-6;
    if (!(nearest > 0)) return true;
    uint32_t left = cell(x0 - 1e-9, l->width), right = cell(x1 + 1e-9, l->width);
    uint32_t bottom = cell(y0 - 1e-9, l->height), top = cell(y1 + 1e-9, l->height);
    for (uint32_t y = bottom; y <= top; ++y)
        for (uint32_t x = left; x <= right; ++x) {
            float depth = l->depth[(size_t)y*l->width + x];
            if (!(depth >= 0 && depth < nearest)) return true;
        }
    return false;
}

static bool visible(const stage *s, const uint32_t ids[3], const clip_vertex p[3])
{
    if (!front_face(s, ids)) return false;
    clip_vertex poly[2][CLIP_VERTICES];
    memcpy(poly[0], p, 3*sizeof(*p));
    unsigned n = 3;
    for (unsigned j = 0; j < 6; ++j) {
        n = clip_plane(poly[j % 2], n, j, poly[1 - j % 2]);
        if (n > CLIP_VERTICES) return true;
        if (!n) return false;
    }
    return !s->view->hiz_levels || visible_at_base(&s->view->hiz[0], poly[0], n);
}

static void hash_vertex(stage *s, clip_vertex p)
{
    uint64_t h = s->result.vertex_checksum;
    for (unsigned k = 0; k < 4; ++k) {
        float f = p.v[k] == 0 ? 0.0f : (float)p.v[k];
        uint32_t bits;
        memcpy(&bits, &f, sizeof(bits));
        h = hash_word(h, bits);
    }
    s->result.vertex_checksum = h;
    ++s->result.vertices;
}

static zms_status record_triangle(stage *s, uint32_t source, const uint32_t ids[3],
                                  const clip_vertex p[3])
{
    if (!visible(s, ids, p)) return ZMS_OK;
    if (s->seen) {
        if (s->seen[source] || (s->enabled && !s->enabled[source])) return ZMS_MISMATCH;
        s->seen[source] = 1;
    }
    uint64_t h = hash_word(s->result.triangle_checksum, source);
    for (unsigned k = 0; k < 3; ++k) h = hash_word(h, ids[k]);
    s->result.triangle_checksum = h;
    ++s->result.visible_triangles;
    return ZMS_OK;
}

static zms_status emit_triangle(stage *s, const zms_meshlet_desc *d, uint32_t j,
                                const uint32_t *ids, const clip_vertex *clip)
{
    uint32_t offset = d->triangle_offset + j;
    uint32_t source = s->buffer->triangle_ids[offset];
    if (source >= s->mesh->triangle_count) return ZMS_INVALID;
    const uint8_t *t = s->buffer->triangles + (size_t)3*offset;
    uint32_t tri[3];
    clip_vertex p[3];
    for (unsigned k = 0; k < 3; ++k) {
        if (t[k] >= d->vertex_count) return ZMS_INVALID;
        tri[k] = ids[t[k]];
        p[k] = clip[t[k]];
        if (tri[k] != s->mesh->indices[(size_t)3*source + k]) return ZMS_MISMATCH;
    }
    return record_triangle(s, source, tri, p);
}

static bool valid_ranges(const zms_meshlet_buffer *b, const zms_meshlet_desc *d)
{
    return d->vertex_count && d->vertex_count <= ZMS_MAX_VERTICES &&
           d->triangle_count && d->triangle_count <= ZMS_MAX_TRIANGLES &&
           d->vertex_offset <= b->vertex_count && d->vertex_count <= b->vertex_count-d->vertex_offset &&
           d->triangle_offset <= b->triangle_count &&
           d->triangle_count <= b->triangle_count-d->triangle_offset;
}

static zms_status emit_meshlet(stage *s, const zms_meshlet_desc *d)
{
    if (!valid_ranges(s->buffer, d)) return ZMS_INVALID;
    if (!s->buffer->vertices || !s->buffer->triangles || !s->buffer->triangle_ids) return ZMS_INVALID;
    const uint32_t *ids = s->buffer->vertices + d->vertex_offset;
    clip_vertex clip[ZMS_MAX_VERTICES];
    for (uint32_t j = 0; j < d->vertex_count; ++j) {
        if (!transform(s, ids[j], &clip[j])) return ZMS_INVALID;
        hash_vertex(s, clip[j]);
    }
    for (uint32_t j = 0; j < d->triangle_count; ++j) {
        zms_status status = emit_triangle(s, d, j, ids, clip);
        if (status != ZMS_OK) return status;
    }
    return ZMS_OK;
}

static zms_status emit_payload(stage *s, const zms_scene *scene, const zms_task_payload *p)
{
    const zms_instance *i = s->instance;
    if (p->lod_level != i->lod_level || p->surviving_count > ZMS_WAVE_SIZE ||
        p->base_meshlet < i->first_meshlet || p->base_meshlet-i->first_meshlet > i->meshlet_count)
        return ZMS_INVALID;
    uint32_t remaining = i->meshlet_count - (p->base_meshlet-i->first_meshlet);
    for (uint32_t j = 0; j < p->surviving_count; ++j) {
        uint8_t delta = p->delta[j];
        if (delta >= ZMS_WAVE_SIZE || delta >= remaining || (j && delta <= p->delta[j-1]))
            return ZMS_INVALID;
        zms_status status = emit_meshlet(s, &scene->meshlets[p->base_meshlet + delta]);
        if (status != ZMS_OK) return status;
    }
    return ZMS_OK;
}

static bool stage_buffers(const stage *s)
{
#if SIZE_MAX <= UINT32_MAX
    if (s->mesh->triangle_count > SIZE_MAX / (3 * sizeof(uint32_t)) ||
        s->mesh->position_count > SIZE_MAX / sizeof(zms_vec3) ||
        s->buffer->vertex_count > SIZE_MAX / sizeof(uint32_t) ||
        s->buffer->triangle_count > SIZE_MAX / sizeof(uint32_t)) return false;
#endif
    return s->buffer->vertex_count <= s->buffer->vertex_capacity &&
           s->buffer->triangle_count <= s->buffer->triangle_capacity &&
           (!s->mesh->triangle_count || (s->mesh->positions && s->mesh->indices));
}

static bool stage_valid(stage *s, const zms_scene *scene, uint32_t id)
{
    /* Empty wave validates the shared view/instance contract without culling. */
    if (!s->mesh || !s->buffer || !scene || !scene->instances || id >= scene->instance_count ||
        !stage_buffers(s)) return false;
#if SIZE_MAX <= UINT32_MAX
    if (scene->instance_count > SIZE_MAX / sizeof(zms_instance)) return false;
#endif
    s->instance = &scene->instances[id];
    zms_task_payload empty;
    zms_cull_stats stats;
    return zms_task_cull_wave(s->view, scene, id, s->instance->first_meshlet, 0, &empty, &stats) == ZMS_OK;
}

zms_status zms_mesh_stage_emit(const zms_view *view, const zms_scene *scene,
    const zms_indexed_mesh *mesh, const zms_meshlet_buffer *buffer,
    const zms_task_payload *payload, zms_mesh_result *out)
{
    if (!out) return ZMS_INVALID;
    *out = (zms_mesh_result){0};
    stage s = {.view = view, .mesh = mesh, .buffer = buffer,
               .result.vertex_checksum = UINT64_C(14695981039346656037),
               .result.triangle_checksum = UINT64_C(14695981039346656037)};
    if (!payload || !stage_valid(&s, scene, payload->instance_id)) return ZMS_INVALID;
    zms_status status = emit_payload(&s, scene, payload);
    if (status == ZMS_OK) *out = s.result;
    return status;
}

static zms_status check_reference(const stage *s, uint32_t *missing)
{
    uint32_t count = 0;
    for (uint32_t t = 0; t < s->mesh->triangle_count; ++t) {
        if (s->seen[t] || (s->enabled && !s->enabled[t])) continue;
        const uint32_t *ids = s->mesh->indices + (size_t)3*t;
        clip_vertex p[3];
        for (unsigned k = 0; k < 3; ++k)
            if (!transform(s, ids[k], &p[k])) return ZMS_INVALID;
        if (visible(s, ids, p)) ++count;
    }
    *missing = count;
    return count ? ZMS_MISMATCH : ZMS_OK;
}

zms_status zms_verify_parity(const zms_view *view, const zms_scene *scene,
    const zms_indexed_mesh *mesh, const zms_meshlet_buffer *buffer,
    const zms_task_payload *payloads, size_t payload_count, uint32_t instance_id,
    const uint8_t *reference_enabled, uint8_t *seen, uint32_t *missing)
{
    if (!missing) return ZMS_INVALID;
    *missing = 0;
    stage s = {.view = view, .mesh = mesh, .buffer = buffer, .seen = seen, .enabled = reference_enabled};
    if (!stage_valid(&s, scene, instance_id) || payload_count > SIZE_MAX / sizeof(*payloads) ||
        (payload_count && !payloads) ||
        (mesh->triangle_count && !seen)) return ZMS_INVALID;
    if (mesh->triangle_count) memset(seen, 0, mesh->triangle_count);
    for (size_t j = 0; j < payload_count; ++j) {
        if (payloads[j].instance_id >= scene->instance_count) return ZMS_INVALID;
        if (payloads[j].instance_id != instance_id) continue;
        zms_status status = emit_payload(&s, scene, &payloads[j]);
        if (status != ZMS_OK) return status;
    }
    return check_reference(&s, missing);
}
