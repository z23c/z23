/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmeshlet/zmeshlet.h"

#include <float.h>
#include <math.h>
#include <stddef.h>

/* Double intermediates cover differences and squared cross products even
 * for finite binary32 coordinates at opposite ends of the range. */
struct vec { double x, y, z; };

static struct vec point(struct zmsh_vec3 p)
{
    return (struct vec){p.x, p.y, p.z};
}

static struct vec load3(const float v[3])
{
    return (struct vec){v[0], v[1], v[2]};
}

static void store3(float v[3], struct vec p)
{
    v[0] = (float)p.x;
    v[1] = (float)p.y;
    v[2] = (float)p.z;
}

static bool finite3(struct vec p)
{
    return isfinite(p.x) && isfinite(p.y) && isfinite(p.z);
}

static struct vec sub(struct vec a, struct vec b)
{
    return (struct vec){a.x - b.x, a.y - b.y, a.z - b.z};
}

static struct vec scale(struct vec v, double s)
{
    return (struct vec){v.x * s, v.y * s, v.z * s};
}

static double dot(struct vec a, struct vec b)
{
    return fma(a.x, b.x, fma(a.y, b.y, a.z * b.z));
}

static double length(struct vec v)
{
    return sqrt(dot(v, v));
}

static struct vec normal(struct vec a, struct vec b, struct vec c)
{
    struct vec u = sub(b, a), v = sub(c, a);
    struct vec n = {u.y*v.z - u.z*v.y, u.z*v.x - u.x*v.z, u.x*v.y - u.y*v.x};
    double len = length(n);
    return len > 0 ? scale(n, 1 / len) : (struct vec){0};
}

static bool sphere(struct zmsh_meshlet *m, const struct vec *points)
{
    struct vec lo = points[0], hi = lo;
    for (uint32_t i = 1; i < m->vert_count; ++i) {
        struct vec p = points[i];
        lo = (struct vec){fmin(lo.x, p.x), fmin(lo.y, p.y), fmin(lo.z, p.z)};
        hi = (struct vec){fmax(hi.x, p.x), fmax(hi.y, p.y), fmax(hi.z, p.z)};
    }
    store3(m->bounds_center, scale(sub(lo, scale(hi, -1)), 0.5));
    struct vec center = load3(m->bounds_center);
    double radius = 0;
    for (uint32_t i = 0; i < m->vert_count; ++i)
        radius = fmax(radius, length(sub(points[i], center)));
    if (radius > FLT_MAX) return false;
    m->bounds_radius = (float)radius;
    if (m->bounds_radius < radius)
        m->bounds_radius = nextafterf(m->bounds_radius, FLT_MAX);
    return true;
}

static void cone(struct zmsh_meshlet *m, const struct vec *points, const uint8_t *local)
{
    struct vec normals[ZMESHLET_MAX_TRIS], sum = {0};
    store3(m->cone_apex, load3(m->bounds_center));
    m->cone_cutoff = 1;
    for (uint32_t i = 0; i < m->tri_count; ++i) {
        const uint8_t *t = local + 3*i;
        normals[i] = normal(points[t[0]], points[t[1]], points[t[2]]);
        sum = sub(sum, scale(normals[i], -1));
    }
    double len = length(sum);
    if (len == 0) return;
    struct vec axis = scale(sum, 1 / len);
    double cosine = 1;
    for (uint32_t i = 0; i < m->tri_count; ++i)
        cosine = fmin(cosine, dot(axis, normals[i]));
    if (cosine <= 0) return;
    store3(m->cone_axis, axis);
    m->cone_cutoff = (float)sqrt(1 - cosine*cosine);
}

struct cluster {
    uint32_t ids[ZMESHLET_MAX_VERTS], verts, tris;
    uint8_t local[3 * ZMESHLET_MAX_TRIS];
};

/* Commit the counts only after all three corners fit. */
static bool append(struct cluster *c, const uint32_t *tri, uint32_t limit)
{
    uint32_t n = c->verts;
    for (uint32_t j = 0; j < 3; ++j) {
        uint32_t k = 0;
        while (k < n && c->ids[k] != tri[j]) ++k;
        if (k == n) {
            if (n == limit) return false;
            c->ids[n++] = tri[j];
        }
        c->local[3*c->tris + j] = (uint8_t)k;
    }
    c->verts = n;
    ++c->tris;
    return true;
}

struct output {
    struct zmsh_meshlet *mesh;
    uint32_t *ids;
    uint8_t *local;
    uint32_t meshes, verts, bytes;
};

static bool emit(struct output *o, const struct cluster *c, const struct zmsh_vec3 *pos)
{
    struct zmsh_meshlet m = {
        .vert_offset = o->verts, .vert_count = c->verts,
        .tri_offset = o->bytes, .tri_count = c->tris, .parent_error = FLT_MAX
    };
    if (!c->verts) return false;
    struct vec points[ZMESHLET_MAX_VERTS];
    for (uint32_t i = 0; i < c->verts; ++i)
        points[i] = point(pos[c->ids[i]]);
    if (!sphere(&m, points)) return false;
    cone(&m, points, c->local);
    for (uint32_t i = 0; i < c->verts; ++i) o->ids[o->verts++] = c->ids[i];
    for (uint32_t i = 0; i < 3*c->tris; ++i) o->local[o->bytes++] = c->local[i];
    o->mesh[o->meshes++] = m;
    return true;
}

static bool valid_input(const struct zmsh_vec3 *p, uint32_t n, const uint32_t *idx,
                        uint32_t size, uint32_t verts, uint32_t tris)
{
    if (!p || !idx || !n || !size || size % 3 || verts < 3 ||
        verts > ZMESHLET_MAX_VERTS || !tris || tris > ZMESHLET_MAX_TRIS) return false;
    for (uint32_t i = 0; i < n; ++i)
        if (!finite3(point(p[i]))) return false;
    for (uint32_t i = 0; i < size; ++i)
        if (idx[i] >= n) return false;
    return true;
}

static bool pack(struct output *o, const struct zmsh_vec3 *positions, const uint32_t *indices,
                 uint32_t index_count, uint32_t max_verts, uint32_t max_tris,
                 uint32_t meshlet_cap, uint32_t vert_idx_cap)
{
    while (o->bytes < index_count) {
        struct cluster c = {0};
        while (c.tris < max_tris && 3*c.tris < index_count - o->bytes &&
               append(&c, indices + o->bytes + 3*c.tris, max_verts)) {}
        if (o->meshes == meshlet_cap || c.verts > vert_idx_cap - o->verts ||
            !emit(o, &c, positions)) return false;
    }
    return true;
}

static void clear_output(struct output *o)
{
    while (o->meshes) o->mesh[--o->meshes] = (struct zmsh_meshlet){0};
    while (o->verts) o->ids[--o->verts] = 0;
    while (o->bytes) o->local[--o->bytes] = 0;
}

bool zmsh_build_meshlets(const struct zmsh_vec3 *positions, uint32_t vert_count,
    const uint32_t *indices, uint32_t index_count, uint32_t max_verts, uint32_t max_tris,
    struct zmsh_meshlet *out_meshlets, uint32_t meshlet_cap,
    uint32_t *out_vert_indices, uint32_t vert_idx_cap,
    uint8_t *out_local_tris, uint32_t local_tri_cap,
    uint32_t *out_meshlet_count, uint32_t *out_vert_idx_count, uint32_t *out_local_tri_count)
{
    if (out_meshlet_count) *out_meshlet_count = 0;
    if (out_vert_idx_count) *out_vert_idx_count = 0;
    if (out_local_tri_count) *out_local_tri_count = 0;
    if (!out_meshlet_count || !out_vert_idx_count || !out_local_tri_count ||
        !out_meshlets || !out_vert_indices || !out_local_tris || local_tri_cap < index_count)
        return false;
    if (!valid_input(positions, vert_count, indices, index_count, max_verts, max_tris))
        return false;
    struct output o = {out_meshlets, out_vert_indices, out_local_tris, 0, 0, 0};
    if (!pack(&o, positions, indices, index_count, max_verts, max_tris, meshlet_cap, vert_idx_cap)) {
        clear_output(&o);
        return false;
    }
    *out_meshlet_count = o.meshes;
    *out_vert_idx_count = o.verts;
    *out_local_tri_count = o.bytes;
    return true;
}

static bool valid_view(const struct zmsh_frustum *f, struct zmsh_vec3 camera)
{
    if (!f || !finite3(point(camera))) return false;
    for (unsigned i = 0; i < 6; ++i) {
        struct vec n = load3(f->planes[i]);
        if (!finite3(n) || !isfinite(f->planes[i][3]) || dot(n, n) == 0)
            return false;
    }
    return true;
}

static bool valid_bounds(const struct zmsh_meshlet *m)
{
    return finite3(load3(m->bounds_center)) && isfinite(m->bounds_radius) &&
           m->bounds_radius >= 0 && finite3(load3(m->cone_apex)) &&
           finite3(load3(m->cone_axis)) && isfinite(m->cone_cutoff) &&
           m->cone_cutoff >= 0 && (m->cone_cutoff >= 1 || length(load3(m->cone_axis)) > 0);
}

static bool visible(const struct zmsh_meshlet *m, const struct zmsh_frustum *f,
                    struct vec direction, double distance)
{
    for (unsigned i = 0; i < 6; ++i) {
        struct vec n = load3(f->planes[i]);
        double d = dot(n, load3(m->bounds_center)) + f->planes[i][3];
        if (d < -m->bounds_radius * length(n)) return false;
    }
    if (m->cone_cutoff >= 1 || distance == 0) return true;
    struct vec axis = load3(m->cone_axis);
    return dot(direction, axis) < distance * m->cone_cutoff;
}

bool zmsh_cull_meshlet(const struct zmsh_meshlet *m, const struct zmsh_frustum *frustum,
    struct zmsh_vec3 camera_pos, bool *out_visible)
{
    if (!out_visible) return false;
    *out_visible = false;
    if (!m || !valid_view(frustum, camera_pos) || !valid_bounds(m)) return false;
    struct vec dir = sub(load3(m->bounds_center), point(camera_pos));
    *out_visible = visible(m, frustum, dir, length(dir));
    return true;
}

static bool drawable(const struct zmsh_meshlet *m)
{
    return valid_bounds(m) && isfinite(m->lod_error) && isfinite(m->parent_error) &&
           m->lod_error >= 0 && m->parent_error >= m->lod_error &&
           m->tri_count && m->tri_count <= ZMESHLET_MAX_TRIS &&
           m->vert_count && m->vert_count <= ZMESHLET_MAX_VERTS &&
           m->tri_offset <= UINT32_MAX - 3*m->tri_count &&
           m->vert_offset <= UINT32_MAX - m->vert_count;
}

static bool selected(const struct zmsh_meshlet *m, struct zmsh_vec3 camera,
                     double projection, double tolerance, const struct zmsh_frustum *f)
{
    struct vec dir = sub(load3(m->bounds_center), point(camera));
    double distance = length(dir);
    /* Cross multiply so a coincident camera selects zero-error leaves. */
    double threshold = tolerance * distance;
    return m->lod_error * projection <= threshold &&
           m->parent_error * projection > threshold && visible(m, f, dir, distance);
}

bool zmsh_select_lod_cut(const struct zmsh_meshlet *meshlets, uint32_t count,
    struct zmsh_vec3 camera_pos, float proj_scale, float max_pixel_error,
    const struct zmsh_frustum *frustum, struct zmsh_indirect_cmd *out_cmds,
    uint32_t cmd_cap, uint32_t *out_cmd_count)
{
    if (!out_cmd_count) return false;
    *out_cmd_count = 0;
    if (!meshlets || !out_cmds || !valid_view(frustum, camera_pos) ||
        !isfinite(proj_scale) || proj_scale <= 0 || !isfinite(max_pixel_error) ||
        max_pixel_error < 0) return false;
    uint32_t n = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const struct zmsh_meshlet *m = &meshlets[i];
        if (!drawable(m)) goto fail;
        if (!selected(m, camera_pos, proj_scale, max_pixel_error, frustum)) continue;
        if (n == cmd_cap) goto fail;
        out_cmds[n++] = (struct zmsh_indirect_cmd){
            3*m->tri_count, 1, m->tri_offset, m->vert_offset, i
        };
    }
    *out_cmd_count = n;
    return true;
fail:
    while (n) out_cmds[--n] = (struct zmsh_indirect_cmd){0};
    return false;
}
