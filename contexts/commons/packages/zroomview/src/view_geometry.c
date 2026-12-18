/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "view_internal.h"

#include <float.h>

static bool pack(float *out, double value)
{
    if (!isfinite(value) || fabs(value) > FLT_MAX)
        return false;
    *out = (float)value;
    return true;
}

static bool multiply(const float a[16], const float b[16], float out[16])
{
    for (unsigned c = 0; c < 4; ++c)
        for (unsigned r = 0; r < 4; ++r) {
            double sum = 0;
            for (unsigned k = 0; k < 4; ++k)
                sum += (double)a[k * 4 + r] * b[c * 4 + k];
            if (!pack(&out[c * 4 + r], sum))
                return false;
        }
    return true;
}

bool zrv_prepare(zrv_pass *pass, const zrv_camera *camera, zrv_visibility *vis)
{
    pass->camera = *camera;
    zrender_camera *m = &pass->camera.matrices;
    if (!multiply(m->proj, m->view, m->view_proj) ||
        !zrender_frustum_from_vp(&vis->frustum, m->view_proj))
        return false;
    vis->portal = (zprt_camera){.eye = camera->eye, .near_margin = camera->near_margin,
                               .viewport = camera->viewport};
    for (unsigned r = 0; r < 4; ++r)
        for (unsigned c = 0; c < 4; ++c)
            vis->portal.view_proj[r * 4 + c] = m->view_proj[c * 4 + r];
    return true;
}

bool zrv_oblique_clip(const zref_matrix *projection, zref_plane camera_plane,
                      zref_matrix *out)
{
    zref_matrix clipped;
    if (!out || !(camera_plane.d < 0) || !zref_oblique(projection, camera_plane, &clipped))
        return false;
    *out = clipped;
    return true;
}

double zrv_dot(zref_vec a, zref_vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

double zrv_side(zref_plane p, zprt_vec3 v)
{
    return zrv_dot(p.n, (zref_vec){v.x, v.y, v.z}) + p.d;
}

zref_vec zrv_cross_edges(zprt_vec3 a, zprt_vec3 b, zprt_vec3 c)
{
    zref_vec u = {(double)b.x - a.x, (double)b.y - a.y, (double)b.z - a.z};
    zref_vec v = {(double)c.x - a.x, (double)c.y - a.y, (double)c.z - a.z};
    return (zref_vec){u.y * v.z - u.z * v.y, u.z * v.x - u.x * v.z,
                      u.x * v.y - u.y * v.x};
}

static bool unit_plane(zref_plane *p)
{
    double scale = fmax(fabs(p->n.x), fmax(fabs(p->n.y), fabs(p->n.z)));
    if (!(scale > 0) || !isfinite(scale))
        return false;
    zref_vec n = {p->n.x / scale, p->n.y / scale, p->n.z / scale};
    double length = sqrt(zrv_dot(n, n));
    *p = (zref_plane){{n.x / length, n.y / length, n.z / length},
                    scale < 1 ? (p->d / length) / scale : (p->d / scale) / length};
    return isfinite(length) && isfinite(p->d);
}

bool zrv_front(zref_plane p, zprt_vec3 eye)
{
    return unit_plane(&p) && zrv_side(p, eye) > 0;
}

static void extend(zprt_aabb *b, zprt_vec3 v)
{
    b->min = (zprt_vec3){fminf(b->min.x, v.x), fminf(b->min.y, v.y), fminf(b->min.z, v.z)};
    b->max = (zprt_vec3){fmaxf(b->max.x, v.x), fmaxf(b->max.y, v.y), fmaxf(b->max.z, v.z)};
}

bool zrv_reflector_portal(const zrv_reflector *r, zprt_portal *out)
{
    zref_plane p = r->plane;
    if (!unit_plane(&p))
        return false;
    *out = (zprt_portal){.desc.vert_count = 4, .bounds = {r->quad[0], r->quad[0]}};
    double winding = zrv_dot(p.n, zrv_cross_edges(r->quad[0], r->quad[1], r->quad[2]));
    for (unsigned i = 0; i < 4; ++i) {
        zprt_vec3 v = r->quad[i];
        double scale = fabs(v.x) + fabs(v.y) + fabs(v.z) + fabs(p.d);
        double turn = zrv_dot(p.n, zrv_cross_edges(v, r->quad[(i + 1) % 4], r->quad[(i + 2) % 4]));
        if (!(fabs(zrv_side(p, v)) <= 8 * FLT_EPSILON * scale) || !(turn * winding > 0))
            return false;
        out->desc.verts[i] = v;
        extend(&out->bounds, v);
    }
    return true;
}

static bool reflected_eye(const zref_matrix *mirror, zprt_vec3 eye, zprt_vec3 *out)
{
    float p[3];
    for (unsigned r = 0; r < 3; ++r) {
        const double *m = mirror->m[r];
        if (!pack(&p[r], m[0] * eye.x + m[1] * eye.y + m[2] * eye.z + m[3]))
            return false;
    }
    *out = (zprt_vec3){p[0], p[1], p[2]};
    return true;
}

bool zrv_reflected(const zrv_camera *parent, const float base_projection[16],
                   zref_plane plane, zprt_rect rect, zrv_camera *out)
{
    zref_matrix mirror, projection, clipped;
    if (!unit_plane(&plane) || !zref_mirror(plane, &mirror))
        return false;

    *out = *parent;
    out->viewport = rect;
    float reflection[16], *view = out->matrices.view;
    for (unsigned r = 0; r < 4; ++r)
        for (unsigned c = 0; c < 4; ++c) {
            projection.m[r][c] = base_projection[c * 4 + r];
            if (!pack(&reflection[c * 4 + r], mirror.m[r][c]))
                return false;
        }
    if (!multiply(parent->matrices.view, reflection, view) ||
        !reflected_eye(&mirror, parent->eye, &out->eye))
        return false;

    /* The inverse transpose of the rigid view rotates the normal.
     * Its translated plane offset is the signed distance at the new eye. */
    zref_plane camera_plane = {
        {zrv_dot(plane.n, (zref_vec){view[0], view[4], view[8]}),
         zrv_dot(plane.n, (zref_vec){view[1], view[5], view[9]}),
         zrv_dot(plane.n, (zref_vec){view[2], view[6], view[10]})},
        zrv_side(plane, out->eye)
    };
    if (!zrv_oblique_clip(&projection, camera_plane, &clipped))
        return false;
    for (unsigned r = 0; r < 4; ++r)
        for (unsigned c = 0; c < 4; ++c)
            if (!pack(&out->matrices.proj[c * 4 + r], clipped.m[r][c]))
                return false;
    return true;
}

static zprt_vec3 interpolate(zprt_vec3 a, zprt_vec3 b, double t)
{
    return (zprt_vec3){(float)((1 - t) * a.x + t * b.x),
                       (float)((1 - t) * a.y + t * b.y),
                       (float)((1 - t) * a.z + t * b.z)};
}

/* Each original edge can contribute an endpoint and one intersection. */
static unsigned clip_polygon(const zprt_portal *p, zref_plane plane, zprt_vec3 *verts)
{
    if (!unit_plane(&plane))
        return 0;
    unsigned count = 0, n = p->desc.vert_count;
    for (unsigned i = 0; i < n; ++i) {
        zprt_vec3 a = p->desc.verts[i], b = p->desc.verts[(i + 1) % n];
        double x = zrv_side(plane, a), y = zrv_side(plane, b);
        if (x >= 0)
            verts[count++] = a;
        if ((x < 0 && y > 0) || (x > 0 && y < 0))
            verts[count++] = interpolate(a, b, x / (x - y));
    }
    return count;
}

static bool project_vertices(const zrv_visibility *vis, const zprt_rect *parent,
                             const zprt_vec3 *verts, unsigned count, zprt_rect *rect)
{
    if (count < 3)
        return false;
    zprt_portal p = {.desc.vert_count = count, .bounds = {verts[0], verts[0]}};
    for (unsigned i = 0; i < count; ++i) {
        p.desc.verts[i] = verts[i];
        extend(&p.bounds, verts[i]);
    }
    bool seen;
    return zprt_project_portal(&vis->portal, &p, parent, rect, &seen) == ZPRT_OK && seen;
}

bool zrv_project(const zrv_visibility *vis, const zprt_portal *portal,
                 const zprt_rect *parent, zprt_rect *rect)
{
    const float *vp = vis->portal.view_proj;
    zref_plane far = {{(double)vp[12] - vp[8], (double)vp[13] - vp[9],
                       (double)vp[14] - vp[10]}, (double)vp[15] - vp[11]};
    bool inside = false;
    for (unsigned i = 0; i < portal->desc.vert_count; ++i)
        inside |= zrv_side(far, portal->desc.verts[i]) >= 0;
    if (!inside)
        return false;
    if (!vis->clip) {
        bool seen;
        return zprt_project_portal(&vis->portal, portal, parent, rect, &seen) == ZPRT_OK && seen;
    }

    zprt_vec3 verts[2 * ZPRT_MAX_VERTS];
    unsigned n = clip_polygon(portal, *vis->clip, verts);
    if (n <= ZPRT_MAX_VERTS)
        return project_vertices(vis, parent, verts, n, rect);

    bool seen = false;
    for (unsigned i = 1; i + 1 < n; ++i) {
        zprt_vec3 triangle[3] = {verts[0], verts[i], verts[i + 1]};
        zprt_rect other;
        if (!project_vertices(vis, parent, triangle, 3, &other))
            continue;
        *rect = seen ? (zprt_rect){fminf(rect->min_x, other.min_x), fminf(rect->min_y, other.min_y),
                                   fmaxf(rect->max_x, other.max_x), fmaxf(rect->max_y, other.max_y)}
                     : other;
        seen = true;
    }
    return seen;
}

bool zrv_box_visible(const zrv_visibility *vis, const zprt_rect *rect, zprt_aabb box)
{
    float min[3] = {box.min.x, box.min.y, box.min.z}, max[3] = {box.max.x, box.max.y, box.max.z};
    bool seen;
    return zrender_frustum_test_aabb(&vis->frustum, min, max) != ZRENDER_CULL_OUT &&
           zprt_aabb_visible(&vis->portal, rect, &box, &seen) == ZPRT_OK && seen;
}
