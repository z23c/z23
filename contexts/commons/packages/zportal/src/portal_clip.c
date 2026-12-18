/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Eye-plane Sutherland-Hodgman clipping and NDC bounding rectangles.
 */
#include "zprt_internal.h"

#include <float.h>

typedef struct clip_point {
    double x, y, w;
} clip_point;

bool zprt_finite_rect(const zprt_rect *r)
{
    return isfinite(r->min_x) && isfinite(r->min_y) && isfinite(r->max_x) &&
           isfinite(r->max_y);
}

bool zprt_rect_ordered(const zprt_rect *r)
{
    return r->min_x < r->max_x && r->min_y < r->max_y;
}

double zprt_box_distance(const zprt_aabb *b, zprt_vec3 p)
{
    double dx = fmax(fmax((double)b->min.x - p.x, (double)p.x - b->max.x), 0);
    double dy = fmax(fmax((double)b->min.y - p.y, (double)p.y - b->max.y), 0);
    double dz = fmax(fmax((double)b->min.z - p.z, (double)p.z - b->max.z), 0);
    return sqrt(dx * dx + dy * dy + dz * dz);
}

bool zprt_camera_valid(const zprt_camera *cam)
{
    for (int i = 0; i < 16; i++)
        if (!isfinite(cam->view_proj[i]))
            return false;
    const float *m = cam->view_proj;
    if (m[12] == 0.0f && m[13] == 0.0f && m[14] == 0.0f)
        return false;
    return zprt_finite3(cam->eye) && isfinite(cam->near_margin) &&
           cam->near_margin > 0.0f && zprt_finite_rect(&cam->viewport) &&
           zprt_rect_ordered(&cam->viewport);
}

static clip_point to_clip(const float m[16], zprt_vec3 p)
{
    double x = p.x, y = p.y, z = p.z;
    return (clip_point){
        m[0] * x + m[1] * y + m[2] * z + m[3],
        m[4] * x + m[5] * y + m[6] * z + m[7],
        m[12] * x + m[13] * y + m[14] * z + m[15]};
}

/* Smallest w treated as in front of the eye. It is relative to the largest
 * |w| of the points, so scaling the matrix changes nothing, and it is always
 * positive, so every kept point divides safely. */
static double eye_w_min(const clip_point *p, uint32_t n)
{
    double top = 0;
    for (uint32_t i = 0; i < n; i++)
        top = fmax(top, fabs(p[i].w));
    return fmax(top * ZPRT_W_REL, DBL_MIN);
}

/* out must hold 2 * n points. */
static uint32_t clip_eye_plane(const clip_point *in, uint32_t n,
                               clip_point *out)
{
    uint32_t count = 0;
    double w_min = eye_w_min(in, n);
    for (uint32_t i = 0; i < n; i++) {
        clip_point a = in[i], b = in[(i + 1) % n];
        bool ain = a.w >= w_min, bin = b.w >= w_min;
        if (ain)
            out[count++] = a;
        if (ain == bin)
            continue;
        double t = (w_min - a.w) / (b.w - a.w);
        out[count++] = (clip_point){a.x + t * (b.x - a.x),
                                    a.y + t * (b.y - a.y), w_min};
    }
    return count;
}

/* Intersect the padded bounds of clipped points with parent. */
static bool bound_points(const clip_point *p, uint32_t n,
                         const zprt_rect *parent, zprt_rect *out)
{
    double lx = INFINITY, ly = INFINITY, hx = -INFINITY, hy = -INFINITY;
    for (uint32_t i = 0; i < n; i++) {
        double x = p[i].x / p[i].w, y = p[i].y / p[i].w;
        lx = fmin(lx, x), hx = fmax(hx, x);
        ly = fmin(ly, y), hy = fmax(hy, y);
    }
    if (n == 0)
        return false;
    zprt_rect r = {
        (float)fmax(lx - ZPRT_RECT_PAD, parent->min_x),
        (float)fmax(ly - ZPRT_RECT_PAD, parent->min_y),
        (float)fmin(hx + ZPRT_RECT_PAD, parent->max_x),
        (float)fmin(hy + ZPRT_RECT_PAD, parent->max_y)};
    if (!zprt_rect_ordered(&r))
        return false;
    *out = r;
    return true;
}

bool zprt_project_unchecked(const zprt_camera *cam, const zprt_portal *portal,
                            const zprt_rect *parent, zprt_rect *out)
{
    /* Standing in the doorway: projection is singular, keep everything. */
    if (zprt_box_distance(&portal->bounds, cam->eye) <= cam->near_margin) {
        *out = *parent;
        return true;
    }
    clip_point in[ZPRT_MAX_VERTS], clipped[2 * ZPRT_MAX_VERTS];
    for (uint32_t i = 0; i < portal->desc.vert_count; i++)
        in[i] = to_clip(cam->view_proj, portal->desc.verts[i]);
    uint32_t n = clip_eye_plane(in, portal->desc.vert_count, clipped);
    return bound_points(clipped, n, parent, out);
}

zprt_status zprt_project_portal(const zprt_camera *cam,
                                const zprt_portal *portal,
                                const zprt_rect *parent, zprt_rect *rect_out,
                                bool *visible_out)
{
    if (!cam || !portal || !parent || !rect_out || !visible_out)
        return ZPRT_ERR_ARG;
    if (!zprt_camera_valid(cam))
        return ZPRT_ERR_CAMERA;
    if (!zprt_finite_rect(parent))
        return ZPRT_ERR_NONFINITE;
    if (portal->desc.vert_count < ZPRT_MIN_VERTS ||
        portal->desc.vert_count > ZPRT_MAX_VERTS)
        return ZPRT_ERR_GEOMETRY;
    *visible_out = zprt_project_unchecked(cam, portal, parent, rect_out);
    return ZPRT_OK;
}

zprt_status zprt_aabb_visible(const zprt_camera *cam, const zprt_rect *rect,
                              const zprt_aabb *box, bool *visible_out)
{
    if (!cam || !rect || !box || !visible_out)
        return ZPRT_ERR_ARG;
    if (!zprt_camera_valid(cam))
        return ZPRT_ERR_CAMERA;
    if (!zprt_finite_rect(rect) || !zprt_finite_box(box))
        return ZPRT_ERR_NONFINITE;
    if (!zprt_box_ordered(box))
        return ZPRT_ERR_GEOMETRY;
    clip_point c[8];
    uint32_t front = 0;
    for (uint32_t i = 0; i < 8; i++) {
        zprt_vec3 v = {(i & 1) ? box->max.x : box->min.x,
                       (i & 2) ? box->max.y : box->min.y,
                       (i & 4) ? box->max.z : box->min.z};
        c[i] = to_clip(cam->view_proj, v);
    }
    double w_min = eye_w_min(c, 8);
    for (uint32_t i = 0; i < 8; i++)
        front += c[i].w >= w_min;
    zprt_rect unused;
    if (front == 8)
        *visible_out = bound_points(c, 8, rect, &unused);
    else /* straddling the eye plane stays visible */
        *visible_out = front != 0;
    return ZPRT_OK;
}
