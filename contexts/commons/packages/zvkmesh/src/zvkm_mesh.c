/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvkm_internal.h"

#define CLIP_VERTICES 12u

struct screen_point { double x, y, depth; };
struct frame {
    uint32_t *vis;
    float *depth;
    uint32_t width, height;
};

static struct zvkm_clip intersect(struct zvkm_clip inside, struct zvkm_clip outside,
                                  double di, double do_, unsigned plane)
{
    struct zvkm_clip result;
    double denom = di - do_;
    for (unsigned i = 0; i < 4; ++i)
        result.coord[i] = (di * outside.coord[i] - do_ * inside.coord[i]) / denom;
    if (plane < 4)
        result.coord[plane/2] = plane % 2 ? result.coord[3] : -result.coord[3];
    else
        result.coord[2] = plane == 4 ? 0 : result.coord[3];
    return result;
}

static unsigned clip_plane(const struct zvkm_clip *src, unsigned count,
                            struct zvkm_clip *dst, unsigned plane)
{
    unsigned used = 0;
    struct zvkm_clip prev = src[count-1];
    double dp = zvkm_clip_distance(prev.coord, plane);
    for (unsigned i = 0; i < count; ++i) {
        struct zvkm_clip next = src[i];
        double dn = zvkm_clip_distance(next.coord, plane);
        if (dp > 0 && dn < 0)
            dst[used++] = intersect(prev, next, dp, dn, plane);
        if (dp < 0 && dn > 0)
            dst[used++] = intersect(next, prev, dn, dp, plane);
        if (dn >= 0)
            dst[used++] = next;
        prev = next;
        dp = dn;
    }
    return used;
}

static bool front_face(const struct zvkm_clip p[3])
{
    struct zvkm_vec a = {p[0].coord[0], p[0].coord[1], p[0].coord[3]};
    struct zvkm_vec b = {p[1].coord[0], p[1].coord[1], p[1].coord[3]};
    struct zvkm_vec c = {p[2].coord[0], p[2].coord[1], p[2].coord[3]};
    return zvkm_dot(a, zvkm_cross(zvkm_sub(b, a), zvkm_sub(c, a))) > 0;
}

static unsigned project(struct zvkm_clip tri[3], struct screen_point screen[CLIP_VERTICES],
                         const struct frame *frame)
{
    struct zvkm_clip poly[2][CLIP_VERTICES] = {{tri[0], tri[1], tri[2]}};
    unsigned count = 3;
    for (unsigned p = 0; p < 6; ++p) {
        count = clip_plane(poly[p%2], count, poly[1-p%2], p);
        if (count < 3)
            return 0;
    }
    unsigned used = 0;
    for (unsigned i = 0; i < count; ++i) {
        const double *v = poly[0][i].coord;
        if (v[3] <= 0)
            continue;
        screen[used++] = (struct screen_point){
            fmax(0, fmin(1, v[0]/v[3]*0.5 + 0.5))*frame->width,
            fmax(0, fmin(1, v[1]/v[3]*0.5 + 0.5))*frame->height,
            fmax(0, fmin(1, v[2]/v[3])),
        };
    }
    return used;
}

static bool top_left(struct screen_point a, struct screen_point b)
{
    return b.y < a.y || (b.y == a.y && b.x > a.x);
}

static double edge(struct screen_point a, struct screen_point b, double x, double y)
{
    /* Canonical endpoint order gives reversed shared edges opposite signs
     * even when their floating point evaluations are close to zero. */
    bool reverse = top_left(a, b);
    struct screen_point start = reverse ? b : a, end = reverse ? a : b;
    double value = (end.x-start.x)*(y-start.y) - (end.y-start.y)*(x-start.x);
    return reverse ? -value : value;
}

static bool inside_edge(double value, struct screen_point a, struct screen_point b)
{
    return value > 0 || (value == 0 && top_left(a, b));
}

static double min3(double a, double b, double c)
{
    return fmin(a, fmin(b, c));
}

static double max3(double a, double b, double c)
{
    return fmax(a, fmax(b, c));
}

static void sample(const struct frame *frame, const struct screen_point p[3],
                    uint32_t x, uint32_t y, uint32_t id, double area)
{
    double a = edge(p[1], p[2], x+0.5, y+0.5), b = edge(p[2], p[0], x+0.5, y+0.5);
    double c = edge(p[0], p[1], x+0.5, y+0.5);
    if (!inside_edge(a, p[1], p[2]) || !inside_edge(b, p[2], p[0]) ||
        !inside_edge(c, p[0], p[1]))
        return;
    double z = (a*p[0].depth + b*p[1].depth + c*p[2].depth)/area;
    float depth = (float)fmax(min3(p[0].depth, p[1].depth, p[2].depth),
                             fmin(max3(p[0].depth, p[1].depth, p[2].depth), z));
    size_t index = (size_t)y*frame->width + x;
    if (depth < frame->depth[index] ||
        (depth == frame->depth[index] && id < frame->vis[index])) {
        frame->vis[index] = id;
        frame->depth[index] = depth;
    }
}

static void rasterize(const struct frame *frame, struct screen_point p[3], uint32_t id)
{
    double area = edge(p[0], p[1], p[2].x, p[2].y);
    if (area == 0)
        return;
    if (area < 0) {
        struct screen_point tmp = p[1];
        p[1] = p[2];
        p[2] = tmp;
        area = -area;
    }
    uint32_t xmin = (uint32_t)floor(min3(p[0].x, p[1].x, p[2].x));
    uint32_t ymin = (uint32_t)floor(min3(p[0].y, p[1].y, p[2].y));
    uint32_t xmax = (uint32_t)ceil(max3(p[0].x, p[1].x, p[2].x));
    uint32_t ymax = (uint32_t)ceil(max3(p[0].y, p[1].y, p[2].y));
    for (uint32_t y = ymin; y < ymax; ++y)
        for (uint32_t x = xmin; x < xmax; ++x)
            sample(frame, p, x, y, id, area);
}

static void shade(const struct frame *frame, const struct zvkm_meshlet *meshlet,
                   uint32_t id, const float mvp[16])
{
    struct zvkm_clip vertices[ZVKMS_MAX_VERTS];
    for (uint32_t i = 0; i < meshlet->vertex_count; ++i)
        vertices[i] = zvkm_transform(mvp, zvkm_vec(meshlet->vertices[i]));
    for (uint32_t i = 0; i < meshlet->primitive_count; ++i) {
        const uint8_t *v = meshlet->indices[i];
        struct zvkm_clip tri[3] = {vertices[v[0]], vertices[v[1]], vertices[v[2]]};
        if (!(meshlet->flags & ZVKMS_TWO_SIDED) && !front_face(tri))
            continue;
        struct screen_point screen[CLIP_VERTICES];
        unsigned count = project(tri, screen, frame);
        for (unsigned j = 2; j < count; ++j) {
            struct screen_point fan[3] = {screen[0], screen[j-1], screen[j]};
            rasterize(frame, fan, ((id+1) << 8) | i);
        }
    }
}

static bool payloads_valid(const struct zvkm_task_payload *payloads,
                            uint32_t groups, uint32_t meshlets)
{
    if (!payloads)
        return groups == 0;
    if (groups != (meshlets + ZVKMS_TASK_LANES-1)/ZVKMS_TASK_LANES)
        return false;
    for (uint32_t g = 0; g < groups; ++g) {
        const struct zvkm_task_payload *payload = payloads + g;
        uint32_t start = g * ZVKMS_TASK_LANES;
        if (payload->count > ZVKMS_TASK_LANES)
            return false;
        for (uint32_t j = 0; j < payload->count; ++j) {
            uint32_t id = payload->meshlet_ids[j];
            if (id < start || id >= start+ZVKMS_TASK_LANES || id >= meshlets ||
                (j && id <= payload->meshlet_ids[j-1]))
                return false;
        }
    }
    return true;
}

static bool shade_inputs_valid(const struct zvkm_meshlet *meshlets, uint32_t meshlet_count,
    const struct zvkm_task_payload *payloads, uint32_t group_count, const float mvp[16],
    uint32_t *visbuf, float *depthbuf, size_t pixels)
{
    const struct zvkm_span spans[] = {
        {meshlets, meshlet_count * sizeof(*meshlets)}, {payloads, group_count * sizeof(*payloads)},
        {mvp, 16 * sizeof(*mvp)}, {visbuf, pixels * sizeof(*visbuf)},
        {depthbuf, pixels * sizeof(*depthbuf)},
    };
    if (!zvkm_disjoint(spans, 5) || !zvkm_finite(mvp, 16) ||
        !payloads_valid(payloads, group_count, meshlet_count))
        return false;
    for (uint32_t i = 0; i < meshlet_count; ++i)
        if (!zvkm_geometry_valid(meshlets+i))
            return false;
    for (size_t i = 0; i < pixels; ++i)
        if (!zvkm_depth_valid(depthbuf[i]))
            return false;
    return true;
}

enum zcontract_err zvkm_mesh_shade_visbuf(
    const struct zvkm_meshlet *meshlets, uint32_t meshlet_count,
    const struct zvkm_task_payload *payloads, uint32_t group_count,
    const float mvp[16], uint32_t width, uint32_t height,
    uint32_t *visbuf, float *depthbuf, size_t pixel_capacity)
{
    size_t pixels = zvkm_pixels(width, height);
    if (!pixels || meshlet_count > ZVKMS_MAX_MESHLETS ||
        sizeof(*meshlets) > SIZE_MAX / (meshlet_count ? meshlet_count : 1) ||
        group_count > (ZVKMS_MAX_MESHLETS+ZVKMS_TASK_LANES-1)/ZVKMS_TASK_LANES)
        return ZCONTRACT_OUT_OF_RANGE;
    if (pixels > pixel_capacity)
        return ZCONTRACT_CAPACITY;
    if (!shade_inputs_valid(meshlets, meshlet_count, payloads, group_count, mvp,
                            visbuf, depthbuf, pixels))
        return ZCONTRACT_INVALID_ARG;

    struct frame frame = {visbuf, depthbuf, width, height};
    if (!payloads)
        for (uint32_t i = 0; i < meshlet_count; ++i)
            shade(&frame, meshlets+i, i, mvp);
    for (uint32_t g = 0; g < group_count; ++g)
        for (uint32_t j = 0; j < payloads[g].count; ++j) {
            uint32_t id = payloads[g].meshlet_ids[j];
            shade(&frame, meshlets+id, id, mvp);
        }
    return ZCONTRACT_OK;
}
