/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvkm_internal.h"

struct sphere { struct zvkm_vec center; double radius2; };

static struct sphere through(const struct zvkm_vec *p, unsigned count)
{
    if (!count)
        return (struct sphere){.radius2 = -1};
    struct zvkm_vec delta = {0};
    if (count == 2)
        delta = zvkm_scale(zvkm_sub(p[1], p[0]), 0.5);
    if (count >= 3) {
        struct zvkm_vec a = zvkm_sub(p[1], p[0]), b = zvkm_sub(p[2], p[0]);
        struct zvkm_vec n = zvkm_cross(a, b);
        double denom = zvkm_dot(n, n);
        if (!denom)
            return (struct sphere){.radius2 = -1};
        struct zvkm_vec offset = zvkm_add(zvkm_scale(zvkm_cross(b, n), zvkm_dot(a, a)),
                                         zvkm_scale(zvkm_cross(n, a), zvkm_dot(b, b)));
        delta = zvkm_scale(offset, 0.5 / denom);
        if (count == 4) {
            struct zvkm_vec c = zvkm_sub(p[3], p[0]);
            double t = zvkm_dot(n, c);
            if (fabs(t) <= 16*DBL_EPSILON*zvkm_len(n)*zvkm_len(c))
                return (struct sphere){.radius2 = -1};
            delta = zvkm_add(delta, zvkm_scale(n, (0.5*zvkm_dot(c, c) - zvkm_dot(delta, c)) / t));
        }
    }
    return (struct sphere){zvkm_add(p[0], delta), zvkm_dot(delta, delta)};
}

static double radius2_at(struct zvkm_vec center, const struct zvkm_vec *p, unsigned count)
{
    double radius2 = 0;
    for (unsigned i = 0; i < count; ++i) {
        struct zvkm_vec delta = zvkm_sub(p[i], center);
        radius2 = fmax(radius2, zvkm_dot(delta, delta));
    }
    return radius2;
}

static struct sphere support_sphere(const struct zvkm_vec *points, unsigned count)
{
    struct sphere result = through(points, count);
    if (result.radius2 >= 0 || !count)
        return result;
    result = (struct sphere){points[0], radius2_at(points[0], points, count)};
    for (unsigned mask = 1; mask < (1u << count) - 1; ++mask) {
        struct zvkm_vec subset[4];
        unsigned used = 0;
        for (unsigned i = 0; i < count; ++i)
            if (mask & (1u << i))
                subset[used++] = points[i];
        struct sphere candidate = through(subset, used);
        if (candidate.radius2 < 0)
            continue;
        candidate.radius2 = radius2_at(candidate.center, points, count);
        if (candidate.radius2 < result.radius2)
            result = candidate;
    }
    return result;
}

static struct sphere enclose(const struct zvkm_vec *points, unsigned count,
                             struct zvkm_vec support[4], unsigned used)
{
    if (!count || used == 4)
        return support_sphere(support, used);
    struct sphere sphere = enclose(points, count-1, support, used);
    struct zvkm_vec delta = zvkm_sub(points[count-1], sphere.center);
    if (zvkm_dot(delta, delta) <= sphere.radius2 * (1 + 32*DBL_EPSILON))
        return sphere;
    support[used] = points[count-1];
    return enclose(points, count-1, support, used+1);
}

static float round_up(double value)
{
    float rounded = (float)value;
    return rounded < value ? nextafterf(rounded, INFINITY) : rounded;
}

static bool sphere_bounds(struct zvkm_meshlet *meshlet)
{
    struct zvkm_vec points[ZVKMS_MAX_VERTS], support[4];
    uint32_t state = 0x7f4a7c15u;
    for (uint32_t i = 0; i < meshlet->vertex_count; ++i) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        uint32_t index = state % (i+1);
        if (index != i)
            points[i] = points[index];
        points[index] = zvkm_vec(meshlet->vertices[i]);
    }
    struct sphere sphere = enclose(points, meshlet->vertex_count, support, 0);
    const double center[] = {sphere.center.x, sphere.center.y, sphere.center.z};
    for (unsigned i = 0; i < 3; ++i)
        meshlet->center[i] = (float)fmax(meshlet->vertex_min[i],
                                        fmin(meshlet->vertex_max[i], center[i]));
    double radius = sqrt(radius2_at(zvkm_vec(meshlet->center), points, meshlet->vertex_count));
    if (!isfinite(radius) || radius > FLT_MAX)
        return false;
    meshlet->radius = round_up(radius);
    return true;
}

static bool normals_and_indices(struct zvkm_meshlet *meshlet,
                                struct zvkm_vec normals[ZVKMS_MAX_PRIMS],
                                struct zvkm_vec *sum)
{
    for (uint32_t i = 0; i < meshlet->primitive_count; ++i) {
        const uint8_t *idx = meshlet->indices[i];
        struct zvkm_vec a = zvkm_vec(meshlet->vertices[idx[0]]);
        struct zvkm_vec b = zvkm_vec(meshlet->vertices[idx[1]]);
        struct zvkm_vec c = zvkm_vec(meshlet->vertices[idx[2]]);
        struct zvkm_vec normal = zvkm_cross(zvkm_sub(b, a), zvkm_sub(c, a));
        double length = zvkm_len(normal);
        if (!length)
            return false;
        normals[i] = zvkm_scale(normal, 1.0 / length);
        *sum = zvkm_add(*sum, normals[i]);
        meshlet->packed_indices[i] = (uint32_t)idx[0] |
            ((uint32_t)idx[1] << 6) | ((uint32_t)idx[2] << 12);
    }
    return true;
}

static void cone_bounds(struct zvkm_meshlet *meshlet, struct zvkm_vec sum,
                        const struct zvkm_vec normals[ZVKMS_MAX_PRIMS])
{
    meshlet->cone_cutoff = 1;
    meshlet->cone_axis[2] = 1;
    struct zvkm_vec center = zvkm_vec(meshlet->center);
    for (unsigned i = 0; i < 3; ++i)
        meshlet->cone_apex[i] = meshlet->center[i];
    double length = zvkm_len(sum);
    if (length <= 32*DBL_EPSILON)
        return;
    struct zvkm_vec axis = zvkm_scale(sum, 1.0 / length);
    meshlet->cone_axis[0] = (float)axis.x;
    meshlet->cone_axis[1] = (float)axis.y;
    meshlet->cone_axis[2] = (float)axis.z;
    axis = zvkm_vec(meshlet->cone_axis);
    axis = zvkm_scale(axis, 1.0 / zvkm_len(axis));
    double sine = 0, travel = 0;
    double min_cosine = 1;
    for (uint32_t i = 0; i < meshlet->primitive_count; ++i) {
        double cosine = zvkm_dot(axis, normals[i]);
        if (cosine <= 32*DBL_EPSILON)
            return;
        min_cosine = fmin(min_cosine, cosine);
        sine = fmax(sine, zvkm_len(zvkm_cross(axis, normals[i])));
        struct zvkm_vec corner = zvkm_vec(meshlet->vertices[meshlet->indices[i][0]]);
        travel = fmax(travel, zvkm_dot(zvkm_sub(center, corner), normals[i]) / cosine);
    }
    struct zvkm_vec apex = zvkm_sub(center, zvkm_scale(axis, travel));
    /* Leave room for the rounding of the stored apex at each face plane. */
    double padding = 4*FLT_EPSILON*(zvkm_len(center)+travel)/min_cosine;
    apex = zvkm_sub(apex, zvkm_scale(axis, padding));
    if (fabs(apex.x) > FLT_MAX || fabs(apex.y) > FLT_MAX || fabs(apex.z) > FLT_MAX)
        return;
    meshlet->cone_apex[0] = (float)apex.x;
    meshlet->cone_apex[1] = (float)apex.y;
    meshlet->cone_apex[2] = (float)apex.z;
    apex = zvkm_vec(meshlet->cone_apex);
    for (uint32_t i = 0; i < meshlet->primitive_count; ++i) {
        struct zvkm_vec corner = zvkm_vec(meshlet->vertices[meshlet->indices[i][0]]);
        if (zvkm_dot(zvkm_sub(apex, corner), normals[i]) > 0)
            return;
    }
    meshlet->cone_cutoff = round_up(fmin(1.0, sine + 32*DBL_EPSILON));
}

static void quantize(struct zvkm_meshlet *meshlet)
{
    for (unsigned axis = 0; axis < 3; ++axis) {
        float lo = meshlet->vertices[0][axis], hi = lo;
        for (uint32_t i = 1; i < meshlet->vertex_count; ++i) {
            lo = fminf(lo, meshlet->vertices[i][axis]);
            hi = fmaxf(hi, meshlet->vertices[i][axis]);
        }
        meshlet->vertex_min[axis] = lo;
        meshlet->vertex_max[axis] = hi;
        if (lo == hi)
            continue;
        for (uint32_t i = 0; i < meshlet->vertex_count; ++i) {
            double fraction = ((double)meshlet->vertices[i][axis] - lo) / ((double)hi - lo);
            meshlet->unorm_vertices[i][axis] = (uint16_t)floor(fraction * 65535.0 + 0.5);
        }
    }
}

enum zcontract_err zvkm_compute_meshlet_bounds(
    const float (*vertices)[3], uint32_t vertex_count,
    const uint8_t (*indices)[3], uint32_t primitive_count, uint32_t flags,
    struct zvkm_meshlet *out)
{
    if (!vertex_count || vertex_count > ZVKMS_MAX_VERTS ||
        !primitive_count || primitive_count > ZVKMS_MAX_PRIMS)
        return ZCONTRACT_OUT_OF_RANGE;
    const struct zvkm_span spans[] = {
        {vertices, vertex_count * sizeof(*vertices)},
        {indices, primitive_count * sizeof(*indices)}, {out, sizeof(*out)},
    };
    if (!zvkm_disjoint(spans, 3))
        return ZCONTRACT_INVALID_ARG;
    struct zvkm_meshlet meshlet = {
        .vertex_count = vertex_count, .primitive_count = primitive_count, .flags = flags,
    };
    for (uint32_t i = 0; i < vertex_count; ++i)
        for (unsigned j = 0; j < 3; ++j)
            meshlet.vertices[i][j] = vertices[i][j];
    for (uint32_t i = 0; i < primitive_count; ++i)
        for (unsigned j = 0; j < 3; ++j)
            meshlet.indices[i][j] = indices[i][j];
    struct zvkm_vec normals[ZVKMS_MAX_PRIMS], sum = {0};
    if (!zvkm_geometry_valid(&meshlet) || !normals_and_indices(&meshlet, normals, &sum))
        return ZCONTRACT_INVALID_ARG;
    quantize(&meshlet);
    if (!sphere_bounds(&meshlet))
        return ZCONTRACT_OUT_OF_RANGE;
    cone_bounds(&meshlet, sum, normals);
    *out = meshlet;
    return ZCONTRACT_OK;
}
