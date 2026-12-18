/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvkm_internal.h"

struct plane { double coeff[4], scale[4]; };
struct eye { struct zvkm_vec position; double error; bool valid; };

static void extract_planes(const float matrix[16], struct plane planes[6])
{
    for (unsigned p = 0; p < 6; ++p) {
        struct plane plane;
        for (unsigned i = 0; i < 4; ++i) {
            double col[] = {matrix[i], matrix[i+4], matrix[i+8], matrix[i+12]};
            plane.coeff[i] = zvkm_clip_distance(col, p);
            plane.scale[i] = p == 4 ? fabs(col[2]) : fabs(col[3]) + fabs(col[p/2]);
        }
        double len = zvkm_len((struct zvkm_vec){plane.coeff[0], plane.coeff[1], plane.coeff[2]});
        if (len > 0)
            for (unsigned i = 0; i < 4; ++i) {
                plane.coeff[i] /= len;
                plane.scale[i] /= len;
            }
        planes[p] = plane;
    }
}

static bool outside(const struct plane planes[6], const struct zvkm_meshlet *meshlet)
{
    for (unsigned p = 0; p < 6; ++p) {
        double distance = planes[p].coeff[3], scale = planes[p].scale[3];
        for (unsigned i = 0; i < 3; ++i) {
            distance += planes[p].coeff[i] * meshlet->center[i];
            scale += planes[p].scale[i] * (fabs(meshlet->center[i])+meshlet->radius);
        }
        if (distance < -meshlet->radius - 128*DBL_EPSILON*scale)
            return true;
    }
    return false;
}

/* Solve the projective eye from the X, Y and W rows. A negative
 * determinant makes a world front face positive in framebuffer area. */
static struct eye perspective_eye(const struct zvkm_camera *camera)
{
    const float *m = camera->view_proj;
    struct zvkm_vec x = zvkm_vec(m), y = zvkm_vec(m+4), w = zvkm_vec(m+12);
    struct zvkm_vec a = zvkm_cross(y, w), b = zvkm_cross(w, x), c = zvkm_cross(x, y);
    double det = zvkm_dot(x, a), volume = zvkm_len(x)*zvkm_len(y)*zvkm_len(w);
    if (det >= -128*DBL_EPSILON*volume)
        return (struct eye){0};

    struct zvkm_vec eye = zvkm_vec(camera->position);
    struct zvkm_clip residual = zvkm_transform(m, eye);
    struct zvkm_vec correction = zvkm_add(zvkm_scale(a, residual.coord[0]),
        zvkm_add(zvkm_scale(b, residual.coord[1]), zvkm_scale(c, residual.coord[3])));
    double scale = (zvkm_len(a)*fabs(m[3]) + zvkm_len(b)*fabs(m[7]) +
        zvkm_len(c)*fabs(m[15]) + volume*zvkm_len(eye)) / fabs(det);
    double error = zvkm_len(correction)/fabs(det) + 512*DBL_EPSILON*scale*volume/fabs(det);
    return (struct eye){eye, error, true};
}

static bool backfacing(struct eye eye, const struct zvkm_meshlet *meshlet)
{
    if (!eye.valid || meshlet->cone_cutoff >= 1.0f || (meshlet->flags & ZVKMS_TWO_SIDED))
        return false;
    struct zvkm_vec axis = zvkm_vec(meshlet->cone_axis);
    struct zvkm_vec delta = zvkm_sub(zvkm_vec(meshlet->center), eye.position);
    double distance = zvkm_len(delta);
    double threshold = meshlet->cone_cutoff*distance + meshlet->radius;
    double error = 2*eye.error + 128*DBL_EPSILON*(distance + zvkm_len(eye.position));
    return zvkm_dot(delta, axis) > (threshold + error)*zvkm_len(axis);
}

static bool bounds_valid(const struct zvkm_meshlet *meshlet)
{
    return zvkm_geometry_valid(meshlet) && zvkm_finite(meshlet->center, 3) &&
        isfinite(meshlet->radius) && meshlet->radius >= 0 &&
        zvkm_finite(meshlet->cone_axis, 3) && meshlet->cone_cutoff >= 0 &&
        meshlet->cone_cutoff <= 1 && zvkm_len(zvkm_vec(meshlet->cone_axis)) > 0;
}

static bool camera_valid(const struct zvkm_camera *camera, const struct zvkm_hiz_pyramid *hiz)
{
    return camera && zvkm_pixels(camera->width, camera->height) &&
        zvkm_finite(camera->view_proj, 16) && zvkm_finite(camera->position, 3) &&
        (!hiz || zvkm_hiz_valid(hiz, camera->width, camera->height));
}

static bool dispatch_buffers(const struct zvkm_meshlet *meshlets, uint32_t count,
    const struct zvkm_camera *camera, const struct zvkm_hiz_pyramid *hiz,
    struct zvkm_task_payload *payloads, uint32_t groups,
    struct zvkm_indirect_cmd *cmd, struct zvkm_cull_stats *stats)
{
    const struct zvkm_span spans[] = {
        {meshlets, count * sizeof(*meshlets)}, {camera, sizeof(*camera)},
        {hiz, hiz ? sizeof(*hiz) : 0},
        {hiz ? hiz->storage : nullptr, hiz ? hiz->texel_count * sizeof(*hiz->storage) : 0},
        {payloads, groups * sizeof(*payloads)}, {cmd, sizeof(*cmd)}, {stats, sizeof(*stats)},
    };
    return zvkm_disjoint(spans, 7);
}

static void compact(struct zvkm_task_payload *payload, struct zvkm_cull_stats *stats,
                    const struct zvkm_meshlet *meshlets, uint32_t start, uint32_t end,
                    const struct plane planes[6], struct eye eye,
                    const struct zvkm_camera *camera, const struct zvkm_hiz_pyramid *hiz)
{
    *payload = (struct zvkm_task_payload){0};
    for (uint32_t index = start; index < end; ++index) {
        const struct zvkm_meshlet *meshlet = meshlets + index;
        if (outside(planes, meshlet))
            ++stats->frustum_culled;
        else if (backfacing(eye, meshlet))
            ++stats->cone_culled;
        else if (hiz && zvkm_hiz_occluded(hiz, camera->view_proj, meshlet))
            ++stats->hiz_culled;
        else
            payload->meshlet_ids[payload->count++] = index;
    }
    stats->emitted += payload->count;
}

enum zcontract_err zvkm_task_dispatch(
    const struct zvkm_meshlet *meshlets, uint32_t meshlet_count,
    const struct zvkm_camera *camera, const struct zvkm_hiz_pyramid *hiz,
    struct zvkm_task_payload *payloads, size_t payload_capacity,
    struct zvkm_indirect_cmd *cmd, struct zvkm_cull_stats *stats)
{
    if (meshlet_count > ZVKMS_MAX_MESHLETS || sizeof(*meshlets) > SIZE_MAX / (meshlet_count ? meshlet_count : 1))
        return ZCONTRACT_OUT_OF_RANGE;
    uint32_t groups = (meshlet_count + ZVKMS_TASK_LANES - 1) / ZVKMS_TASK_LANES;
    if (groups > payload_capacity)
        return ZCONTRACT_CAPACITY;
    if (!camera_valid(camera, hiz) ||
        !dispatch_buffers(meshlets, meshlet_count, camera, hiz, payloads, groups, cmd, stats))
        return ZCONTRACT_INVALID_ARG;
    for (uint32_t i = 0; i < meshlet_count; ++i)
        if (!bounds_valid(meshlets+i))
            return ZCONTRACT_INVALID_ARG;

    struct plane planes[6];
    extract_planes(camera->view_proj, planes);
    struct eye eye = perspective_eye(camera);
    struct zvkm_cull_stats counts = {.tested = meshlet_count};
    for (uint32_t group = 0; group < groups; ++group) {
        uint32_t start = group * ZVKMS_TASK_LANES;
        uint32_t end = start + ZVKMS_TASK_LANES;
        compact(payloads+group, &counts, meshlets, start, end < meshlet_count ? end : meshlet_count,
                planes, eye, camera, hiz);
    }
    *cmd = (struct zvkm_indirect_cmd){groups, 1, 1};
    *stats = counts;
    return ZCONTRACT_OK;
}
