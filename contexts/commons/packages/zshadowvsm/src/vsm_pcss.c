// SPDX-License-Identifier: Apache-2.0
#include "zvsm_internal.h"
#include <float.h>

typedef struct {
    double radius, weight, lit, mean;
    size_t count;
} footprint;

static bool geometry(const zvsm_query *q)
{
    return q && q->depth && q->x < q->width && q->y < q->height &&
           q->count / q->width >= q->height && q->count <= SIZE_MAX / sizeof(double);
}

static bool bias(const zvsm_query *q, double *out)
{
    zvsm_vec n;
    if (!unit(q->normal, &n) || n.z == 0 || !(q->constant_bias >= 0) || !(q->slope_scale >= 0) ||
        !(q->texel > 0) || !isfinite(q->texel))
        return false;
    /* Maximum absolute receiver-plane depth derivative per texel. */
    double slope = fmax(fabs(q->normal.x), fabs(q->normal.y)) / fabs(q->normal.z);
    *out = q->constant_bias + q->slope_scale * q->texel * slope;
    return isfinite(*out);
}

static bool sample_depth(footprint *f, double depth, double threshold, double weight)
{
    if (!isfinite(depth) || depth <= 0)
        return false;
    f->weight += weight;
    if (depth >= threshold)
        f->lit += weight;
    else {
        ++f->count;
        f->mean += (depth - f->mean) / f->count;
    }
    return true;
}

/* Fractional boundary coverage gives continuous changes in filter width. */
static bool gather(const zvsm_query *q, double threshold, footprint *f)
{
    double r = f->radius;
    uint32_t left = (uint32_t)fmax(0, floor(q->x - r));
    uint32_t top = (uint32_t)fmax(0, floor(q->y - r));
    uint32_t right = (uint32_t)fmin(q->width - 1, ceil(q->x + r));
    uint32_t bottom = (uint32_t)fmin(q->height - 1, ceil(q->y + r));
    for (uint32_t y = top; y <= bottom; ++y) {
        double wy = fmin(1, r + 1 - fabs((double)y - q->y));
        for (uint32_t x = left; x <= right; ++x) {
            double wx = fmin(1, r + 1 - fabs((double)x - q->x));
            if (!sample_depth(f, q->depth[(size_t)y * q->width + x], threshold, wx * wy))
                return false;
        }
    }
    return true;
}

typedef enum { PCSS_PERSPECTIVE, PCSS_DIRECTIONAL } light_kind;

/* Full penumbra width in world units. source is the light's world size for a
 * perspective light and its angular diameter in radians for a directional one. */
static bool penumbra_width(light_kind kind, double source, double receiver, double blocker,
                           double *out)
{
    if (kind == PCSS_DIRECTIONAL) {
        /* Only the separation matters: the depth origin is arbitrary. */
        *out = source * (receiver - blocker);
    } else {
        /* Depths are distances from the light; refuse a near-zero divisor. */
        if (!(blocker >= DBL_MIN))
            return false;
        *out = source * (receiver - blocker) / blocker;
    }
    return isfinite(*out);
}

static bool evaluate(const zvsm_query *q, light_kind kind, double source, zvsm_result *out)
{
    zvsm_result v = {.visibility = 1};
    if (!out || !geometry(q) || !(q->receiver > 0) || !isfinite(q->receiver) || !(source >= 0) ||
        !isfinite(source) || !bias(q, &v.bias))
        return false;
    double threshold = q->receiver - v.bias;
    footprint search = {.radius = q->search_radius};
    if (!gather(q, threshold, &search))
        return false;
    if (search.count) {
        v.blocker = search.mean;
        v.blockers = search.count;
        if (!penumbra_width(kind, source, q->receiver, v.blocker, &v.penumbra))
            return false;
        footprint filter = {.radius = 0.5 * v.penumbra / q->texel};
        if (!isfinite(filter.radius) || !gather(q, threshold, &filter))
            return false;
        v.visibility = filter.lit / filter.weight;
    }
    *out = v;
    return true;
}

bool zvsm_pcss(const zvsm_query *q, zvsm_result *out)
{
    return q && evaluate(q, PCSS_PERSPECTIVE, q->light_size, out);
}

bool zvsm_pcss_directional(const zvsm_query *q, double angular_diameter, zvsm_result *out)
{
    return evaluate(q, PCSS_DIRECTIONAL, angular_diameter, out);
}
