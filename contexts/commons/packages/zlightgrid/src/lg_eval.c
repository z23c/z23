/* SPDX-License-Identifier: Apache-2.0 */
#include "zlg_internal.h"

static bool valid_fields(const zlg_light *l) {
    if (!l || !valid_vec(l->position) || !valid_vec(l->end) || !valid_vec(l->axis))
        return false;
    if (!positive(l->range) || !positive(l->softening) || !(l->lumens >= 0 && l->lumens <= 1e30))
        return false;
    if (!isfinite(l->inner_cos) || !isfinite(l->outer_cos) || !isfinite(l->radius))
        return false;
    return true;
}
bool zlg_valid_light(const zlg_light *l) {
    if (!valid_fields(l))
        return false;
    switch (l->type) {
    case ZLG_POINT:
        return true;
    case ZLG_SPOT:
        return positive(length(l->axis)) && l->outer_cos >= 0 && l->inner_cos > l->outer_cos &&
               l->inner_cos <= 1;
    case ZLG_SPHERE:
    case ZLG_TUBE:
        return positive(l->radius);
    default:
        return false;
    }
}
double zlg_attenuation(double d, double range, double softening) {
    if (!(d >= 0 && d < range) || !positive(range) || !positive(softening))
        return 0;
    double u = d / range;
    double window = (1 - u) * (1 + u) * (1 + u * u);
    return window * window / (d * d + softening * softening);
}
static zlg_vec source(const zlg_light *l, zlg_vec p) {
    if (l->type != ZLG_TUBE)
        return l->position;
    zlg_vec segment = sub(l->end, l->position);
    double span = length(segment);
    if (span < 1e-150)
        return l->position;
    // Project from the nearer endpoint to preserve small offsets on long tubes.
    zlg_vec axis = mul(segment, 1 / span);
    double a = dot(sub(p, l->position), axis), b = dot(sub(l->end, p), axis);
    if (a <= 0)
        return l->position;
    if (b <= 0)
        return l->end;
    return a < b ? add(l->position, mul(axis, a)) : sub(l->end, mul(axis, b));
}
static double intensity(const zlg_light *l, zlg_vec delta, double d) {
    const double pi = 3.14159265358979323846;
    if (l->type != ZLG_SPOT)
        return l->lumens / (4 * pi);
    double cosine = d > 0 ? dot(delta, mul(l->axis, 1 / length(l->axis))) / d : 1;
    double t = clamp((cosine - l->outer_cos) / (l->inner_cos - l->outer_cos), 0, 1);
    // Integrating smoothstep over the transition gives half its solid angle.
    double omega = pi * ((1 - l->inner_cos) + (1 - l->outer_cos));
    return l->lumens * t * t * (3 - 2 * t) / omega;
}
static void area(zlg_sample *s, zlg_vec delta, zlg_vec ray, double d, double radius,
                 double roughness) {
    zlg_vec toward = sub(mul(ray, fmax(0, dot(delta, ray))), delta);
    double gap = length(toward);
    if (gap > 0)
        s->representative = add(s->representative, mul(toward, fmin(1, radius / gap)));
    double alpha = roughness * roughness;
    double broadened = fmin(1, alpha + 0.5 * radius / fmax(radius, d));
    double ratio = alpha / broadened;
    s->specular_scale = ratio * ratio;
}
bool zlg_evaluate(const zlg_light *l, zlg_vec p, zlg_vec reflection, double roughness,
                  zlg_sample *out) {
    if (!out)
        return false;
    *out = (zlg_sample){0};
    if (!zlg_valid_light(l) || !valid_vec(p) || !valid_vec(reflection) ||
        !positive(length(reflection)) || !(roughness > 0 && roughness <= 1))
        return false;
    zlg_vec center = source(l, p), delta = sub(p, center);
    double d = length(delta);
    out->illuminance = intensity(l, delta, d) * zlg_attenuation(d, l->range, l->softening);
    out->representative = center;
    out->specular_scale = 1;
    if (l->type == ZLG_SPHERE || l->type == ZLG_TUBE)
        area(out, mul(delta, -1), mul(reflection, 1 / length(reflection)), d, l->radius, roughness);
    return true;
}
