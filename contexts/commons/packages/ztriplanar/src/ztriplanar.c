/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztriplanar/ztriplanar.h"

#include <float.h>
#include <math.h>

typedef struct zcontract_vec3d vec3;

/* The V direction is fixed. Flip U with the face so U cross V faces out. */
static const unsigned u_axis[] = {ZTP_Z, ZTP_X, ZTP_X};
static const unsigned v_axis[] = {ZTP_Y, ZTP_Z, ZTP_Y};
static const double u_dir[] = {-1.0, 1.0, 1.0};
static const double v_dir[] = {1.0, -1.0, 1.0};

static bool finite_vec(const vec3 *v)
{
    return v && isfinite(v->x) && isfinite(v->y) && isfinite(v->z);
}

static vec3 add(vec3 a, vec3 b)
{
    return (vec3){a.x + b.x, a.y + b.y, a.z + b.z};
}

static vec3 scale(vec3 v, double k)
{
    return (vec3){v.x * k, v.y * k, v.z * k};
}

static double dot(vec3 a, vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static double max_abs(vec3 v)
{
    return fmax(fabs(v.x), fmax(fabs(v.y), fabs(v.z)));
}

static vec3 normalized(vec3 v, double peak)
{
    vec3 scaled = {v.x / peak, v.y / peak, v.z / peak};
    return scale(scaled, 1.0 / sqrt(dot(scaled, scaled)));
}

static bool unit_vec(const vec3 *v, vec3 *out)
{
    if (!finite_vec(v))
        return false;
    double peak = max_abs(*v);
    if (peak == 0.0)
        return false;
    *out = normalized(*v, peak);
    return true;
}

static double face_sign(double coordinate)
{
    return coordinate >= 0.0 ? 1.0 : -1.0;
}

static double power_weight(double component, double peak, double sharpness)
{
    /* Guard the ratio before dividing, even when both values are subnormal. */
    int component_exp, peak_exp, ratio_exp, minimum_exp;
    (void)frexp(DBL_MIN, &minimum_exp);
    double a = frexp(component, &component_exp);
    double b = frexp(peak, &peak_exp);
    double fraction = frexp(a / b, &ratio_exp);
    int exponent = component_exp - peak_exp + ratio_exp;
    if (exponent < minimum_exp)
        return 0.0;
    double ratio = ldexp(fraction, exponent);
    if (ratio == 0.0 || ratio == 1.0)
        return ratio;
    if (ratio < 0x1p-32 && sharpness * log2(ratio) < log2(DBL_MIN))
        return 0.0;
    return pow(ratio, sharpness);
}

bool ztp_weights(const vec3 *normal, double sharpness, ztp_weight_set *out)
{
    if (!out || !(sharpness >= 1.0 && sharpness <= 32.0) || !finite_vec(normal))
        return false;
    double peak = max_abs(*normal);
    if (peak == 0.0)
        return false;

    ztp_weight_set weights;
    double sum = 0.0;
    const double components[] = {normal->x, normal->y, normal->z};
    for (unsigned i = 0; i < ZTP_AXES; ++i) {
        weights.axis[i] = power_weight(fabs(components[i]), peak, sharpness);
        sum += weights.axis[i];
    }
    for (unsigned i = 0; i < ZTP_AXES; ++i)
        weights.axis[i] = weights.axis[i] < DBL_MIN * sum ? 0.0 : weights.axis[i] / sum;
    *out = weights;
    return true;
}

static bool scaled_uv_fits(double coordinate, double tiling)
{
    if (tiling <= 1.0)
        return true;
    double magnitude = fabs(coordinate);
    double limit = DBL_MAX / tiling;
    return magnitude < limit ||
           (magnitude == limit && fma(magnitude, tiling, -DBL_MAX) <= 0.0);
}

bool ztp_project_uv(const vec3 *position, const vec3 *normal,
                    double tiling_per_m, ztp_projection *out)
{
    if (!out || !finite_vec(position) || !finite_vec(normal) ||
        max_abs(*normal) == 0.0 || !isfinite(tiling_per_m) || tiling_per_m <= 0.0)
        return false;

    ztp_projection result;
    const double p[] = {position->x, position->y, position->z};
    const double n[] = {normal->x, normal->y, normal->z};
    for (unsigned i = 0; i < ZTP_AXES; ++i) {
        double du[ZTP_AXES] = {0}, dv[ZTP_AXES] = {0};
        unsigned u = u_axis[i], v = v_axis[i];
        if (!scaled_uv_fits(p[u], tiling_per_m) || !scaled_uv_fits(p[v], tiling_per_m))
            return false;
        du[u] = tiling_per_m * u_dir[i] * face_sign(n[i]);
        dv[v] = tiling_per_m * v_dir[i];
        ztp_uv uv = {p[u] * du[u], p[v] * dv[v]};
        result.axis[i] = (ztp_plane){uv, {du[0], du[1], du[2]}, {dv[0], dv[1], dv[2]}};
    }
    *out = result;
    return true;
}

static bool valid_mode(ztp_normal_mode mode)
{
    return mode == ZTP_WHITEOUT || mode == ZTP_RNM || mode == ZTP_UDN;
}

static bool valid_sample(vec3 s)
{
    if (!finite_vec(&s) || s.z <= 0.0 || max_abs(s) > 1.000001)
        return false;
    return fabs(sqrt(dot(s, s)) - 1.0) <= 1e-6;
}

static vec3 along_axis(unsigned axis, double value)
{
    double c[ZTP_AXES] = {0};
    c[axis] = value;
    return (vec3){c[0], c[1], c[2]};
}

static vec3 lateral_normal(unsigned axis, double sign, vec3 sample)
{
    vec3 u = along_axis(u_axis[axis], u_dir[axis] * sign * sample.x);
    vec3 v = along_axis(v_axis[axis], v_dir[axis] * sample.y);
    return add(u, v);
}

typedef struct { vec3 value; int exponent; } scaled_vec;

static scaled_vec scaled_vector(vec3 v, int exponent)
{
    double peak = max_abs(v);
    if (peak == 0.0)
        return (scaled_vec){0};
    int shift;
    (void)frexp(peak, &shift);
    return (scaled_vec){{ldexp(v.x, -shift), ldexp(v.y, -shift), ldexp(v.z, -shift)},
                         exponent + shift};
}

static scaled_vec weighted_slope(vec3 tangent, double w, double strength, double z,
                                 double tiling_per_m)
{
    double peak = max_abs(tangent);
    if (peak == 0.0 || w == 0.0 || strength == 0.0)
        return (scaled_vec){0};
    int ew, es, et, ez, eu;
    double mw = frexp(w, &ew), ms = frexp(strength, &es);
    double mt = frexp(peak, &et), mz = frexp(z, &ez);
    vec3 direction = {tangent.x / peak, tangent.y / peak, tangent.z / peak};
    double mu = frexp(tiling_per_m, &eu);
    return scaled_vector(scale(direction, mw * ms * mt * mu / mz), ew + es + et + eu - ez);
}

static scaled_vec add_scaled(scaled_vec a, scaled_vec b)
{
    if (max_abs(a.value) == 0.0)
        return b;
    if (max_abs(b.value) == 0.0)
        return a;
    int exponent = a.exponent > b.exponent ? a.exponent : b.exponent;
    vec3 x = scale(a.value, ldexp(1.0, a.exponent - exponent));
    vec3 y = scale(b.value, ldexp(1.0, b.exponent - exponent));
    return scaled_vector(add(x, y), exponent);
}

static vec3 tangent_projection(vec3 n, vec3 v)
{
    return add(v, scale(n, -dot(v, n)));
}

/* Add the largest terms first, rescaling after cancellation so a surviving
 * weaker slope and the base geometry remain representable. */
static vec3 blend_slopes(vec3 n, const ztp_weight_set *weights, const vec3 samples[ZTP_AXES],
                         const double strength[ZTP_AXES], double tiling_per_m,
                         ztp_normal_mode mode)
{
    const double components[] = {n.x, n.y, n.z};
    scaled_vec terms[ZTP_AXES + 1];
    terms[0] = scaled_vector(n, 0);
    for (unsigned i = 0; i < ZTP_AXES; ++i) {
        vec3 lateral = lateral_normal(i, face_sign(components[i]), samples[i]);
        double z = mode == ZTP_WHITEOUT ? samples[i].z : 1.0;
        scaled_vec term = weighted_slope(tangent_projection(n, lateral), weights->axis[i],
                                         strength[i], z, tiling_per_m);
        unsigned j = i + 1;
        while (j > 0 && terms[j - 1].exponent < term.exponent) {
            terms[j] = terms[j - 1];
            --j;
        }
        terms[j] = term;
    }
    scaled_vec result = terms[0];
    for (unsigned i = 1; i <= ZTP_AXES; ++i)
        result = add_scaled(result, terms[i]);
    return result.value;
}

static vec3 blend(vec3 n, const ztp_weight_set *weights, const vec3 samples[ZTP_AXES],
                  const double strength[ZTP_AXES], double tiling_per_m, ztp_normal_mode mode)
{
    vec3 unit;
    if (mode != ZTP_RNM) {
        vec3 result = blend_slopes(n, weights, samples, strength, tiling_per_m, mode);
        return unit_vec(&result, &unit) ? unit : n;
    }

    const double components[] = {n.x, n.y, n.z};
    vec3 lateral = {0};
    double axial = 0.0;
    for (unsigned i = 0; i < ZTP_AXES; ++i) {
        double w = weights->axis[i];
        if (w == 0.0)
            continue;
        vec3 s = samples[i];
        double sign = face_sign(components[i]);
        vec3 detail = {s.x * strength[i], s.y * strength[i], s.z};
        vec3 scaled = normalized(detail, max_abs(detail));
        vec3 t = lateral_normal(i, sign, scaled);
        vec3 bisector = add(along_axis(i, sign), n);
        t = add(t, scale(bisector, -dot(t, n) / (1.0 + fabs(components[i]))));
        lateral = add(lateral, scale(t, w));
        axial += w * scaled.z;
    }
    vec3 result = add(scale(n, axial), lateral);
    return unit_vec(&result, &unit) ? unit : n;
}

bool ztp_blend_normals(const vec3 *normal, double sharpness, double tiling_per_m,
                       const vec3 samples[ZTP_AXES],
                       ztp_normal_mode mode, vec3 *out)
{
    vec3 n;
    ztp_weight_set weights;
    if (!out || !samples || !valid_mode(mode) ||
        !isfinite(tiling_per_m) || tiling_per_m <= 0.0 ||
        !ztp_weights(normal, sharpness, &weights) || !unit_vec(normal, &n))
        return false;
    for (unsigned i = 0; i < ZTP_AXES; ++i)
        if (!valid_sample(samples[i]))
            return false;
    const double strength[] = {1.0, 1.0, 1.0};
    *out = blend(n, &weights, samples, strength, tiling_per_m, mode);
    return true;
}

static double mix_channel(const ztp_weight_set *weights, double x, double y, double z)
{
    double value = weights->axis[0] * x + weights->axis[1] * y + weights->axis[2] * z;
    return fmax(fmin(value, fmax(x, fmax(y, z))), fmin(x, fmin(y, z)));
}

static float mix_squared(const ztp_weight_set *w, double x, double y, double z)
{
    return (float)sqrt(mix_channel(w, x * x, y * y, z * z));
}

static bool valid_layer(const ztp_layer *layer)
{
    return zmat_pbr_validate(&layer->pbr) && valid_sample(layer->tangent_normal);
}

static zmat_pbr mix_pbr(const ztp_weight_set *w, const zmat_pbr *x,
                       const zmat_pbr *y, const zmat_pbr *z)
{
    zmat_pbr pbr = {
        .metallic = (float)mix_channel(w, x->metallic, y->metallic, z->metallic),
        .roughness = mix_squared(w, x->roughness, y->roughness, z->roughness),
        .reflectance = mix_squared(w, x->reflectance, y->reflectance, z->reflectance),
        .normal_scale = (float)mix_channel(w, x->normal_scale, y->normal_scale, z->normal_scale),
        .ao_strength = (float)mix_channel(w, x->ao_strength, y->ao_strength, z->ao_strength)
    };
    for (unsigned i = 0; i < 4; ++i)
        pbr.base_color[i] = (float)mix_channel(w, x->base_color[i], y->base_color[i], z->base_color[i]);
    for (unsigned i = 0; i < 3; ++i)
        pbr.emissive[i] = (float)mix_channel(w, x->emissive[i], y->emissive[i], z->emissive[i]);
    return pbr;
}

bool ztp_eval_material(const vec3 *normal, double sharpness, double tiling_per_m,
                       const ztp_layers *layers,
                       ztp_normal_mode mode, ztp_material *out)
{
    vec3 n;
    ztp_weight_set weights;
    if (!out || !layers || !valid_mode(mode) ||
        !isfinite(tiling_per_m) || tiling_per_m <= 0.0 ||
        !ztp_weights(normal, sharpness, &weights) || !unit_vec(normal, &n))
        return false;
    for (unsigned i = 0; i < ZTP_AXES; ++i)
        if (!valid_layer(&layers->axis[i]))
            return false;
    if (layers->use_bottom && !valid_layer(&layers->bottom))
        return false;

    const ztp_layer *y = layers->use_bottom && normal->y < 0.0 ? &layers->bottom :
                                                                &layers->axis[ZTP_Y];
    const ztp_layer *selected[] = {&layers->axis[ZTP_X], y, &layers->axis[ZTP_Z]};
    vec3 samples[ZTP_AXES];
    double strength[ZTP_AXES];
    for (unsigned i = 0; i < ZTP_AXES; ++i) {
        samples[i] = selected[i]->tangent_normal;
        strength[i] = selected[i]->pbr.normal_scale;
    }
    ztp_material result = {
        mix_pbr(&weights, &selected[0]->pbr, &y->pbr, &selected[2]->pbr),
        blend(n, &weights, samples, strength, tiling_per_m, mode)
    };
    *out = result;
    return true;
}
