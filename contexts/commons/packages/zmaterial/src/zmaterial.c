/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmaterial/zmaterial.h"

#include <float.h>
#include <math.h>
#include <stddef.h>

static bool zmat_unit(float value)
{
    return value >= 0.0f && value <= 1.0f;
}

static bool zmat_finite(float value)
{
    return value >= -FLT_MAX && value <= FLT_MAX;
}

static bool zmat_nonnegative(float value)
{
    return value >= 0.0f && value <= FLT_MAX;
}

static bool zmat_color_valid(const float *color, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (!zmat_unit(color[i]))
            return false;
    return true;
}

bool zmat_pbr_validate(const zmat_pbr *material)
{
    if (!material)
        return false;
    if (!zmat_color_valid(material->base_color, 4) ||
        !zmat_color_valid(material->emissive, 3))
        return false;
    if (!zmat_unit(material->metallic) || !zmat_unit(material->roughness) ||
        !zmat_unit(material->reflectance))
        return false;
    return zmat_nonnegative(material->normal_scale) &&
           zmat_unit(material->ao_strength);
}

static const zmat_pbr zmat_presets[ZMAT_PRESET_COUNT] = {
    [ZMAT_PRESET_STEEL] = {
        .base_color = {0.56f, 0.57f, 0.58f, 1.0f},
        .metallic = 1.0f, .roughness = 0.24f, .reflectance = 0.5f,
        .emissive = {0.0f, 0.0f, 0.0f}, .normal_scale = 1.0f,
        .ao_strength = 1.0f
    },
    [ZMAT_PRESET_GOLD] = {
        .base_color = {1.0f, 0.765557f, 0.336f, 1.0f},
        .metallic = 1.0f, .roughness = 0.18f, .reflectance = 0.5f,
        .emissive = {0.0f, 0.0f, 0.0f}, .normal_scale = 1.0f,
        .ao_strength = 1.0f
    },
    [ZMAT_PRESET_WOOD] = {
        .base_color = {0.32f, 0.16f, 0.065f, 1.0f},
        .metallic = 0.0f, .roughness = 0.72f, .reflectance = 0.5f,
        .emissive = {0.0f, 0.0f, 0.0f}, .normal_scale = 0.65f,
        .ao_strength = 1.0f
    },
    [ZMAT_PRESET_CONCRETE] = {
        .base_color = {0.48f, 0.47f, 0.45f, 1.0f},
        .metallic = 0.0f, .roughness = 0.88f, .reflectance = 0.5f,
        .emissive = {0.0f, 0.0f, 0.0f}, .normal_scale = 0.8f,
        .ao_strength = 1.0f
    },
    [ZMAT_PRESET_GLASS] = {
        .base_color = {0.92f, 0.97f, 1.0f, 0.22f},
        .metallic = 0.0f, .roughness = 0.04f, .reflectance = 0.5f,
        .emissive = {0.0f, 0.0f, 0.0f}, .normal_scale = 0.1f,
        .ao_strength = 0.0f
    },
    [ZMAT_PRESET_RUBBER] = {
        .base_color = {0.025f, 0.025f, 0.025f, 1.0f},
        .metallic = 0.0f, .roughness = 0.9f, .reflectance = 0.5f,
        .emissive = {0.0f, 0.0f, 0.0f}, .normal_scale = 0.5f,
        .ao_strength = 1.0f
    },
    [ZMAT_PRESET_GRASS] = {
        .base_color = {0.075f, 0.28f, 0.055f, 1.0f},
        .metallic = 0.0f, .roughness = 0.82f, .reflectance = 0.5f,
        .emissive = {0.0f, 0.0f, 0.0f}, .normal_scale = 0.7f,
        .ao_strength = 1.0f
    },
    [ZMAT_PRESET_WATER] = {
        .base_color = {0.025f, 0.18f, 0.24f, 0.65f},
        .metallic = 0.0f, .roughness = 0.03f, .reflectance = 0.3535534f,
        .emissive = {0.0f, 0.0f, 0.0f}, .normal_scale = 0.35f,
        .ao_strength = 0.0f
    }
};

bool zmat_pbr_preset(zmat_preset preset, zmat_pbr *out)
{
    if (!out)
        return false;
    *out = (zmat_pbr){0};
    if ((int)preset < 0 || (int)preset >= ZMAT_PRESET_COUNT)
        return false;
    *out = zmat_presets[(int)preset];
    return true;
}

static bool zmat_finite3(const float value[3])
{
    for (size_t i = 0; i < 3; ++i)
        if (!zmat_finite(value[i]))
            return false;
    return true;
}

static bool zmat_unit_vector(const float value[3])
{
    if (!zmat_finite3(value))
        return false;
    float length_squared = value[0] * value[0] + value[1] * value[1] +
                           value[2] * value[2];
    return fabsf(length_squared - 1.0f) <= 0.001f;
}

static bool zmat_light_valid(const float color[3], float intensity)
{
    if (!zmat_finite3(color) || !zmat_nonnegative(intensity))
        return false;
    for (size_t i = 0; i < 3; ++i)
        if (color[i] < 0.0f)
            return false;
    return true;
}

static bool zmat_lighting_args(const zmat_pbr *material, const float normal[3],
                               const float light_dir[3], const float view_dir[3],
                               const float light_color[3], float intensity)
{
    if (!material || !normal || !light_dir || !view_dir || !light_color)
        return false;
    if (!zmat_pbr_validate(material) || !zmat_unit_vector(normal) ||
        !zmat_unit_vector(light_dir) || !zmat_unit_vector(view_dir))
        return false;
    return zmat_light_valid(light_color, intensity);
}

static void zmat_emit(const zmat_pbr *material, float out_rgb[3])
{
    for (size_t i = 0; i < 3; ++i)
        out_rgb[i] = material->emissive[i];
}

static double zmat_dot_d(const double a[3], const double b[3])
{
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

static double zmat_clamp01_d(double value)
{
    if (value < 0.0)
        return 0.0;
    if (value > 1.0)
        return 1.0;
    return value;
}

/* Promote a caller-checked unit vector and renormalize in double. */
static bool zmat_normalize_d(const float in[3], double out[3])
{
    double x = (double)in[0];
    double y = (double)in[1];
    double z = (double)in[2];
    double length_squared = x * x + y * y + z * z;
    if (length_squared <= 1.0e-20)
        return false;
    double inverse_length = 1.0 / sqrt(length_squared);
    out[0] = x * inverse_length;
    out[1] = y * inverse_length;
    out[2] = z * inverse_length;
    return true;
}

/* |a × b|^2. Zero when a and b are the same double vector. */
static double zmat_cross_len2_d(const double a[3], const double b[3])
{
    double cx = a[1] * b[2] - a[2] * b[1];
    double cy = a[2] * b[0] - a[0] * b[2];
    double cz = a[0] * b[1] - a[1] * b[0];
    return cx * cx + cy * cy + cz * cz;
}

static bool zmat_half_d(const double light_dir[3], const double view_dir[3],
                        double half[3])
{
    double x = light_dir[0] + view_dir[0];
    double y = light_dir[1] + view_dir[1];
    double z = light_dir[2] + view_dir[2];
    double s = fabs(x);
    if (fabs(y) > s)
        s = fabs(y);
    if (fabs(z) > s)
        s = fabs(z);
    if (!(s > 0.0))
        return false;
    x /= s;
    y /= s;
    z /= s;
    double len = sqrt(x * x + y * y + z * z);
    if (!(len > 0.0))
        return false;
    half[0] = x / len;
    half[1] = y / len;
    half[2] = z / len;
    return true;
}

static double zmat_schlick(double f0, double cosine)
{
    double x = 1.0 - cosine;
    if (x < 0.0)
        x = 0.0;
    if (x > 1.0)
        x = 1.0;
    double x2 = x * x;
    return f0 + (1.0 - f0) * x2 * x2 * x;
}

/* Lagarde/Filament: n·h² α² + |N × H|², identical to n·h² (α² − 1) + 1
   without cancelling 1 − n·h² in float. */
static double zmat_ggx(double n_dot_h, double sin2, float roughness)
{
    if (roughness < 0.01f)
        roughness = 0.01f;
    double alpha = (double)roughness * (double)roughness;
    double alpha2 = alpha * alpha;
    double denominator = (n_dot_h * n_dot_h) * alpha2 + sin2;
    if (denominator <= 0.0)
        return 0.0;
    return alpha2 / (3.14159265358979323846 * denominator * denominator);
}

static double zmat_smith_visibility(double n_dot_l, double n_dot_v, float roughness)
{
    if (roughness < 0.01f)
        roughness = 0.01f;
    double alpha = (double)roughness * (double)roughness;
    double alpha2 = alpha * alpha;
    double lv = n_dot_l * sqrt(n_dot_v * n_dot_v * (1.0 - alpha2) + alpha2);
    double vv = n_dot_v * sqrt(n_dot_l * n_dot_l * (1.0 - alpha2) + alpha2);
    double denom = lv + vv;
    if (!(denom > 0.0))
        return 0.0;
    return 0.5 / denom;
}

static double zmat_f0(const zmat_pbr *material, size_t channel)
{
    double dielectric = 0.16 * (double)material->reflectance * (double)material->reflectance;
    return dielectric * (1.0 - (double)material->metallic) +
           (double)material->base_color[channel] * (double)material->metallic;
}

static double zmat_direct_channel(const zmat_pbr *material, size_t channel,
                                  double n_dot_l, double n_dot_v, double n_dot_h,
                                  double sin2, double v_dot_h)
{
    double f0 = zmat_f0(material, channel);
    double fresnel = zmat_schlick(f0, v_dot_h);
    double distribution = zmat_ggx(n_dot_h, sin2, material->roughness);
    double visibility = zmat_smith_visibility(n_dot_l, n_dot_v, material->roughness);
    double diffuse = (1.0 - fresnel) * (1.0 - (double)material->metallic) *
                     (double)material->base_color[channel] / 3.14159265358979323846;
    return diffuse + distribution * visibility * fresnel;
}

bool zmat_eval_pbr_direct(const zmat_pbr *material, const float normal[3],
                          const float light_dir[3], const float view_dir[3],
                          const float light_color[3], float light_intensity,
                          float out_rgb[3])
{
    if (!out_rgb)
        return false;
    out_rgb[0] = out_rgb[1] = out_rgb[2] = 0.0f;
    if (!zmat_lighting_args(material, normal, light_dir, view_dir,
                            light_color, light_intensity))
        return false;
    double normal_d[3];
    double light_d[3];
    double view_d[3];
    if (!zmat_normalize_d(normal, normal_d) ||
        !zmat_normalize_d(light_dir, light_d) ||
        !zmat_normalize_d(view_dir, view_d))
        return false;
    double n_dot_l_d = zmat_clamp01_d(zmat_dot_d(normal_d, light_d));
    double n_dot_v_d = zmat_clamp01_d(zmat_dot_d(normal_d, view_d));
    if (n_dot_l_d <= 0.0 || n_dot_v_d <= 0.0 || light_intensity == 0.0f) {
        zmat_emit(material, out_rgb);
        return true;
    }
    double half[3];
    if (!zmat_half_d(light_d, view_d, half)) {
        /* V == -L: no half vector. Emissive still leaves the surface. */
        zmat_emit(material, out_rgb);
        return true;
    }
    double n_dot_h = zmat_clamp01_d(zmat_dot_d(normal_d, half));
    double sin2 = zmat_cross_len2_d(normal_d, half);
    double v_dot_h = zmat_clamp01_d(zmat_dot_d(view_d, half));
    for (size_t i = 0; i < 3; ++i) {
        double brdf = zmat_direct_channel(material, i, n_dot_l_d, n_dot_v_d,
                                           n_dot_h, sin2, v_dot_h);
        double radiance = (double)material->emissive[i] +
                          brdf * (double)light_color[i] *
                          (double)light_intensity * n_dot_l_d;
        float channel = (float)radiance;
        if (!isfinite(radiance) || !zmat_nonnegative(channel)) {
            out_rgb[0] = out_rgb[1] = out_rgb[2] = 0.0f;
            return false;
        }
        out_rgb[i] = channel;
    }
    return true;
}
