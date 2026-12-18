/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "glass_internal.h"
#include <math.h>

static const zglassshade_material presets[ZGLASSSHADE_PRESET_COUNT] = {
    [ZGLASSSHADE_ARCHITECTURAL_CLEAR] = {
        ZGLASSSHADE_THIN_WALLED, 1.5, 0, 0, 1, {1, 1, 1}, {1, 1, 1}, 0
    },
    [ZGLASSSHADE_TINTED_AUTO_GLASS] = {
        ZGLASSSHADE_THIN_WALLED, 1.52, 0, 0.06, 0.84, {0.76, 0.91, 0.84}, {1, 1, 1}, 0
    },
    [ZGLASSSHADE_FROSTED_BATHROOM] = {
        ZGLASSSHADE_THIN_WALLED, 1.5, 0, 0.62, 1, {1, 1, 1}, {1, 1, 1}, 0
    },
    [ZGLASSSHADE_CROWN_CRYSTAL] = {
        ZGLASSSHADE_THICK_VOLUME, 1.52, 59, 0, 1, {1, 1, 1}, {0.97, 0.99, 0.985}, 1
    },
    [ZGLASSSHADE_FLINT_DISPERSION] = {
        ZGLASSSHADE_THICK_VOLUME, 1.62, 36, 0, 1, {1, 1, 1}, {0.96, 0.98, 0.97}, 1
    },
    [ZGLASSSHADE_WATER_CLEAR] = {
        ZGLASSSHADE_THICK_VOLUME, 1.333, 55, 0, 1, {1, 1, 1}, {0.74, 0.94, 0.98}, 10
    }
};

static bool finite_vector(zrc_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool unit_color(zrc_vec3 v)
{
    return v.x >= 0 && v.x <= 1 && v.y >= 0 && v.y <= 1 && v.z >= 0 && v.z <= 1;
}

double glass_clamp(double value)
{
    return fmin(1, fmax(0, value));
}

double glass_dot(zrc_vec3 a, zrc_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

zrc_vec3 glass_add_scaled(zrc_vec3 a, zrc_vec3 b, double scale)
{
    return (zrc_vec3){fma(b.x, scale, a.x), fma(b.y, scale, a.y), fma(b.z, scale, a.z)};
}

zrc_vec3 glass_scale(zrc_vec3 v, double scale)
{
    return (zrc_vec3){v.x * scale, v.y * scale, v.z * scale};
}

bool glass_normalize(zrc_vec3 *v)
{
    if (!finite_vector(*v))
        return false;
    double scale = fmax(fabs(v->x), fmax(fabs(v->y), fabs(v->z)));
    if (scale == 0)
        return false;
    zrc_vec3 scaled = {v->x / scale, v->y / scale, v->z / scale};
    *v = glass_scale(scaled, 1 / sqrt(glass_dot(scaled, scaled)));
    return true;
}

double glass_channel(zrc_vec3 color, int channel)
{
    const double channels[] = {color.x, color.y, color.z};
    return channels[channel];
}

zrc_vec3 glass_rgb(const double channels[ZGLASSSHADE_RGB])
{
    return (zrc_vec3){channels[0], channels[1], channels[2]};
}

enum zcontract_err zglassshade_preset(zglassshade_preset_id id, zglassshade_material *out)
{
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    if ((unsigned)id >= ZGLASSSHADE_PRESET_COUNT)
        return ZCONTRACT_OUT_OF_RANGE;
    *out = presets[id];
    return ZCONTRACT_OK;
}

enum zcontract_err zglassshade_indices(double ior, double abbe, zrc_vec3 *out)
{
    if (!out || !isfinite(ior) || !isfinite(abbe))
        return ZCONTRACT_INVALID_ARG;
    if (ior < 1 || ior > 4 || abbe < 0)
        return ZCONTRACT_OUT_OF_RANGE;
    double half_spread = abbe == 0 ? 0 : ((ior - 1) * 0.5) / abbe;
    /* Check the extent before forming the channels to avoid rounding a
     * spread outside the supported index range back onto its boundary. */
    if (half_spread > fmin(ior - 1, 4 - ior))
        return ZCONTRACT_OUT_OF_RANGE;
    *out = (zrc_vec3){ior - half_spread, ior, ior + half_spread};
    return ZCONTRACT_OK;
}

static double beer_channel(double color, double distance, double path)
{
    if (path == 0 || distance == 0 || color == 1)
        return 1;
    if (color == 0)
        return 0;
    return exp(log(color) * (path / distance));
}

enum zcontract_err zglassshade_beer(zrc_vec3 color, double distance_m, double path_m,
                                    zrc_vec3 *out)
{
    if (!out || !finite_vector(color) || !isfinite(distance_m) || !isfinite(path_m))
        return ZCONTRACT_INVALID_ARG;
    if (!unit_color(color) || distance_m < 0 || path_m < 0)
        return ZCONTRACT_OUT_OF_RANGE;
    *out = (zrc_vec3){
        beer_channel(color.x, distance_m, path_m),
        beer_channel(color.y, distance_m, path_m),
        beer_channel(color.z, distance_m, path_m)
    };
    return ZCONTRACT_OK;
}

void glass_media(const glass_surface *surface, int channel, double *eta_i, double *eta_t)
{
    double index = glass_channel(surface->indices, channel);
    *eta_i = surface->inside ? index : 1;
    *eta_t = surface->inside ? 1 : index;
}

static enum zcontract_err material_status(const zglassshade_material *material)
{
    if (!material || !isfinite(material->roughness) || !isfinite(material->transmission) ||
        !finite_vector(material->tint))
        return ZCONTRACT_INVALID_ARG;
    if ((unsigned)material->mode > ZGLASSSHADE_THICK_VOLUME ||
        !unit_color(material->tint) || material->roughness < 0 || material->roughness > 1 ||
        material->transmission < 0 || material->transmission > 1)
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

enum zcontract_err glass_prepare(const zglassshade_material *material, zrc_vec3 normal,
                                 zrc_vec3 view, double path_m, glass_surface *out)
{
    enum zcontract_err status = material_status(material);
    if (status != ZCONTRACT_OK)
        return status;
    zrc_vec3 indices, absorption;
    status = zglassshade_indices(material->ior, material->abbe, &indices);
    if (status != ZCONTRACT_OK)
        return status;
    status = zglassshade_beer(material->attenuation_color, material->attenuation_distance_m,
                              path_m, &absorption);
    if (status != ZCONTRACT_OK)
        return status;
    if (!glass_normalize(&normal) || !glass_normalize(&view))
        return ZCONTRACT_INVALID_ARG;

    bool thin = material->mode == ZGLASSSHADE_THIN_WALLED;
    bool back = glass_dot(normal, view) < 0;
    /* Use the material BSDF's perceptual roughness mapping for finite lobes. */
    double roughness = material->roughness == 0 ? 0 : fmax(0.02, material->roughness);
    zrc_vec3 filter = glass_scale(material->tint, material->transmission);
    if (!thin)
        filter = (zrc_vec3){filter.x * absorption.x, filter.y * absorption.y,
                            filter.z * absorption.z};
    *out = (glass_surface){
        .n = back ? glass_scale(normal, -1) : normal, .v = view, .indices = indices,
        .filter = filter, .alpha = roughness * roughness, .inside = back && !thin, .thin = thin
    };
    return ZCONTRACT_OK;
}

enum zcontract_err zglassshade_trace(const zglassshade_material *material, zrc_vec3 normal,
                                     zrc_vec3 view, double path_m, zglassshade_ray *out)
{
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    glass_surface surface;
    enum zcontract_err status = glass_prepare(material, normal, view, path_m, &surface);
    if (status != ZCONTRACT_OK)
        return status;
    double r[ZGLASSSHADE_RGB], t[ZGLASSSHADE_RGB];
    double cos_i = glass_clamp(glass_dot(surface.n, surface.v));
    zglassshade_ray ray = {
        .reflected = glass_add_scaled(glass_scale(surface.v, -1), surface.n, 2 * cos_i),
        .alpha = surface.alpha
    };
    for (int c = 0; c < ZGLASSSHADE_RGB; ++c) {
        double eta_i, eta_t;
        glass_media(&surface, c, &eta_i, &eta_t);
        zglassshade_fresnel_result f = glass_fresnel(cos_i, eta_i, eta_t);
        ray.tir[c] = f.tir;
        glass_weights(surface.thin, f.exact, glass_channel(surface.filter, c), &r[c], &t[c]);
        if (!f.tir)
            ray.transmitted[c] = surface.thin ? glass_scale(surface.v, -1) :
                glass_refract(surface.v, surface.n, cos_i, f.cos_transmitted, eta_i / eta_t);
    }
    ray.energy = (zglassshade_energy){glass_rgb(r), glass_rgb(t)};
    *out = ray;
    return ZCONTRACT_OK;
}
