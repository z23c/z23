/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "eye_internal.h"
#include <zmaterial/zmaterial.h>

static zrc_vec3 blend(zrc_vec3 a, zrc_vec3 b, double t)
{
    return zes_add(zes_scale(a, 1.0-t), zes_scale(b, t));
}

static double peak(zrc_vec3 c)
{
    return fmax(c.x, fmax(c.y, c.z));
}

static zrc_vec3 iris_pigment(const zes_material *m, const zes_optics *o,
                            double radius, double pupil)
{
    double angle = atan2(o->y, o->x);
    double r = zes_clamp01((radius-pupil)/(1.0-pupil));
    double fibers = 0.78 + 0.13*cos(37.0*angle + 2.7*r + sin(9.0*angle)) +
                    0.09*cos(61.0*angle - 4.0*r);
    double collarette = 1.0-zes_smooth(0.04, 0.33, fabs(r-0.18));
    double ring = zes_smooth(1.0-1.6*m->limbus_width, 1.0, radius);
    return zes_scale(blend(m->iris_color, m->collarette_color, collarette),
                     fibers*(1.0-0.73*ring));
}

static zrc_vec3 iris_layer(const zes_material *m, const zes_optics *o, zes_result *r)
{
    double radius = hypot(o->x, o->y);
    double half_width = 0.5*m->limbus_width;
    double iris_weight = o->coverage*
                         (1.0-zes_smooth(1.0-half_width, 1.0+half_width, radius));
    r->sclera_weight = 1.0-iris_weight;
    r->iris_caustic = iris_weight*o->caustic;
    double pupil = r->pupil_radius_m/m->iris_radius_m;
    double feather = fmin(0.012, pupil);
    double aperture = 1.0-zes_smooth(pupil, pupil+feather, radius);
    r->pupil_mask = iris_weight*aperture;
    if (aperture == 1)
        return (zrc_vec3){0};
    return zes_scale(iris_pigment(m, o, radius, pupil), 1.0-aperture);
}

static bool sclera_layer(const zes_material *m, const zes_sample *s,
                         zrc_vec3 *diffuse)
{
    double albedo[] = {m->sclera_color.x, m->sclera_color.y, m->sclera_color.z};
    zmat_organic tissue = {
        .subsurface_weight = 0.36,
        .scatter_color = {albedo[0], 0.52*albedo[1], 0.30*albedo[2]},
        .scatter_radius_m = 0.0011,
        .thickness_m = 0.0006,
    };
    double mu = fmax(-1.0, fmin(1.0, zes_dot(s->normal, s->light_dir)));
    double rgb[3];
    if (!zmat_organic_eval(&tissue, albedo, mu, rgb))
        return false;
    *diffuse = (zrc_vec3){rgb[0], rgb[1], rgb[2]};
    return true;
}

static zrc_vec3 lit(zrc_vec3 material, zrc_vec3 light)
{
    return (zrc_vec3){material.x*light.x, material.y*light.y, material.z*light.z};
}

static enum zcontract_err shade(const zes_material *m, const zes_sample *s, zes_result *r)
{
    const double tear_ior = 1.336;
    zes_optics o = zes_trace(m, s);
    *r = (zes_result){
        .cornea_normal = o.normal,
        .iris_u = 0.5 + 0.5*o.x, .iris_v = 0.5 + 0.5*o.y,
        .pupil_radius_m = zes_mix(m->pupil_min_m, m->pupil_max_m, s->pupil_dilation),
        .sclera_weight = 1.0,
    };
    zrc_vec3 iris = o.iris_hit ? iris_layer(m, &o, r) : (zrc_vec3){0};
    zrc_vec3 sclera = {0};
    if (r->sclera_weight > 0 && !sclera_layer(m, s, &sclera))
        return ZCONTRACT_CORRUPT;

    double wet_fresnel = zes_fresnel(zes_clamp01(zes_dot(s->normal, s->view_dir)), tear_ior);
    double wet_specular = o.coverage == 1 ? 0 :
        zes_specular(s->normal, s->view_dir, s->light_dir, tear_ior, 0.035);
    r->cornea_fresnel = zes_mix(wet_fresnel, o.fresnel, o.coverage);
    double pass = 1.0-r->cornea_fresnel;
    double base = zes_mix(peak(iris), peak(m->sclera_color), r->sclera_weight);
    r->albedo_total = r->cornea_fresnel + pass*base;

    iris = zes_scale(iris, pass*(1.0-r->sclera_weight)*o.iris_light/ZES_PI);
    sclera = zes_scale(sclera, pass*r->sclera_weight);
    double glint = zes_mix(wet_specular, o.specular, o.coverage);
    zrc_vec3 specular = {glint, glint, glint};
    r->iris_diffuse = lit(iris, s->light_rgb);
    r->sclera_diffuse = lit(sclera, s->light_rgb);
    r->specular = lit(specular, s->light_rgb);
    r->radiance = zes_add(zes_add(r->iris_diffuse, r->sclera_diffuse), r->specular);
    if (!isfinite(r->radiance.x) || !isfinite(r->radiance.y) || !isfinite(r->radiance.z))
        return ZCONTRACT_OVERFLOW;
    return ZCONTRACT_OK;
}

enum zcontract_err zes_evaluate(const zes_material *material, const zes_sample *sample,
                               zes_result *out)
{
    if (!material || !sample || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!zes_material_valid(material) || !zes_sample_valid(sample))
        return ZCONTRACT_OUT_OF_RANGE;
    zes_sample unit = *sample;
    unit.eye_forward = zes_unit(unit.eye_forward);
    zrc_vec3 bitangent = zes_unit(zes_cross(unit.eye_forward, unit.eye_right));
    unit.eye_right = zes_cross(bitangent, unit.eye_forward);
    unit.normal = zes_unit(unit.normal);
    unit.view_dir = zes_unit(unit.view_dir);
    unit.light_dir = zes_unit(unit.light_dir);

    zes_result staged;
    enum zcontract_err status = shade(material, &unit, &staged);
    if (status == ZCONTRACT_OK)
        *out = staged;
    return status;
}
