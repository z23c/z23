/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>

static zmg_value port(const zmg_node *node, const zmg_value *values, zmg_port p,
                      zmg_value fallback)
{
    zmg_socket socket = node->input[p];
    return socket ? values[socket - 1] : fallback;
}

static double scalar(const zmg_node *node, const zmg_value *values, zmg_port p, double fallback)
{
    return port(node, values, p, (zmg_value){{fallback}}).v[0];
}

static double fraction(const zmg_node *node, const zmg_value *values, zmg_port p, double fallback)
{
    return zmg_clamp(scalar(node, values, p, fallback), 0, 1);
}

static double roughness(const zmg_node *node, const zmg_value *values, zmg_port p, double fallback)
{
    return zmg_clamp(scalar(node, values, p, fallback), 0.04, 1);
}

static void extensions(const zmg_node *node, const zmg_value *values, zmg_result *out)
{
    out->ior = scalar(node, values, ZMG_IOR, 1.5);
    out->clearcoat = fraction(node, values, ZMG_CLEARCOAT, 0);
    out->clearcoat_roughness = roughness(node, values, ZMG_CLEARCOAT_ROUGHNESS, 0.1);
    out->subsurface = fraction(node, values, ZMG_SUBSURFACE, 0);
    out->transmission = fraction(node, values, ZMG_TRANSMISSION, 0);
    out->anisotropy = zmg_clamp(scalar(node, values, ZMG_ANISOTROPY, 0), -1, 1);
}

static void base_material(const zmg_node *node, const zmg_value *values,
                          zmg_value color, zmg_value emission, zmg_result *out)
{
    for (unsigned i = 0; i < 3; ++i) {
        color.v[i] = zmg_clamp(color.v[i], 0.02, 0.98);
        emission.v[i] = zmg_clamp(emission.v[i], 0, 1);
        out->pbr.base_color[i] = (float)color.v[i];
        out->pbr.emissive[i] = (float)emission.v[i];
    }
    out->pbr.base_color[3] = (float)zmg_clamp(color.v[3], 0, 1);
    out->material.albedo = zmg_xyz(color);
    out->material.emissive = zmg_xyz(emission);
    out->material.metallic = fraction(node, values, ZMG_METALLIC, 0);
    out->material.roughness = roughness(node, values, ZMG_ROUGHNESS, 0.5);
    out->material.ao = fraction(node, values, ZMG_AO, 1);
    out->pbr.metallic = (float)out->material.metallic;
    out->pbr.roughness = (float)out->material.roughness;
    if ((double)out->pbr.roughness < 0.04)
        out->pbr.roughness = nextafterf(out->pbr.roughness, 1);
    out->pbr.ao_strength = (float)out->material.ao;
    out->pbr.normal_scale = 1;
    out->pbr.reflectance = (float)fmin(sqrt(out->dielectric_f0) / 0.4, 1);
}

/* Clamp each allocation to the energy remaining after earlier lobes. */
static double allocate_weight(double weight, double *used)
{
    double amount = fmin(weight, 1 - *used);
    *used += amount;
    return amount;
}

static void lobes(zmg_result *out, zrc_vec3 view)
{
    const zrc_material *m = &out->material;
    double cosine = fabs(m->normal.x * view.x + m->normal.y * view.y + m->normal.z * view.z);
    double dielectric = zmg_fresnel(out->dielectric_f0, cosine);
    double coat = out->clearcoat * zmg_fresnel(out->clearcoat_f0, cosine);
    double substrate = 1 - coat;
    double available = substrate * (1 - m->metallic) * (1 - dielectric);
    zmg_value color = zmg_vec(m->albedo);
    zmg_value specular = {0}, diffuse = {0}, scatter = {0}, transmit = {0};
    for (unsigned i = 0; i < 3; ++i) {
        double tint = color.v[i];
        double metal = zmg_fresnel(tint, cosine);
        double used = 0;
        specular.v[i] = allocate_weight(coat + substrate * zmg_mix(dielectric, metal, m->metallic),
                                        &used);
        double reflected = available * (1 - out->transmission) * tint;
        diffuse.v[i] = allocate_weight(reflected * (1 - out->subsurface), &used);
        scatter.v[i] = allocate_weight(reflected * out->subsurface, &used);
        transmit.v[i] = allocate_weight(available * out->transmission * tint, &used);
    }
    out->specular_weight = zmg_xyz(specular);
    out->diffuse_weight = zmg_xyz(diffuse);
    out->subsurface_weight = zmg_xyz(scatter);
    out->transmission_weight = zmg_xyz(transmit);
}

enum zcontract_err zmg_surface(const zmg_node *node, const zmg_context *ctx,
                               const zmg_value *values, zmg_result *out)
{
    zmg_result result = {0};
    extensions(node, values, &result);
    if (result.ior < 1)
        return ZCONTRACT_OUT_OF_RANGE;
    result.dielectric_f0 = zmg_ior_f0(result.ior);
    result.clearcoat_f0 = zmg_ior_f0(1.5);
    zmg_value normal = port(node, values, ZMG_NORMAL, zmg_vec(ctx->world_normal));
    if (!zmg_normalize(&normal, 3))
        return ZCONTRACT_OUT_OF_RANGE;
    result.material.normal = zmg_xyz(normal);
    zmg_value color = port(node, values, ZMG_BASE_COLOR, (zmg_value){{1, 1, 1, 1}});
    zmg_value emission = port(node, values, ZMG_EMISSIVE, (zmg_value){0});
    base_material(node, values, color, emission, &result);
    lobes(&result, ctx->view_dir);
    if (!zmat_pbr_validate(&result.pbr) || !zrc_material_valid(&result.material))
        return ZCONTRACT_OUT_OF_RANGE;
    *out = result;
    return ZCONTRACT_OK;
}
