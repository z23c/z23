/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

static const float view[3] = {0, 0, 1};
static const float light[3] = {-0.36f, 0.48f, 0.80f};
static const float white[3] = {1, 1, 1};

static void sphere_normal(double u, double v, double h, float scale, float normal[3])
{
    double z = sqrt(h);
    double strength = (double)scale / (1.0 + scale);
    /* A fixed tangent perturbation gives the normal-scale slider a reference. */
    double detail = 0.16 * strength * u * z;
    double x = u + detail * z;
    z -= detail * u;
    double len = sqrt(x * x + v * v + z * z);
    normal[0] = (float)(x / len);
    normal[1] = (float)(v / len);
    normal[2] = (float)(z / len);
}

static bool shade(zme_material material, const float normal[3], float rgb[3])
{
    zmat_pbr pbr = material.pbr;
    /* Scale the dielectric amplitude by the interface's Fresnel ratio
     * relative to IOR 1.5, within the base evaluator's representable range. */
    double ratio = (material.ior - 1.0) / (material.ior + 1.0);
    pbr.reflectance = (float)fmin(1.0, 5.0 * ratio * pbr.reflectance);
    pbr.emissive[0] = pbr.emissive[1] = pbr.emissive[2] = 0;
    if (!zmat_eval_pbr_direct(&pbr, normal, light, view, white, 1.0f, rgb))
        return false;
    float coat[3] = {0};
    if (material.clearcoat > 0) {
        const zmat_pbr layer = {.roughness = 0.12f, .reflectance = 0.5f};
        if (!zmat_eval_pbr_direct(&layer, normal, light, view, white, 1.0f, coat))
            return false;
    }
    double dielectric_f0 = 0.16 * pbr.reflectance * pbr.reflectance;
    double ambient = 0.06 * pbr.ao_strength * (1 - pbr.metallic) * (1 - dielectric_f0);
    double weight = material.clearcoat * 0.25;
    for (unsigned c = 0; c < 3; ++c) {
        double base = rgb[c] + ambient * pbr.base_color[c];
        rgb[c] = (float)(base * (1 - weight) + coat[c] * weight + material.pbr.emissive[c]);
        if (!isfinite(rgb[c]) || rgb[c] < 0)
            return false;
    }
    return true;
}

static uint64_t digest_pixel(uint64_t hash, const float rgb[3])
{
    for (unsigned c = 0; c < 3; ++c) {
        /* Quantization avoids hashing float representations and last-bit noise.
         * The floor and bounded lighting keep this far below UINT64_MAX. */
        uint64_t q = (uint64_t)((double)rgb[c] * 65536.0 + 0.5);
        for (unsigned byte = 0; byte < 8; ++byte) {
            hash = (hash ^ (q & UINT64_C(255))) * UINT64_C(1099511628211);
            q >>= 8;
        }
    }
    return hash;
}

bool zme_render(const zme_state *state, zme_preview *out)
{
    *out = (zme_preview){
        .digest = UINT64_C(14695981039346656037),
        .warnings = zme_warnings(&state->material)
    };
    for (unsigned y = 0; y < ZME_SIDE; ++y) {
        for (unsigned x = 0; x < ZME_SIDE; ++x) {
            double u = (2.0 * x + 1.0) / ZME_SIDE - 1.0;
            double v = 1.0 - (2.0 * y + 1.0) / ZME_SIDE;
            double h = 1.0 - u * u - v * v;
            float *rgb = out->radiance[y][x];
            if (h > 0) {
                zme_material material = zme_sample(state, x, y);
                float normal[3];
                sphere_normal(u, v, h, material.pbr.normal_scale, normal);
                if (!shade(material, normal, rgb))
                    return false;
                out->warnings |= zme_warnings(&material);
            }
            out->digest = digest_pixel(out->digest, rgb);
        }
    }
    return true;
}
