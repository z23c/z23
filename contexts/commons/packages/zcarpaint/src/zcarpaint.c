/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcp_internal.h"
#include <float.h>
#include <stddef.h>

static const zcp_material presets[ZCP_PRESET_COUNT] = {
    [ZCP_CANDY_RED] = {
        .color_facing = {0.62,0.065,0.035}, .color_grazing = {0.28,0.018,0.012},
        .sigma_a = {0.05,1.2,1.65}, .metallic = 0.54, .roughness = 0.27,
        .flake_weight = 0.64, .flake_roughness = 0.075, .flake_spread = 0.3,
        .flake_scale = 140, .clearcoat = 1, .coat_ior = 1.5, .coat_roughness = 0.09,
        .thickness = 0.26, .orange_peel = 0.035, .seed = UINT64_C(0x1734acb00162)
    },
    [ZCP_MIDNIGHT_METALLIC_BLUE] = {
        .color_facing = {0.0079,0.023,0.10}, .color_grazing = {0.012,0.035,0.19},
        .sigma_a = {0.09,0.04,0.01}, .metallic = 0.63, .roughness = 0.15,
        .flake_weight = 0.72, .flake_roughness = 0.06, .flake_spread = 0.36,
        .flake_scale = 180, .clearcoat = 1, .coat_ior = 1.5, .coat_roughness = 0.11,
        .thickness = 0.17, .orange_peel = 0.045, .seed = UINT64_C(0x28cb4d711030)
    },
    [ZCP_PEARL_WHITE] = {
        .color_facing = {0.61,0.63,0.55}, .color_grazing = {0.73,0.63,0.50},
        .sigma_a = {0.02,0.025,0.05}, .metallic = 0.24, .roughness = 0.37,
        .flake_weight = 0.38, .flake_roughness = 0.12, .flake_spread = 0.42,
        .flake_scale = 240, .clearcoat = 1, .coat_ior = 1.5, .coat_roughness = 0.13,
        .thickness = 0.12, .orange_peel = 0.05, .seed = UINT64_C(0x309a3114b300)
    },
    [ZCP_MATTE_GRAPHITE] = {
        .color_facing = {0.095,0.10,0.11}, .color_grazing = {0.061,0.066,0.074},
        .sigma_a = {0.04,0.04,0.04}, .metallic = 0.12, .roughness = 0.63,
        .flake_weight = 0.08, .flake_roughness = 0.23, .flake_spread = 0.51,
        .flake_scale = 110, .clearcoat = 1, .coat_ior = 1.5, .coat_roughness = 0.54,
        .thickness = 0.11, .orange_peel = 0.09, .seed = UINT64_C(0x4e4ebaad00e3)
    },
    [ZCP_CHAMELEON_TEAL_VIOLET] = {
        .color_facing = {0.025,0.52,0.38}, .color_grazing = {0.46,0.055,0.67},
        .sigma_a = {0.06,0.025,0.03}, .metallic = 0.68, .roughness = 0.30,
        .flake_weight = 0.67, .flake_roughness = 0.08, .flake_spread = 0.46,
        .flake_scale = 160, .clearcoat = 1, .coat_ior = 1.5, .coat_roughness = 0.12,
        .thickness = 0.12, .orange_peel = 0.04, .seed = UINT64_C(0x55249d3a0021)
    },
};

bool zcp_get_preset(zcp_preset id, zcp_material *out)
{
    if (!out || (unsigned)id >= ZCP_PRESET_COUNT)
        return false;
    *out = presets[id];
    return true;
}

static bool unit_rgb(zcarpaint_rgb c)
{
    return zcp_unit(c.r) && zcp_unit(c.g) && zcp_unit(c.b);
}

static bool valid(const zcp_material *p)
{
    return unit_rgb(p->color_facing) && unit_rgb(p->color_grazing)
        && zcp_unit(p->metallic) && zcp_unit(p->roughness)
        && zcp_unit(p->flake_weight) && zcp_unit(p->flake_roughness)
        && zcp_unit(p->flake_spread) && p->flake_scale >= 1 && p->flake_scale <= 65536
        && zcp_unit(p->clearcoat) && p->coat_ior >= 1 && p->coat_ior <= 3
        && zcp_unit(p->coat_roughness) && zcp_unit(p->orange_peel)
        && zcp_valid_depth(p->sigma_a,p->thickness);
}

static_assert(sizeof(float) == 4 && FLT_RADIX == 2 && FLT_MANT_DIG == 24 &&
              FLT_MAX_EXP == 128, "std140 requires binary32 floats");
static_assert(alignof(zcp_ubo) == 16 && sizeof(zcp_ubo) == 96, "std140 block");
static_assert(offsetof(zcp_ubo,grazing_metallic) == 16, "std140 slot 1");
static_assert(offsetof(zcp_ubo,absorption_thickness) == 32, "std140 slot 2");
static_assert(offsetof(zcp_ubo,flakes) == 48, "std140 slot 3");
static_assert(offsetof(zcp_ubo,coat) == 64, "std140 slot 4");
static_assert(offsetof(zcp_ubo,seed) == 80, "std140 slot 5");

bool zcp_pack_ubo(const zcp_material *p, zcp_ubo *out)
{
    if (!p || !out || !valid(p) || p->thickness > FLT_MAX ||
        p->sigma_a.r > FLT_MAX || p->sigma_a.g > FLT_MAX || p->sigma_a.b > FLT_MAX)
        return false;
    zcarpaint_rgb a = p->color_facing, b = p->color_grazing, s = p->sigma_a;
    *out = (zcp_ubo){
        .facing_roughness = {(float)a.r,(float)a.g,(float)a.b,(float)p->roughness},
        .grazing_metallic = {(float)b.r,(float)b.g,(float)b.b,(float)p->metallic},
        .absorption_thickness = {(float)s.r,(float)s.g,(float)s.b,(float)p->thickness},
        .flakes = {(float)p->flake_weight,(float)p->flake_roughness,
                   (float)p->flake_spread,(float)p->flake_scale},
        .coat = {(float)p->clearcoat,(float)p->coat_ior,
                 (float)p->coat_roughness,(float)p->orange_peel},
        .seed = {(uint32_t)p->seed,(uint32_t)(p->seed >> 32),0,0}
    };
    return true;
}

bool zcp_eval_surface(const zcp_material *p, const zcp_surface *surface,
                      zcarpaint_rgb *out)
{
    if (!p || !surface || !out || !valid(p))
        return false;
    zcp_surface s = *surface;
    if (!zcp_normalize(&s.wi) || !zcp_normalize(&s.wo) ||
        s.wi.z < 4*DBL_MIN || s.wo.z < 4*DBL_MIN)
        return false;
    zcp_flake flake;
    if (!zcp_sample_flake(p,s.u,s.v,s.footprint,&flake))
        return false;
    *out = zcp_layers(p,&s,&flake);
    return true;
}
