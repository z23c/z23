/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zglassshade/zglassshade.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

static const double pi = 3.14159265358979323846;
static const zrc_vec3 normal = {0, 0, 1};

static zrc_vec3 view_at(double degrees, double side)
{
    double theta = degrees * pi / 180;
    return (zrc_vec3){sin(theta), 0, side * cos(theta)};
}

static bool architectural_glass(void)
{
    zglassshade_material material;
    if (zglassshade_preset(ZGLASSSHADE_ARCHITECTURAL_CLEAR, &material) != ZCONTRACT_OK)
        return false;

    const double angles[] = {0, 45, 89};
    for (size_t i = 0; i < sizeof angles / sizeof *angles; ++i) {
        zglassshade_ray ray;
        zrc_vec3 view = view_at(angles[i], 1);
        if (zglassshade_trace(&material, normal, view, 0, &ray) != ZCONTRACT_OK)
            return false;
        double reflected = ray.energy.reflection.y;
        double transmitted = ray.energy.transmission.y;
        printf("ARCHITECTURAL_CLEAR %.0f deg  R=%.6f T=%.6f R+T=%.6f\n",
               angles[i], reflected, transmitted, reflected + transmitted);
    }
    return true;
}

static bool thick_glass(void)
{
    const zglassshade_material material = {
        .mode = ZGLASSSHADE_THICK_VOLUME,
        .ior = 1.5,
        .transmission = 1,
        .tint = {1, 1, 1},
        .attenuation_color = {0.25, 0.5, 0.8},
        .attenuation_distance_m = 0.05,
    };
    zglassshade_ray ray;
    if (zglassshade_trace(&material, normal, view_at(45, 1), 0, &ray) != ZCONTRACT_OK)
        return false;
    double refracted = asin(-ray.transmitted[ZGLASSSHADE_GREEN].x) * 180 / pi;
    printf("THICK_GLASS air to glass 45.0 deg  refracted=%.6f deg\n", refracted);

    double critical = asin(1 / material.ior) * 180 / pi;
    const double offsets[] = {-0.01, 0.01};
    for (size_t i = 0; i < sizeof offsets / sizeof *offsets; ++i) {
        double angle = critical + offsets[i];
        if (zglassshade_trace(&material, normal, view_at(angle, -1), 0, &ray) != ZCONTRACT_OK)
            return false;
        printf("THICK_GLASS glass to air %.4f deg (critical %.4f deg)  TIR=%s R=%.6f T=%.6f\n",
               angle, critical, ray.tir[ZGLASSSHADE_GREEN] ? "yes" : "no",
               ray.energy.reflection.y, ray.energy.transmission.y);
    }

    const double paths[] = {0.005, 0.05, 0.5};
    for (size_t i = 0; i < sizeof paths / sizeof *paths; ++i) {
        if (zglassshade_trace(&material, normal, normal, paths[i], &ray) != ZCONTRACT_OK)
            return false;
        zrc_vec3 rgb = ray.energy.transmission;
        printf("THICK_GLASS path %.3f m  T(RGB)=(%.6f, %.6f, %.6f)\n",
               paths[i], rgb.x, rgb.y, rgb.z);
    }
    return true;
}

static bool flint_glass(void)
{
    zglassshade_material material;
    zglassshade_ray ray;
    if (zglassshade_preset(ZGLASSSHADE_FLINT_DISPERSION, &material) != ZCONTRACT_OK)
        return false;
    if (zglassshade_trace(&material, normal, view_at(45, 1), 0, &ray) != ZCONTRACT_OK)
        return false;
    double bending[ZGLASSSHADE_RGB];
    for (size_t i = 0; i < ZGLASSSHADE_RGB; ++i)
        bending[i] = 45 - asin(-ray.transmitted[i].x) * 180 / pi;
    printf("FLINT_DISPERSION 45 deg  bend(RGB)=(%.6f, %.6f, %.6f) deg\n",
           bending[ZGLASSSHADE_RED], bending[ZGLASSSHADE_GREEN], bending[ZGLASSSHADE_BLUE]);
    return true;
}

static bool frosted_glass(void)
{
    zglassshade_material material;
    if (zglassshade_preset(ZGLASSSHADE_FROSTED_BATHROOM, &material) != ZCONTRACT_OK)
        return false;

    const double angles[] = {0, 30, 55, 75};
    for (size_t i = 0; i < sizeof angles / sizeof *angles; ++i) {
        zglassshade_energy energy;
        if (zglassshade_audit(&material, normal, view_at(angles[i], 1), 0.005, &energy)
            != ZCONTRACT_OK)
            return false;
        printf("FROSTED_BATHROOM %.0f deg  R=%.6f T=%.6f flux(RGB)=(%.6f, %.6f, %.6f)\n",
               angles[i], energy.reflection.y, energy.transmission.y,
               energy.reflection.x + energy.transmission.x,
               energy.reflection.y + energy.transmission.y,
               energy.reflection.z + energy.transmission.z);
    }
    return true;
}

static bool validation(void)
{
    zglassshade_material material;
    if (zglassshade_preset(ZGLASSSHADE_CROWN_CRYSTAL, &material) != ZCONTRACT_OK)
        return false;
    zglassshade_ray ray = {.alpha = 0.5};
    unsigned char saved[sizeof ray];
    memcpy(saved, &ray, sizeof saved);
    enum zcontract_err status = zglassshade_trace(&material, normal, normal, -0.05, &ray);
    if (status == ZCONTRACT_OK || memcmp(&ray, saved, sizeof saved) != 0)
        return false;
    puts("VALIDATION rejected negative path and preserved the ray output");
    return true;
}

int main(void)
{
    if (!architectural_glass() || !thick_glass() || !flint_glass() || !frosted_glass() ||
        !validation()) {
        fputs("Glass shading demo failed.\n", stderr);
        return 1;
    }
    return 0;
}
