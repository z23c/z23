/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmaterialdb/zmaterialdb.h"
#include "zmdb_internal.h"

#include <math.h>

static bool solid_material(const zmdb_material *material)
{
    return zmdb_internal_material_valid(material) && material->phase == ZMDB_SOLID;
}

bool zmdb_shear_modulus_pa(const zmdb_material *material, double *out_g)
{
    double value;
    if (out_g)
        *out_g = 0.0;
    if (!out_g || !solid_material(material))
        return false;
    value = material->youngs_modulus_pa / (2.0 * (1.0 + material->poisson_ratio));
    if (!isfinite(value) || value <= 0.0)
        return false;
    *out_g = value;
    return true;
}

bool zmdb_bulk_modulus_pa(const zmdb_material *material, double *out_k)
{
    double value;
    if (out_k)
        *out_k = 0.0;
    if (!out_k || !solid_material(material))
        return false;
    value = material->youngs_modulus_pa / (3.0 * (1.0 - 2.0 * material->poisson_ratio));
    if (!isfinite(value) || value <= 0.0)
        return false;
    *out_k = value;
    return true;
}

bool zmdb_thermal_diffusivity(const zmdb_material *material, double *out_alpha)
{
    double denominator;
    double value;
    if (out_alpha)
        *out_alpha = 0.0;
    if (!out_alpha || !zmdb_internal_material_valid(material))
        return false;
    denominator = material->density_kg_m3 * material->specific_heat_j_kgk;
    if (!isfinite(denominator) || denominator <= 0.0)
        return false;
    value = material->thermal_cond_w_mk / denominator;
    if (!isfinite(value) || value <= 0.0)
        return false;
    *out_alpha = value;
    return true;
}

bool zmdb_specific_strength(const zmdb_material *material, double *out_val)
{
    double value;
    if (out_val)
        *out_val = 0.0;
    if (!out_val || !solid_material(material)
        || material->yield_strength_pa <= 0.0)
        return false;
    value = material->yield_strength_pa / material->density_kg_m3;
    if (!isfinite(value) || value <= 0.0)
        return false;
    *out_val = value;
    return true;
}

bool zmdb_validate_at_temp(const zmdb_material *material, double temp_k,
                           bool *out_ok)
{
    if (out_ok)
        *out_ok = false;
    if (!out_ok || !zmdb_internal_material_valid(material) || !isfinite(temp_k))
        return false;
    *out_ok = temp_k >= material->temp_min_k && temp_k <= material->temp_max_k;
    return true;
}
