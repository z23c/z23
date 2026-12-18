/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmaterialdb/zmaterialdb.h"
#include "zmdb_internal.h"

#include <math.h>

bool zmdb_internal_text_ok(const char *text, size_t capacity)
{
    if (!text)
        return false;
    for (size_t i = 0; i < capacity; ++i) {
        if (text[i] == '\0')
            return i > 0;
    }
    return false;
}

static bool finite_mechanical(const zmdb_material *material)
{
    return isfinite(material->density_kg_m3)
        && isfinite(material->youngs_modulus_pa)
        && isfinite(material->poisson_ratio)
        && isfinite(material->yield_strength_pa)
        && isfinite(material->static_friction_steel)
        && isfinite(material->kinetic_friction_steel);
}

static bool finite_thermal(const zmdb_material *material)
{
    return isfinite(material->thermal_cond_w_mk)
        && isfinite(material->specific_heat_j_kgk)
        && isfinite(material->elec_cond_s_m)
        && isfinite(material->temp_min_k)
        && isfinite(material->temp_max_k)
        && isfinite(material->rel_uncertainty);
}

static bool ranges_valid(const zmdb_material *material)
{
    return material->id >= 0 && material->density_kg_m3 > 0.0
        && material->youngs_modulus_pa >= 0.0
        && material->yield_strength_pa >= 0.0
        && material->thermal_cond_w_mk > 0.0
        && material->specific_heat_j_kgk > 0.0
        && material->elec_cond_s_m >= 0.0
        && material->static_friction_steel >= 0.0
        && material->kinetic_friction_steel >= 0.0
        && material->temp_min_k >= 0.0
        && material->temp_max_k >= material->temp_min_k
        && material->rel_uncertainty >= 0.0
        && material->rel_uncertainty <= 1.0;
}

static bool solid_valid(const zmdb_material *material)
{
    return material->youngs_modulus_pa > 0.0
        && material->poisson_ratio >= 0.0 && material->poisson_ratio < 0.5
        && material->static_friction_steel >= material->kinetic_friction_steel;
}

static bool fluid_valid(const zmdb_material *material)
{
    return material->youngs_modulus_pa == 0.0
        && material->poisson_ratio == 0.0
        && material->yield_strength_pa == 0.0
        && material->static_friction_steel == 0.0
        && material->kinetic_friction_steel == 0.0;
}

bool zmdb_internal_material_valid(const zmdb_material *material)
{
    if (!material || !zmdb_internal_text_ok(material->name, 32)
        || !zmdb_internal_text_ok(material->provenance, 48))
        return false;
    if (!finite_mechanical(material) || !finite_thermal(material)
        || !ranges_valid(material))
        return false;
    if (material->phase == ZMDB_SOLID)
        return solid_valid(material);
    if (material->phase == ZMDB_LIQUID || material->phase == ZMDB_GAS)
        return fluid_valid(material);
    return false;
}

