/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmaterialdb/zmaterialdb.h"
#include "zmdb_internal.h"

const zmdb_material zmdb_internal_builtins[ZMDB_BUILTIN_COUNT] = {
    {
        .id = ZMDB_STEEL_A36, .name = "STEEL_A36", .phase = ZMDB_SOLID,
        .density_kg_m3 = 7850.0, .youngs_modulus_pa = 200.0e9,
        .poisson_ratio = 0.30, .yield_strength_pa = 250.0e6,
        .thermal_cond_w_mk = 50.0, .specific_heat_j_kgk = 470.0,
        .elec_cond_s_m = 1.0e7, .static_friction_steel = 0.60,
        .kinetic_friction_steel = 0.40, .temp_min_k = 223.15,
        .temp_max_k = 773.15, .rel_uncertainty = 0.02,
        .provenance = "ASM Handbook v1, A36 typical 293 K"
    },
    {
        .id = ZMDB_ALUMINUM_6061_T6, .name = "ALUMINUM_6061_T6",
        .phase = ZMDB_SOLID, .density_kg_m3 = 2700.0,
        .youngs_modulus_pa = 68.9e9, .poisson_ratio = 0.33,
        .yield_strength_pa = 276.0e6, .thermal_cond_w_mk = 167.0,
        .specific_heat_j_kgk = 896.0, .elec_cond_s_m = 2.5e7,
        .static_friction_steel = 0.45, .kinetic_friction_steel = 0.35,
        .temp_min_k = 223.15, .temp_max_k = 573.15,
        .rel_uncertainty = 0.02,
        .provenance = "ASM Handbook v2, 6061-T6 typical 293 K"
    },
    {
        .id = ZMDB_TITANIUM_6AL4V, .name = "TITANIUM_6AL4V",
        .phase = ZMDB_SOLID, .density_kg_m3 = 4430.0,
        .youngs_modulus_pa = 113.8e9, .poisson_ratio = 0.34,
        .yield_strength_pa = 880.0e6, .thermal_cond_w_mk = 6.7,
        .specific_heat_j_kgk = 526.0, .elec_cond_s_m = 5.7e5,
        .static_friction_steel = 0.42, .kinetic_friction_steel = 0.36,
        .temp_min_k = 223.15, .temp_max_k = 773.15,
        .rel_uncertainty = 0.03,
        .provenance = "ASM Handbook v2, Ti-6Al-4V typical 293 K"
    },
    {
        .id = ZMDB_COPPER_C110, .name = "COPPER_C110", .phase = ZMDB_SOLID,
        .density_kg_m3 = 8960.0, .youngs_modulus_pa = 117.0e9,
        .poisson_ratio = 0.34, .yield_strength_pa = 70.0e6,
        .thermal_cond_w_mk = 391.0, .specific_heat_j_kgk = 385.0,
        .elec_cond_s_m = 58.0e6, .static_friction_steel = 0.53,
        .kinetic_friction_steel = 0.36, .temp_min_k = 223.15,
        .temp_max_k = 623.15, .rel_uncertainty = 0.02,
        .provenance = "ASM Handbook v2, C11000 annealed 293 K"
    },
    {
        .id = ZMDB_FR4_EPOXY, .name = "FR4_EPOXY", .phase = ZMDB_SOLID,
        .density_kg_m3 = 1850.0, .youngs_modulus_pa = 24.0e9,
        .poisson_ratio = 0.18, .yield_strength_pa = 200.0e6,
        .thermal_cond_w_mk = 0.30, .specific_heat_j_kgk = 1000.0,
        .elec_cond_s_m = 1.0e-12, .static_friction_steel = 0.35,
        .kinetic_friction_steel = 0.25, .temp_min_k = 223.15,
        .temp_max_k = 403.15, .rel_uncertainty = 0.15,
        .provenance = "IPC-4101 laminate, typical 293 K"
    },
    {
        .id = ZMDB_CONCRETE_30MPA, .name = "CONCRETE_30MPA",
        .phase = ZMDB_SOLID, .density_kg_m3 = 2300.0,
        .youngs_modulus_pa = 30.0e9, .poisson_ratio = 0.20,
        .yield_strength_pa = 30.0e6, .thermal_cond_w_mk = 1.7,
        .specific_heat_j_kgk = 880.0, .elec_cond_s_m = 1.0e-4,
        .static_friction_steel = 0.60, .kinetic_friction_steel = 0.45,
        .temp_min_k = 223.15, .temp_max_k = 373.15,
        .rel_uncertainty = 0.20,
        .provenance = "Eurocode 2, C30 concrete 293 K"
    },
    {
        .id = ZMDB_SPRUCE_DRY, .name = "SPRUCE_DRY", .phase = ZMDB_SOLID,
        .density_kg_m3 = 450.0, .youngs_modulus_pa = 11.0e9,
        .poisson_ratio = 0.35, .yield_strength_pa = 40.0e6,
        .thermal_cond_w_mk = 0.12, .specific_heat_j_kgk = 1500.0,
        .elec_cond_s_m = 1.0e-10, .static_friction_steel = 0.50,
        .kinetic_friction_steel = 0.40, .temp_min_k = 223.15,
        .temp_max_k = 373.15, .rel_uncertainty = 0.25,
        .provenance = "Wood Handbook, dry spruce typical"
    },
    {
        .id = ZMDB_SILICON_MONO, .name = "SILICON_MONO", .phase = ZMDB_SOLID,
        .density_kg_m3 = 2329.0, .youngs_modulus_pa = 169.0e9,
        .poisson_ratio = 0.28, .yield_strength_pa = 0.0,
        .thermal_cond_w_mk = 148.0, .specific_heat_j_kgk = 700.0,
        .elec_cond_s_m = 4.35e-4, .static_friction_steel = 0.40,
        .kinetic_friction_steel = 0.30, .temp_min_k = 223.15,
        .temp_max_k = 673.15, .rel_uncertainty = 0.05,
        .provenance = "NIST silicon, intrinsic typical 293 K"
    },
    {
        .id = ZMDB_RUBBER_TIRE, .name = "RUBBER_TIRE", .phase = ZMDB_SOLID,
        .density_kg_m3 = 1150.0, .youngs_modulus_pa = 50.0e6,
        .poisson_ratio = 0.49, .yield_strength_pa = 10.0e6,
        .thermal_cond_w_mk = 0.25, .specific_heat_j_kgk = 1600.0,
        .elec_cond_s_m = 1.0e-12, .static_friction_steel = 0.90,
        .kinetic_friction_steel = 0.70, .temp_min_k = 223.15,
        .temp_max_k = 353.15, .rel_uncertainty = 0.20,
        .provenance = "Tire compound datasheet typical 293 K"
    },
    {
        .id = ZMDB_GLASS_SODA_LIME, .name = "GLASS_SODA_LIME",
        .phase = ZMDB_SOLID, .density_kg_m3 = 2500.0,
        .youngs_modulus_pa = 70.0e9, .poisson_ratio = 0.22,
        .yield_strength_pa = 0.0, .thermal_cond_w_mk = 1.0,
        .specific_heat_j_kgk = 750.0, .elec_cond_s_m = 1.0e-12,
        .static_friction_steel = 0.50, .kinetic_friction_steel = 0.40,
        .temp_min_k = 223.15, .temp_max_k = 773.15,
        .rel_uncertainty = 0.10,
        .provenance = "Soda-lime glass reference typical 293 K"
    },
    {
        .id = ZMDB_WATER_20C, .name = "WATER_20C", .phase = ZMDB_LIQUID,
        .density_kg_m3 = 998.2, .youngs_modulus_pa = 0.0,
        .poisson_ratio = 0.0, .yield_strength_pa = 0.0,
        .thermal_cond_w_mk = 0.598, .specific_heat_j_kgk = 4182.0,
        .elec_cond_s_m = 5.5e-6, .static_friction_steel = 0.0,
        .kinetic_friction_steel = 0.0, .temp_min_k = 273.15,
        .temp_max_k = 373.15, .rel_uncertainty = 0.005,
        .provenance = "IAPWS-95 liquid water, 293.15 K"
    },
    {
        .id = ZMDB_AIR_ISA_SL, .name = "AIR_ISA_SL", .phase = ZMDB_GAS,
        .density_kg_m3 = 1.225, .youngs_modulus_pa = 0.0,
        .poisson_ratio = 0.0, .yield_strength_pa = 0.0,
        .thermal_cond_w_mk = 0.0257, .specific_heat_j_kgk = 1006.0,
        .elec_cond_s_m = 1.0e-14, .static_friction_steel = 0.0,
        .kinetic_friction_steel = 0.0, .temp_min_k = 223.15,
        .temp_max_k = 373.15, .rel_uncertainty = 0.01,
        .provenance = "ISA 1976 sea level, 288.15 K"
    }
};

