/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmaterialdb/zmaterialdb.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void near_value(double actual, double expected)
{
    double scale = fmax(1.0, fabs(expected));
    assert(fabs(actual - expected) <= 1.0e-12 * scale);
}

static void test_catalog(void)
{
    assert(ZMDB_BUILTIN_COUNT == 12);
    for (int id = 0; id < ZMDB_BUILTIN_COUNT; ++id) {
        const zmdb_material *material = zmdb_lookup_by_id(NULL, id);
        assert(material);
        assert(material->id == id);
        assert(isfinite(material->density_kg_m3));
        assert(material->density_kg_m3 > 0.0);
        assert(isfinite(material->thermal_cond_w_mk));
        assert(material->thermal_cond_w_mk > 0.0);
        assert(material->specific_heat_j_kgk > 0.0);
        assert(material->temp_min_k >= 0.0);
        assert(material->temp_max_k >= material->temp_min_k);
        assert(material->rel_uncertainty >= 0.0);
        assert(material->rel_uncertainty <= 1.0);
        assert(material->provenance[0] != '\0');
        assert(zmdb_lookup_by_name(NULL, material->name) == material);
        if (material->phase == ZMDB_SOLID) {
            assert(material->youngs_modulus_pa > 0.0);
            assert(material->poisson_ratio >= 0.0);
            assert(material->poisson_ratio < 0.5);
        }
    }
    assert(!zmdb_lookup_by_id(NULL, ZMDB_BUILTIN_COUNT));
    assert(!zmdb_lookup_by_name(NULL, "NOT_A_MATERIAL"));
    assert(!zmdb_lookup_by_name(NULL, NULL));
}

static void test_derived(void)
{
    const zmdb_material *steel = zmdb_lookup_by_id(NULL, ZMDB_STEEL_A36);
    const zmdb_material *water = zmdb_lookup_by_id(NULL, ZMDB_WATER_20C);
    double value = -1.0;
    assert(steel->youngs_modulus_pa == 200.0e9);
    assert(steel->poisson_ratio == 0.30);
    assert(zmdb_shear_modulus_pa(steel, &value));
    assert(value == steel->youngs_modulus_pa
           / (2.0 * (1.0 + steel->poisson_ratio)));
    near_value(value, 76.9230769230769e9);
    assert(zmdb_bulk_modulus_pa(steel, &value));
    assert(value == steel->youngs_modulus_pa
           / (3.0 * (1.0 - 2.0 * steel->poisson_ratio)));
    near_value(value, 166.666666666667e9);
    assert(zmdb_thermal_diffusivity(steel, &value));
    assert(value == steel->thermal_cond_w_mk
           / (steel->density_kg_m3 * steel->specific_heat_j_kgk));
    assert(zmdb_specific_strength(steel, &value));
    assert(value == steel->yield_strength_pa / steel->density_kg_m3);
    assert(zmdb_thermal_diffusivity(water, &value));
    near_value(value, 0.598 / (998.2 * 4182.0));
    value = 99.0;
    assert(!zmdb_shear_modulus_pa(water, &value));
    assert(value == 0.0);
    value = 99.0;
    assert(!zmdb_bulk_modulus_pa(water, &value));
    assert(value == 0.0);
    value = 99.0;
    assert(!zmdb_specific_strength(water, &value));
    assert(value == 0.0);
}

static void test_temperature(void)
{
    const zmdb_material *steel = zmdb_lookup_by_id(NULL, ZMDB_STEEL_A36);
    bool ok = true;
    assert(zmdb_validate_at_temp(steel, steel->temp_min_k, &ok) && ok);
    assert(zmdb_validate_at_temp(steel, steel->temp_max_k, &ok) && ok);
    assert(zmdb_validate_at_temp(steel, steel->temp_min_k - 0.01, &ok));
    assert(!ok);
    ok = true;
    assert(zmdb_validate_at_temp(steel, steel->temp_max_k + 0.01, &ok));
    assert(!ok);
    ok = true;
    assert(!zmdb_validate_at_temp(steel, NAN, &ok));
    assert(!ok);
    ok = true;
    assert(!zmdb_validate_at_temp(NULL, 293.15, &ok));
    assert(!ok);
    assert(!zmdb_validate_at_temp(steel, 293.15, NULL));
}

static void test_aerospace_query(void)
{
    const zmdb_query query = {
        .min_yield_pa = 250.0e6, .max_density_kg_m3 = 5000.0,
        .temp_min_k = 250.0, .temp_max_k = 450.0
    };
    const zmdb_material *matches[4];
    size_t count = zmdb_query_filter(NULL, &query, matches, 4);
    assert(count == 2);
    assert(matches[0]->id == ZMDB_ALUMINUM_6061_T6);
    assert(matches[1]->id == ZMDB_TITANIUM_6AL4V);
    assert(matches[2] == NULL);
    count = zmdb_query_filter(NULL, &query, matches, 1);
    assert(count == 1);
    assert(matches[0]->id == ZMDB_ALUMINUM_6061_T6);
}

static zmdb_material custom_material(void)
{
    zmdb_material custom = *zmdb_lookup_by_id(NULL, ZMDB_TITANIUM_6AL4V);
    custom.id = ZMDB_BUILTIN_COUNT;
    custom.density_kg_m3 = 4000.0;
    custom.yield_strength_pa = 900.0e6;
    memcpy(custom.name, "CUSTOM_AEROSPACE", sizeof "CUSTOM_AEROSPACE");
    memcpy(custom.provenance, "Accredited lab certificate ZMDB-001",
           sizeof "Accredited lab certificate ZMDB-001");
    return custom;
}

static void test_registry(void)
{
    zmdb_material storage[2];
    zmdb_registry registry;
    zmdb_material custom = custom_material();
    zmdb_material invalid;
    assert(zmdb_registry_init(&registry, storage, 2));
    assert(registry.storage == storage && registry.capacity == 2);
    assert(registry.count == 0);
    invalid = custom;
    invalid.density_kg_m3 = -1.0;
    assert(!zmdb_register(&registry, &invalid));
    assert(registry.count == 0);
    invalid = custom;
    invalid.poisson_ratio = 0.5;
    assert(!zmdb_register(&registry, &invalid));
    assert(registry.count == 0);
    invalid = custom;
    invalid.specific_heat_j_kgk = NAN;
    assert(!zmdb_register(&registry, &invalid));
    assert(registry.count == 0);
    invalid = custom;
    invalid.id = ZMDB_STEEL_A36;
    assert(!zmdb_register(&registry, &invalid));
    assert(zmdb_register(&registry, &custom));
    assert(registry.count == 1);
    assert(zmdb_lookup_by_id(&registry, custom.id) == &storage[0]);
    assert(zmdb_lookup_by_name(&registry, custom.name) == &storage[0]);
    assert(!zmdb_register(&registry, &custom));
    assert(registry.count == 1);
}

static void test_registry_query_and_limits(void)
{
    zmdb_material storage[2];
    zmdb_registry registry;
    zmdb_material custom = custom_material();
    zmdb_material second;
    const zmdb_material *matches[4];
    const zmdb_query query = {
        .min_yield_pa = 850.0e6, .max_density_kg_m3 = 5000.0,
        .temp_min_k = 250.0, .temp_max_k = 450.0
    };
    zmdb_query invalid_query = query;
    assert(zmdb_registry_init(&registry, storage, 2));
    assert(zmdb_register(&registry, &custom));
    assert(zmdb_query_filter(&registry, &query, matches, 4) == 2);
    assert(matches[0]->id == ZMDB_TITANIUM_6AL4V);
    assert(matches[1]->id == ZMDB_BUILTIN_COUNT);
    second = custom;
    second.id = ZMDB_BUILTIN_COUNT + 1;
    memcpy(second.name, "CUSTOM_SECOND", sizeof "CUSTOM_SECOND");
    assert(zmdb_register(&registry, &second));
    second.id = ZMDB_BUILTIN_COUNT + 2;
    memcpy(second.name, "CUSTOM_THIRD", sizeof "CUSTOM_THIRD");
    assert(!zmdb_register(&registry, &second));
    assert(registry.count == 2);
    invalid_query.temp_min_k = 500.0;
    assert(zmdb_query_filter(&registry, &invalid_query, matches, 4) == 0);
    for (size_t i = 0; i < 4; ++i)
        assert(matches[i] == NULL);
}

static void test_zero_on_failure(void)
{
    zmdb_material invalid = custom_material();
    zmdb_registry registry;
    double value = 42.0;
    invalid.poisson_ratio = 0.5;
    assert(!zmdb_shear_modulus_pa(&invalid, &value));
    assert(value == 0.0);
    value = 42.0;
    assert(!zmdb_bulk_modulus_pa(&invalid, &value));
    assert(value == 0.0);
    value = 42.0;
    assert(!zmdb_thermal_diffusivity(NULL, &value));
    assert(value == 0.0);
    value = 42.0;
    assert(!zmdb_specific_strength(NULL, &value));
    assert(value == 0.0);
    assert(!zmdb_shear_modulus_pa(&invalid, NULL));
    memset(&registry, 0xa5, sizeof registry);
    assert(!zmdb_registry_init(&registry, NULL, 1));
    assert(registry.storage == NULL);
    assert(registry.capacity == 0 && registry.count == 0);
    assert(zmdb_registry_init(&registry, NULL, 0));
    assert(!zmdb_register(&registry, &invalid));
    assert(!zmdb_register(NULL, &invalid));
}

static void run_engineering_checks(void)
{
    test_catalog();
    test_derived();
    test_temperature();
    test_aerospace_query();
    test_registry();
    test_registry_query_and_limits();
    test_zero_on_failure();
}
