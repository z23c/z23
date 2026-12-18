/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsurface/zsurface.h"

#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void hash_integer(struct zcontract_digest *digest, uint64_t value)
{
    unsigned char bytes[8];
    for (size_t i = 0; i < sizeof(bytes); ++i) {
        bytes[i] = (unsigned char)(value & 0xff);
        value >>= 8;
    }
    assert(zcontract_digest_update(digest, bytes, sizeof(bytes)) == ZCONTRACT_OK);
}

static void hash_properties(struct zcontract_digest *digest, const zsrf_props *p)
{
    assert(p->mu_kinetic >= 0 && p->mu_kinetic <= p->mu_static);
    for (size_t i = 0; i < ZSRF_BAND_COUNT; ++i)
        assert(p->absorption[i] >= 0 && p->absorption[i] <= 1);

    const double values[] = {
        p->mu_static, p->mu_kinetic, p->c_rr, p->e, p->tire_abrasion,
        p->sinkage_stiffness_pa_per_m, p->absorption[ZSRF_LOW],
        p->absorption[ZSRF_MID], p->absorption[ZSRF_HIGH],
        p->footstep_loudness, p->transmission_loss_db, p->density_kg_m3,
        p->penetration_resistance_pa, p->porosity, p->puddle_capacity_m,
        p->wet_darkening, p->mud_susceptibility
    };
    for (size_t i = 0; i < sizeof(values) / sizeof(*values); ++i)
        hash_integer(digest, (uint64_t)round(values[i] * 1e6));
    hash_integer(digest, p->footstep_class);
    hash_integer(digest, p->impact_fx);
}

static zsrf_props lookup(const zsrf_registry *registry, zsrf_id id)
{
    zsrf_props p;
    assert(zsrf_lookup(registry, id, &p) == ZCONTRACT_OK);
    return p;
}

static void weather_scenario(const zsrf_registry *registry)
{
    zsrf_props asphalt = lookup(registry, ZSRF_ASPHALT);
    zsrf_props gravel = lookup(registry, ZSRF_GRAVEL);
    zsrf_props snow = lookup(registry, ZSRF_SNOW);
    zsrf_props ice = lookup(registry, ZSRF_ICE);
    assert(asphalt.mu_static > gravel.mu_static);
    assert(gravel.mu_static > snow.mu_static);
    assert(snow.mu_static > ice.mu_static);

    zsrf_props dry, wet, snowy, icy, thawing;
    assert(zsrf_eval_env(&asphalt, 0, 0, 0, 15, &dry) == ZCONTRACT_OK);
    assert(zsrf_eval_env(&asphalt, 1, 0, 0, 15, &wet) == ZCONTRACT_OK);
    assert(zsrf_eval_env(&asphalt, 0, .25, 0, -10, &snowy) == ZCONTRACT_OK);
    assert(zsrf_eval_env(&asphalt, 0, 0, 1, -10, &icy) == ZCONTRACT_OK);
    assert(zsrf_eval_env(&asphalt, 0, .25, 0, 1, &thawing) == ZCONTRACT_OK);
    assert(dry.mu_static == asphalt.mu_static && dry.wet_darkening == 0);
    assert(wet.mu_static < dry.mu_static && wet.wet_darkening > dry.wet_darkening);
    assert(snowy.c_rr > dry.c_rr && snowy.absorption[ZSRF_HIGH] > dry.absorption[ZSRF_HIGH]);
    assert(snowy.footstep_loudness < dry.footstep_loudness);
    assert(snowy.absorption[ZSRF_HIGH] > thawing.absorption[ZSRF_HIGH]);
    assert(icy.mu_static == ice.mu_static && icy.mu_static < wet.mu_static);

    zsrf_props dirt = lookup(registry, ZSRF_DIRT);
    zsrf_props mud = dirt;
    assert(zsrf_eval_env(&mud, 1, 0, 0, 15, &mud) == ZCONTRACT_OK);
    assert(mud.c_rr > dirt.c_rr && mud.sinkage_stiffness_pa_per_m < dirt.sinkage_stiffness_pa_per_m);
    assert(mud.mu_static < dirt.mu_static && mud.impact_fx == ZSRF_FX_SPLASH);
    assert(mud.density_kg_m3 == dirt.density_kg_m3);
    assert(mud.penetration_resistance_pa == dirt.penetration_resistance_pa);
}

static void check_pair(struct zcontract_digest *digest, const zsrf_props *a,
                       const zsrf_props *b)
{
    zsrf_pair ab, ba;
    memset(&ab, 0x33, sizeof(ab));
    memset(&ba, 0x77, sizeof(ba));
    assert(zsrf_contact_pair(a, b, &ab) == ZCONTRACT_OK);
    assert(zsrf_contact_pair(b, a, &ba) == ZCONTRACT_OK);
    assert(memcmp(&ab, &ba, sizeof(ab)) == 0);
    assert(fabs(ab.mu_static - sqrt(a->mu_static * b->mu_static)) < 1e-12);
    assert(fabs(ab.mu_kinetic - sqrt(a->mu_kinetic * b->mu_kinetic)) < 1e-12);
    assert(ab.mu_kinetic <= ab.mu_static && ab.e == fmax(a->e, b->e));
    assert(ab.impact_class == (a->footstep_class > b->footstep_class ?
                               a->footstep_class : b->footstep_class));
    hash_integer(digest, (uint64_t)round(ab.mu_static * 1e6));
    hash_integer(digest, (uint64_t)round(ab.mu_kinetic * 1e6));
    hash_integer(digest, (uint64_t)round(ab.e * 1e6));
    hash_integer(digest, ab.impact_class);
}

static void check_pair_extremes(void)
{
    zsrf_props a = {.mu_static = DBL_MAX, .mu_kinetic = DBL_TRUE_MIN, .e = -0.0};
    zsrf_props b = {.mu_static = DBL_MAX / 2, .mu_kinetic = DBL_TRUE_MIN * 2};
    zsrf_pair ab, ba;
    assert(zsrf_contact_pair(&a, &b, &ab) == ZCONTRACT_OK);
    assert(zsrf_contact_pair(&b, &a, &ba) == ZCONTRACT_OK);
    assert(memcmp(&ab, &ba, sizeof(ab)) == 0);
    assert(ab.mu_static > b.mu_static && ab.mu_static < a.mu_static);
    assert(ab.mu_kinetic >= a.mu_kinetic && ab.mu_kinetic <= b.mu_kinetic);
    assert(!signbit(ab.e));
}

static void check_custom(zsrf_registry *registry, struct zcontract_digest *digest)
{
    const zsrf_id rubber_tire_id = 1000;
    zsrf_props rubber = {
        .mu_static = 1.10, .mu_kinetic = .88, .c_rr = .018, .e = .42,
        .tire_abrasion = .35, .sinkage_stiffness_pa_per_m = 4e7,
        .absorption = {.16, .28, .46}, .footstep_loudness = .28,
        .transmission_loss_db = 19, .density_kg_m3 = 1100,
        .penetration_resistance_pa = 5e6, .porosity = .03,
        .puddle_capacity_m = .001, .wet_darkening = .16, .footstep_class = ZSRF_SOUND_SOFT,
    };
    assert(zsrf_register(registry, rubber_tire_id, &rubber) == ZCONTRACT_OK);
    zsrf_props recovered = lookup(registry, rubber_tire_id);
    assert(recovered.mu_static == rubber.mu_static && recovered.e == rubber.e);
    hash_properties(digest, &recovered);
    zsrf_props asphalt = lookup(registry, ZSRF_ASPHALT);
    check_pair(digest, &recovered, &asphalt);
}

static void check_invalid_properties(zsrf_registry *registry, const zsrf_props *valid)
{
    static const struct {
        size_t offset;
        double value;
    } invalid[] = {
        {offsetof(zsrf_props, mu_kinetic), 2.0},
        {offsetof(zsrf_props, mu_static), -1.0},
        {offsetof(zsrf_props, mu_kinetic), NAN},
        {offsetof(zsrf_props, c_rr), -INFINITY},
        {offsetof(zsrf_props, e), 1.01},
        {offsetof(zsrf_props, tire_abrasion), -1.0},
        {offsetof(zsrf_props, sinkage_stiffness_pa_per_m), INFINITY},
        {offsetof(zsrf_props, absorption[ZSRF_LOW]), -0.01},
        {offsetof(zsrf_props, absorption[ZSRF_MID]), NAN},
        {offsetof(zsrf_props, absorption[ZSRF_HIGH]), 1.01},
        {offsetof(zsrf_props, footstep_loudness), -0.01},
        {offsetof(zsrf_props, transmission_loss_db), INFINITY},
        {offsetof(zsrf_props, density_kg_m3), -1.0},
        {offsetof(zsrf_props, penetration_resistance_pa), NAN},
        {offsetof(zsrf_props, porosity), 1.01},
        {offsetof(zsrf_props, puddle_capacity_m), -1.0},
        {offsetof(zsrf_props, wet_darkening), -0.01},
        {offsetof(zsrf_props, mud_susceptibility), INFINITY},
    };
    unsigned char before_registry[sizeof(*registry)];
    unsigned char before_props[sizeof(*valid)];
    unsigned char before_pair[sizeof(zsrf_pair)];
    zsrf_props out;
    zsrf_pair pair;
    memset(&out, 0xa5, sizeof(out));
    memset(&pair, 0xa5, sizeof(pair));
    memcpy(before_registry, registry, sizeof(before_registry));
    memcpy(before_props, &out, sizeof(before_props));
    memcpy(before_pair, &pair, sizeof(before_pair));

    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
        zsrf_props bad = *valid;
        memcpy((unsigned char *)&bad + invalid[i].offset, &invalid[i].value, sizeof(double));
        assert(zsrf_register(registry, 1001, &bad) == ZCONTRACT_INVALID_ARG);
        assert(zsrf_eval_env(&bad, 0, 0, 0, 0, &out) == ZCONTRACT_INVALID_ARG);
        assert(zsrf_contact_pair(valid, &bad, &pair) == ZCONTRACT_INVALID_ARG);
        assert(memcmp(registry, before_registry, sizeof(before_registry)) == 0);
        assert(memcmp(&out, before_props, sizeof(before_props)) == 0);
        assert(memcmp(&pair, before_pair, sizeof(before_pair)) == 0);
    }
}

static void check_invalid_weather(const zsrf_props *valid)
{
    static const double invalid[][4] = {
        {1.5, 0, 0, 0}, {-0.1, 0, 0, 0}, {NAN, 0, 0, 0},
        {0, -0.1, 0, 0}, {0, INFINITY, 0, 0},
        {0, 0, NAN, 0}, {0, 0, 1.1, 0}, {0, 0, -0.1, 0},
        {0, 0, 0, NAN}, {0, 0, 0, -INFINITY},
    };
    zsrf_props out;
    unsigned char before[sizeof(out)];
    memset(&out, 0xa5, sizeof(out));
    memcpy(before, &out, sizeof(out));
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i) {
        const double *w = invalid[i];
        assert(zsrf_eval_env(valid, w[0], w[1], w[2], w[3], &out) == ZCONTRACT_INVALID_ARG);
        assert(memcmp(&out, before, sizeof(out)) == 0);
    }
    assert(zsrf_eval_env(nullptr, 0, 0, 0, 0, &out) == ZCONTRACT_INVALID_ARG);
    assert(zsrf_eval_env(valid, 0, 0, 0, 0, nullptr) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(&out, before, sizeof(out)) == 0);
}

static void check_invalid_registry(zsrf_registry *registry, const zsrf_props *valid)
{
    unsigned char before_registry[sizeof(*registry)];
    zsrf_props out;
    unsigned char before_props[sizeof(out)];
    memset(&out, 0xa5, sizeof(out));
    memcpy(before_props, &out, sizeof(out));
    memcpy(before_registry, registry, sizeof(before_registry));

    assert(zsrf_registry_init(nullptr) == ZCONTRACT_INVALID_ARG);
    assert(zsrf_register(nullptr, 1001, valid) == ZCONTRACT_INVALID_ARG);
    assert(zsrf_register(registry, 1001, nullptr) == ZCONTRACT_INVALID_ARG);
    assert(zsrf_register(registry, 0, valid) == ZCONTRACT_INVALID_ARG);
    assert(zsrf_register(registry, ZSRF_ASPHALT, valid) == ZCONTRACT_INVALID_ARG);
    assert(zsrf_register(registry, 1000, valid) == ZCONTRACT_INVALID_ARG);
    assert(zsrf_lookup(nullptr, ZSRF_ASPHALT, &out) == ZCONTRACT_INVALID_ARG);
    assert(zsrf_lookup(registry, ZSRF_ASPHALT, nullptr) == ZCONTRACT_INVALID_ARG);
    assert(zsrf_lookup(registry, 0, &out) == ZCONTRACT_INVALID_ARG);
    assert(zsrf_lookup(registry, 1001, &out) == ZCONTRACT_NOT_FOUND);
    assert(memcmp(&out, before_props, sizeof(out)) == 0);
    assert(memcmp(registry, before_registry, sizeof(before_registry)) == 0);

    for (zsrf_id id = 1; registry->count < ZSRF_CAPACITY; ++id)
        assert(zsrf_register(registry, 1000 + id, valid) == ZCONTRACT_OK);
    memcpy(before_registry, registry, sizeof(before_registry));
    assert(zsrf_register(registry, UINT32_MAX, valid) == ZCONTRACT_CAPACITY);
    assert(memcmp(registry, before_registry, sizeof(before_registry)) == 0);
}

static void check_null_pair(const zsrf_props *valid)
{
    zsrf_pair pair;
    unsigned char before[sizeof(pair)];
    memset(&pair, 0xa5, sizeof(pair));
    memcpy(before, &pair, sizeof(pair));
    assert(zsrf_contact_pair(nullptr, valid, &pair) == ZCONTRACT_INVALID_ARG);
    assert(zsrf_contact_pair(valid, nullptr, &pair) == ZCONTRACT_INVALID_ARG);
    assert(zsrf_contact_pair(valid, valid, nullptr) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(&pair, before, sizeof(pair)) == 0);
}

static void check_archetypes(const zsrf_registry *registry, struct zcontract_digest *digest)
{
    static const double weather[][4] = {
        {0, 0, 0, 15}, {1, 0, 0, 12}, {0, .25, 0, -10},
        {0, 0, 1, -5}, {.65, .1, .25, -2},
    };
    for (zsrf_id id = ZSRF_ASPHALT; id <= ZSRF_BUILTIN_COUNT; ++id) {
        zsrf_props base = lookup(registry, id);
        hash_integer(digest, id);
        hash_properties(digest, &base);
        for (size_t i = 0; i < sizeof(weather) / sizeof(*weather); ++i) {
            const double *w = weather[i];
            zsrf_props effective;
            assert(zsrf_eval_env(&base, w[0], w[1], w[2], w[3], &effective) == ZCONTRACT_OK);
            hash_properties(digest, &effective);
        }
        for (zsrf_id other = id; other <= ZSRF_BUILTIN_COUNT; ++other) {
            zsrf_props b = lookup(registry, other);
            check_pair(digest, &base, &b);
        }
    }
}

int main(void)
{
    zsrf_registry registry;
    assert(zsrf_registry_init(&registry) == ZCONTRACT_OK);
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);

    weather_scenario(&registry);
    check_archetypes(&registry, &digest);
    check_pair_extremes();
    check_custom(&registry, &digest);

    zsrf_props asphalt = lookup(&registry, ZSRF_ASPHALT);
    check_invalid_properties(&registry, &asphalt);
    check_invalid_weather(&asphalt);
    check_invalid_registry(&registry, &asphalt);
    check_null_pair(&asphalt);

    uint64_t actual = zcontract_digest_finish(&digest);
    printf("zsurface FNV-1a %016" PRIx64 "\n", actual);
    fflush(stdout);
    assert(actual == UINT64_C(0xc48e270fbafc0f91));
    return 0;
}
