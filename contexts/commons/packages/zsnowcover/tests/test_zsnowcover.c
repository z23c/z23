/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsnowcover/zsnowcover.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) check((expr), #expr, __LINE__)

static void check(bool ok, const char *expr, int line)
{
    if (!ok) {
        fprintf(stderr, "snowcover check failed at line %d (%s)\n", line, expr);
        exit(1);
    }
}

static const zrc_vec3 up = {0.0, 1.0, 0.0};
static const zmat_pbr asphalt = {
    .base_color = {0.08f, 0.08f, 0.08f, 1.0f},
    .roughness = 0.83f, .reflectance = 0.5f,
    .normal_scale = 1.0f, .ao_strength = 1.0f
};

static void record(struct zcontract_digest *digest, double value)
{
    int64_t quantized = (int64_t)llround(value * 1000000.0);
    uint64_t word = (uint64_t)quantized;
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (unsigned char)(word >> (i * 8));
    CHECK(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void record_pack(struct zcontract_digest *digest, const zsc_state *pack)
{
    record(digest, pack->depth_m);
    record(digest, pack->density_kg_m3);
    record(digest, pack->albedo);
    record(digest, pack->cover);
    record(digest, pack->melt_rate_mps);
    record(digest, pack->runoff_mmps);
}

static double mass(const zsc_state *s)
{
    return s->depth_m * s->density_kg_m3;
}

static void blizzard_and_thaw(struct zcontract_digest *digest)
{
    zsc_config c = zsc_defaults();
    zsc_state pack[4] = {0};
    zsc_environment env[] = {
        {.surface_normal = up},
        {.surface_normal = {0.4226182617406994, 0.9063077870366499, 0.0}},
        {.surface_normal = {0.9396926207859084, 0.3420201433256688, 0.0}},
        {.surface_normal = up, .shelter = 1.0}
    };
    const zwx_conditions snow = {.snow_rate_mm_h = 35.0}, clear = {0};
    for (unsigned i = 0; i < 4; ++i) {
        env[i].temp_c = -6.0;
        env[i].wind_mps.x = 8.0;
        for (unsigned t = 0; t < 600; t += 10) {
            double prev = pack[i].depth_m;
            CHECK(zsc_step(&pack[i], &c, &snow, &env[i], 10.0) == ZCONTRACT_OK);
            CHECK(i < 2 ? pack[i].depth_m > prev : pack[i].depth_m == 0.0);
            CHECK(pack[i].runoff_mmps == 0.0 && pack[i].melt_rate_mps == 0.0);
        }
        record_pack(digest, &pack[i]);
    }
    CHECK(pack[0].depth_m > pack[1].depth_m && pack[1].depth_m > 0.0);
    CHECK(fabs(mass(&pack[0]) - 35.0 / 6.0) < 1e-12);
    CHECK(pack[0].density_kg_m3 == 120.0 && pack[0].albedo == 0.85);

    for (unsigned i = 0; i < 4; ++i) {
        env[i].temp_c = 8.0;
        env[i].solar_w_m2 = 500.0;
        for (unsigned t = 0; t < 600; t += 10) {
            zsc_state prev = pack[i];
            CHECK(zsc_step(&pack[i], &c, &clear, &env[i], 10.0) == ZCONTRACT_OK);
            CHECK(i < 2 ? pack[i].depth_m < prev.depth_m : pack[i].depth_m == 0.0);
            CHECK(i < 2 ? pack[i].runoff_mmps > 0.0 : pack[i].runoff_mmps == 0.0);
            CHECK(i < 2 ? pack[i].melt_rate_mps > 0.0 : pack[i].melt_rate_mps == 0.0);
            CHECK(fabs(mass(&prev) - mass(&pack[i]) - 10.0 * pack[i].runoff_mmps) < 1e-12);
        }
        record_pack(digest, &pack[i]);
    }
    CHECK(pack[0].density_kg_m3 > 120.0 && pack[0].density_kg_m3 <= 450.0);
    CHECK(pack[0].albedo < 0.85 && pack[0].albedo >= 0.55);
}

static void physical_edges(void)
{
    zsc_config c = zsc_defaults();
    zwx_conditions snow = {.snow_rate_mm_h = 20.0}, clear = {0};
    zsc_environment e = {
        .surface_normal = {0.4226182617406994, 0.9063077870366499, 0.0},
        .wind_mps = {15.0, 0.0, 0.0}
    };
    zsc_state lee = {0}, windward = {0}, sheltered = {0}, boundary = {0}, underside = {0};
    CHECK(zsc_step(&lee, &c, &snow, &e, 600.0) == ZCONTRACT_OK);
    e.wind_mps.x *= -1;
    CHECK(zsc_step(&windward, &c, &snow, &e, 600.0) == ZCONTRACT_OK);
    e.shelter = 0.5;
    CHECK(zsc_step(&sheltered, &c, &snow, &e, 600.0) == ZCONTRACT_OK);
    CHECK(lee.depth_m > windward.depth_m && windward.depth_m > 0.0);
    CHECK(fabs(sheltered.depth_m * 2.0 - windward.depth_m) < 1e-15);
    double repose = c.max_repose_deg * 0.017453292519943295;
    e.surface_normal = (zrc_vec3){sin(repose), cos(repose), 0.0};
    CHECK(zsc_step(&boundary, &c, &snow, &e, 600.0) == ZCONTRACT_OK);
    CHECK(boundary.depth_m == 0.0);
    e.surface_normal.x *= 85.0;
    e.surface_normal.y *= 85.0;
    CHECK(zsc_step(&boundary, &c, &snow, &e, 600.0) == ZCONTRACT_OK);
    CHECK(boundary.depth_m == 0.0);
    e.surface_normal = (zrc_vec3){0.0, -1.0, 0.0};
    CHECK(zsc_step(&underside, &c, &snow, &e, 600.0) == ZCONTRACT_OK);
    CHECK(underside.depth_m == 0.0);

    e.surface_normal = up;
    e.solar_w_m2 = 600.0;
    e.temp_c = -2.0;
    CHECK(zsc_step(&lee, &c, &clear, &e, 600.0) == ZCONTRACT_OK);
    CHECK(lee.density_kg_m3 > 120.0 && lee.albedo < 0.85 && lee.runoff_mmps > 0.0);
    zsc_state aged = lee;
    CHECK(zsc_step(&lee, &c, &clear, &e, 0.0) == ZCONTRACT_OK);
    CHECK(lee.depth_m == aged.depth_m && lee.albedo == aged.albedo && lee.runoff_mmps == 0.0);
    e.solar_w_m2 = 0.0;
    CHECK(zsc_step(&lee, &c, &snow, &e, 600.0) == ZCONTRACT_OK);
    CHECK(lee.density_kg_m3 < aged.density_kg_m3 && lee.albedo > aged.albedo);

    double before = mass(&lee);
    e.temp_c = 20.0;
    CHECK(zsc_step(&lee, &c, &clear, &e, 36000.0) == ZCONTRACT_OK);
    CHECK(lee.depth_m == 0.0 && lee.cover == 0.0);
    CHECK(fabs(lee.runoff_mmps * 36000.0 - before) < 1e-12);
}

static void weak_thaw(void)
{
    zsc_config c = zsc_defaults();
    const zwx_conditions clear = {0};
    zsc_environment e = {.surface_normal = up};
    zsc_state pack = {
        .depth_m = 0.0019000000000000004, .density_kg_m3 = 300.0, .albedo = 0.7
    };
    double original = pack.depth_m;
    CHECK(zsc_step(&pack, &c, &clear, &e, 1.0) == ZCONTRACT_OK);
    CHECK(pack.depth_m == original);
    e.temp_c = 1e-15;
    CHECK(zsc_step(&pack, &c, &clear, &e, 1.0) == ZCONTRACT_OK);
    CHECK(pack.depth_m <= original && pack.runoff_mmps > 0.0);
}

static void material_bounds(struct zcontract_digest *digest)
{
    zsc_config c = zsc_defaults();
    const zrc_vec3 detail = {3.0, 4.0, 0.0};
    zsc_state pack = {.density_kg_m3 = 120.0, .albedo = 0.85};
    zmat_pbr shaded;
    zrc_vec3 normal;
    double preceding = 0.0;
    for (unsigned i = 0; i <= 2; ++i) {
        pack.depth_m = c.full_cover_depth_m * i / 2.0;
        CHECK(zsc_modulate(&pack, &c, &asphalt, up, detail, 1, &shaded, &normal) == ZCONTRACT_OK);
        CHECK(zmat_pbr_validate(&shaded));
        CHECK(shaded.base_color[0] > preceding && shaded.base_color[0] <= 0.90);
        CHECK(fabs(normal.x * normal.x + normal.y * normal.y + normal.z * normal.z - 1.0) < 1e-14);
        CHECK(fabs(shaded.base_color[0] - (0.08 + (0.85 - 0.08) * i / 2.0)) < 1e-7);
        CHECK(i > 0 || (shaded.base_color[0] == asphalt.base_color[0] &&
                        fabs(normal.x - 0.6) < 1e-14));
        preceding = shaded.base_color[0];
        record(digest, shaded.base_color[0]);
        record(digest, shaded.reflectance);
        record(digest, shaded.roughness);
        record(digest, shaded.normal_scale);
        record(digest, normal.x);
        record(digest, normal.y);
    }
    CHECK(shaded.metallic == 0.0f && shaded.emissive[0] == 0.0f && normal.y == 1.0);
    float glint = shaded.reflectance;
    CHECK(zsc_modulate(&pack, &c, &asphalt, up, detail, 0, &shaded, &normal) == ZCONTRACT_OK);
    CHECK(shaded.reflectance < glint && glint < 0.55f);
    zmat_pbr metal;
    CHECK(zmat_pbr_preset(ZMAT_PRESET_STEEL, &metal));
    pack.depth_m *= 0.5;
    CHECK(zsc_modulate(&pack, &c, &metal, up, (zrc_vec3){0, -1, 0}, 0, &metal,
                       &normal) == ZCONTRACT_OK);
    CHECK(zmat_pbr_validate(&metal) && normal.y == 1.0);
}

static void reject_step(zsc_state pack, const zsc_config *c, const zwx_conditions *w,
                        const zsc_environment *e, double seconds, enum zcontract_err expected)
{
    unsigned char before[sizeof pack];
    memcpy(before, &pack, sizeof before);
    CHECK(zsc_step(&pack, c, w, e, seconds) == expected);
    CHECK(memcmp(&pack, before, sizeof before) == 0);
}

static void invalid_weather(void)
{
    const zsc_config c = zsc_defaults();
    zsc_state pack = {0};
    zwx_conditions snow = {.snow_rate_mm_h = 35.0};
    zsc_environment e = {.surface_normal = up, .temp_c = -6.0};
    CHECK(zsc_step(&pack, &c, &snow, &e, 60.0) == ZCONTRACT_OK);
    CHECK(zsc_step(NULL, &c, &snow, &e, 1.0) == ZCONTRACT_INVALID_ARG);
    reject_step(pack, NULL, &snow, &e, 1.0, ZCONTRACT_INVALID_ARG);
    reject_step(pack, &c, NULL, &e, 1.0, ZCONTRACT_INVALID_ARG);
    reject_step(pack, &c, &snow, NULL, 1.0, ZCONTRACT_INVALID_ARG);
    reject_step(pack, &c, &snow, &e, -1.0, ZCONTRACT_OUT_OF_RANGE);
    reject_step(pack, &c, &snow, &e, NAN, ZCONTRACT_INVALID_ARG);
    reject_step(pack, &c, &snow, &e, INFINITY, ZCONTRACT_INVALID_ARG);
    snow.snow_rate_mm_h = -1.0;
    reject_step(pack, &c, &snow, &e, 1.0, ZCONTRACT_OUT_OF_RANGE);
    snow.snow_rate_mm_h = INFINITY;
    reject_step(pack, &c, &snow, &e, 1.0, ZCONTRACT_INVALID_ARG);
    snow.snow_rate_mm_h = DBL_MAX;
    reject_step(pack, &c, &snow, &e, DBL_MAX, ZCONTRACT_OVERFLOW);
    snow.snow_rate_mm_h = 0.0;
    e.shelter = 1.01;
    reject_step(pack, &c, &snow, &e, 1.0, ZCONTRACT_OUT_OF_RANGE);
    e.shelter = -0.01;
    reject_step(pack, &c, &snow, &e, 1.0, ZCONTRACT_OUT_OF_RANGE);
    e.shelter = 0.0;
    e.solar_w_m2 = -1.0;
    reject_step(pack, &c, &snow, &e, 1.0, ZCONTRACT_OUT_OF_RANGE);
    e.solar_w_m2 = 0.0;
    e.wind_mps.y = NAN;
    reject_step(pack, &c, &snow, &e, 1.0, ZCONTRACT_INVALID_ARG);
    e.wind_mps.y = 0.0;
    e.temp_c = INFINITY;
    reject_step(pack, &c, &snow, &e, 1.0, ZCONTRACT_INVALID_ARG);
    e.temp_c = 0.0;
    e.surface_normal = (zrc_vec3){0};
    reject_step(pack, &c, &snow, &e, 1.0, ZCONTRACT_INVALID_ARG);
    e.surface_normal = up;
    pack.depth_m = -0.01;
    reject_step(pack, &c, &snow, &e, 1.0, ZCONTRACT_OUT_OF_RANGE);
}

static void reject_material(const zsc_state *pack, const zsc_config *c, const zmat_pbr *base,
                            zrc_vec3 detail, bool omit_normal, enum zcontract_err expected)
{
    zmat_pbr out = asphalt;
    zrc_vec3 normal = up;
    unsigned char before[sizeof out], normal_before[sizeof normal];
    memcpy(before, &out, sizeof before);
    memcpy(normal_before, &normal, sizeof normal_before);
    CHECK(zsc_modulate(pack, c, base, up, detail, 1, &out,
                       omit_normal ? NULL : &normal) == expected);
    CHECK(memcmp(&out, before, sizeof before) == 0);
    CHECK(memcmp(&normal, normal_before, sizeof normal_before) == 0);
}

static void invalid_material(void)
{
    zsc_config c = zsc_defaults();
    zsc_state pack = {.depth_m = 0.01, .density_kg_m3 = 120.0, .albedo = 0.85};
    reject_material(NULL, &c, &asphalt, up, false, ZCONTRACT_INVALID_ARG);
    reject_material(&pack, NULL, &asphalt, up, false, ZCONTRACT_INVALID_ARG);
    reject_material(&pack, &c, NULL, up, false, ZCONTRACT_INVALID_ARG);
    reject_material(&pack, &c, &asphalt, up, true, ZCONTRACT_INVALID_ARG);
    reject_material(&pack, &c, &asphalt, (zrc_vec3){0}, false, ZCONTRACT_INVALID_ARG);
    reject_material(&pack, &c, &asphalt, (zrc_vec3){0, INFINITY, 0}, false, ZCONTRACT_INVALID_ARG);
    zmat_pbr invalid = asphalt;
    invalid.roughness = NAN;
    reject_material(&pack, &c, &invalid, up, false, ZCONTRACT_INVALID_ARG);
    invalid.roughness = 1.5f;
    reject_material(&pack, &c, &invalid, up, false, ZCONTRACT_OUT_OF_RANGE);
    pack.depth_m = -0.01;
    reject_material(&pack, &c, &asphalt, up, false, ZCONTRACT_OUT_OF_RANGE);
    pack.depth_m = NAN;
    reject_material(&pack, &c, &asphalt, up, false, ZCONTRACT_INVALID_ARG);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    blizzard_and_thaw(&digest);
    physical_edges();
    weak_thaw();
    material_bounds(&digest);
    invalid_weather();
    invalid_material();
    uint64_t actual = zcontract_digest_finish(&digest);
    if (actual != UINT64_C(0xe7ef8bd119124420)) {
        fprintf(stderr, "snowcover digest mismatch: %016" PRIx64 "\n", actual);
        return 1;
    }
    printf("%016" PRIx64 "\n", actual);
    return 0;
}
