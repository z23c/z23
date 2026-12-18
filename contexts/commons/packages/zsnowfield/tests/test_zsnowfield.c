/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include "zsnowfield/zsnowfield.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static struct zsnf_cell g_cells_a[64 * 32];
static struct zsnf_cell g_cells_b[64 * 32];
static uint8_t g_wire[65536];

static void test_init_fill_and_mass_ledger(void)
{
    struct zsnf_config cfg = zsnf_default_config(64, 32, 0.5);
    struct zsnf_field field = {0};
    assert(zsnf_init(&cfg, g_cells_a, 64 * 32, &field) == ZCONTRACT_OK);
    assert(zsnf_mark_road_band(&field, 0, 8, 64, 24, ZSNF_CELL_ROAD) == ZCONTRACT_OK);
    assert(zsnf_fill_uniform(&field, 0.20, 180.0, -4.0, 0.0) == ZCONTRACT_OK);

    double expected = (64.0 * 32.0) * 0.25 * 0.20 * 180.0;
    assert(fabs(field.ledger.current_mass_kg - expected) < 1e-9);
    assert(zsnf_conservation_error_kg(&field) < 1e-12);

    /* Extract all snow from one road cell and confirm exposed-road mask flips. */
    double removed = 0.0;
    assert(zsnf_extract_mass(&field, 10, 12, 100.0, &removed) == ZCONTRACT_OK);
    assert(fabs(removed - (0.25 * 0.20 * 180.0)) < 1e-9);
    const struct zsnf_cell *cleared = zsnf_cell_const(&field, 10, 12);
    assert(cleared->depth_m == 0.0);
    assert((cleared->flags & ZSNF_CELL_EXPOSED_ROAD) != 0);

    /* Deposit removed snow into curb cell and verify exact conservation. */
    assert(zsnf_deposit_mass(&field, 10, 26, removed, 320.0, -3.5, 0.05, 0.45) == ZCONTRACT_OK);
    assert(zsnf_recompute_mass(&field) == ZCONTRACT_OK);
    assert(zsnf_conservation_error_kg(&field) < 1e-11);
}

static void test_weather_snowfall_melt_refreeze(void)
{
    struct zsnf_config cfg = zsnf_default_config(32, 16, 0.5);
    struct zsnf_field field = {0};
    assert(zsnf_init(&cfg, g_cells_a, 32 * 16, &field) == ZCONTRACT_OK);
    assert(zsnf_fill_uniform(&field, 0.15, 220.0, -3.0, 0.0) == ZCONTRACT_OK);

    /* 1. Heavy snowfall at -5 C. */
    zwx_conditions snow_wx = {
        .cloud_cover = 1.0, .snow_rate_mm_h = 25.0, .barometric_hpa = 1008.0
    };
    zsc_environment cold_env = {
        .surface_normal = { 0.0, 1.0, 0.0 },
        .wind_mps = { 3.0, 0.0, 0.0 },
        .temp_c = -5.0, .solar_w_m2 = 20.0, .shelter = 0.0
    };
    assert(zsnf_step_weather(&field, &snow_wx, &cold_env, 1800.0) == ZCONTRACT_OK);
    assert(field.ledger.added_snowfall_kg > 1000.0);
    assert(zsnf_conservation_error_kg(&field) < 1e-9);

    /* 2. Midday sun + warm air melts snow and increases liquid water. */
    zwx_conditions clear_wx = { .barometric_hpa = 1020.0 };
    zsc_environment warm_env = {
        .surface_normal = { 0.0, 1.0, 0.0 },
        .temp_c = 5.0, .solar_w_m2 = 420.0, .shelter = 0.0
    };
    assert(zsnf_step_weather(&field, &clear_wx, &warm_env, 1200.0) == ZCONTRACT_OK);
    assert(field.ledger.melted_runoff_kg > 50.0);
    assert(field.cells[0].liquid_water > 0.0);
    assert(zsnf_conservation_error_kg(&field) < 1e-9);

    /* 3. Overnight cold snap refreezes wet pack and increases density. */
    double liq_before = field.cells[0].liquid_water;
    double dens_before = field.cells[0].density_kg_m3;
    zsc_environment freeze_env = {
        .surface_normal = { 0.0, 1.0, 0.0 },
        .temp_c = -12.0, .solar_w_m2 = 0.0, .shelter = 0.0
    };
    assert(zsnf_step_weather(&field, &clear_wx, &freeze_env, 600.0) == ZCONTRACT_OK);
    assert(field.cells[0].liquid_water < liq_before);
    assert(field.cells[0].density_kg_m3 > dens_before);
    assert(zsnf_conservation_error_kg(&field) < 1e-9);
}

static void test_compressed_codec_roundtrip(void)
{
    struct zsnf_config cfg = zsnf_default_config(64, 32, 0.5);
    struct zsnf_field field = {0};
    assert(zsnf_init(&cfg, g_cells_a, 64 * 32, &field) == ZCONTRACT_OK);
    assert(zsnf_mark_road_band(&field, 0, 8, 64, 24, ZSNF_CELL_ROAD) == ZCONTRACT_OK);
    assert(zsnf_mark_road_band(&field, 0, 24, 64, 28, ZSNF_CELL_CURB) == ZCONTRACT_OK);
    assert(zsnf_fill_uniform(&field, 0.18, 210.0, -4.0, 0.02) == ZCONTRACT_OK);

    /* Carve a plowed lane and pile snow onto curb bank. */
    for (uint32_t x = 4; x < 56; ++x) {
        for (uint32_t y = 10; y < 22; ++y) {
            double rem = 0.0;
            assert(zsnf_extract_mass(&field, x, y, 50.0, &rem) == ZCONTRACT_OK);
            assert(zsnf_deposit_mass(&field, x, 25, rem, 380.0, -3.0, 0.05, 0.55) == ZCONTRACT_OK);
        }
    }
    assert(zsnf_recompute_mass(&field) == ZCONTRACT_OK);

    size_t written = 0;
    assert(zsnf_serialize(&field, g_wire, sizeof(g_wire), &written) == ZCONTRACT_OK);
    size_t raw_bytes = (64u * 32u) * sizeof(struct zsnf_cell);
    assert(written < raw_bytes / 10u); /* Strong RLE + delta compression */

    struct zsnf_field restored = {0};
    assert(zsnf_deserialize(g_wire, written, g_cells_b, 64 * 32, &restored) == ZCONTRACT_OK);

    struct zsnf_stats s1 = {0}, s2 = {0};
    assert(zsnf_compute_stats(&field, &s1) == ZCONTRACT_OK);
    assert(zsnf_compute_stats(&restored, &s2) == ZCONTRACT_OK);
    assert(fabs(s1.total_mass_kg - s2.total_mass_kg) < 1.0);
    assert(s1.exposed_road_cells == s2.exposed_road_cells);
    assert(fabs(s1.max_depth_m - s2.max_depth_m) < 1e-4);

    /* Second round-trip is bit-exact deterministic. */
    size_t written2 = 0;
    assert(zsnf_serialize(&restored, g_wire, sizeof(g_wire), &written2) == ZCONTRACT_OK);
    struct zsnf_field restored2 = {0};
    assert(zsnf_deserialize(g_wire, written2, g_cells_a, 64 * 32, &restored2) == ZCONTRACT_OK);
    assert(zsnf_digest(&restored) == zsnf_digest(&restored2));

    /* Corrupt payload rejected cleanly. */
    g_wire[0] ^= 0xFFu;
    assert(zsnf_deserialize(g_wire, written2, g_cells_a, 64 * 32, &restored2) == ZCONTRACT_CORRUPT);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void test_codec_corruption_rejection(void)
{
    struct zsnf_config cfg = zsnf_default_config(2, 1, 0.5);
    struct zsnf_cell src_cells[2] = {0};
    struct zsnf_cell dst_cells[2] = {0};
    struct zsnf_field f = {0}, out = {0};
    assert(zsnf_init(&cfg, src_cells, 2, &f) == ZCONTRACT_OK);
    assert(zsnf_fill_uniform(&f, 20.0, 200.0, -5.0, 0.0) == ZCONTRACT_OK);
    /* Make cell 1 slightly shallower so encoder emits FULL (cell 0) + DELTA (cell 1). */
    double rem = 0.0;
    assert(zsnf_extract_mass(&f, 1, 0, 1.0, &rem) == ZCONTRACT_OK);

    uint8_t valid[256] = {0};
    uint8_t bad[256] = {0};
    size_t len = 0;
    assert(zsnf_serialize(&f, valid, sizeof(valid), &len) == ZCONTRACT_OK);
    assert(len == 88u + 13u + 5u);
    assert(zsnf_deserialize(valid, len, dst_cells, 2, &out) == ZCONTRACT_OK);

    /* 1. Truncated buffer (body and header). */
    assert(zsnf_deserialize(valid, len - 1u, dst_cells, 2, &out) == ZCONTRACT_CORRUPT);
    assert(zsnf_deserialize(valid, 40u, dst_cells, 2, &out) == ZCONTRACT_CORRUPT);

    /* 2. Invalid opcode byte at start of cell stream (offset 88). */
    memcpy(bad, valid, len);
    bad[88] = 0x82u;
    assert(zsnf_deserialize(bad, len, dst_cells, 2, &out) == ZCONTRACT_CORRUPT);

    /* 3. NaN and negative ledger doubles in header (offset 48 = initial_mass_kg). */
    memcpy(bad, valid, len);
    double nan_v = NAN;
    memcpy(&bad[48], &nan_v, sizeof(nan_v));
    assert(zsnf_deserialize(bad, len, dst_cells, 2, &out) == ZCONTRACT_CORRUPT);
    memcpy(bad, valid, len);
    double neg_v = -1.0;
    memcpy(&bad[48], &neg_v, sizeof(neg_v));
    assert(zsnf_deserialize(bad, len, dst_cells, 2, &out) == ZCONTRACT_CORRUPT);

    /* 4. Out-of-range full cell: depth_q > 2000000, dens_q > 7500, temp_q > 0 / < -8000. */
    memcpy(bad, valid, len);
    put_le32(&bad[89], 2000001u);
    assert(zsnf_deserialize(bad, len, dst_cells, 2, &out) == ZCONTRACT_CORRUPT);
    memcpy(bad, valid, len);
    put_le16(&bad[93], 7501u);
    assert(zsnf_deserialize(bad, len, dst_cells, 2, &out) == ZCONTRACT_CORRUPT);
    memcpy(bad, valid, len);
    put_le16(&bad[97], (uint16_t)(int16_t)10);
    assert(zsnf_deserialize(bad, len, dst_cells, 2, &out) == ZCONTRACT_CORRUPT);
    memcpy(bad, valid, len);
    put_le16(&bad[97], (uint16_t)(int16_t)-8001);
    assert(zsnf_deserialize(bad, len, dst_cells, 2, &out) == ZCONTRACT_CORRUPT);

    /* 5. Out-of-range delta: depth_q=2000000 + delta(+10) exceeds 2000000, and 0 + (-1) < 0. */
    memcpy(bad, valid, len);
    put_le32(&bad[89], 2000000u);
    put_le16(&bad[102], (uint16_t)(int16_t)10);
    assert(zsnf_deserialize(bad, len, dst_cells, 2, &out) == ZCONTRACT_CORRUPT);
    memcpy(bad, valid, len);
    put_le32(&bad[89], 0u);
    put_le16(&bad[102], (uint16_t)(int16_t)-1);
    assert(zsnf_deserialize(bad, len, dst_cells, 2, &out) == ZCONTRACT_CORRUPT);
}

int main(void)
{
    test_init_fill_and_mass_ledger();
    test_weather_snowfall_melt_refreeze();
    test_compressed_codec_roundtrip();
    test_codec_corruption_rejection();
    printf("zsnowfield tests PASS\n");
    return 0;
}
