/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "ztiretrack/ztiretrack.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void test_invalid_inputs(void)
{
    struct zttk_config cfg;
    struct zttk_world world;
    assert(zttk_default_config(NULL) == ZCONTRACT_INVALID_ARG);
    assert(zttk_default_config(&cfg) == ZCONTRACT_OK);
    assert(zttk_init(NULL, &cfg) == ZCONTRACT_INVALID_ARG);
    cfg.cell_size_m = 0.0;
    assert(zttk_init(&world, &cfg) == ZCONTRACT_INVALID_ARG);
    assert(zttk_default_config(&cfg) == ZCONTRACT_OK);
    assert(zttk_init(&world, &cfg) == ZCONTRACT_OK);

    struct zttk_query_result q = { .rut_depth_m = 9.9 };
    assert(zttk_query(&world, NAN, 0.0, &q) == ZCONTRACT_INVALID_ARG);
    assert(fabs(q.rut_depth_m - 9.9) < 1e-12);
}

static void test_axle_recording_and_query(void)
{
    struct zttk_config cfg;
    struct zttk_world world;
    assert(zttk_default_config(&cfg) == ZCONTRACT_OK);
    assert(zttk_init(&world, &cfg) == ZCONTRACT_OK);

    uint32_t added = 0;
    for (int i = 0; i < 10; ++i) {
        struct zttk_axle_stamp steer = {
            .x = 0.0, .z = -1.0 * (double)i, .heading_rad = 0.0, .speed_mps = 5.0,
            .track_width_m = 0.34, .axle_half_span_m = 1.10,
            .snow_depth_m = 0.25, .normal_load_n = 52000.0, .timestamp_s = 0.2 * (double)i,
            .axle_index = 0, .wheel_config = ZTTK_WHEEL_SINGLE, .tread = ZTTK_TREAD_WINTER_SIPE
        };
        struct zttk_axle_stamp tandem = {
            .x = 0.0, .z = -1.0 * (double)i + 3.8, .heading_rad = 0.0, .speed_mps = 5.0,
            .track_width_m = 0.32, .axle_half_span_m = 1.05,
            .snow_depth_m = 0.25, .normal_load_n = 120000.0, .timestamp_s = 0.2 * (double)i,
            .axle_index = 1, .wheel_config = ZTTK_WHEEL_TANDEM_DUAL, .tread = ZTTK_TREAD_CHAINS
        };
        assert(zttk_record_axle(&world, &steer, &added) == ZCONTRACT_OK);
        assert(added == 2u);
        assert(zttk_record_axle(&world, &tandem, &added) == ZCONTRACT_OK);
        assert(added == 8u);
    }

    assert(world.total_quads_recorded == 100u);
    assert(world.active_cells >= 2u);

    struct zttk_query_result in_track;
    struct zttk_query_result off_track;
    assert(zttk_query(&world, 1.10, -4.0, &in_track) == ZCONTRACT_OK);
    assert(zttk_query(&world, 8.50, -4.0, &off_track) == ZCONTRACT_OK);
    assert(in_track.in_rut);
    assert(in_track.rut_depth_m > 0.05 && in_track.rut_depth_m <= cfg.max_rut_depth_m);
    assert(in_track.compaction > 0.2 && in_track.compaction <= 1.0);
    assert(in_track.rolling_resistance_coeff > cfg.base_snow_crr);
    assert(!off_track.in_rut);
    assert(off_track.rut_depth_m == 0.0);
    assert(fabs(off_track.rolling_resistance_coeff - cfg.base_snow_crr) < 1e-12);
}

static void test_decal_strip_and_serialization(void)
{
    struct zttk_config cfg;
    struct zttk_world world;
    assert(zttk_default_config(&cfg) == ZCONTRACT_OK);
    assert(zttk_init(&world, &cfg) == ZCONTRACT_OK);

    for (int i = 0; i < 6; ++i) {
        struct zttk_axle_stamp dual = {
            .x = 2.0, .z = -1.5 * (double)i, .heading_rad = 0.15, .speed_mps = 6.0,
            .track_width_m = 0.30, .axle_half_span_m = 1.0,
            .snow_depth_m = 0.20, .normal_load_n = 80000.0, .timestamp_s = 0.5 * (double)i,
            .axle_index = 2, .wheel_config = ZTTK_WHEEL_DUAL, .tread = ZTTK_TREAD_LUG
        };
        uint32_t added = 0;
        assert(zttk_record_axle(&world, &dual, &added) == ZCONTRACT_OK);
        assert(added == 4u);
    }

    struct zttk_decal_vertex verts[256];
    uint32_t indices[384];
    struct zttk_decal_strip stats;
    assert(zttk_build_decal_strip(&world, 2.0, -4.0, 25.0, verts, 256, indices, 384, &stats) == ZCONTRACT_OK);
    assert(stats.quad_count == 24u);
    assert(stats.vertex_count == 96u);
    assert(stats.index_count == 144u);
    assert(zttk_build_decal_strip(&world, 2.0, -4.0, 25.0, verts, 4, indices, 6, &stats) == ZCONTRACT_CAPACITY);

    uint8_t buf[4096];
    size_t need = zttk_serialize_size(&world);
    assert(need > 0 && need <= sizeof(buf));
    size_t written = 0;
    assert(zttk_serialize(&world, buf, need - 1u, &written) == ZCONTRACT_CAPACITY);
    assert(zttk_serialize(&world, buf, sizeof(buf), &written) == ZCONTRACT_OK);
    assert(written == need);

    struct zttk_world restored;
    assert(zttk_deserialize(buf, written, &restored) == ZCONTRACT_OK);

    uint64_t d1 = 0, d2 = 0;
    assert(zttk_world_digest(&world, &d1) == ZCONTRACT_OK);
    assert(zttk_world_digest(&restored, &d2) == ZCONTRACT_OK);
    assert(d1 == d2);

    /* Tampering one byte must fail checksum verification. */
    buf[written / 2u] ^= 0x5Au;
    assert(zttk_deserialize(buf, written, &restored) == ZCONTRACT_CORRUPT);
}

static void test_golden_digest(void)
{
    struct zttk_config cfg;
    struct zttk_world world;
    assert(zttk_default_config(&cfg) == ZCONTRACT_OK);
    assert(zttk_init(&world, &cfg) == ZCONTRACT_OK);

    for (int i = 0; i < 8; ++i) {
        struct zttk_axle_stamp s = {
            .x = 0.0, .z = -1.25 * (double)i, .heading_rad = 0.0, .speed_mps = 4.5,
            .track_width_m = 0.34, .axle_half_span_m = 1.05,
            .snow_depth_m = 0.22, .normal_load_n = 96000.0, .timestamp_s = 0.25 * (double)i,
            .axle_index = 0, .wheel_config = ZTTK_WHEEL_TANDEM_DUAL, .tread = ZTTK_TREAD_CHAINS
        };
        assert(zttk_record_axle(&world, &s, NULL) == ZCONTRACT_OK);
    }
    uint64_t digest = 0;
    assert(zttk_world_digest(&world, &digest) == ZCONTRACT_OK);
    printf("ztiretrack golden digest: %016" PRIx64 "\n", digest);
    assert(digest == 0x26b377b0d812181dULL);
}

static void put_u64_le_test(uint8_t *dst, uint64_t v)
{
    for (int i = 0; i < 8; ++i) {
        dst[i] = (uint8_t)((v >> (i * 8)) & 0xFFu);
    }
}

static void reseal_checksum(uint8_t *buf, size_t len)
{
    struct zcontract_digest dig;
    zcontract_digest_init(&dig);
    (void)zcontract_digest_update(&dig, buf, len - 8u);
    put_u64_le_test(buf + (len - 8u), zcontract_digest_finish(&dig));
}

static void test_boundary_config_and_corrupt_deserialize(void)
{
    struct zttk_config cfg;
    struct zttk_world world;
    assert(zttk_default_config(&cfg) == ZCONTRACT_OK);
    cfg.base_snow_crr = 0.005;
    cfg.max_rut_depth_m = 0.02;
    assert(zttk_init(&world, &cfg) == ZCONTRACT_OK);

    struct zttk_axle_stamp s = {
        .x = 1.0, .z = -2.0, .heading_rad = 0.0, .speed_mps = 4.0,
        .track_width_m = 0.30, .axle_half_span_m = 1.0,
        .snow_depth_m = 0.20, .normal_load_n = 50000.0, .timestamp_s = 1.5,
        .axle_index = 0, .wheel_config = ZTTK_WHEEL_SINGLE, .tread = ZTTK_TREAD_RIB
    };
    assert(zttk_record_axle(&world, &s, NULL) == ZCONTRACT_OK);

    uint8_t buf[1024];
    size_t written = 0;
    assert(zttk_serialize(&world, buf, sizeof(buf), &written) == ZCONTRACT_OK);

    struct zttk_world restored;
    assert(zttk_deserialize(buf, written, &restored) == ZCONTRACT_OK);
    assert(restored.cfg.base_snow_crr == 0.005);
    assert(restored.cfg.max_rut_depth_m == 0.02);

    /* Truncated buffer must fail with ZCONTRACT_CORRUPT. */
    assert(zttk_deserialize(buf, 16u, &restored) == ZCONTRACT_CORRUPT);
    assert(zttk_deserialize(buf, written - 1u, &restored) == ZCONTRACT_CORRUPT);

    /* NaN last_timestamp_s with valid checksum must fail with ZCONTRACT_CORRUPT. */
    uint8_t nan_buf[1024];
    memcpy(nan_buf, buf, written);
    double nan_val = NAN;
    uint64_t nan_bits = 0;
    memcpy(&nan_bits, &nan_val, sizeof(nan_bits));
    put_u64_le_test(nan_buf + 24u, nan_bits);
    reseal_checksum(nan_buf, written);
    assert(zttk_deserialize(nan_buf, written, &restored) == ZCONTRACT_CORRUPT);

    /* total_quads_recorded < quad_count with valid checksum must fail. */
    uint8_t count_buf[1024];
    memcpy(count_buf, buf, written);
    put_u64_le_test(count_buf + 16u, 1u);
    reseal_checksum(count_buf, written);
    assert(zttk_deserialize(count_buf, written, &restored) == ZCONTRACT_CORRUPT);
}

static void test_huge_coords_and_corrupt_world(void)
{
    struct zttk_config cfg;
    struct zttk_world world;
    assert(zttk_default_config(&cfg) == ZCONTRACT_OK);
    assert(zttk_init(&world, &cfg) == ZCONTRACT_OK);

    struct zttk_query_result q;
    assert(zttk_query(&world, 1.0e12, 0.0, &q) == ZCONTRACT_INVALID_ARG);
    assert(zttk_query(&world, 0.0, -1.0e12, &q) == ZCONTRACT_INVALID_ARG);

    struct zttk_axle_stamp huge = {
        .x = 1.0e7, .z = 0.0, .heading_rad = 0.0, .speed_mps = 4.0,
        .track_width_m = 0.30, .axle_half_span_m = 1.0,
        .snow_depth_m = 0.20, .normal_load_n = 50000.0, .timestamp_s = 1.0,
        .axle_index = 0, .wheel_config = ZTTK_WHEEL_SINGLE, .tread = ZTTK_TREAD_RIB
    };
    /* Right wheel at 1e7 + 1.0 exceeds world bound; must fail without mutating prev_*. */
    assert(zttk_record_axle(&world, &huge, NULL) == ZCONTRACT_INVALID_ARG);
    assert(world.has_prev[0] == 0);
    assert(world.total_quads_recorded == 0u);

    huge.x = 1.0e12;
    assert(zttk_record_axle(&world, &huge, NULL) == ZCONTRACT_INVALID_ARG);
    assert(world.has_prev[0] == 0);

    /* Corrupted caller-owned cell bounds must be rejected. */
    world.cells[0].occupied = 1;
    world.cells[0].count = ZTTK_CELL_QUADS + 1u;
    assert(zttk_query(&world, 0.0, 0.0, &q) == ZCONTRACT_INVALID_ARG);
    uint64_t digest = 0;
    assert(zttk_world_digest(&world, &digest) == ZCONTRACT_INVALID_ARG);
    assert(zttk_serialize_size(&world) == 0u);
    world.cells[0].count = 0;
    world.cells[0].write_head = ZTTK_CELL_QUADS;
    assert(zttk_query(&world, 0.0, 0.0, &q) == ZCONTRACT_INVALID_ARG);
}

int main(void)
{
    test_invalid_inputs();
    test_axle_recording_and_query();
    test_decal_strip_and_serialization();
    test_golden_digest();
    test_boundary_config_and_corrupt_deserialize();
    test_huge_coords_and_corrupt_world();
    puts("test_ztiretrack: PASS");
    return 0;
}
