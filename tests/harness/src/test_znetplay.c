/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Tests for znetplay quantization, snapshot delta compression, MTU
 * continuation splitting, adversarial wire refusal, interest filtering, and
 * deterministic rollback convergence. */

#include "test/test_core.h"
#include "znetplay/znetplay.h"

#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static struct znetplay_entity_state make_entity(uint32_t id, int32_t x,
                                                int32_t y, int32_t z,
                                                int32_t vx, int32_t vy,
                                                int32_t vz, uint16_t yaw,
                                                uint16_t pitch, uint16_t roll,
                                                uint16_t hp, uint8_t team,
                                                uint32_t flags)
{
    struct znetplay_entity_state e;
    memset(&e, 0, sizeof(e));
    e.entity_id = id;
    e.flags = flags;
    e.pos_mm[0] = x;
    e.pos_mm[1] = y;
    e.pos_mm[2] = z;
    e.vel_mms[0] = vx;
    e.vel_mms[1] = vy;
    e.vel_mms[2] = vz;
    e.yaw_u16 = yaw;
    e.pitch_u16 = pitch;
    e.roll_u16 = roll;
    e.hp = hp;
    e.team = team;
    e.pad = 0u;
    return e;
}


/* ── 1. Quantization & Refusal Tests ─────────────────────────────────── */

static int test_quantize_pos(void)
{
    int failures = 0;
    TEST("znetplay: position i16 quantization round-trip and clamping") {
        int16_t q = 0;
        float dq = 0.0f;
        ASSERT_EQ(znetplay_quantize_pos_i16(0.0f, -1000.0f, 1000.0f, &q),
                  ZNETPLAY_OK);
        ASSERT_EQ(q, 0);
        ASSERT_EQ(znetplay_dequantize_pos_i16(q, -1000.0f, 1000.0f, &dq),
                  ZNETPLAY_OK);
        ASSERT(fabsf(dq) < 1e-4f);

        ASSERT_EQ(znetplay_quantize_pos_i16(-1000.0f, -1000.0f, 1000.0f, &q),
                  ZNETPLAY_OK);
        ASSERT_EQ(q, -32767);
        ASSERT_EQ(znetplay_dequantize_pos_i16(q, -1000.0f, 1000.0f, &dq),
                  ZNETPLAY_OK);
        ASSERT(fabsf(dq - (-1000.0f)) < 1e-3f);

        ASSERT_EQ(znetplay_quantize_pos_i16(5000.0f, -1000.0f, 1000.0f, &q),
                  ZNETPLAY_OK);
        ASSERT_EQ(q, 32767);

        ASSERT_EQ(znetplay_quantize_pos_i16(-9999.0f, -1000.0f, 1000.0f, &q),
                  ZNETPLAY_OK);
        ASSERT_EQ(q, -32767);

        ASSERT_EQ(znetplay_quantize_pos_i16(250.0f, -1000.0f, 1000.0f, &q),
                  ZNETPLAY_OK);
        ASSERT_EQ(znetplay_dequantize_pos_i16(q, -1000.0f, 1000.0f, &dq),
                  ZNETPLAY_OK);
        ASSERT(fabsf(dq - 250.0f) < 0.05f);

        /* Wire -32768 clamps cleanly to min_val. */
        ASSERT_EQ(znetplay_dequantize_pos_i16((int16_t)-32768, -50.0f, 50.0f, &dq),
                  ZNETPLAY_OK);
        ASSERT(fabsf(dq - (-50.0f)) < 1e-4f);
        PASS();
    } _test_next:;
    return failures;
}

static int test_quantize_angle(void)
{
    int failures = 0;
    TEST("znetplay: angle u16 quantization wrap and round-trip") {
        const float pi = 3.14159265358979323846f;
        uint16_t q = 0u;
        float dq = 0.0f;

        ASSERT_EQ(znetplay_quantize_angle_u16(0.0f, &q), ZNETPLAY_OK);
        ASSERT_EQ(q, 0u);
        ASSERT_EQ(znetplay_quantize_angle_u16(pi, &q), ZNETPLAY_OK);
        ASSERT_EQ(q, 32768u);
        ASSERT_EQ(znetplay_dequantize_angle_u16(q, &dq), ZNETPLAY_OK);
        ASSERT(fabsf(dq - pi) < 1e-4f);

        /* Negative and multi-turn wrap cleanly into [0, 2*pi). */
        ASSERT_EQ(znetplay_quantize_angle_u16(-pi * 0.5f, &q), ZNETPLAY_OK);
        ASSERT_EQ(q, 49152u);
        ASSERT_EQ(znetplay_quantize_angle_u16(2.0f * pi, &q), ZNETPLAY_OK);
        ASSERT_EQ(q, 0u);
        ASSERT_EQ(znetplay_quantize_angle_u16(5.0f * pi, &q), ZNETPLAY_OK);
        ASSERT_EQ(q, 32768u);

        /* Huge finite angles use exact double fmod reduction, never collapse to 0. */
        const double two_pi = 6.283185307179586476925286766559;
        const float huge_pos = 1e20f;
        double exp_pos = fmod((double)huge_pos, two_pi);
        if (exp_pos < 0.0) exp_pos += two_pi;
        uint16_t exp_q_pos =
            (uint16_t)((int32_t)((exp_pos / two_pi) * 65536.0 + 0.5) & 0xFFFF);
        ASSERT_EQ(znetplay_quantize_angle_u16(huge_pos, &q), ZNETPLAY_OK);
        ASSERT(q != 0u);
        ASSERT_EQ(q, exp_q_pos);

        const float huge_neg = -1e20f;
        double exp_neg = fmod((double)huge_neg, two_pi);
        if (exp_neg < 0.0) exp_neg += two_pi;
        uint16_t exp_q_neg =
            (uint16_t)((int32_t)((exp_neg / two_pi) * 65536.0 + 0.5) & 0xFFFF);
        ASSERT_EQ(znetplay_quantize_angle_u16(huge_neg, &q), ZNETPLAY_OK);
        ASSERT(q != 0u);
        ASSERT_EQ(q, exp_q_neg);
        PASS();
    } _test_next:;
    return failures;
}

static int test_quantize_refusals(void)
{
    int failures = 0;
    TEST("znetplay: quantizer refuses NaN, Inf, and invalid ranges fail-closed") {
        int16_t qi = 0;
        uint16_t qu = 0u;
        float fq = 0.0f;
        const float nan_v = (float)NAN;
        const float inf_v = (float)INFINITY;

        ASSERT_EQ(znetplay_quantize_pos_i16(nan_v, -10.0f, 10.0f, &qi),
                  ZNETPLAY_ERR_NONFINITE);
        ASSERT_EQ(znetplay_quantize_pos_i16(inf_v, -10.0f, 10.0f, &qi),
                  ZNETPLAY_ERR_NONFINITE);
        ASSERT_EQ(znetplay_quantize_pos_i16(-inf_v, -10.0f, 10.0f, &qi),
                  ZNETPLAY_ERR_NONFINITE);
        ASSERT_EQ(znetplay_quantize_pos_i16(0.0f, nan_v, 10.0f, &qi),
                  ZNETPLAY_ERR_NONFINITE);
        ASSERT_EQ(znetplay_quantize_pos_i16(0.0f, 10.0f, 10.0f, &qi),
                  ZNETPLAY_ERR_ARG);
        ASSERT_EQ(znetplay_quantize_pos_i16(0.0f, 10.0f, -10.0f, &qi),
                  ZNETPLAY_ERR_ARG);
        ASSERT_EQ(znetplay_quantize_pos_i16(0.0f, -10.0f, 10.0f, NULL),
                  ZNETPLAY_ERR_ARG);

        ASSERT_EQ(znetplay_dequantize_pos_i16(0, nan_v, 10.0f, &fq),
                  ZNETPLAY_ERR_NONFINITE);
        ASSERT_EQ(znetplay_dequantize_pos_i16(0, 5.0f, 5.0f, &fq),
                  ZNETPLAY_ERR_ARG);
        ASSERT_EQ(znetplay_dequantize_pos_i16(0, -5.0f, 5.0f, NULL),
                  ZNETPLAY_ERR_ARG);

        ASSERT_EQ(znetplay_quantize_angle_u16(nan_v, &qu),
                  ZNETPLAY_ERR_NONFINITE);
        ASSERT_EQ(znetplay_quantize_angle_u16(inf_v, &qu),
                  ZNETPLAY_ERR_NONFINITE);
        ASSERT_EQ(znetplay_quantize_angle_u16(-inf_v, &qu),
                  ZNETPLAY_ERR_NONFINITE);
        ASSERT_EQ(znetplay_quantize_angle_u16(0.0f, NULL), ZNETPLAY_ERR_ARG);
        ASSERT_EQ(znetplay_dequantize_angle_u16(0u, NULL), ZNETPLAY_ERR_ARG);
        PASS();
    } _test_next:;
    return failures;
}

/* ── 5. Interest Filter Determinism & Priority Ordering ──────────────── */

static int test_interest_filter(void)
{
    int failures = 0;
    TEST("znetplay: interest filter priority, distance-sq, tie-break & budget") {
        struct znetplay_interest_item items[6] = {
            {make_entity(50u, 100, 0, 0, 0, 0, 0, 0u, 0u, 0u, 10u, 1u, 0u), 1u, 0u},
            {make_entity(10u, 100, 0, 0, 0, 0, 0, 0u, 0u, 0u, 10u, 1u, 0u), 1u, 0u},
            {make_entity(20u, 50, 0, 0, 0, 0, 0, 0u, 0u, 0u, 10u, 1u, 0u), 1u, 0u},
            {make_entity(30u, 500, 0, 0, 0, 0, 0, 0u, 0u, 0u, 10u, 2u, 0u), 10u, 0u},
            {make_entity(40u, 5000, 0, 0, 0, 0, 0, 0u, 0u, 0u, 10u, 2u, 0u), 99u, 0u},
            {make_entity(60u, INT32_MAX, INT32_MIN, 0, 0, 0, 0, 0u, 0u, 0u, 10u, 2u, 0u), 5u, 0u},
        };
        struct znetplay_interest_config cfg = {
            .viewer_pos_mm = {0, 0, 0},
            .max_dist_sq_mm2 = 1000000ULL,
            .max_entities = 3u,
            .mtu_budget_bytes = ZNETPLAY_DEFAULT_MTU,
            .sort_by_entity_id = false,
        };
        struct znetplay_entity_state out[6];
        size_t out_n = 0u;

        ASSERT_EQ(znetplay_filter_interest(items, 6u, &cfg, out, 6u, &out_n),
                  ZNETPLAY_OK);
        ASSERT_EQ(out_n, 3u);
        ASSERT_EQ(out[0].entity_id, 30u);
        ASSERT_EQ(out[1].entity_id, 20u);
        ASSERT_EQ(out[2].entity_id, 10u);

        /* sort_by_entity_id=true feeds directly into znetplay_delta_encode. */
        cfg.sort_by_entity_id = true;
        ASSERT_EQ(znetplay_filter_interest(items, 6u, &cfg, out, 6u, &out_n),
                  ZNETPLAY_OK);
        ASSERT_EQ(out_n, 3u);
        ASSERT_EQ(out[0].entity_id, 10u);
        ASSERT_EQ(out[1].entity_id, 20u);
        ASSERT_EQ(out[2].entity_id, 30u);

        uint8_t pkt[ZNETPLAY_DEFAULT_MTU];
        struct znetplay_delta_encode_result enc;
        ASSERT_EQ(znetplay_delta_encode(NULL, 0u, out, out_n, 0u, 1u, 0u,
                                        pkt, sizeof(pkt), &enc),
                  ZNETPLAY_OK);
        ASSERT(!enc.more);

        /* Two worst-case records fit in the budget. */
        cfg.max_entities = 0u;
        cfg.max_dist_sq_mm2 = 0u;
        cfg.mtu_budget_bytes = ZNETPLAY_HEADER_BYTES + 2u * ZNETPLAY_MAX_RECORD_BYTES;
        cfg.sort_by_entity_id = false;
        ASSERT_EQ(znetplay_filter_interest(items, 6u, &cfg, out, 6u, &out_n),
                  ZNETPLAY_OK);
        ASSERT_EQ(out_n, 2u);
        ASSERT_EQ(out[0].entity_id, 40u);
        ASSERT_EQ(out[1].entity_id, 30u);

        /* Sub-record MTU budget MUST return 0 entities, not out_cap. */
        cfg.max_entities = 0u;
        cfg.mtu_budget_bytes = 40u;
        ASSERT_EQ(znetplay_filter_interest(items, 6u, &cfg, out, 6u, &out_n),
                  ZNETPLAY_OK);
        ASSERT_EQ(out_n, 0u);

        cfg.max_entities = 3u;
        cfg.mtu_budget_bytes = 40u;
        ASSERT_EQ(znetplay_filter_interest(items, 6u, &cfg, out, 6u, &out_n),
                  ZNETPLAY_OK);
        ASSERT_EQ(out_n, 0u);

        /* Exact 128-bit dist_sq ordering beyond UINT64_MAX (no saturation tie!). */
        struct znetplay_interest_item extreme[2] = {
            {make_entity(100u, INT32_MAX, INT32_MAX, INT32_MAX, 0, 0, 0,
                         0u, 0u, 0u, 10u, 1u, 0u),
             5u, 0u},
            {make_entity(200u, INT32_MAX, INT32_MAX, INT32_MIN, 0, 0, 0,
                         0u, 0u, 0u, 10u, 1u, 0u),
             5u, 0u},
        };
        struct znetplay_interest_config ext_cfg = {
            .viewer_pos_mm = {INT32_MIN, INT32_MIN, INT32_MIN},
            .max_dist_sq_mm2 = 0u,
            .max_entities = 2u,
            .mtu_budget_bytes = 0u,
            .sort_by_entity_id = false,
        };
        ASSERT_EQ(znetplay_filter_interest(extreme, 2u, &ext_cfg, out, 2u,
                                           &out_n),
                  ZNETPLAY_OK);
        ASSERT_EQ(out_n, 2u);
        /* id=200 has 2*(2^32-1)^2 < 3*(2^32-1)^2 (id=100), despite higher id. */
        ASSERT_EQ(out[0].entity_id, 200u);
        ASSERT_EQ(out[1].entity_id, 100u);
        PASS();
    } _test_next:;
    return failures;
}

static int test_velocity_roundtrip(void)
{
    int failures = 0;
    TEST("znetplay: signed 32-bit boost and projectile velocity on every axis") {
        const int32_t speed[] = {0, 60000, -60000, 120000, -120000,
                                360000, -360000, 1200000, -1200000,
                                2000000, -2000000, INT32_MIN, INT32_MAX};
        struct znetplay_entity_state base =
            make_entity(1u, 100, 200, 300, 0, 0, 0, 1u, 2u, 3u, 4u, 1u, 1u);
        uint8_t packet[ZNETPLAY_HEADER_BYTES + ZNETPLAY_MAX_RECORD_BYTES];
        for (size_t i = 0; i < sizeof(speed) / sizeof(speed[0]); ++i) {
            struct znetplay_entity_state target = base;
            for (size_t axis = 0; axis < 3u; ++axis)
                target.vel_mms[axis] = speed[(i + axis) % (sizeof(speed) / sizeof(speed[0]))];
            struct znetplay_entity_state decoded;
            struct znetplay_delta_encode_result enc;
            struct znetplay_delta_header hdr;
            size_t count = 0;
            ASSERT_EQ(znetplay_delta_encode(NULL, 0u, &target, 1u, 0u, 1u, 0u,
                                            packet, sizeof(packet), &enc), ZNETPLAY_OK);
            ASSERT_EQ(enc.bytes_written, sizeof(packet));
            ASSERT_EQ(znetplay_delta_decode(NULL, 0u, packet, enc.bytes_written,
                                            &decoded, 1u, &count, &hdr), ZNETPLAY_OK);
            ASSERT_EQ(hdr.version, 2u);
            ASSERT_EQ(count, 1u);
            ASSERT_EQ(memcmp(decoded.vel_mms, target.vel_mms, sizeof(target.vel_mms)), 0);
            ASSERT_EQ(znetplay_delta_encode(&base, 1u, &target, 1u, 1u, 2u, 0u,
                                            packet, sizeof(packet), &enc), ZNETPLAY_OK);
            ASSERT_EQ(enc.bytes_written, ZNETPLAY_HEADER_BYTES + 5u + 12u);
            ASSERT_EQ(znetplay_delta_decode(&base, 1u, packet, enc.bytes_written,
                                            &decoded, 1u, &count, NULL), ZNETPLAY_OK);
            ASSERT_EQ(memcmp(decoded.vel_mms, target.vel_mms, sizeof(target.vel_mms)), 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

int test_znetplay_deltas(void);
int znetplay_test_delta_refusals(void);
int test_znetplay_rollbacks(void);
int test_znetplay_input_bundles(void);
int znetplay_test_world_wire(void);
int znetplay_test_recovery(void);
int test_znetplay(void);
int test_znetplay(void)
{
    int failures = 0;
    failures += test_quantize_pos();
    failures += test_quantize_angle();
    failures += test_quantize_refusals();
    failures += test_znetplay_deltas();
    failures += test_velocity_roundtrip();
    failures += znetplay_test_delta_refusals();
    failures += test_interest_filter();
    failures += test_znetplay_rollbacks();
    failures += test_znetplay_input_bundles();
    failures += znetplay_test_world_wire();
    failures += znetplay_test_recovery();
    if (failures == 0) {
        printf("test_znetplay: all passed\n");
    } else {
        printf("test_znetplay: %d FAILED\n", failures);
    }
    return failures;
}
