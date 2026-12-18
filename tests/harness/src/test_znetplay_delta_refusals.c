/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Snapshot delta codec and malformed packet tests. */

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

/* ── 4. Adversarial Wire & Bounds Refusal Tests ──────────────────────── */

int znetplay_test_delta_refusals(void);
int znetplay_test_delta_refusals(void)
{
    int failures = 0;
    TEST("znetplay: adversarial truncated, corrupted, duplicate-ID refusals") {
        struct znetplay_entity_state base[2] = {
            make_entity(10u, 100, 200, 300, 1, 2, 3, 4u, 5u, 6u, 50u, 1u, 1u),
            make_entity(20u, 400, 500, 600, 4, 5, 6, 7u, 8u, 9u, 60u, 2u, 2u),
        };
        struct znetplay_entity_state target[2] = {
            make_entity(10u, 110, 220, 330, 1, 2, 3, 4u, 5u, 6u, 45u, 1u, 1u),
            make_entity(30u, 700, 800, 900, 0, 0, 0, 1u, 2u, 3u, 70u, 1u, 4u),
        };
        uint8_t pkt[ZNETPLAY_DEFAULT_MTU];
        struct znetplay_delta_encode_result enc;
        ASSERT_EQ(znetplay_delta_encode(base, 2u, target, 2u, 1u, 2u, 0u,
                                        pkt, sizeof(pkt), &enc),
                  ZNETPLAY_OK);

        struct znetplay_entity_state out[8];
        size_t out_n = 0u;

        /* Every strict prefix truncation MUST fail closed. */
        for (size_t cut = 0u; cut < enc.bytes_written; ++cut) {
            ASSERT(znetplay_delta_decode(base, 2u, pkt, cut, out, 8u,
                                         &out_n, NULL) != ZNETPLAY_OK);
        }

        /* Trailing garbage byte MUST fail closed. */
        uint8_t trailing[ZNETPLAY_DEFAULT_MTU];
        memcpy(trailing, pkt, enc.bytes_written);
        trailing[enc.bytes_written] = 0xAAu;
        ASSERT_EQ(znetplay_delta_decode(base, 2u, trailing,
                                        enc.bytes_written + 1u, out, 8u,
                                        &out_n, NULL),
                  ZNETPLAY_ERR_WIRE);

        /* Bad magic, version, reserved flags, reserved byte. */
        uint8_t bad[ZNETPLAY_DEFAULT_MTU];
        memcpy(bad, pkt, enc.bytes_written);
        bad[0] = 'X';
        ASSERT_EQ(znetplay_delta_decode(base, 2u, bad, enc.bytes_written,
                                        out, 8u, &out_n, NULL),
                  ZNETPLAY_ERR_WIRE);

        memcpy(bad, pkt, enc.bytes_written);
        bad[3] = 1u; /* Former 16-bit velocity format. */
        ASSERT_EQ(znetplay_delta_decode(base, 2u, bad, enc.bytes_written,
                                        out, 8u, &out_n, NULL),
                  ZNETPLAY_ERR_WIRE);

        memcpy(bad, pkt, enc.bytes_written);
        bad[4] |= 0x80u;
        ASSERT_EQ(znetplay_delta_decode(base, 2u, bad, enc.bytes_written,
                                        out, 8u, &out_n, NULL),
                  ZNETPLAY_ERR_WIRE);

        memcpy(bad, pkt, enc.bytes_written);
        bad[5] = 1u;
        ASSERT_EQ(znetplay_delta_decode(base, 2u, bad, enc.bytes_written,
                                        out, 8u, &out_n, NULL),
                  ZNETPLAY_ERR_WIRE);

        /* Corrupt second update record ID to duplicate first ID (10u). */
        memcpy(bad, pkt, enc.bytes_written);
        bad[35] = 10u;
        bad[36] = 0u;
        bad[37] = 0u;
        bad[38] = 0u;
        ASSERT_EQ(znetplay_delta_decode(base, 2u, bad, enc.bytes_written,
                                        out, 8u, &out_n, NULL),
                  ZNETPLAY_ERR_ORDER);

        /* Corrupt record 0 mask to illegal POS | POS_DELTA combo. */
        memcpy(bad, pkt, enc.bytes_written);
        bad[26] = (uint8_t)(ZNETPLAY_FIELD_POS | ZNETPLAY_FIELD_POS_DELTA);
        ASSERT_EQ(znetplay_delta_decode(base, 2u, bad, enc.bytes_written,
                                        out, 8u, &out_n, NULL),
                  ZNETPLAY_ERR_WIRE);

        /* Corrupt record 0 mask to empty update mask (0x00). */
        memcpy(bad, pkt, enc.bytes_written);
        bad[26] = 0u;
        ASSERT_EQ(znetplay_delta_decode(base, 2u, bad, enc.bytes_written,
                                        out, 8u, &out_n, NULL),
                  ZNETPLAY_ERR_WIRE);

        /* Corrupt despawn ID to match updated ID (10u). */
        memcpy(bad, pkt, enc.bytes_written);
        bad[enc.bytes_written - 4u] = 10u;
        ASSERT_EQ(znetplay_delta_decode(base, 2u, bad, enc.bytes_written,
                                        out, 8u, &out_n, NULL),
                  ZNETPLAY_ERR_ORDER);

        /* Aliasing baseline == out refused, unsorted encoder input refused. */
        ASSERT_EQ(znetplay_delta_decode(base, 2u, pkt, enc.bytes_written,
                                        base, 2u, &out_n, NULL),
                  ZNETPLAY_ERR_ARG);
        struct znetplay_entity_state unsorted[2] = {base[1], base[0]};
        ASSERT_EQ(znetplay_delta_encode(NULL, 0u, unsorted, 2u, 0u, 1u, 0u,
                                        pkt, sizeof(pkt), &enc),
                  ZNETPLAY_ERR_ORDER);

        /* POS_DELTA int32 overflow refusal. */
        struct znetplay_entity_state max_pos =
            make_entity(1u, INT32_MAX, 0, 0, 0, 0, 0, 0u, 0u, 0u, 1u, 0u, 0u);
        struct znetplay_entity_state shifted =
            make_entity(1u, INT32_MAX - 10, 0, 0, 0, 0, 0, 0u, 0u, 0u, 1u, 0u, 0u);
        ASSERT_EQ(znetplay_delta_encode(&shifted, 1u, &max_pos, 1u, 1u, 2u, 0u,
                                        pkt, sizeof(pkt), &enc),
                  ZNETPLAY_OK);
        ASSERT_EQ(znetplay_delta_decode(&max_pos, 1u, pkt, enc.bytes_written,
                                        out, 8u, &out_n, NULL),
                  ZNETPLAY_ERR_WIRE);
        PASS();
    } _test_next:;
    return failures;
}
