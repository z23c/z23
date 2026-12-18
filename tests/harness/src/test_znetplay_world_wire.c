/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "test/test_core.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"
#include "znetplay/z23_world_wire_v1.h"

#include <string.h>

#define ARRAY_COUNT(array) (sizeof(array) / sizeof((array)[0]))
#define NO_ROWS ((struct zmw1_rows){0})
#define HEADER(kind, bytes) "ZMW1\x01" kind "\0\0" bytes "\0\0\0"
#define SESSION "\x44\x33\x22\x11\x08\x07\x06\x05\x04\x03\x02\x01" \
                "\x18\x17\x16\x15\x14\x13\x12\x11"
#define ZERO_SESSION "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
#define LIVE_HEADER(type) {type, 0x11223344u, UINT64_C(0x0102030405060708), \
                            UINT64_C(0x1112131415161718)}
#define SNAP_PREFIX "\x04\x03\x02\x01\0\0\0\0\x08\x07\x06\x05\x0c\x0b\x0a\x09" \
                    "\xfe\xff\xff\xff\0\0\0\x80"
#define FULL_DELTA "ZNP\x02\x01\0\0\0\0\0\x20\0\0\0\0\0\0\0\x01\0\0\0" \
                   "\x22\0\0\0\xbf" \
                   "\xff\xff\xff\xff\x02\0\0\0\x03\0\0\0" \
                   "\x04\0\0\0\xfb\xff\xff\xff\x06\0\0\0" \
                   "\x07\0\x08\0\x09\0\x0a\0\x02\x01\0\x34\x12"

#define GOLDEN(name, bytes, ...) {name, bytes, sizeof(bytes) - 1u, __VA_ARGS__}

static const struct {
    const char *name;
    const char *bytes;
    size_t len;
    struct zmw1_packet packet;
} golden[] = {
    GOLDEN("HELLO", HEADER("\x01", "\x20") ZERO_SESSION
           "\x04\x03\x02\x01\x08\x07\x06\x05\x10\x0f\x0e\x0d\x0c\x0b\x0a\x09"
           "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
           {{ZMW1_HELLO, 0u, 0u, 0u}, .body.hello = {
               0x01020304u, 0x05060708u, UINT64_C(0x090a0b0c0d0e0f10), {0}}}),
    GOLDEN("JOIN", HEADER("\x02", "\x20") SESSION
           "\x04\x03\x02\x01\x08\x07\x06\x05\x10\x0f\x0e\x0d\x0c\x0b\x0a\x09"
           "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10",
           {LIVE_HEADER(ZMW1_JOIN), .body.hello = {
               0x01020304u, 0x05060708u, UINT64_C(0x090a0b0c0d0e0f10),
               {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}}}),
    GOLDEN("JOIN_ACK", HEADER("\x03", "\x20") SESSION
           "\x10\x0f\x0e\x0d\x0c\x0b\x0a\x09\x04\x03\x02\x01\x08\x07\x06\x05"
           "\x14\x13\x12\x11\x18\x17\x16\x15\x24\x23\x22\x21\x2c\x01\x1e\x03",
           {LIVE_HEADER(ZMW1_JOIN_ACK), .body.join_ack = {
               UINT64_C(0x090a0b0c0d0e0f10), 0x01020304u, 0x05060708u,
               0x11121314u, 0x15161718u, 0x21222324u, 300u, 30u, ZMW1_JOIN_BAD_MAP, 0u, 0u}}),
    GOLDEN("INPUT", HEADER("\x04", "\x1e") SESSION
           "\x04\x03\x02\x01" "ZNI\x01\x01\0\0\0\0\0"
           "\x44\x33\x22\x11\x28\xf1\xb0\x04\xe8\x03\x01\0\x67\x5f\x10\x4f",
           {LIVE_HEADER(ZMW1_INPUT), .body.input = {0x01020304u, {
               .count = 1u, .inputs = {{0x11223344u, UINT64_C(0x000103e804b0f128)}}}}}),
    GOLDEN("STATE_REPORT", HEADER("\x05", "\x0c") SESSION
           "\x04\x03\x02\x01\x08\x07\x06\x05\x0c\x0b\x0a\x09",
           {LIVE_HEADER(ZMW1_STATE_REPORT), .body.state_report = {
               0x01020304u, 0x05060708u, 0x090a0b0cu}}),
    GOLDEN("WORLD_SNAPSHOT", HEADER("\x06", "\x58") SESSION SNAP_PREFIX FULL_DELTA,
           {LIVE_HEADER(ZMW1_WORLD_SNAPSHOT), .body.snapshot = {
               {0x01020304u, 0u, 0x05060708u, 0x090a0b0cu, -2, INT32_MIN},
               (const uint8_t *)FULL_DELTA, sizeof(FULL_DELTA) - 1u}}),
    GOLDEN("EVENT", HEADER("\x07", "\x1c") SESSION
           "\x04\x03\x02\x01\x08\x07\x06\x05\x0c\x0b\x0a\x09"
           "\x10\x0f\x0e\x0d\x14\x13\x12\x11\x18\x17\x16\x15\x04\0\0\0",
           {LIVE_HEADER(ZMW1_EVENT), .body.event = {
               0x01020304u, 0x05060708u, 0x090a0b0cu, 0x0d0e0f10u,
               0x11121314u, 0x15161718u, ZMW1_EVENT_RESPAWN}}),
    GOLDEN("HEARTBEAT", HEADER("\x08", "\x04") SESSION "\x04\x03\x02\x01",
           {LIVE_HEADER(ZMW1_HEARTBEAT), .body.ack_snapshot = 0x01020304u}),
    GOLDEN("PING", HEADER("\x09", "\x10") SESSION
           "\x10\x0f\x0e\x0d\x0c\x0b\x0a\x09\x20\x1f\x1e\x1d\x1c\x1b\x1a\x19",
           {LIVE_HEADER(ZMW1_PING), .body.ping = {
               UINT64_C(0x090a0b0c0d0e0f10), UINT64_C(0x191a1b1c1d1e1f20)}}),
    GOLDEN("PONG", HEADER("\x0a", "\x10") SESSION
           "\x10\x0f\x0e\x0d\x0c\x0b\x0a\x09\x20\x1f\x1e\x1d\x1c\x1b\x1a\x19",
           {LIVE_HEADER(ZMW1_PONG), .body.ping = {
               UINT64_C(0x090a0b0c0d0e0f10), UINT64_C(0x191a1b1c1d1e1f20)}}),
    GOLDEN("LEAVE", HEADER("\x0b", "\x04") SESSION "\x02\0\0\0",
           {LIVE_HEADER(ZMW1_LEAVE), .body.leave_reason = ZMW1_LEAVE_TIMEOUT}),
};

static const struct znetplay_entity_state golden_row = {
    .entity_id = 0x22u, .flags = 0x12340001u,
    .pos_mm = {-1, 2, 3}, .vel_mms = {4, -5, 6},
    .yaw_u16 = 7u, .pitch_u16 = 8u, .roll_u16 = 9u, .hp = 10u, .team = ZMW1_TEAM_BLUE,
};

static int test_goldens(void)
{
    int failures = 0;
    for (size_t i = 0; i < ARRAY_COUNT(golden); ++i) {
        TEST(golden[i].name) {
            struct zmw1_packet decoded;
            uint8_t bytes[ZMW1_MAX_APP_BYTES];
            size_t len = 0u;
            ASSERT_EQ(zmw1_encode(&golden[i].packet, NO_ROWS, bytes, sizeof(bytes), &len),
                      ZNETPLAY_OK);
            ASSERT_EQ(len, golden[i].len);
            ASSERT(memcmp(bytes, golden[i].bytes, len) == 0);
            ASSERT_EQ(zmw1_decode((const uint8_t *)golden[i].bytes, len, NO_ROWS, &decoded),
                      ZNETPLAY_OK);
            ASSERT_EQ(zmw1_encode(&decoded, NO_ROWS, bytes, sizeof(bytes), &len), ZNETPLAY_OK);
            ASSERT_EQ(len, golden[i].len);
            ASSERT(memcmp(bytes, golden[i].bytes, len) == 0);
            PASS();
        }
    }
    _test_next:;
    return failures;
}

static bool refused(const uint8_t *buf, size_t len, struct zmw1_rows baseline)
{
    struct zmw1_packet decoded = {.header.seq = UINT64_MAX};
    return zmw1_decode(buf, len, baseline, &decoded) != ZNETPLAY_OK &&
           decoded.header.seq == UINT64_MAX;
}

static int test_lengths(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 rejects short and trailing bytes for all 11 kinds") {
        uint8_t bytes[ZMW1_MAX_APP_BYTES + 1u] = {0};
        for (size_t i = 0; i < ARRAY_COUNT(golden); ++i) {
            size_t len = golden[i].len;
            size_t written = SIZE_MAX;
            memcpy(bytes, golden[i].bytes, len);
            for (size_t short_len = 0; short_len < len; ++short_len) {
                ASSERT(refused(bytes, short_len, NO_ROWS));
            }
            ASSERT(refused(bytes, len + 1u, NO_ROWS));
            bytes[8]++;
            ASSERT(refused(bytes, len + 1u, NO_ROWS));
            ASSERT_EQ(zmw1_encode(&golden[i].packet, NO_ROWS, bytes, len - 1u, &written),
                      ZNETPLAY_ERR_MTU);
            ASSERT_EQ(written, SIZE_MAX);
        }
        ASSERT(refused(bytes, sizeof(bytes), NO_ROWS));
    } TEST_END
    return failures;
}

struct wire_mutation {
    enum zmw1_kind kind;
    size_t offset;
    uint8_t replacement;
};

static bool refuses_mutation(struct wire_mutation mutation)
{
    size_t index = (size_t)mutation.kind - 1u;
    uint8_t bytes[ZMW1_MAX_APP_BYTES];
    size_t len = golden[index].len;
    memcpy(bytes, golden[index].bytes, len);
    bytes[mutation.offset] = mutation.replacement;
    return refused(bytes, len, NO_ROWS);
}

static int test_bad_headers_and_bodies(void)
{
    static const struct wire_mutation mutations[] = {
        {ZMW1_HELLO, 0u, 'X'}, {ZMW1_HELLO, 4u, 2u},
        {ZMW1_HELLO, 5u, 0u}, {ZMW1_HELLO, 5u, 12u},
        {ZMW1_HELLO, 6u, 1u}, {ZMW1_HELLO, 7u, 1u},
        {ZMW1_HELLO, 8u, 31u}, {ZMW1_HELLO, 9u, 1u},
        {ZMW1_HELLO, 10u, 1u}, {ZMW1_HELLO, 11u, 1u},
        {ZMW1_HELLO, 12u, 1u}, {ZMW1_HELLO, 16u, 1u}, {ZMW1_HELLO, 24u, 1u},
        {ZMW1_JOIN_ACK, 63u, 4u},
        {ZMW1_INPUT, 39u, 2u}, {ZMW1_INPUT, 61u, 0u},
        {ZMW1_EVENT, 56u, 0u}, {ZMW1_EVENT, 56u, 9u},
        {ZMW1_EVENT, 57u, 1u}, {ZMW1_EVENT, 58u, 1u}, {ZMW1_EVENT, 59u, 1u},
        {ZMW1_LEAVE, 32u, 3u}, {ZMW1_LEAVE, 33u, 1u},
        {ZMW1_LEAVE, 34u, 1u}, {ZMW1_LEAVE, 35u, 1u},
    };
    int failures = 0;
    TEST_CASE("ZMW1 rejects corrupt headers, invalid enums, reserved bytes and bad ZNI CRC") {
        for (size_t i = 0; i < ARRAY_COUNT(mutations); ++i) {
            ASSERT(refuses_mutation(mutations[i]));
        }
    } TEST_END
    return failures;
}

static int test_pack_input(void)
{
    const struct zmw1_input low = {-3800, 1200, 1000u, true, false, ZMW1_DRONE_FOLLOW, false};
    const struct zmw1_input high = {3800, -1200, 0u, false, true, ZMW1_DRONE_RTB, true};
    const znetplay_input_t bad[] = {
        UINT64_C(0x000000000000f127), UINT64_C(0x0000000000000ed9),
        UINT64_C(0x00000000fb4f0000), UINT64_C(0x0000000004b10000),
        UINT64_C(0x000003e900000000), UINT64_C(6) << 50u,
        UINT64_C(7) << 50u, UINT64_C(1) << 54u, UINT64_C(1) << 63u,
    };
    int failures = 0;
    TEST_CASE("ZMW1 input packing preserves signed endpoints, drone_cmd, autopilot and rejects reserved bits") {
        znetplay_input_t packed = 0u;
        struct zmw1_input decoded;
        ASSERT(zmw1_pack_input(&low, &packed));
        ASSERT_EQ(packed, UINT64_C(0x000103e804b0f128));
        ASSERT(zmw1_pack_input(&high, &packed));
        ASSERT_EQ(packed, UINT64_C(0x00360000fb500ed8));
        ASSERT(zmw1_unpack_input(packed, &decoded));
        ASSERT_EQ(decoded.roll_mrad, high.roll_mrad);
        ASSERT_EQ(decoded.pitch_mrad, high.pitch_mrad);
        ASSERT_EQ(decoded.throttle_permille, high.throttle_permille);
        ASSERT_EQ(decoded.boost, high.boost);
        ASSERT_EQ(decoded.fire, high.fire);
        ASSERT_EQ(decoded.drone_cmd, ZMW1_DRONE_RTB);
        ASSERT_EQ(decoded.autopilot_active, true);
        for (size_t i = 0; i < ARRAY_COUNT(bad); ++i) {
            ASSERT(!zmw1_unpack_input(bad[i], &decoded));
        }
    } TEST_END
    return failures;
}

static bool refuses_input_bundle(struct znetplay_input_bundle bundle)
{
    uint8_t bytes[ZMW1_MAX_APP_BYTES] = HEADER("\x04", "\0") SESSION "\0\0\0\0";
    const size_t start = ZMW1_HEADER_BYTES + 4u;
    size_t len = 0u;
    if (znetplay_input_bundle_encode(&bundle, bytes + start, sizeof(bytes) - start, &len)
        != ZNETPLAY_OK)
        return false;
    bytes[8] = (uint8_t)(len + 4u);
    struct zmw1_packet packet = {LIVE_HEADER(ZMW1_INPUT), .body.input.bundle = bundle};
    return refused(bytes, start + len, NO_ROWS) &&
           zmw1_encode(&packet, NO_ROWS, bytes, sizeof(bytes), &len) != ZNETPLAY_OK;
}

static int test_bad_bundle(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 rejects valid ZNI bundles carrying forbidden fields or packed values") {
        struct znetplay_input_bundle bundle = {.count = 1u, .inputs = {{1u, 0u}}};
        bundle.confirmed_tick = 1u;
        ASSERT(refuses_input_bundle(bundle));
        bundle.confirmed_tick = 0u;
        bundle.has_state_hash = true;
        ASSERT(refuses_input_bundle(bundle));
        bundle.has_state_hash = false;
        bundle.inputs[0].input = UINT64_C(1) << 54u;
        ASSERT(refuses_input_bundle(bundle));
        bundle.inputs[0].input = UINT64_C(1001) << 32u;
        ASSERT(refuses_input_bundle(bundle));
    } TEST_END
    return failures;
}

static int test_snapshot_golden(void)
{
    const size_t i = ZMW1_WORLD_SNAPSHOT - 1u;
    const struct zmw1_rows target = {&golden_row, 1u};
    int failures = 0;
    TEST_CASE("ZMW1 snapshot helpers reproduce the full snapshot golden vector") {
        uint8_t bytes[ZMW1_MAX_APP_BYTES];
        size_t len = 0u, count = 0u;
        struct zmw1_packet decoded;
        struct znetplay_entity_state row;
        ASSERT_EQ(zmw1_encode_snapshot(&golden[i].packet, NO_ROWS, target, 0u, 32u,
                                       bytes, sizeof(bytes), &len), ZNETPLAY_OK);
        ASSERT_EQ(len, golden[i].len);
        ASSERT(memcmp(bytes, golden[i].bytes, len) == 0);
        ASSERT_EQ(zmw1_decode_snapshot(bytes, len, NO_ROWS, &decoded, &row, 1u, &count),
                  ZNETPLAY_OK);
        ASSERT_EQ(count, 1u);
        ASSERT_EQ(row.entity_id, golden_row.entity_id);
        ASSERT_EQ(decoded.body.snapshot.prefix.self_load_ppm, INT32_MIN);
        ASSERT_EQ(decoded.body.snapshot.prefix.self_roll_rate_urads, -2);
        ASSERT_EQ(znetplay_entity_diff_mask(&golden_row, &row), 0u);
        ASSERT(decoded.body.snapshot.delta == bytes + 56u);
    } TEST_END
    return failures;
}

static int test_snapshot_turnover(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 full 22-row turnover") {
        struct znetplay_entity_state old[ZMW1_MAX_SNAPSHOT_ROWS];
        struct znetplay_entity_state next[ZMW1_MAX_SNAPSHOT_ROWS];
        struct znetplay_entity_state rows[ZMW1_MAX_SNAPSHOT_ROWS];
        for (size_t i = 0; i < ARRAY_COUNT(old); ++i) {
            old[i] = golden_row;
            old[i].entity_id = (uint32_t)i + 1u;
            next[i] = golden_row;
            next[i].entity_id = (uint32_t)i + 100u;
        }
        struct zmw1_packet packet = golden[ZMW1_WORLD_SNAPSHOT - 1u].packet;
        packet.body.snapshot.prefix.baseline_id = 17u;
        struct zmw1_rows baseline = {old, ARRAY_COUNT(old)};
        struct zmw1_rows target = {next, ARRAY_COUNT(next)};
        uint8_t bytes[ZMW1_MAX_APP_BYTES];
        size_t len = 0u, count = 0u;
        ASSERT_EQ(zmw1_encode_snapshot(&packet, baseline, target, 20u, 32u,
                                       bytes, sizeof(bytes), &len), ZNETPLAY_OK);
        ASSERT_EQ(len, 1090u);
        ASSERT_EQ(bytes[60], 0u);
        ASSERT_EQ(bytes[74], 22u);
        ASSERT_EQ(bytes[76], 22u);
        ASSERT_EQ(zmw1_decode_snapshot(bytes, len, baseline, &packet, rows, ARRAY_COUNT(rows),
                                       &count), ZNETPLAY_OK);
        ASSERT_EQ(count, ARRAY_COUNT(rows));
        for (size_t i = 0; i < count; ++i) {
            ASSERT_EQ(rows[i].entity_id, next[i].entity_id);
            ASSERT_EQ(znetplay_entity_diff_mask(&next[i], &rows[i]), 0u);
        }
        printf("%zu application bytes, %zu UDP payload bytes. ",
               len, len + ZMW1_GAMELINK_OVERHEAD);
    } TEST_END
    return failures;
}

static int test_bad_snapshot(void)
{
    static const struct wire_mutation mutations[] = {
        {ZMW1_WORLD_SNAPSHOT, 36u, 1u},              /* baseline_id */
        {ZMW1_WORLD_SNAPSHOT, 56u, 'X'},             /* inner magic */
        {ZMW1_WORLD_SNAPSHOT, 59u, 1u},              /* inner version */
        {ZMW1_WORLD_SNAPSHOT, 60u, 0u},              /* missing FULL */
        {ZMW1_WORLD_SNAPSHOT, 60u, 0x03u},           /* MORE */
        {ZMW1_WORLD_SNAPSHOT, 60u, 0x05u},           /* CONTINUATION */
        {ZMW1_WORLD_SNAPSHOT, 60u, 0x81u},           /* reserved flags */
        {ZMW1_WORLD_SNAPSHOT, 61u, 1u},              /* reserved byte */
        {ZMW1_WORLD_SNAPSHOT, 70u, 1u},              /* next_index */
        {ZMW1_WORLD_SNAPSHOT, 74u, 2u},              /* update count */
        {ZMW1_WORLD_SNAPSHOT, 115u, 3u},             /* team */
        {ZMW1_WORLD_SNAPSHOT, 116u, 3u},             /* entity flags */
    };
    int failures = 0;
    TEST_CASE("ZMW1 rejects malformed, partial and invalid snapshot deltas") {
        for (size_t i = 0; i < ARRAY_COUNT(mutations); ++i) {
            ASSERT(refuses_mutation(mutations[i]));
        }
    } TEST_END
    return failures;
}

static int test_snapshot_capacity(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 enforces the decoded row cap and keeps caller output on failure") {
        struct znetplay_entity_state rows[ZMW1_MAX_SNAPSHOT_ROWS + 1u] = {0};
        for (size_t i = 0; i < ARRAY_COUNT(rows); ++i) rows[i].entity_id = (uint32_t)i;
        uint8_t bytes[ZMW1_MAX_APP_BYTES] = HEADER("\x06", "\0") SESSION SNAP_PREFIX;
        const size_t start = 56u;
        struct znetplay_delta_encode_result result;
        ASSERT_EQ(znetplay_delta_encode(NULL, 0u, rows, ARRAY_COUNT(rows), 0u, 1u, 0u,
                                       bytes + start, sizeof(bytes) - start, &result),
                  ZNETPLAY_OK);
        size_t body_len = start + result.bytes_written - ZMW1_HEADER_BYTES;
        bytes[8] = (uint8_t)body_len;
        bytes[9] = (uint8_t)(body_len >> 8u);
        ASSERT(refused(bytes, body_len + ZMW1_HEADER_BYTES, NO_ROWS));

        size_t count = SIZE_MAX;
        struct zmw1_packet decoded = {.header.seq = UINT64_MAX};
        const size_t i = ZMW1_WORLD_SNAPSHOT - 1u;
        ASSERT_EQ(zmw1_decode_snapshot((const uint8_t *)golden[i].bytes, golden[i].len,
                                       NO_ROWS, &decoded, NULL, 0u, &count),
                  ZNETPLAY_ERR_CAPACITY);
        ASSERT_EQ(count, SIZE_MAX);
        ASSERT_EQ(decoded.header.seq, UINT64_MAX);
        ASSERT_EQ(zmw1_encode_snapshot(&golden[i].packet, NO_ROWS,
                                       (struct zmw1_rows){rows, ARRAY_COUNT(rows)}, 0u, 1u,
                                       bytes, sizeof(bytes), &count), ZNETPLAY_ERR_ARG);
    } TEST_END
    return failures;
}

static int test_snapshot_empty_baseline(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 preserves a delta against a known empty baseline") {
        struct zmw1_packet packet = golden[ZMW1_WORLD_SNAPSHOT - 1u].packet;
        packet.body.snapshot.prefix.baseline_id = 10u;
        uint8_t bytes[ZMW1_MAX_APP_BYTES];
        size_t len = 0u, count = 0u;
        ASSERT_EQ(zmw1_encode_snapshot(&packet, NO_ROWS, NO_ROWS, 10u, 11u,
                                       bytes, sizeof(bytes), &len), ZNETPLAY_OK);
        ASSERT_EQ(len, 78u);
        ASSERT_EQ(bytes[60], 0u);
        ASSERT_EQ(zmw1_decode_snapshot(bytes, len, NO_ROWS, &packet, NULL, 0u, &count),
                  ZNETPLAY_OK);
        ASSERT_EQ(count, 0u);
        ASSERT_EQ(packet.body.snapshot.prefix.baseline_id, 10u);
    } TEST_END
    return failures;
}

static int test_replay_window(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 replay window covers duplicates, reordered traffic and uint64 limits") {
        struct zmw1_replay_window window = {0};
        ASSERT(!zmw1_replay_accept(&window, 0u));
        ASSERT(zmw1_replay_accept(&window, 65u));
        ASSERT(zmw1_replay_accept(&window, 2u));
        ASSERT(!zmw1_replay_accept(&window, 2u));
        ASSERT(!zmw1_replay_accept(&window, 1u));
        ASSERT(zmw1_replay_accept(&window, 66u));
        ASSERT_EQ(window.mask, 3u);
        ASSERT(zmw1_replay_accept(&window, UINT64_MAX - 1u));
        ASSERT_EQ(window.mask, 1u);
        ASSERT(zmw1_replay_accept(&window, UINT64_MAX));
        ASSERT(!zmw1_replay_accept(&window, UINT64_MAX));
        ASSERT_EQ(window.highest_seq, UINT64_MAX);
        ASSERT_EQ(window.mask, 3u);
    } TEST_END
    return failures;
}

static int test_skywar_extensions(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 JOIN_ACK flags and extended Sky War EVENT codes round-trip and fail closed") {
        struct zmw1_packet ack = {
            LIVE_HEADER(ZMW1_JOIN_ACK),
            .body.join_ack = {
                .client_nonce = 77u, .entity_id = 42u, .server_tick = 100u,
                .seed = 999u, .map_id = 1u, .sim_revision = 1u,
                .sim_hz = 60u, .snapshot_hz = 30u, .status = ZMW1_JOIN_OK,
                .assigned_team = ZMW1_TEAM_BLUE, .aircraft_kind = ZMW1_AIRCRAFT_KESTREL,
            },
        };
        uint8_t bytes[ZMW1_MAX_APP_BYTES];
        size_t len = 0u;
        struct zmw1_packet decoded = {0};
        ASSERT_EQ(zmw1_encode(&ack, NO_ROWS, bytes, sizeof(bytes), &len), ZNETPLAY_OK);
        ASSERT_EQ(len, 64u);
        ASSERT_EQ(bytes[6], (uint8_t)(ZMW1_TEAM_BLUE | (ZMW1_AIRCRAFT_KESTREL << 2u)));
        ASSERT_EQ(zmw1_decode(bytes, len, NO_ROWS, &decoded), ZNETPLAY_OK);
        ASSERT_EQ(decoded.body.join_ack.assigned_team, ZMW1_TEAM_BLUE);
        ASSERT_EQ(decoded.body.join_ack.aircraft_kind, ZMW1_AIRCRAFT_KESTREL);

        /* Reject invalid team=3, aircraft_kind=2, reserved flag bits, and flags on non-OK status. */
        bytes[6] = 3u;
        ASSERT(refused(bytes, len, NO_ROWS));
        bytes[6] = (uint8_t)(2u << 2u);
        ASSERT(refused(bytes, len, NO_ROWS));
        bytes[6] = 0x10u;
        ASSERT(refused(bytes, len, NO_ROWS));
        ack.body.join_ack.status = ZMW1_JOIN_FULL;
        ASSERT_EQ(zmw1_encode(&ack, NO_ROWS, bytes, sizeof(bytes), &len), ZNETPLAY_ERR_ARG);

        /* Extended EVENT codes 5..8 round-trip, including signed WORLD_ENV warmth. */
        const uint8_t codes[] = {
            ZMW1_EVENT_ARCH_PASS, ZMW1_EVENT_CELL_HANDOFF,
            ZMW1_EVENT_WORLD_ENV, ZMW1_EVENT_TEAM_SCORE,
        };
        for (size_t i = 0; i < ARRAY_COUNT(codes); ++i) {
            struct zmw1_packet ev = {
                LIVE_HEADER(ZMW1_EVENT),
                .body.event = {
                    .event_id = (uint32_t)(i + 1u), .tick = 500u,
                    .actor = ZMW1_TEAM_RED, .object = 7u,
                    .value = (uint32_t)(int32_t)-1000, .code = codes[i],
                },
            };
            ASSERT_EQ(zmw1_encode(&ev, NO_ROWS, bytes, sizeof(bytes), &len), ZNETPLAY_OK);
            ASSERT_EQ(zmw1_decode(bytes, len, NO_ROWS, &decoded), ZNETPLAY_OK);
            ASSERT_EQ(decoded.body.event.code, codes[i]);
            ASSERT_EQ((int32_t)decoded.body.event.value, -1000);
        }
    } TEST_END
    return failures;
}

enum {
    STREAM_COHORTS = 2,
    STREAM_VIEWERS_PER_COHORT = 128,
    STREAM_TICKS = 60,
    STREAM_ROWS = 22,
    STREAM_WIRE_LIMIT = 1090,
    STREAM_PACKETS = STREAM_TICKS * STREAM_VIEWERS_PER_COHORT,
};

static void fixture_rows(struct znetplay_entity_state rows[STREAM_ROWS],
                         uint32_t viewer, uint32_t tick)
{
    /* Keep the same sorted interest set for two sends, then swap to the
     * opposite half of the world. Each viewer receives a snapshot every two ticks. */
    uint32_t partition = (viewer / STREAM_VIEWERS_PER_COHORT + tick / 4u) % STREAM_COHORTS;
    uint32_t start = viewer % (STREAM_VIEWERS_PER_COHORT - STREAM_ROWS + 1u);
    for (uint32_t i = 0; i < STREAM_ROWS; ++i) {
        uint32_t id = partition * STREAM_VIEWERS_PER_COHORT + start + i + 1u;
        int32_t x = (int32_t)id;
        int32_t t = (int32_t)tick;
        rows[i] = (struct znetplay_entity_state){
            .entity_id = id,
            .flags = ((tick / 2u + 1u) << ZMW1_SPAWN_GENERATION_SHIFT) | (id & 1u),
            .pos_mm = {-9000 * x + 211 * t, 500 * x - 307 * t, 32000 + x + 71 * t},
            .vel_mms = {910 + x + t, -1400 + x - t, 75 - x + t},
            .yaw_u16 = (uint16_t)(510u * id + 97u * tick),
            .pitch_u16 = (uint16_t)(65000u + id + 31u * tick),
            .roll_u16 = (uint16_t)(17u + 2u * id + 491u * tick),
            .hp = (uint16_t)(1000u - id - tick),
            .team = (uint8_t)(ZMW1_TEAM_RED + id % 2u),
        };
    }
}

static bool fixture_row_equal(const struct znetplay_entity_state *a,
                              const struct znetplay_entity_state *b)
{
    return a->entity_id == b->entity_id && a->flags == b->flags &&
           memcmp(a->pos_mm, b->pos_mm, sizeof(a->pos_mm)) == 0 &&
           memcmp(a->vel_mms, b->vel_mms, sizeof(a->vel_mms)) == 0 &&
           a->yaw_u16 == b->yaw_u16 && a->pitch_u16 == b->pitch_u16 &&
           a->roll_u16 == b->roll_u16 && a->hp == b->hp &&
           a->team == b->team && a->pad == b->pad;
}

static int fixture_snapshot_decodes(const struct zmw1_packet *packet,
                                    struct zmw1_rows baseline, struct zmw1_rows target,
                                    const uint8_t *bytes, size_t len)
{
    int failures = 0;
    struct znetplay_entity_state rows[STREAM_ROWS];
    struct zmw1_packet decoded;
    size_t count = 0u;
    ASSERT_EQ(zmw1_decode_snapshot(bytes, len, baseline, &decoded, rows, ARRAY_COUNT(rows),
                                   &count), ZNETPLAY_OK);
    ASSERT_EQ(count, target.count);
    for (size_t i = 0; i < count; ++i) {
        ASSERT(fixture_row_equal(&rows[i], &target.entities[i]));
    }
    ASSERT_EQ(decoded.header.kind, packet->header.kind);
    ASSERT_EQ(decoded.header.world_epoch, packet->header.world_epoch);
    ASSERT_EQ(decoded.header.session_id, packet->header.session_id);
    ASSERT_EQ(decoded.header.seq, packet->header.seq);
    const struct zmw1_snapshot_prefix *p = &packet->body.snapshot.prefix;
    const struct zmw1_snapshot_prefix *q = &decoded.body.snapshot.prefix;
    ASSERT_EQ(q->snapshot_id, p->snapshot_id);
    ASSERT_EQ(q->baseline_id, p->baseline_id);
    ASSERT_EQ(q->input_through_tick, p->input_through_tick);
    ASSERT_EQ(q->self_speed_mms, p->self_speed_mms);
    ASSERT_EQ(q->self_roll_rate_urads, p->self_roll_rate_urads);
    ASSERT_EQ(q->self_load_ppm, p->self_load_ppm);
    _test_next:;
    return failures;
}

static int fixture_stream_packet(uint32_t viewer, uint32_t tick,
                                 uint8_t bytes[STREAM_WIRE_LIMIT], size_t *len)
{
    struct znetplay_entity_state prior[STREAM_ROWS];
    struct znetplay_entity_state current[STREAM_ROWS];
    struct zmw1_rows baseline = NO_ROWS;
    uint32_t baseline_tick = 0u;
    uint32_t baseline_id = 0u;
    if (tick >= STREAM_COHORTS) {
        baseline_tick = tick - STREAM_COHORTS;
        baseline_id = baseline_tick + 1u;
        fixture_rows(prior, viewer, baseline_tick);
        baseline = (struct zmw1_rows){prior, ARRAY_COUNT(prior)};
    }
    fixture_rows(current, viewer, tick);
    struct zmw1_rows target = {current, ARRAY_COUNT(current)};
    const struct zmw1_packet packet = {
        .header = {ZMW1_WORLD_SNAPSHOT, 0x11223344u, UINT64_C(0x100000000) + viewer,
                   tick / STREAM_COHORTS + 1u},
        .body.snapshot.prefix = {
            .snapshot_id = tick + 1u,
            .baseline_id = baseline_id,
            .input_through_tick = tick,
            .self_speed_mms = 42000u + 31u * viewer + tick,
            .self_roll_rate_urads = -10900 + 91 * (int32_t)viewer - (int32_t)tick,
            .self_load_ppm = 1000000 - 2001 * (int32_t)tick,
        },
    };
    int failures = 0;
    ASSERT_EQ(zmw1_encode_snapshot(&packet, baseline, target, baseline_tick, tick,
                                   bytes, STREAM_WIRE_LIMIT, len), ZNETPLAY_OK);
    ASSERT(*len <= STREAM_WIRE_LIMIT);
    ASSERT(*len + ZMW1_GAMELINK_OVERHEAD <= ZMW1_MAX_UDP_BYTES);
    ASSERT_EQ(fixture_snapshot_decodes(&packet, baseline, target, bytes, *len), 0);
    _test_next:;
    return failures;
}

struct fixture_stream_result {
    uint8_t digest[SHA3_256_OUTPUT_SIZE];
    size_t packets;
    size_t max_wire;
};

static int fixture_snapshot_stream(struct fixture_stream_result *result)
{
    const size_t length_bytes = 2u;
    uint8_t *stream = malloc(STREAM_PACKETS * (STREAM_WIRE_LIMIT + length_bytes));
    int failures = 0;
    ASSERT(stream != NULL);
    size_t used = 0u;
    *result = (struct fixture_stream_result){0};
    /* Hash tick-major, then ascending viewer ID. Each packet is preceded by
     * its wire size as a little-endian uint16_t. */
    for (uint32_t tick = 0; tick < STREAM_TICKS; ++tick) {
        uint32_t first = (tick % STREAM_COHORTS) * STREAM_VIEWERS_PER_COHORT;
        for (uint32_t viewer = first; viewer < first + STREAM_VIEWERS_PER_COHORT; ++viewer) {
            size_t len = 0u;
            ASSERT_EQ(fixture_stream_packet(viewer, tick, stream + used + length_bytes,
                                            &len), 0);
            zcl_write_u16_le(stream + used, (uint16_t)len);
            used += length_bytes + len;
            ++result->packets;
            if (len > result->max_wire) result->max_wire = len;
        }
    }
    zcl_sha3_256(stream, used, result->digest);
    _test_next:;
    free(stream);
    return failures;
}

static int fixture_stream_golden(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 256-player staggered stream matches the SHA3-256 golden") {
        static const char hex_digits[] = "0123456789abcdef";
        struct fixture_stream_result first, second;
        char hex[2u * SHA3_256_OUTPUT_SIZE + 1u] = {0};
        ASSERT_EQ(fixture_snapshot_stream(&first), 0);
        ASSERT_EQ(fixture_snapshot_stream(&second), 0);
        ASSERT_EQ(first.packets, 7680u);
        ASSERT_EQ(second.packets, first.packets);
        ASSERT_EQ(first.max_wire, (size_t)STREAM_WIRE_LIMIT);
        ASSERT_EQ(second.max_wire, first.max_wire);
        ASSERT(memcmp(first.digest, second.digest, sizeof(first.digest)) == 0);
        for (size_t i = 0; i < sizeof(first.digest); ++i) {
            hex[2u * i] = hex_digits[first.digest[i] >> 4u];
            hex[2u * i + 1u] = hex_digits[first.digest[i] & 0x0fu];
        }
        ASSERT_STR_EQ(hex, "9618649b80e85fa1d84ca2f076f795af6589fee8caab60967ceee943ad56891c");
    } TEST_END
    return failures;
}

static int fixture_tick_wrap(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 snapshot ticks preserve uint32 wrap from UINT32_MAX - 3 through 3") {
        const uint32_t ticks[] = {
            UINT32_MAX - 3u, UINT32_MAX - 2u, UINT32_MAX - 1u, UINT32_MAX, 0u, 1u, 2u, 3u,
        };
        struct znetplay_entity_state prior = golden_row;
        for (size_t i = 0; i < ARRAY_COUNT(ticks); ++i) {
            struct znetplay_entity_state current = prior;
            current.pos_mm[0] -= 50;
            struct zmw1_rows target = {&current, 1u};
            struct zmw1_rows baseline = i == 0u ? NO_ROWS : (struct zmw1_rows){&prior, 1u};
            uint32_t baseline_tick = i == 0u ? 0u : ticks[i - 1u];
            struct zmw1_packet packet = golden[ZMW1_WORLD_SNAPSHOT - 1u].packet;
            packet.body.snapshot.prefix.snapshot_id = (uint32_t)i + 1u;
            packet.body.snapshot.prefix.baseline_id = (uint32_t)i;
            packet.body.snapshot.prefix.input_through_tick = ticks[i];
            uint8_t bytes[ZMW1_MAX_APP_BYTES];
            size_t len = 0u;
            ASSERT_EQ(zmw1_encode_snapshot(&packet, baseline, target, baseline_tick, ticks[i],
                                           bytes, sizeof(bytes), &len), ZNETPLAY_OK);
            ASSERT_EQ(fixture_snapshot_decodes(&packet, baseline, target, bytes, len), 0);
            /* ZNP v2 starts after the 32-byte header and 24-byte prefix.
             * Its two little-endian ticks start six bytes into the delta. */
            ASSERT_EQ(zcl_read_u32_le(bytes + 62u), baseline_tick);
            ASSERT_EQ(zcl_read_u32_le(bytes + 66u), ticks[i]);
            prior = current;
        }
    } TEST_END
    return failures;
}

static int fixture_replay_boundaries(void)
{
    static const struct {
        uint64_t seq;
        bool accepted;
        uint64_t high;
        uint64_t mask;
    } cases[] = {
        {0u, false, 0u, 0u},
        {1u, true, 1u, 1u},
        {64u, true, 64u, (UINT64_C(1) << 63u) | 1u},
        {1u, false, 64u, (UINT64_C(1) << 63u) | 1u},
        {63u, true, 64u, (UINT64_C(1) << 63u) | 3u},
        {63u, false, 64u, (UINT64_C(1) << 63u) | 3u},
        {65u, true, 65u, 7u},
        {1u, false, 65u, 7u},
        {129u, true, 129u, 1u},
        {194u, true, 194u, 1u},
        {UINT32_MAX, true, UINT32_MAX, 1u},
        {UINT32_MAX, false, UINT32_MAX, 1u},
        {UINT32_MAX - 64u, false, UINT32_MAX, 1u},
        {UINT32_MAX - 63u, true, UINT32_MAX, (UINT64_C(1) << 63u) | 1u},
        {UINT64_C(1) + UINT32_MAX, true, UINT64_C(1) + UINT32_MAX, 3u},
        {0u, false, UINT64_C(1) + UINT32_MAX, 3u},
    };
    int failures = 0;
    TEST_CASE("ZMW1 replay mask handles 63-, 64- and 65-packet edges and the uint32 boundary") {
        struct zmw1_replay_window window = {0};
        for (size_t i = 0; i < ARRAY_COUNT(cases); ++i) {
            ASSERT_EQ(zmw1_replay_accept(&window, cases[i].seq), cases[i].accepted);
            ASSERT_EQ(window.highest_seq, cases[i].high);
            ASSERT_EQ(window.mask, cases[i].mask);
        }
    } TEST_END
    return failures;
}

static int fixture_event_roundtrips(void)
{
    static const uint8_t codes[] = {
        ZMW1_EVENT_HIT, ZMW1_EVENT_KO, ZMW1_EVENT_RING, ZMW1_EVENT_RESPAWN,
        ZMW1_EVENT_ARCH_PASS, ZMW1_EVENT_CELL_HANDOFF, ZMW1_EVENT_WORLD_ENV,
        ZMW1_EVENT_TEAM_SCORE,
    };
    int failures = 0;
    TEST_CASE("ZMW1 EVENT codes 1 through 8 preserve every payload field") {
        struct zmw1_packet packet = golden[ZMW1_EVENT - 1u].packet;
        uint8_t bytes[ZMW1_MAX_APP_BYTES];
        for (size_t i = 0; i < ARRAY_COUNT(codes); ++i) {
            struct zmw1_event *event = &packet.body.event;
            event->code = codes[i];
            event->event_id = (uint32_t)i + 101u;
            event->tick = UINT32_MAX - (uint32_t)i;
            event->value = UINT32_MAX - 999u + (uint32_t)i;
            size_t len = 0u;
            struct zmw1_packet decoded;
            ASSERT_EQ(zmw1_encode(&packet, NO_ROWS, bytes, sizeof(bytes), &len), ZNETPLAY_OK);
            ASSERT_EQ(len, ZMW1_HEADER_BYTES + 28u);
            ASSERT_EQ(bytes[ZMW1_HEADER_BYTES + 24u], i + 1u);
            ASSERT_EQ(zmw1_decode(bytes, len, NO_ROWS, &decoded), ZNETPLAY_OK);
            ASSERT_EQ(decoded.body.event.code, event->code);
            ASSERT_EQ(decoded.body.event.event_id, event->event_id);
            ASSERT_EQ(decoded.body.event.tick, event->tick);
            ASSERT_EQ(decoded.body.event.actor, event->actor);
            ASSERT_EQ(decoded.body.event.target, event->target);
            ASSERT_EQ(decoded.body.event.object, event->object);
            ASSERT_EQ(decoded.body.event.value, event->value);
        }
    } TEST_END
    return failures;
}

static bool fixture_encode_refused(const struct zmw1_packet *packet)
{
    uint8_t bytes[ZMW1_MAX_APP_BYTES];
    size_t len = SIZE_MAX;
    return zmw1_encode(packet, NO_ROWS, bytes, sizeof(bytes), &len) == ZNETPLAY_ERR_ARG &&
           len == SIZE_MAX;
}

static int fixture_event_refusals(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 refuses reserved EVENT code 0, all unknown codes and short EVENT bodies") {
        struct zmw1_packet packet = golden[ZMW1_EVENT - 1u].packet;
        uint8_t bytes[ZMW1_MAX_APP_BYTES];
        size_t len = 0u;
        ASSERT_EQ(zmw1_encode(&packet, NO_ROWS, bytes, sizeof(bytes), &len), ZNETPLAY_OK);
        for (unsigned code = 0u; code <= UINT8_MAX; ++code) {
            if (code >= 1u && code <= 8u) continue;
            packet.body.event.code = (uint8_t)code;
            bytes[ZMW1_HEADER_BYTES + 24u] = (uint8_t)code;
            ASSERT(fixture_encode_refused(&packet));
            ASSERT(refused(bytes, len, NO_ROWS));
        }
        bytes[ZMW1_HEADER_BYTES + 24u] = ZMW1_EVENT_RESPAWN;
        for (size_t body_len = 0u; body_len < len - ZMW1_HEADER_BYTES; ++body_len) {
            /* Match the header length so the EVENT body parser sees the truncation. */
            zcl_write_u16_le(bytes + 8u, (uint16_t)body_len);
            ASSERT(refused(bytes, ZMW1_HEADER_BYTES + body_len, NO_ROWS));
        }
    } TEST_END
    return failures;
}

static int fixture_input_roundtrips(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 INPUT round-trips every drone command with autopilot off and on") {
        struct zmw1_packet packet = golden[ZMW1_INPUT - 1u].packet;
        uint8_t bytes[ZMW1_MAX_APP_BYTES];
        for (uint8_t cmd = ZMW1_DRONE_FOLLOW; cmd <= ZMW1_DRONE_RTB; ++cmd) {
            for (unsigned active = 0u; active < 2u; ++active) {
                const struct zmw1_input input = {
                    .roll_mrad = -3800, .pitch_mrad = 1200, .throttle_permille = 1000u,
                    .boost = true, .drone_cmd = cmd, .autopilot_active = active != 0u,
                };
                znetplay_input_t packed = 0u;
                size_t len = 0u;
                struct zmw1_packet decoded;
                struct zmw1_input unpacked;
                ASSERT(zmw1_pack_input(&input, &packed));
                ASSERT_EQ(packed, UINT64_C(0x000103e804b0f128) |
                                  ((uint64_t)cmd << 50u) | ((uint64_t)active << 53u));
                packet.body.input.bundle.inputs[0].input = packed;
                ASSERT_EQ(zmw1_encode(&packet, NO_ROWS, bytes, sizeof(bytes), &len), ZNETPLAY_OK);
                ASSERT_EQ(zmw1_decode(bytes, len, NO_ROWS, &decoded), ZNETPLAY_OK);
                ASSERT_EQ(decoded.body.input.bundle.count, 1u);
                ASSERT_EQ(decoded.body.input.bundle.inputs[0].input, packed);
                ASSERT(zmw1_unpack_input(decoded.body.input.bundle.inputs[0].input, &unpacked));
                ASSERT_EQ(unpacked.drone_cmd, cmd);
                ASSERT_EQ(unpacked.autopilot_active, active != 0u);
            }
        }
    } TEST_END
    return failures;
}

static int fixture_input_refusals(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 refuses INPUT drone commands 6 and 7 and every reserved bit 54 through 63") {
        struct znetplay_input_bundle bundle = {.count = 1u, .inputs = {{1u, 0u}}};
        for (uint8_t cmd = 6u; cmd <= 7u; ++cmd) {
            const struct zmw1_input invalid = {.drone_cmd = cmd};
            znetplay_input_t packed = UINT64_MAX;
            ASSERT(!zmw1_pack_input(&invalid, &packed));
            ASSERT_EQ(packed, UINT64_MAX);
            bundle.inputs[0].input = (uint64_t)cmd << 50u;
            ASSERT(refuses_input_bundle(bundle));
        }
        for (unsigned bit = 54u; bit < 64u; ++bit) {
            struct zmw1_input decoded = {.roll_mrad = 123};
            bundle.inputs[0].input = UINT64_C(1) << bit;
            ASSERT(!zmw1_unpack_input(bundle.inputs[0].input, &decoded));
            ASSERT_EQ(decoded.roll_mrad, 123);
            ASSERT(refuses_input_bundle(bundle));
        }
    } TEST_END
    return failures;
}

static int fixture_join_ack_roundtrips(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 JOIN_ACK round-trips every assigned team and aircraft kind combination") {
        struct zmw1_packet ack = golden[ZMW1_JOIN_ACK - 1u].packet;
        ack.body.join_ack.status = ZMW1_JOIN_OK;
        uint8_t bytes[ZMW1_MAX_APP_BYTES];
        for (uint8_t team = ZMW1_TEAM_UNASSIGNED; team <= ZMW1_TEAM_BLUE; ++team) {
            for (uint8_t kind = ZMW1_AIRCRAFT_REDSHIFT; kind <= ZMW1_AIRCRAFT_KESTREL; ++kind) {
                ack.body.join_ack.assigned_team = team;
                ack.body.join_ack.aircraft_kind = kind;
                size_t len = 0u;
                struct zmw1_packet decoded;
                ASSERT_EQ(zmw1_encode(&ack, NO_ROWS, bytes, sizeof(bytes), &len), ZNETPLAY_OK);
                ASSERT_EQ(zcl_read_u16_le(bytes + 6u), (uint16_t)(team | (kind << 2u)));
                ASSERT_EQ(zmw1_decode(bytes, len, NO_ROWS, &decoded), ZNETPLAY_OK);
                ASSERT_EQ(decoded.body.join_ack.status, ZMW1_JOIN_OK);
                ASSERT_EQ(decoded.body.join_ack.assigned_team, team);
                ASSERT_EQ(decoded.body.join_ack.aircraft_kind, kind);
            }
        }
    } TEST_END
    return failures;
}

static int fixture_join_ack_refusals(void)
{
    int failures = 0;
    TEST_CASE("ZMW1 JOIN_ACK refuses invalid enums, reserved and non-success flags") {
        static const uint8_t invalid_flags[] = {3u, 2u << 2u, 3u << 2u};
        struct zmw1_packet ack = golden[ZMW1_JOIN_ACK - 1u].packet;
        ack.body.join_ack.status = ZMW1_JOIN_OK;
        uint8_t bytes[ZMW1_MAX_APP_BYTES];
        size_t len = 0u;
        ASSERT_EQ(zmw1_encode(&ack, NO_ROWS, bytes, sizeof(bytes), &len), ZNETPLAY_OK);
        for (size_t i = 0; i < ARRAY_COUNT(invalid_flags); ++i) {
            bytes[6] = invalid_flags[i];
            ASSERT(refused(bytes, len, NO_ROWS));
            ack.body.join_ack.assigned_team = (uint8_t)(invalid_flags[i] & 3u);
            ack.body.join_ack.aircraft_kind = (uint8_t)(invalid_flags[i] >> 2u);
            ASSERT(fixture_encode_refused(&ack));
        }
        for (unsigned bit = 4u; bit < 16u; ++bit) {
            zcl_write_u16_le(bytes + 6u, (uint16_t)(1u << bit));
            ASSERT(refused(bytes, len, NO_ROWS));
        }
        for (uint8_t status = ZMW1_JOIN_FULL; status <= ZMW1_JOIN_BAD_MAP; ++status) {
            ack.body.join_ack.status = status;
            ack.body.join_ack.assigned_team = ZMW1_TEAM_RED;
            ack.body.join_ack.aircraft_kind = ZMW1_AIRCRAFT_REDSHIFT;
            ASSERT(fixture_encode_refused(&ack));
            ack.body.join_ack.assigned_team = ZMW1_TEAM_UNASSIGNED;
            ack.body.join_ack.aircraft_kind = ZMW1_AIRCRAFT_KESTREL;
            ASSERT(fixture_encode_refused(&ack));
            bytes[len - 1u] = status;
            zcl_write_u16_le(bytes + 6u, ZMW1_TEAM_RED);
            ASSERT(refused(bytes, len, NO_ROWS));
            zcl_write_u16_le(bytes + 6u, ZMW1_AIRCRAFT_KESTREL << 2u);
            ASSERT(refused(bytes, len, NO_ROWS));
        }
    } TEST_END
    return failures;
}

int znetplay_test_world_wire(void);
int znetplay_test_world_wire(void)
{
    return test_goldens() + test_lengths() + test_bad_headers_and_bodies() +
           test_pack_input() + test_bad_bundle() + test_snapshot_golden() +
           test_snapshot_turnover() + test_bad_snapshot() + test_snapshot_capacity() +
           test_snapshot_empty_baseline() + test_replay_window() +
           test_skywar_extensions() + fixture_stream_golden() +
           fixture_tick_wrap() + fixture_replay_boundaries() +
           fixture_event_roundtrips() + fixture_event_refusals() +
           fixture_input_roundtrips() + fixture_input_refusals() +
           fixture_join_ack_roundtrips() + fixture_join_ack_refusals();
}
