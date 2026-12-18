/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Redundant input delivery and malformed packet tests. */

#include "test/test_core.h"
#include "codec/cursor.h"
#include "util/crc32c.h"
#include "znetplay/znetplay.h"

#include <string.h>

static znetplay_input_t input_for_tick(uint32_t tick)
{
    return UINT64_C(0x123456789abcdef0) ^ tick;
}

static int deliver_bundle(uint32_t latest, bool seen[], size_t seen_count)
{
    struct znetplay_input_bundle sent = {
        .confirmed_tick = latest - 6u,
        .has_state_hash = true,
        .state_hash = input_for_tick(latest - 6u),
        .count = ZNETPLAY_INPUT_BUNDLE_MAX,
    };
    for (uint32_t i = 0; i < sent.count; ++i) {
        uint32_t tick = latest - (sent.count - 1u) + i;
        sent.inputs[i] = (struct znetplay_tick_input){tick, input_for_tick(tick)};
    }

    uint8_t packet[ZNETPLAY_INPUT_BUNDLE_MAX_BYTES];
    size_t len = 0;
    if (znetplay_input_bundle_encode(&sent, packet, sizeof(packet), &len) != ZNETPLAY_OK ||
        len != sizeof(packet))
        return 1;
    struct znetplay_input_bundle received;
    if (znetplay_input_bundle_decode(packet, len, &received) != ZNETPLAY_OK ||
        received.count != sent.count || received.confirmed_tick != sent.confirmed_tick ||
        !received.has_state_hash || received.state_hash != sent.state_hash)
        return 1;

    for (size_t i = 0; i < received.count; ++i) {
        struct znetplay_tick_input input = received.inputs[i];
        if (input.tick >= seen_count || input.tick != sent.inputs[i].tick ||
            input.input != input_for_tick(input.tick))
            return 1;
        seen[input.tick] = true;
    }
    return 0;
}

static int test_input_bundle_delivery(void)
{
    int failures = 0;
    TEST("znetplay: eight redundant inputs recover one of twenty lost datagrams") {
        enum { sends = 20, first = ZNETPLAY_INPUT_BUNDLE_MAX - 1u, dropped = 14u };
        bool seen[first + sends] = {0};
        /* Six ticks round trip at 60 Hz. Swap adjacent packets by giving the
         * newer packet two ticks in flight and the older packet four. */
        for (uint32_t i = 0; i < sends; ++i) {
            uint32_t latest = first + (i ^ 1u);
            if (latest == dropped) continue;
            ASSERT_EQ(deliver_bundle(latest, seen, sizeof(seen) / sizeof(seen[0])), 0);
        }
        for (size_t i = 0; i < sizeof(seen) / sizeof(seen[0]); ++i)
            ASSERT(seen[i]);
        PASS();
    }

    const struct {
        uint32_t last_dropped;
        bool expect_tick_16;
        const char *name;
    } bursts[] = {
        {22u, true, "znetplay: seven consecutive losses recover every input"},
        {23u, false, "znetplay: eight consecutive losses leave only tick 16 absent"},
    };
    for (size_t i = 0; i < sizeof(bursts) / sizeof(bursts[0]); ++i) {
        TEST(bursts[i].name) {
            bool seen[40] = {0};
            for (uint32_t send = 7u; send < 40u; ++send) {
                if (send >= 16u && send <= bursts[i].last_dropped) continue;
                /* Deliver latest 27 before 26. */
                uint32_t latest = (send == 26u || send == 27u) ? send ^ 1u : send;
                ASSERT_EQ(deliver_bundle(latest, seen, sizeof(seen) / sizeof(seen[0])), 0);
                if (latest == 24u)
                    ASSERT_EQ(deliver_bundle(latest, seen, sizeof(seen) / sizeof(seen[0])), 0);
            }
            for (size_t tick = 0; tick < sizeof(seen) / sizeof(seen[0]); ++tick) {
                bool expected = tick != 16u || bursts[i].expect_tick_16;
                if (seen[tick] != expected) test_note("coverage at tick %zu", tick);
                ASSERT_EQ(seen[tick], expected);
            }
            PASS();
        }
    }
    _test_next:;
    return failures;
}

static void refresh_crc(uint8_t *packet, size_t len)
{
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, packet + len - 4u, 4u);
    zcl_codec_write_u32le(&w, zcl_crc32c_sw(packet, len - 4u));
}

static int test_input_bundle_malformed(void)
{
    int failures = 0;
    TEST("znetplay: reject malformed headers, order, length and CRC") {
        struct znetplay_input_bundle sent = {
            .confirmed_tick = 1u, .count = 2u, .inputs = {{2u, 3u}, {3u, 4u}},
        };
        uint8_t packet[ZNETPLAY_INPUT_BUNDLE_MAX_BYTES];
        uint8_t bad[ZNETPLAY_INPUT_BUNDLE_MAX_BYTES] = {0};
        size_t len = 0;
        ASSERT_EQ(znetplay_input_bundle_encode(&sent, packet, sizeof(packet), &len), ZNETPLAY_OK);
        ASSERT_EQ(len, 38u);
        struct znetplay_input_bundle received;
        ASSERT_EQ(znetplay_input_bundle_decode(packet, len, &received), ZNETPLAY_OK);
        ASSERT(!received.has_state_hash);
        ASSERT_EQ(received.state_hash, 0u);
        const struct { size_t offset; uint8_t value; } mutations[] = {
            {0u, 'X'}, {3u, 2u}, {4u, 0u}, {4u, 9u}, {5u, 2u},
            {22u, 2u}, {22u, 1u},
        };
        for (size_t i = 0; i < sizeof(mutations) / sizeof(mutations[0]); ++i) {
            memcpy(bad, packet, len);
            bad[mutations[i].offset] = mutations[i].value;
            refresh_crc(bad, len);
            ASSERT_EQ(znetplay_input_bundle_decode(bad, len, &received), ZNETPLAY_ERR_WIRE);
        }
        ASSERT_EQ(received.count, 2u);
        ASSERT_EQ(received.inputs[1].tick, 3u);
        for (size_t cut = 0; cut < len; ++cut)
            ASSERT_EQ(znetplay_input_bundle_decode(packet, cut, &received), ZNETPLAY_ERR_WIRE);
        memcpy(bad, packet, len);
        ASSERT_EQ(znetplay_input_bundle_decode(bad, len + 1u, &received), ZNETPLAY_ERR_WIRE);
        bad[14] ^= 1u;
        ASSERT_EQ(znetplay_input_bundle_decode(bad, len, &received), ZNETPLAY_ERR_WIRE);
        PASS();
    } _test_next:;
    return failures;
}

static int test_input_bundle_encode_edges(void)
{
    int failures = 0;
    TEST("znetplay: one tick, present zero hash and encoder bounds") {
        struct znetplay_input_bundle sent = {
            .confirmed_tick = 0u, .count = 1u, .has_state_hash = true,
            .inputs = {{UINT32_MAX, UINT64_MAX}},
        };
        uint8_t packet[ZNETPLAY_INPUT_BUNDLE_MAX_BYTES];
        size_t len = 0;
        ASSERT_EQ(znetplay_input_bundle_encode(&sent, packet, sizeof(packet), &len), ZNETPLAY_OK);
        struct znetplay_input_bundle received;
        ASSERT_EQ(znetplay_input_bundle_decode(packet, len, &received), ZNETPLAY_OK);
        ASSERT(received.has_state_hash);
        ASSERT_EQ(received.state_hash, 0u);
        ASSERT_EQ(received.inputs[0].tick, UINT32_MAX);
        ASSERT_EQ(received.inputs[0].input, UINT64_MAX);
        ASSERT_EQ(znetplay_input_bundle_encode(&sent, packet, len - 1u, &len), ZNETPLAY_ERR_MTU);
        sent.count = 0u;
        ASSERT_EQ(znetplay_input_bundle_encode(&sent, packet, sizeof(packet), &len), ZNETPLAY_ERR_ARG);
        sent.count = 9u;
        ASSERT_EQ(znetplay_input_bundle_encode(&sent, packet, sizeof(packet), &len), ZNETPLAY_ERR_ARG);
        sent.count = 2u;
        ASSERT_EQ(znetplay_input_bundle_encode(&sent, packet, sizeof(packet), &len), ZNETPLAY_ERR_ORDER);
        PASS();
    } _test_next:;
    return failures;
}

static int test_input_bundle_u32_edges(void)
{
    int failures = 0;
    TEST("znetplay: UINT32_MAX-1, UINT32_MAX round-trips; UINT32_MAX, 0 is refused as out-of-order") {
        struct znetplay_input_bundle sent = {
            .confirmed_tick = 7u,
            .count = 2u,
            .has_state_hash = true,
            .state_hash = UINT64_C(0xabcd),
            .inputs = {
                {UINT32_MAX - 1u, UINT64_C(0x111)},
                {UINT32_MAX, UINT64_C(0x222)},
            },
        };
        uint8_t packet[ZNETPLAY_INPUT_BUNDLE_MAX_BYTES];
        size_t len = 0u;
        struct znetplay_input_bundle got;
        ASSERT_EQ(znetplay_input_bundle_encode(&sent, packet, sizeof(packet), &len),
                  ZNETPLAY_OK);
        memset(&got, 0, sizeof(got));
        ASSERT_EQ(znetplay_input_bundle_decode(packet, len, &got), ZNETPLAY_OK);
        ASSERT_EQ(got.count, 2u);
        ASSERT(got.has_state_hash);
        ASSERT_EQ(got.state_hash, UINT64_C(0xabcd));
        ASSERT_EQ(got.confirmed_tick, 7u);
        ASSERT_EQ(got.inputs[0].tick, UINT32_MAX - 1u);
        ASSERT_EQ(got.inputs[1].tick, UINT32_MAX);
        ASSERT_EQ(got.inputs[0].input, UINT64_C(0x111));
        ASSERT_EQ(got.inputs[1].input, UINT64_C(0x222));
        sent.inputs[0].tick = UINT32_MAX;
        sent.inputs[1].tick = 0u;
        ASSERT_EQ(znetplay_input_bundle_encode(&sent, packet, sizeof(packet), &len),
                  ZNETPLAY_ERR_ORDER);
        PASS();
    } _test_next:;
    return failures;
}

int test_znetplay_input_bundles(void);
int test_znetplay_input_bundles(void)
{
    return test_input_bundle_delivery() + test_input_bundle_malformed() +
           test_input_bundle_encode_edges() + test_input_bundle_u32_edges();
}
