/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: prove bounded snapshot parsing and deterministic visual telemetry. */
#include "test/test_core.h"
#include "sky_combat/node_telemetry.h"

#include <math.h>
#include <string.h>

#include "../../../apps/skycombat/src/node_telemetry.c"

static const char sky_node_valid[] =
    "{\"schema\":\"status.test.v1\",\"command\":\"core.status.brief\","
    "\"ok\":true,\"data\":{\"tip\":3353431,\"peers\":28,\"gap\":0,"
    "\"healthy\":true,\"sync\":\"at_tip\",\"progress\":0.25},"
    "\"blockers\":[],\"samples\":[-2,1e3,null]}";

static int test_sky_node_repeat_observations(void)
{
    int failures = 0;

    TEST("node telemetry: repeat and lower tips do not pulse; recovery pulses once") {
        static const char lower[] =
            "{\"tip\":3353429,\"peers\":28,\"gap\":0,\"healthy\":true}";
        static const char rejected[] =
            "{\"tip\":3353432,\"peers\":1,\"gap\":3,\"healthy\":false} trailing";
        static const char higher[] =
            "{\"tip\":3353430,\"peers\":28,\"gap\":0,\"healthy\":true}";
        struct sky_node_telemetry t;
        sky_node_telemetry_init(&t);
        ASSERT(sky_node_telemetry_parse_json(&t, sky_node_valid,
                                             sizeof(sky_node_valid) - 1u));
        sky_node_telemetry_step(&t, 0.0f);
        ASSERT(t.new_block_pulse == 1.0f);
        sky_node_telemetry_step(&t, 0.75f);
        ASSERT(t.new_block_pulse == 0.5f);
        ASSERT(sky_node_telemetry_parse_json(&t, sky_node_valid,
                                             sizeof(sky_node_valid) - 1u));
        sky_node_telemetry_step(&t, 0.75f);
        ASSERT(t.new_block_pulse == 0.0f);

        float unpulsed_glow = t.core_glow;
        ASSERT(sky_node_telemetry_parse_json(&t, lower, sizeof(lower) - 1u));
        ASSERT_EQ(t.tip_height, 3353429u);
        sky_node_telemetry_step(&t, 0.0f);
        ASSERT(t.new_block_pulse == 0.0f);
        ASSERT(t.core_glow == unpulsed_glow);

        unsigned char before[sizeof(t)];
        memcpy(before, &t, sizeof(before));
        ASSERT(!sky_node_telemetry_parse_json(&t, rejected, sizeof(rejected) - 1u));
        ASSERT(memcmp(before, &t, sizeof(before)) == 0);

        ASSERT(sky_node_telemetry_parse_json(&t, higher, sizeof(higher) - 1u));
        ASSERT_EQ(t.tip_height, 3353430u);
        sky_node_telemetry_step(&t, 0.0f);
        ASSERT(t.new_block_pulse == 1.0f);
        ASSERT(t.core_glow > unpulsed_glow);
        sky_node_telemetry_step(&t, 0.75f);
        ASSERT(t.new_block_pulse == 0.5f);
        sky_node_telemetry_step(&t, 0.75f);
        ASSERT(t.new_block_pulse == 0.0f);
        PASS();
    }

_test_next:;
    return failures;
}

int test_skycombat_node_telemetry(void);
int test_skycombat_node_telemetry(void)
{
    int failures = test_sky_node_repeat_observations();
    struct sky_node_telemetry t;
    char hud[96];

    TEST("node telemetry: offline defaults and deterministic gentle glow") {
        struct sky_node_telemetry other;
        memset(&t, 0xa5, sizeof(t));
        sky_node_telemetry_init(&t);
        other = t;
        ASSERT(t.offline && !t.healthy);
        ASSERT_EQ(t.tip_height, 0u);
        ASSERT_EQ(t.peer_count, 0u);
        ASSERT_EQ(t.allied_relay_satellites, 4u);
        ASSERT_EQ(t.firewall_integrity_pct, 35u);
        ASSERT(t.firewall_shield_strength == 0.35f);
        ASSERT(t.new_block_pulse == 0.0f && t.core_glow == 0.35f);
        sky_node_telemetry_step(&t, 0.25f);
        sky_node_telemetry_step(&other, 0.25f);
        ASSERT(t.glow_phase == other.glow_phase && t.core_glow == other.core_glow);
        ASSERT(t.core_glow >= 0.35f && t.core_glow <= 0.40f);
        ASSERT_EQ(t.allied_relay_satellites, 4u);
        ASSERT(sky_node_telemetry_format_hud(&t, hud, sizeof(hud)));
        ASSERT_STR_EQ(hud, "NODE OFFLINE | SIMULATED CORE");
        PASS();
    }

    TEST("node telemetry: nested live snapshot drives tip pulse relays and firewall") {
        sky_node_telemetry_init(&t);
        ASSERT(sky_node_telemetry_parse_json(&t, sky_node_valid,
                                             sizeof(sky_node_valid) - 1u));
        ASSERT(!t.offline && t.healthy);
        ASSERT_EQ(t.tip_height, 3353431u);
        ASSERT_EQ(t.peer_count, 28u);
        ASSERT_EQ(t.sync_gap, 0u);
        sky_node_telemetry_step(&t, 0.0f);
        ASSERT(t.core_pulse == 1.0f && t.new_block_pulse == 1.0f);
        ASSERT_EQ(t.allied_relay_satellites, 4u);
        sky_node_telemetry_step(&t, 0.75f);
        ASSERT(fabsf(t.core_pulse - 0.5f) < 1e-6f);
        ASSERT_EQ(t.allied_relay_satellites, 28u);
        ASSERT(t.firewall_shield_strength == 1.0f);
        ASSERT(sky_node_telemetry_format_hud(&t, hud, sizeof(hud)));
        ASSERT_STR_EQ(hud, "NODE TIP #3353431 | PEERS 28 | FIREWALL 100%");
        sky_node_telemetry_step(&t, 0.75f);
        ASSERT(t.core_pulse == 0.0f);
        const char next[] = "{\"data\":{\"tip\":3353433,\"peers\":100,"
                            "\"gap\":3,\"healthy\":true}}";
        ASSERT(sky_node_telemetry_parse_json(&t, next, sizeof(next) - 1u));
        sky_node_telemetry_step(&t, 0.0f);
        ASSERT(t.new_block_pulse == 1.0f);
        sky_node_telemetry_step(&t, 0.75f);
        ASSERT_EQ(t.allied_relay_satellites, SKY_NODE_TELEMETRY_MAX_RELAYS);
        ASSERT_EQ(t.firewall_integrity_pct, 60u);
        ASSERT(t.firewall_shield_strength == 0.6f);
        PASS();
    }

    TEST("node telemetry: malformed truncated duplicate and huge values are atomic refusals") {
        static const char *const invalid[] = {
            "", "[]", "{\"tip\":1",
            "{\"tip\":1,\"peers\":2,\"gap\":0}",
            "{\"tip\":1,\"peers\":2,\"gap\":0,\"healthy\":true",
            "{\"tip\":1,\"tip\":2,\"peers\":2,\"gap\":0,\"healthy\":true}",
            "{\"tip\":-1,\"peers\":2,\"gap\":0,\"healthy\":true}",
            "{\"tip\":1.0,\"peers\":2,\"gap\":0,\"healthy\":true}",
            "{\"tip\":18446744073709551616,\"peers\":2,\"gap\":0,\"healthy\":true}",
            "{\"tip\":1,\"peers\":4294967296,\"gap\":0,\"healthy\":true}",
            "{\"tip\":1,\"peers\":2,\"gap\":-1,\"healthy\":true}",
            "{\"tip\":1,\"peers\":2,\"gap\":0,\"healthy\":1}",
            "{\"tip\":1,\"peers\":2,\"gap\":0,\"healthy\":true} trailing",
            "{\"tip\":1,\"peers\":2,\"gap\":0,\"healthy\":true,}"
        };
        sky_node_telemetry_init(&t);
        ASSERT(sky_node_telemetry_parse_json(&t, sky_node_valid,
                                             sizeof(sky_node_valid) - 1u));
        sky_node_telemetry_step(&t, 0.25f);
        struct sky_node_telemetry before = t;
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
            ASSERT(!sky_node_telemetry_parse_json(&t, invalid[i], strlen(invalid[i])));
            ASSERT(memcmp(&t, &before, sizeof(t)) == 0);
        }
        ASSERT(!sky_node_telemetry_parse_json(&t, sky_node_valid,
                                             sizeof(sky_node_valid) - 2u));
        const char nul_esc[] =
            "{\"note\":\"a\\\0b\",\"data\":{\"tip\":1,\"peers\":2,\"gap\":0,\"healthy\":true}}";
        ASSERT(!sky_node_telemetry_parse_json(&t, nul_esc, sizeof(nul_esc) - 1u));
        ASSERT(!sky_node_telemetry_parse_json(&t, sky_node_valid,
                                             SKY_NODE_TELEMETRY_JSON_MAX + 1u));
        ASSERT(!sky_node_telemetry_parse_json(&t, NULL, 0u));
        ASSERT(!sky_node_telemetry_parse_json(NULL, sky_node_valid,
                                             sizeof(sky_node_valid) - 1u));
        ASSERT(memcmp(&t, &before, sizeof(t)) == 0);
        PASS();
    }

    TEST("node telemetry: strings cannot forge fields and excessive depth fails closed") {
        const char note[] =
            "{\"note\":\"\\\"tip\\\":999,\\\"healthy\\\":false\","
            "\"data\":{\"tip\":7,\"peers\":0,\"gap\":0,\"healthy\":true}}";
        sky_node_telemetry_init(&t);
        ASSERT(sky_node_telemetry_parse_json(&t, note, sizeof(note) - 1u));
        ASSERT_EQ(t.tip_height, 7u);
        ASSERT(t.healthy && !t.offline);
        char deep[384];
        size_t used = 0;
        for (unsigned i = 0; i < 20u; ++i) {
            memcpy(deep + used, "{\"data\":", 8u);
            used += 8u;
        }
        memcpy(deep + used, "null", 4u);
        used += 4u;
        for (unsigned i = 0; i < 20u; ++i) deep[used++] = '}';
        struct sky_node_telemetry before = t;
        ASSERT(!sky_node_telemetry_parse_json(&t, deep, used));
        ASSERT(memcmp(&t, &before, sizeof(t)) == 0);
        PASS();
    }

    TEST("node telemetry: invalid time and small HUD buffers preserve state") {
        sky_node_telemetry_init(&t);
        struct sky_node_telemetry before = t;
        const float invalid_dt[] = {-1.0f, NAN, INFINITY, -INFINITY};
        for (size_t i = 0; i < sizeof(invalid_dt) / sizeof(invalid_dt[0]); ++i) {
            sky_node_telemetry_step(&t, invalid_dt[i]);
            ASSERT(memcmp(&t, &before, sizeof(t)) == 0);
        }
        memset(hud, 'x', sizeof(hud));
        ASSERT(!sky_node_telemetry_format_hud(&t, hud, 4u));
        ASSERT(hud[0] == 'x' && hud[3] == 'x');
        ASSERT(!sky_node_telemetry_format_hud(&t, hud, 0u));
        ASSERT(!sky_node_telemetry_format_hud(&t, NULL, sizeof(hud)));
        ASSERT(!sky_node_telemetry_format_hud(NULL, hud, sizeof(hud)));
        PASS();
    }

_test_next:;
    return failures;
}
