/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Directlink route selection with injected observations and monotonic time. */

#include "test/test_core.h"

#include "gamelink/directlink_route.h"

static const struct directlink_policy allowed = {
    .scope_setting = {[DIRECTLINK_SCOPE_INTRA_FLEET] = DIRECTLINK_SETTING_DIRECT_ALLOWED},
};
static const struct directlink_peer paired = {.identity = {1}, .paired = true};

static void observe(struct directlink_route_tracker *tr, enum directlink_transport t,
                    uint64_t now, uint64_t rtt, uint32_t loss, bool reachable)
{
    const struct directlink_route_sample sample = {
        .available = true, .reachable = reachable, .rtt_us = rtt,
        .loss_pct_x100 = loss, .observed_at_ms = now,
    };
    directlink_route_record_sample(tr, t, &sample);
}

static struct directlink_route_decision select_at(struct directlink_route_tracker *tr,
                                                  uint64_t now)
{
    return directlink_route_select(tr, &allowed, &paired, now);
}

static int route_privacy(void)
{
    int failures = 0;
    TEST_CASE("directlink route: every policy refusal restricts selection to onion") {
        static const enum directlink_refusal refusals[] = {
            DIRECTLINK_REFUSE_SCOPE_OFF, DIRECTLINK_REFUSE_NOT_PAIRED,
            DIRECTLINK_REFUSE_JOIN_IN_PROGRESS, DIRECTLINK_REFUSE_INVALID,
        };
        const struct directlink_policy off = {0};
        const struct directlink_peer peers[] = {
            paired, {.paired = false}, {.paired = true, .join_in_progress = true},
            {.paired = true, .scope = (enum directlink_scope)9},
        };
        for (size_t i = 0; i < sizeof refusals / sizeof refusals[0]; i++) {
            struct directlink_route_tracker tr;
            directlink_route_tracker_init(&tr, NULL, paired.identity);
            for (unsigned t = 0; t < DIRECTLINK_TRANSPORT_COUNT; t++)
                observe(&tr, (enum directlink_transport)t, 1,
                        t == DIRECTLINK_TRANSPORT_ONION ? 90000u : 1000u, 0, true);
            ASSERT_EQ(select_at(&tr, 1).selected, DIRECTLINK_TRANSPORT_DIRECT_UDP);
            const struct directlink_policy *policy = i == 0 ? &off : &allowed;
            struct directlink_route_decision d =
                directlink_route_select(&tr, policy, &peers[i], 2);
            ASSERT(d.has_route && d.switched && !d.probe_due);
            ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_ONION);
            ASSERT_EQ(d.probe_transport, DIRECTLINK_TRANSPORT_COUNT);
            ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_POLICY_ONION_ONLY);
            ASSERT_EQ(d.policy_refusal, refusals[i]);

            directlink_route_on_network_change(&tr, 3);
            observe(&tr, DIRECTLINK_TRANSPORT_ONION, 3, 0, 0, false);
            d = directlink_route_select(&tr, policy, &peers[i], 3);
            ASSERT(!d.has_route && !d.probe_due);
            ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_COUNT);
            ASSERT_EQ(d.probe_transport, DIRECTLINK_TRANSPORT_COUNT);
            ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_ALL_UNREACHABLE);
            ASSERT_EQ(d.policy_refusal, refusals[i]);
        }
    } TEST_END;
    return failures;
}

static int route_ladder(void)
{
    int failures = 0;
    TEST_CASE("directlink route: direct ranking and fallback order") {
        struct directlink_route_tracker tr;
        directlink_route_tracker_init(&tr, NULL, paired.identity);
        for (unsigned t = 0; t < DIRECTLINK_TRANSPORT_COUNT; t++)
            observe(&tr, (enum directlink_transport)t, 1, 35000, 0, true);
        ASSERT_EQ(select_at(&tr, 1).reason, DIRECTLINK_ROUTE_SELECTED_DIRECT_UDP);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_UDP, 2, 1000, 2000, true);
        ASSERT_EQ(select_at(&tr, 2).reason, DIRECTLINK_ROUTE_SELECTED_DIRECT_TCP);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_UDP, 3, 1000, 2000, false);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_TCP, 3, 0, 0, false);
        ASSERT_EQ(select_at(&tr, 3).reason, DIRECTLINK_ROUTE_FALLBACK_RELAY);
        observe(&tr, DIRECTLINK_TRANSPORT_RELAY, 4, 0, 0, false);
        ASSERT_EQ(select_at(&tr, 4).reason, DIRECTLINK_ROUTE_FALLBACK_ONION);
        ASSERT_STR_EQ(directlink_transport_label(DIRECTLINK_TRANSPORT_DIRECT_UDP), "direct_udp");
        ASSERT_STR_EQ(directlink_route_reason_label(DIRECTLINK_ROUTE_FALLBACK_ONION),
                      "fallback_onion");
        ASSERT_STR_EQ(directlink_transport_label(DIRECTLINK_TRANSPORT_COUNT), "unknown");
        ASSERT_STR_EQ(directlink_route_reason_label((enum directlink_route_reason)-1),
                      "unknown");
    } TEST_END;
    return failures;
}

static int route_hysteresis(void)
{
    int failures = 0;
    TEST_CASE("directlink route: hold window and score margin, with immediate failover") {
        struct directlink_route_tracker tr;
        directlink_route_tracker_init(&tr, NULL, paired.identity);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_UDP, 1, 50000, 0, true);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_TCP, 1, 50000, 0, true);
        ASSERT_EQ(select_at(&tr, 1).selected, DIRECTLINK_TRANSPORT_DIRECT_UDP);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_TCP, 2, 1000, 0, true);
        ASSERT_EQ(select_at(&tr, 10000).reason, DIRECTLINK_ROUTE_HYSTERESIS_HOLD);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_TCP, 10001, 35001, 0, true);
        ASSERT_EQ(select_at(&tr, 10001).reason, DIRECTLINK_ROUTE_HYSTERESIS_HOLD);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_TCP, 10002, 25000, 100, true);
        ASSERT_EQ(select_at(&tr, 10002).selected, DIRECTLINK_TRANSPORT_DIRECT_TCP);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_TCP, 10003, 1000, 501, true);
        ASSERT_EQ(select_at(&tr, 10003).selected, DIRECTLINK_TRANSPORT_DIRECT_UDP);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_UDP, 10004, 0, 0, false);
        ASSERT_EQ(select_at(&tr, 10004).selected, DIRECTLINK_TRANSPORT_DIRECT_TCP);
    } TEST_END;
    return failures;
}

static int route_backoff(void)
{
    int failures = 0;
    TEST_CASE("directlink route: bounded peer jitter, cooldown and direct recovery") {
        struct directlink_route_config cfg;
        directlink_route_config_default(&cfg);
        cfg.min_hold_ms = 0;
        struct directlink_route_tracker tr, twin, other;
        const uint8_t other_id[32] = {2};
        directlink_route_tracker_init(&tr, &cfg, paired.identity);
        directlink_route_tracker_init(&twin, &cfg, paired.identity);
        directlink_route_tracker_init(&other, &cfg, other_id);
        enum directlink_transport udp = DIRECTLINK_TRANSPORT_DIRECT_UDP;
        observe(&tr, udp, 1, 1000, 0, true);
        observe(&tr, DIRECTLINK_TRANSPORT_RELAY, 1, 500, 0, true);
        ASSERT_EQ(select_at(&tr, 1).selected, udp);
        for (uint64_t now = 2; now <= 3; now++) {
            directlink_route_record_failure(&tr, udp, now);
            directlink_route_record_failure(&twin, udp, now);
            directlink_route_record_failure(&other, udp, now);
        }
        uint64_t due = tr.candidates[udp].cooldown_until_ms;
        ASSERT(due >= 1503 && due <= 2003);
        ASSERT_EQ(due, twin.candidates[udp].cooldown_until_ms);
        ASSERT(due != other.candidates[udp].cooldown_until_ms);
        struct directlink_route_decision d = select_at(&tr, 3);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_RELAY);
        ASSERT(!d.probe_due);
        ASSERT_EQ(d.next_probe_at_ms, due);
        ASSERT_EQ(d.probe_transport, udp);
        ASSERT(!select_at(&tr, due - 1).probe_due);
        ASSERT(select_at(&tr, due).probe_due);
        ASSERT(!select_at(&tr, due).probe_due);
        ASSERT_EQ(select_at(&tr, due + 1).next_probe_at_ms,
                  due + cfg.direct_upgrade_probe_ms);
        observe(&tr, udp, due + 1, 1000, 0, true);
        ASSERT_EQ(select_at(&tr, due + 1).reason, DIRECTLINK_ROUTE_RECOVERED_DIRECT);
        ASSERT_EQ(tr.candidates[udp].consecutive_failures, 0u);

        cfg.max_backoff_ms = UINT64_MAX;
        directlink_route_tracker_init(&tr, &cfg, paired.identity);
        tr.candidates[udp].consecutive_failures = UINT32_MAX - 1u;
        directlink_route_record_failure(&tr, udp, UINT64_MAX - 1u);
        directlink_route_record_failure(&tr, udp, UINT64_MAX - 1u);
        ASSERT_EQ(tr.candidates[udp].consecutive_failures, UINT32_MAX);
        ASSERT_EQ(tr.candidates[udp].cooldown_until_ms, UINT64_MAX);
        observe(&tr, udp, UINT64_MAX - 1u, 0, 0, false);
        ASSERT(!select_at(&tr, UINT64_MAX - 1u).probe_due);
        ASSERT(select_at(&tr, UINT64_MAX).probe_due);
        ASSERT(!select_at(&tr, UINT64_MAX).probe_due);
    } TEST_END;
    return failures;
}

static int route_channel(void)
{
    int failures = 0;
    TEST_CASE("directlink route: channel fallback and open update UDP backoff") {
        struct directlink_route_tracker tr;
        directlink_route_tracker_init(&tr, NULL, paired.identity);
        enum directlink_transport udp = DIRECTLINK_TRANSPORT_DIRECT_UDP;
        observe(&tr, udp, 1, 1000, 0, true);
        observe(&tr, DIRECTLINK_TRANSPORT_ONION, 1, 60000, 0, true);
        ASSERT_EQ(select_at(&tr, 1).selected, udp);
        directlink_route_on_channel_state(&tr, DIRECTLINK_CHANNEL_FALLBACK, 2);
        ASSERT_EQ(tr.candidates[udp].consecutive_failures, 1u);
        ASSERT_EQ(select_at(&tr, 2).selected, DIRECTLINK_TRANSPORT_ONION);
        directlink_route_on_channel_state(&tr, DIRECTLINK_CHANNEL_OPEN, 3);
        ASSERT_EQ(tr.candidates[udp].consecutive_failures, 0u);
        ASSERT_EQ(tr.candidates[udp].cooldown_until_ms, UINT64_C(0));
        ASSERT(select_at(&tr, 3).probe_due);
    } TEST_END;
    return failures;
}

static int route_network(void)
{
    int failures = 0;
    TEST_CASE("directlink route: network change and sleep trigger fresh probes") {
        for (unsigned wake = 0; wake < 2; wake++) {
            struct directlink_route_config cfg;
            directlink_route_config_default(&cfg);
            cfg.min_hold_ms = 0;
            cfg.min_backoff_ms = 45000;
            struct directlink_route_tracker tr;
            directlink_route_tracker_init(&tr, &cfg, paired.identity);
            enum directlink_transport udp = DIRECTLINK_TRANSPORT_DIRECT_UDP;
            observe(&tr, udp, 1, 1000, 0, true);
            observe(&tr, DIRECTLINK_TRANSPORT_ONION, 1, 60000, 0, true);
            ASSERT_EQ(select_at(&tr, 1).selected, udp);
            directlink_route_record_failure(&tr, udp, 2);
            ASSERT(!select_at(&tr, 2).probe_due);
            uint64_t now = wake ? 2 + cfg.sleep_jump_ms : 3;
            if (!wake)
                directlink_route_on_network_change(&tr, now);
            observe(&tr, udp, now - 1, 1000, 0, true);
            struct directlink_route_decision d = select_at(&tr, now);
            ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_ONION);
            ASSERT(d.probe_due);
            ASSERT_EQ(d.probe_transport, udp);
            ASSERT_EQ(d.next_probe_at_ms, now);
            ASSERT_EQ(tr.candidates[udp].cooldown_until_ms, UINT64_C(0));
            observe(&tr, udp, now, 1000, 0, true);
            ASSERT_EQ(select_at(&tr, now).reason, DIRECTLINK_ROUTE_RECOVERED_DIRECT);
        }
    } TEST_END;
    return failures;
}

static int route_invalid(void)
{
    int failures = 0;
    TEST_CASE("directlink route: invalid, stale and future observations fail closed") {
        struct directlink_route_tracker tr = {0};
        ASSERT_EQ(select_at(NULL, 0).reason, DIRECTLINK_ROUTE_INVALID);
        ASSERT_EQ(select_at(&tr, 0).reason, DIRECTLINK_ROUTE_INVALID);
        directlink_route_tracker_init(&tr, NULL, NULL);
        ASSERT_EQ(select_at(&tr, 0).reason, DIRECTLINK_ROUTE_INVALID);
        struct directlink_route_config cfg;
        directlink_route_config_default(&cfg);
        cfg.min_backoff_ms = cfg.max_backoff_ms + 1;
        directlink_route_tracker_init(&tr, &cfg, paired.identity);
        ASSERT_EQ(select_at(&tr, 0).reason, DIRECTLINK_ROUTE_INVALID);
        directlink_route_tracker_init(&tr, NULL, paired.identity);
        directlink_route_record_sample(&tr, DIRECTLINK_TRANSPORT_DIRECT_UDP, NULL);
        observe(&tr, DIRECTLINK_TRANSPORT_COUNT, 1, 0, 0, true);
        directlink_route_record_failure(&tr, (enum directlink_transport)-1, 1);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_UDP, 1, 0, 10001, true);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_TCP, 3, 0, 0, true);
        observe(&tr, DIRECTLINK_TRANSPORT_ONION, 1, 0, 0, true);
        ASSERT_EQ(select_at(&tr, 2).selected, DIRECTLINK_TRANSPORT_ONION);
        ASSERT_EQ(select_at(&tr, 1).reason, DIRECTLINK_ROUTE_INVALID);
        ASSERT_EQ(directlink_route_select(&tr, NULL, &paired, 2).reason,
                  DIRECTLINK_ROUTE_POLICY_ONION_ONLY);
        ASSERT_EQ(directlink_route_select(&tr, &allowed, NULL, 2).policy_refusal,
                  DIRECTLINK_REFUSE_INVALID);
        const struct directlink_peer other = {.identity = {2}, .paired = true};
        ASSERT_EQ(directlink_route_select(&tr, &allowed, &other, 2).policy_refusal,
                  DIRECTLINK_REFUSE_INVALID);
        struct directlink_route_decision d = select_at(&tr, 60004);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_ALL_UNREACHABLE);
        ASSERT(!d.has_route);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_TCP, 60004, UINT64_MAX, 1, true);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_UDP, 60004, 100000, 0, true);
        ASSERT_EQ(select_at(&tr, 60004).selected, DIRECTLINK_TRANSPORT_DIRECT_UDP);
    } TEST_END;
    return failures;
}

int test_directlink_route(void)
{
    int failures = 0;
    failures += route_privacy();
    failures += route_ladder();
    failures += route_hysteresis();
    failures += route_backoff();
    failures += route_channel();
    failures += route_network();
    failures += route_invalid();
    return failures;
}
