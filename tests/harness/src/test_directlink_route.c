/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Directlink route selection with injected observations and monotonic time. */

#include "test/test_core.h"

#include "gamelink/directlink_route.h"
#include "gamelink/gamelink.h"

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

struct route_trace {
    unsigned switches;
    unsigned excess_ms;
    unsigned violations;
    unsigned recovery_ms;
    unsigned probes;
};

static void trace_spike(struct route_trace *trace)
{
    struct directlink_route_tracker tr;
    directlink_route_tracker_init(&tr, NULL, paired.identity);
    const enum directlink_transport udp = DIRECTLINK_TRANSPORT_DIRECT_UDP;
    const enum directlink_transport tcp = DIRECTLINK_TRANSPORT_DIRECT_TCP;
    observe(&tr, udp, 1, 20000, 0, true);
    (void)select_at(&tr, 1);
    for (unsigned i = 0; i < 60; i++) {
        uint64_t now = 10001 + i * 1000;
        unsigned latency = i == 0 ? 500 : 19 + i % 3;
        observe(&tr, udp, now, latency * 1000, 0, true);
        observe(&tr, tcp, now, 45000, 0, true);
        struct directlink_route_decision d = select_at(&tr, now);
        trace->switches += d.switched;
        unsigned actual = d.selected == udp ? latency : 45;
        trace->excess_ms += actual - (latency < 45 ? latency : 45);
    }
}

static void trace_recovery(struct route_trace *trace)
{
    struct directlink_route_tracker tr;
    directlink_route_tracker_init(&tr, NULL, paired.identity);
    const enum directlink_transport udp = DIRECTLINK_TRANSPORT_DIRECT_UDP;
    const enum directlink_transport relay = DIRECTLINK_TRANSPORT_RELAY;
    observe(&tr, udp, 0, 10000, 0, true);
    (void)select_at(&tr, 0);
    directlink_route_record_failure(&tr, udp, 1);
    for (unsigned elapsed = 0; elapsed <= 65000; elapsed += 1000) {
        uint64_t now = 1 + elapsed;
        observe(&tr, relay, now, 60000, 0, true);
        struct directlink_route_decision d = select_at(&tr, now);
        if (d.probe_due && d.probe_transport == udp) {
            struct directlink_route_sample result = {
                .available = true, .reachable = true, .rtt_us = 10000,
                .observed_at_ms = now, .generation = d.probe_generation,
            };
            trace->probes++;
            directlink_route_record_sample(&tr, udp, &result);
            d = select_at(&tr, now);
        }
        if (d.selected == udp) {
            trace->recovery_ms = elapsed;
            return;
        }
    }
}

static void trace_refusals(struct route_trace *trace)
{
    const struct directlink_policy onion = {.onion_only = true};
    struct directlink_route_tracker tr;
    directlink_route_tracker_init(&tr, NULL, paired.identity);
    observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_UDP, 1, 0, 0, false);
    observe(&tr, DIRECTLINK_TRANSPORT_RELAY, 1, 20000, 0, true);
    struct directlink_route_decision probe = select_at(&tr, 1);
    for (unsigned i = 2; i < 102; i++) {
        if (i == 50)
            directlink_route_on_network_change(&tr, i);
        struct directlink_route_sample result = {
            .available = true, .reachable = true, .rtt_us = 1000,
            .observed_at_ms = i, .generation = probe.probe_generation,
        };
        directlink_route_record_sample(&tr, DIRECTLINK_TRANSPORT_DIRECT_UDP, &result);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_TCP, i, 2000, 0, true);
        observe(&tr, DIRECTLINK_TRANSPORT_RELAY, i, 3000, 0, true);
        observe(&tr, DIRECTLINK_TRANSPORT_ONION, i, 90000, 0, i % 2 == 0);
        struct directlink_route_decision d = directlink_route_select(&tr, &onion, &paired, i);
        if (d.selected != (i % 2 ? DIRECTLINK_TRANSPORT_COUNT : DIRECTLINK_TRANSPORT_ONION) ||
            d.probe_due || d.probe_generation || d.policy_refusal != DIRECTLINK_REFUSE_ONION_ONLY)
            trace->violations++;
    }
}

static int route_simulation(void)
{
    int failures = 0;
    TEST_CASE("directlink route: isolated spike, confirmed recovery and policy replay") {
        struct route_trace trace = {0};
        trace_spike(&trace);
        trace_recovery(&trace);
        trace_refusals(&trace);
        ASSERT_EQ(trace.switches, 0u);
        ASSERT_EQ(trace.excess_ms, 455u);
        ASSERT_EQ(trace.recovery_ms, 10000u);
        ASSERT_EQ(trace.probes, 3u);
        ASSERT_EQ(trace.violations, 0u);
    } TEST_END;
    return failures;
}

static int route_loss_sequence(void)
{
    int failures = 0;
    TEST_CASE("directlink route: loss ladder and interrupted direct recovery") {
        struct directlink_route_tracker tr;
        directlink_route_tracker_init(&tr, NULL, paired.identity);
        const enum directlink_transport udp = DIRECTLINK_TRANSPORT_DIRECT_UDP;
        const enum directlink_transport relay = DIRECTLINK_TRANSPORT_RELAY;
        const enum directlink_transport onion = DIRECTLINK_TRANSPORT_ONION;
        observe(&tr, udp, 1, 10000, 0, true);
        observe(&tr, relay, 1, 50000, 0, true);
        observe(&tr, onion, 1, 90000, 0, true);
        ASSERT_EQ(select_at(&tr, 1).selected, udp);
        observe(&tr, udp, 2, 10000, 800, true);
        ASSERT_EQ(select_at(&tr, 2).selected, relay);
        observe(&tr, relay, 3, 50000, 900, true);
        ASSERT_EQ(select_at(&tr, 3).selected, onion);
        for (unsigned i = 0; i < 30; i++) {
            observe(&tr, udp, 10004 + i, 10000, i % 2 ? 600 : 0, true);
            ASSERT_EQ(select_at(&tr, 10004 + i).selected, onion);
        }
        for (unsigned i = 0; i < 3; i++) {
            observe(&tr, udp, 10034 + i, 10000, 0, true);
            ASSERT_EQ(select_at(&tr, 10034 + i).selected, i == 2 ? udp : onion);
        }
    } TEST_END;
    return failures;
}

static int route_clock_edges(void)
{
    int failures = 0;
    TEST_CASE("directlink route: sleep from zero and expired ping evidence") {
        struct directlink_route_tracker tr;
        directlink_route_tracker_init(&tr, NULL, paired.identity);
        const enum directlink_transport tcp = DIRECTLINK_TRANSPORT_DIRECT_TCP;
        observe(&tr, tcp, 0, 1000, 0, true);
        observe(&tr, DIRECTLINK_TRANSPORT_ONION, 0, 90000, 0, true);
        ASSERT_EQ(select_at(&tr, 0).selected, tcp);
        ASSERT_EQ(select_at(&tr, 30000).selected, DIRECTLINK_TRANSPORT_ONION);
        ASSERT_EQ(select_at(&tr, 29999).reason, DIRECTLINK_ROUTE_INVALID);
        struct directlink_route_sample ping = {
            .available = true, .reachable = true, .rtt_us = 1000,
            .observed_at_ms = 60002, .rtt_observed_at_ms = 1,
        };
        directlink_route_refresh_sample(&tr, tcp, &ping);
        ASSERT_EQ(tr.candidates[tcp].sample.rtt_us, DIRECTLINK_ROUTE_RTT_UNKNOWN);
        ASSERT_EQ(tr.candidates[tcp].confidence, 0u);
    } TEST_END;
    return failures;
}

static int route_ping_expiry(void)
{
    int failures = 0;
    TEST_CASE("directlink route: refresh cannot extend ping lifetime") {
        struct directlink_route_tracker tr;
        directlink_route_tracker_init(&tr, NULL, paired.identity);
        const enum directlink_transport tcp = DIRECTLINK_TRANSPORT_DIRECT_TCP;
        const uint64_t now = tr.config.stale_after_ms;
        struct directlink_route_sample ping = {
            .available = true, .reachable = true, .rtt_us = 1000,
            .observed_at_ms = now, .rtt_observed_at_ms = 1,
        };
        directlink_route_refresh_sample(&tr, tcp, &ping);
        observe(&tr, DIRECTLINK_TRANSPORT_ONION, now, 90000, 0, true);
        ASSERT_EQ(select_at(&tr, now + 1).selected, tcp);
        ASSERT_EQ(select_at(&tr, now + 2).selected, DIRECTLINK_TRANSPORT_ONION);
    } TEST_END;
    return failures;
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
        for (uint64_t now = 10002; now < 10100; now++)
            observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_TCP, now, 25000, 100, true);
        ASSERT_EQ(select_at(&tr, 10100).selected, DIRECTLINK_TRANSPORT_DIRECT_TCP);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_TCP, 10101, 1000, 501, true);
        ASSERT_EQ(select_at(&tr, 10101).selected, DIRECTLINK_TRANSPORT_DIRECT_UDP);
        observe(&tr, DIRECTLINK_TRANSPORT_DIRECT_UDP, 10102, 0, 0, false);
        ASSERT_EQ(select_at(&tr, 10102).selected, DIRECTLINK_TRANSPORT_DIRECT_TCP);
    } TEST_END;
    return failures;
}

static int route_transport_rtt(void)
{
    int failures = 0;
    TEST_CASE("directlink route: compare measured transport RTT and ignore unknown RTT") {
        struct directlink_route_config cfg;
        directlink_route_config_default(&cfg);
        cfg.compare_transport_rtt = true;
        struct directlink_route_tracker tr;
        directlink_route_tracker_init(&tr, &cfg, paired.identity);
        const enum directlink_transport tcp = DIRECTLINK_TRANSPORT_DIRECT_TCP;
        const enum directlink_transport onion = DIRECTLINK_TRANSPORT_ONION;
        observe(&tr, tcp, 1, DIRECTLINK_ROUTE_RTT_UNKNOWN, 0, true);
        observe(&tr, onion, 1, 30000, 0, true);
        ASSERT_EQ(select_at(&tr, 1).selected, tcp);
        observe(&tr, tcp, 2, 100000, 0, true);
        ASSERT_EQ(select_at(&tr, 2).reason, DIRECTLINK_ROUTE_HYSTERESIS_HOLD);
        for (uint64_t now = 3; now <= 5; now++)
            observe(&tr, onion, now, 30000, 0, true);
        ASSERT_EQ(select_at(&tr, 10001).selected, onion);
        observe(&tr, onion, 19999, DIRECTLINK_ROUTE_RTT_UNKNOWN, 0, true);
        for (uint64_t now = 19999; now <= 20001; now++)
            observe(&tr, tcp, now, 100000, 0, true);
        ASSERT_EQ(select_at(&tr, 20001).selected, tcp);
        for (uint64_t now = 29999; now <= 30001; now++)
            observe(&tr, onion, now, 0, 0, true);
        ASSERT_EQ(select_at(&tr, 30001).selected, onion);
    } TEST_END;
    return failures;
}

static int route_ewma(void)
{
    int failures = 0;
    TEST_CASE("directlink route: bounded RTT, jitter and loss estimates rank paths") {
        const enum directlink_transport udp = DIRECTLINK_TRANSPORT_DIRECT_UDP;
        const enum directlink_transport tcp = DIRECTLINK_TRANSPORT_DIRECT_TCP;
        struct directlink_route_tracker tr;
        directlink_route_tracker_init(&tr, NULL, paired.identity);
        observe(&tr, udp, 1, 80000, 0, true);
        observe(&tr, udp, 2, 96000, 400, true);
        ASSERT_EQ(tr.candidates[udp].srtt_us, UINT64_C(82000));
        ASSERT_EQ(tr.candidates[udp].jitter_us, UINT64_C(1000));
        ASSERT_EQ(tr.candidates[udp].smoothed_loss_x100, 50u);
        observe(&tr, udp, 2, 96000, 400, true);
        ASSERT_EQ(tr.candidates[udp].confidence, 2u);
        for (uint64_t now = 3; now <= 300; now++)
            observe(&tr, udp, now, 96000, 400, true);
        ASSERT(tr.candidates[udp].srtt_us >= UINT64_C(95993));
        ASSERT(tr.candidates[udp].jitter_us <= UINT64_C(22));
        ASSERT(tr.candidates[udp].smoothed_loss_x100 >= 393u);
        ASSERT_EQ(tr.candidates[udp].confidence, UINT8_MAX);
        /* 4% loss at 96 ms costs about 7.7 ms. */
        observe(&tr, tcp, 300, 103000, 0, true);
        ASSERT_EQ(select_at(&tr, 300).selected, tcp);

        directlink_route_tracker_init(&tr, NULL, paired.identity);
        observe(&tr, udp, 1, 1000, 400, true);
        observe(&tr, tcp, 1, 2000, 0, true);
        ASSERT_EQ(select_at(&tr, 1).selected, tcp);
        directlink_route_tracker_init(&tr, NULL, paired.identity);
        observe(&tr, udp, 1, UINT64_MAX - 1, 10000, true);
        observe(&tr, tcp, 1, UINT64_MAX - 2, 10000, true);
        ASSERT_EQ(select_at(&tr, 1).selected, udp);
    } TEST_END;
    return failures;
}

static int route_confirm_challenger(void)
{
    int failures = 0;
    TEST_CASE("directlink route: fresh sequential wins and dwell gate healthy migration") {
        const enum directlink_transport udp = DIRECTLINK_TRANSPORT_DIRECT_UDP;
        const enum directlink_transport tcp = DIRECTLINK_TRANSPORT_DIRECT_TCP;
        struct directlink_route_config cfg;
        directlink_route_config_default(&cfg);
        cfg.min_hold_ms = 10;
        for (unsigned absolute_margin = 0; absolute_margin <= 1; absolute_margin++) {
            cfg.switch_margin_us = absolute_margin ? 20000 : 1000;
            struct directlink_route_tracker tr;
            directlink_route_tracker_init(&tr, &cfg, paired.identity);
            observe(&tr, udp, 1, 100000, 0, true);
            ASSERT_EQ(select_at(&tr, 1).selected, udp);
            for (uint64_t now = 2; now < 5; now++)
                observe(&tr, tcp, now, absolute_margin ? 81000 : 86000, 0, true);
            ASSERT_EQ(select_at(&tr, 11).selected, udp);
            ASSERT_EQ(tr.candidates[tcp].improving_samples, 0u);

            /* A hard outage discards the old estimates and restarts the streak. */
            observe(&tr, tcp, 12, 0, 0, false);
            observe(&tr, tcp, 13, 70000, 0, true);
            observe(&tr, tcp, 13, 70000, 0, true);
            ASSERT_EQ(select_at(&tr, 13).selected, udp);
            ASSERT_EQ(select_at(&tr, 14).selected, udp);
            observe(&tr, tcp, 14, 70000, 0, true);
            ASSERT_EQ(select_at(&tr, 14).selected, udp);
            observe(&tr, tcp, 15, 500000, 0, true);
            ASSERT_EQ(tr.candidates[tcp].improving_samples, 0u);
            ASSERT_EQ(select_at(&tr, 15).selected, udp);
            observe(&tr, tcp, 16, 0, 0, false);
            observe(&tr, tcp, 17, 70000, 0, true);
            observe(&tr, tcp, 18, 70000, 0, true);
            ASSERT_EQ(select_at(&tr, 18).selected, udp);
            observe(&tr, tcp, 19, 70000, 0, true);
            ASSERT_EQ(select_at(&tr, 19).selected, tcp);
            directlink_route_record_failure(&tr, tcp, 20);
            ASSERT_EQ(select_at(&tr, 20).selected, udp);
        }

        struct directlink_route_tracker tr;
        cfg.confirmation_samples = 2;
        directlink_route_tracker_init(&tr, &cfg, paired.identity);
        observe(&tr, udp, 1, 100000, 0, true);
        ASSERT_EQ(select_at(&tr, 1).selected, udp);
        observe(&tr, tcp, 2, 70000, 0, true);
        observe(&tr, tcp, 3, 70000, 0, true);
        ASSERT_EQ(select_at(&tr, 10).selected, udp);
        ASSERT_EQ(select_at(&tr, 11).selected, tcp);
    } TEST_END;
    return failures;
}

static int route_refresh_confirmation(void)
{
    int failures = 0;
    TEST_CASE("directlink route: session refreshes require a margin and fresh consecutive wins") {
        const enum directlink_transport tcp = DIRECTLINK_TRANSPORT_DIRECT_TCP;
        const enum directlink_transport onion = DIRECTLINK_TRANSPORT_ONION;
        struct directlink_route_config cfg;
        directlink_route_config_default(&cfg);
        cfg.compare_transport_rtt = true;
        cfg.min_hold_ms = 0;
        struct directlink_route_tracker tr;
        directlink_route_tracker_init(&tr, &cfg, paired.identity);
        struct directlink_route_sample sample = {
            .available = true, .reachable = true, .rtt_us = 200000, .observed_at_ms = 1,
        };
        directlink_route_refresh_sample(&tr, tcp, &sample);
        ASSERT_EQ(select_at(&tr, 1).selected, tcp);

        /* 20 ms clears the 15 ms floor but falls short of a 15% win. */
        sample.rtt_us = 180000;
        for (uint64_t now = 2; now <= 4; now++) {
            sample.observed_at_ms = now;
            directlink_route_refresh_sample(&tr, onion, &sample);
            ASSERT_EQ(select_at(&tr, now).selected, tcp);
        }
        ASSERT_EQ(tr.candidates[onion].improving_samples, 0u);

        sample.rtt_us = 170000;
        sample.rtt_observed_at_ms = 5;
        for (uint64_t now = 5; now <= 7; now++) {
            sample.observed_at_ms = now;
            directlink_route_refresh_sample(&tr, onion, &sample);
            ASSERT_EQ(select_at(&tr, now).selected, tcp);
        }
        ASSERT_EQ(tr.candidates[onion].improving_samples, 1u);
        sample.observed_at_ms = sample.rtt_observed_at_ms = 8;
        directlink_route_refresh_sample(&tr, onion, &sample);
        ASSERT_EQ(select_at(&tr, 8).selected, tcp);
        sample.rtt_us = 180000;
        sample.observed_at_ms = sample.rtt_observed_at_ms = 9;
        directlink_route_refresh_sample(&tr, onion, &sample);
        ASSERT_EQ(select_at(&tr, 9).selected, tcp);
        ASSERT_EQ(tr.candidates[onion].improving_samples, 0u);
        sample.rtt_us = 170000;
        for (uint64_t now = 10; now <= 12; now++) {
            sample.observed_at_ms = sample.rtt_observed_at_ms = now;
            directlink_route_refresh_sample(&tr, onion, &sample);
            ASSERT_EQ(select_at(&tr, now).selected, now < 12 ? tcp : onion);
        }
    } TEST_END;
    return failures;
}

static int route_ladder_confirmation(void)
{
    int failures = 0;
    TEST_CASE("directlink route: incomparable paths recover by transport preference") {
        const enum directlink_transport tcp = DIRECTLINK_TRANSPORT_DIRECT_TCP;
        const enum directlink_transport onion = DIRECTLINK_TRANSPORT_ONION;
        const struct {
            bool compare_rtt;
            uint64_t onion_rtt;
            uint64_t tcp_rtt;
        } cases[] = {
            {false, DIRECTLINK_ROUTE_RTT_UNKNOWN, 300000},
            {false, 1000, 300000},
            {true, DIRECTLINK_ROUTE_RTT_UNKNOWN, 300000},
            {true, 1000, DIRECTLINK_ROUTE_RTT_UNKNOWN},
        };
        struct directlink_route_config cfg;
        directlink_route_config_default(&cfg);
        cfg.min_hold_ms = 10;
        cfg.switch_margin_us = UINT64_MAX;
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            cfg.compare_transport_rtt = cases[i].compare_rtt;
            struct directlink_route_tracker tr;
            directlink_route_tracker_init(&tr, &cfg, paired.identity);
            observe(&tr, onion, 1, cases[i].onion_rtt, 0, true);
            ASSERT_EQ(select_at(&tr, 1).selected, onion);
            observe(&tr, tcp, 2, cases[i].tcp_rtt, 0, true);
            observe(&tr, tcp, 3, cases[i].tcp_rtt, 0, true);
            ASSERT_EQ(select_at(&tr, 3).selected, onion);
            ASSERT_EQ(select_at(&tr, 11).selected, onion);
            observe(&tr, tcp, 12, cases[i].tcp_rtt, 0, true);
            ASSERT_EQ(tr.candidates[tcp].validation, DIRECTLINK_ROUTE_VALIDATED);
            ASSERT_EQ(select_at(&tr, 12).reason, DIRECTLINK_ROUTE_RECOVERED_DIRECT);
        }
    } TEST_END;
    return failures;
}

static int route_probe_validation(void)
{
    int failures = 0;
    TEST_CASE("directlink route: migration requires fresh generation-bound validation") {
        const enum directlink_transport udp = DIRECTLINK_TRANSPORT_DIRECT_UDP;
        const enum directlink_transport tcp = DIRECTLINK_TRANSPORT_DIRECT_TCP;
        const enum directlink_transport onion = DIRECTLINK_TRANSPORT_ONION;
        struct directlink_route_config cfg;
        directlink_route_config_default(&cfg);
        cfg.min_hold_ms = 0;
        cfg.direct_upgrade_probe_ms = 10;
        struct directlink_route_tracker tr;
        directlink_route_tracker_init(&tr, &cfg, paired.identity);
        observe(&tr, udp, 1, 100000, 0, true);
        observe(&tr, onion, 1, 300000, 0, true);
        uint64_t route_generation = select_at(&tr, 1).route_generation;
        struct directlink_route_sample hint = {
            .available = true, .reachable = true, .rtt_us = 1000,
            .observed_at_ms = 2, .requires_validation = true,
        };
        directlink_route_record_sample(&tr, tcp, &hint);
        ASSERT_EQ(tr.candidates[tcp].validation, DIRECTLINK_ROUTE_UNVALIDATED);
        struct directlink_route_decision d = select_at(&tr, 2);
        ASSERT_EQ(d.selected, udp);
        ASSERT_EQ(d.route_generation, route_generation);
        ASSERT(d.probe_due && d.probe_generation != 0);
        ASSERT_EQ(d.probe_transport, tcp);
        ASSERT_EQ(tr.candidates[tcp].validation, DIRECTLINK_ROUTE_VALIDATING);
        uint64_t stale_generation = d.probe_generation;
        observe(&tr, tcp, 3, 1000, 0, true);
        d = select_at(&tr, 12);
        ASSERT_EQ(d.selected, udp);
        ASSERT(d.probe_due && d.probe_generation > stale_generation);
        struct directlink_route_sample result = {
            .available = true, .reachable = true, .rtt_us = 5000,
            .observed_at_ms = 13, .generation = d.probe_generation,
        };
        const struct gamelink_stats baseline = {.pings_sent = 1, .pongs_recv = 1};
        struct gamelink link = {
            .rtt_us = 5000, .stats = baseline,
        };
        d = gamelink_probe_update_route_generation(&tr, &link, tcp, NULL, &allowed,
                                                   &paired, 13, result.generation);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_INVALID);
        ASSERT_EQ(tr.candidates[tcp].validation, DIRECTLINK_ROUTE_VALIDATING);
        ASSERT_EQ(tr.candidates[tcp].probe_generation, result.generation);

        struct directlink_route_tracker no_pong = tr;
        d = gamelink_probe_update_route_generation(&no_pong, &link, tcp, &baseline,
                                                   &allowed, &paired, 13, result.generation);
        ASSERT_EQ(d.selected, udp);
        ASSERT_EQ(no_pong.candidates[tcp].validation, DIRECTLINK_ROUTE_UNVALIDATED);

        link.stats.pings_sent++;
        link.stats.pongs_recv++;
        d = gamelink_probe_update_route_generation(&tr, &link, tcp, &baseline, &allowed,
                                                   &paired, 13, result.generation);
        ASSERT_EQ(tr.candidates[tcp].validation, DIRECTLINK_ROUTE_VALIDATED);
        ASSERT_EQ(d.selected, udp);
        struct directlink_route_sample stale = result;
        stale.generation = stale_generation;
        stale.observed_at_ms = 14;
        stale.reachable = false;
        directlink_route_record_sample(&tr, tcp, &stale);
        ASSERT_EQ(tr.candidates[tcp].sample.observed_at_ms, UINT64_C(13));
        ASSERT_EQ(tr.candidates[tcp].validation, DIRECTLINK_ROUTE_VALIDATED);
        result.observed_at_ms = 14;
        directlink_route_record_sample(&tr, tcp, &result);
        ASSERT_EQ(select_at(&tr, 14).selected, udp);
        ASSERT_EQ(tr.candidates[tcp].improving_samples, 1u);
        d = select_at(&tr, 22);
        ASSERT(d.probe_due && d.probe_generation > result.generation);
        result.generation = d.probe_generation;
        result.observed_at_ms = 23;
        directlink_route_record_sample(&tr, tcp, &result);
        ASSERT_EQ(select_at(&tr, 23).selected, udp);
        d = select_at(&tr, 32);
        ASSERT(d.probe_due && d.probe_generation > result.generation);
        result.generation = d.probe_generation;
        result.observed_at_ms = 33;
        directlink_route_record_sample(&tr, tcp, &result);
        d = select_at(&tr, 33);
        ASSERT_EQ(d.selected, tcp);
        ASSERT(d.switched && d.route_generation > route_generation);
        result.observed_at_ms = 34;
        result.reachable = false;
        directlink_route_record_sample(&tr, tcp, &result);
        ASSERT_EQ(select_at(&tr, 34).selected, tcp);

        struct directlink_route_tracker outage = tr;
        observe(&outage, tcp, 34, 0, 10000, false);
        ASSERT_EQ(select_at(&outage, 34).selected, udp);

        const struct directlink_policy off = {0};
        d = directlink_route_select(&tr, &off, &paired, 34);
        ASSERT_EQ(d.selected, onion);
        ASSERT_EQ(d.policy_refusal, DIRECTLINK_REFUSE_SCOPE_OFF);
        ASSERT(!d.probe_due && !d.probe_generation);
        ASSERT_EQ(d.probe_transport, DIRECTLINK_TRANSPORT_COUNT);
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
        observe(&tr, DIRECTLINK_TRANSPORT_RELAY, 1, 30000, 0, true);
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
        ASSERT_EQ(select_at(&tr, due + 1).selected, DIRECTLINK_TRANSPORT_RELAY);
        observe(&tr, udp, due + 2, 1000, 0, true);
        ASSERT_EQ(select_at(&tr, due + 2).selected, DIRECTLINK_TRANSPORT_RELAY);
        observe(&tr, udp, due + 3, 1000, 0, true);
        ASSERT_EQ(select_at(&tr, due + 3).reason, DIRECTLINK_ROUTE_RECOVERED_DIRECT);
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
            for (uint64_t step = 0; step < 3; step++)
                observe(&tr, udp, now + step, 1000, 0, true);
            ASSERT_EQ(select_at(&tr, now + 2).reason, DIRECTLINK_ROUTE_RECOVERED_DIRECT);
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

/* In-process loopback. Each accepted send moves the shared clock one
 * millisecond, so a ping and its pong are a 2 ms round trip. */
#define ROUTE_LOOP_CAP 4u

struct route_ticks {
    int64_t ns;
};

struct route_loop_slot {
    uint8_t bytes[GAMELINK_MAX_DATAGRAM];
    size_t len;
    uint8_t addr[4];
    uint16_t port;
};

struct route_loop_q {
    struct route_loop_slot slot[ROUTE_LOOP_CAP];
    size_t head;
    size_t count;
};

struct route_loop_end {
    struct route_loop_q *rx;
    struct route_loop_q *tx;
    struct route_ticks *clock;
    uint8_t self_addr[4];
    uint16_t self_port;
    uint32_t sent;
    uint32_t drop_nth; /* 1-based send to accept and discard; 0 keeps all */
    bool blackhole;
};

static int64_t route_ticks_ns(void *self)
{
    return ((struct route_ticks *)self)->ns;
}

static int64_t route_ticks_wall(void *self)
{
    return ((struct route_ticks *)self)->ns / INT64_C(1000000);
}

static int route_loop_send(void *ctx, const uint8_t addr[4], uint16_t port,
                           const void *data, size_t len)
{
    struct route_loop_end *end = ctx;
    struct route_loop_q *q;
    struct route_loop_slot *slot;
    (void)addr;
    (void)port;
    if (!end || !end->tx || !data || len > GAMELINK_MAX_DATAGRAM ||
        len > (size_t)INT_MAX)
        return -1;
    end->sent++;
    if (end->clock)
        end->clock->ns += INT64_C(1000000);
    if (end->blackhole || (end->drop_nth != 0u && end->sent == end->drop_nth))
        return (int)len;
    q = end->tx;
    if (q->count >= ROUTE_LOOP_CAP)
        return -1;
    slot = &q->slot[(q->head + q->count) % ROUTE_LOOP_CAP];
    memcpy(slot->bytes, data, len);
    slot->len = len;
    memcpy(slot->addr, end->self_addr, sizeof slot->addr);
    slot->port = end->self_port;
    q->count++;
    return (int)len;
}

static int route_loop_recv(void *ctx, void *data, size_t cap, uint8_t addr[4],
                           uint16_t *port)
{
    struct route_loop_end *end = ctx;
    struct route_loop_q *q;
    struct route_loop_slot *slot;
    size_t n;
    if (!end || !end->rx || !data || !addr || !port)
        return 0;
    q = end->rx;
    if (q->count == 0u)
        return 0;
    slot = &q->slot[q->head];
    n = slot->len;
    if (n > cap)
        return 0;
    memcpy(data, slot->bytes, n);
    memcpy(addr, slot->addr, sizeof slot->addr);
    *port = slot->port;
    q->head = (q->head + 1u) % ROUTE_LOOP_CAP;
    q->count--;
    return (int)n;
}

static void route_arm(struct gamelink *link, uint64_t rtt_us, uint64_t pings,
                      uint64_t pongs)
{
    memset(link, 0, sizeof *link);
    link->socket = -1;
    link->rtt_us = rtt_us;
    link->stats.rtt_us = rtt_us;
    link->stats.pings_sent = pings;
    link->stats.pongs_recv = pongs;
}

struct route_live {
    struct route_ticks ticks;
    clock_iface_t clock;
    struct route_loop_q to_a;
    struct route_loop_q to_b;
    struct route_loop_end end_a;
    struct route_loop_end end_b;
};

/* One open pair. The blackhole flag stays on the same ends, so a later probe
 * round does not reopen the session or zero its counters. */
static bool route_live_open(struct route_live *live, struct gamelink *a,
                            struct gamelink *b)
{
    static const uint8_t material[32] = {9, 8, 7, 6, 5, 4, 3, 2};
    static const uint8_t addr_a[4] = {127, 0, 0, 1};
    static const uint8_t addr_b[4] = {127, 0, 0, 2};
    struct gamelink_ops ops_a;
    struct gamelink_ops ops_b;
    if (!live || !a || !b)
        return false;
    memset(live, 0, sizeof *live);
    live->end_a.rx = &live->to_a;
    live->end_a.tx = &live->to_b;
    live->end_a.clock = &live->ticks;
    live->end_a.self_port = 1;
    live->end_b.rx = &live->to_b;
    live->end_b.tx = &live->to_a;
    live->end_b.clock = &live->ticks;
    live->end_b.self_port = 2;
    memcpy(live->end_a.self_addr, addr_a, sizeof live->end_a.self_addr);
    memcpy(live->end_b.self_addr, addr_b, sizeof live->end_b.self_addr);
    live->clock = (clock_iface_t){.now_monotonic_ns = route_ticks_ns,
                                  .now_wall_ms = route_ticks_wall,
                                  .self = &live->ticks};
    ops_a = (struct gamelink_ops){.send = route_loop_send, .recv = route_loop_recv, .ctx = &live->end_a};
    ops_b = (struct gamelink_ops){.send = route_loop_send, .recv = route_loop_recv, .ctx = &live->end_b};
    if (gamelink_open_ops(a, material, sizeof material, true, addr_b, 2, &ops_a,
                          &live->clock) != GAMELINK_OK)
        return false;
    if (gamelink_open_ops(b, material, sizeof material, false, addr_a, 1, &ops_b,
                          &live->clock) != GAMELINK_OK)
        return false;
    return true;
}

static bool route_probe_pair(struct route_live *live, struct gamelink *a, struct gamelink *b,
                             uint32_t drop_nth, bool blackhole, size_t rounds,
                             size_t *pongs)
{
    if (!pongs || !route_live_open(live, a, b))
        return false;
    live->end_a.drop_nth = drop_nth;
    live->end_a.blackhole = blackhole;
    *pongs = gamelink_probe_run(a, b, rounds, 0);
    return true;
}

static bool route_sample_loss(const struct gamelink_stats *stats, uint32_t loss,
                              bool reachable, uint64_t rtt)
{
    struct directlink_route_sample sample;
    if (!gamelink_stats_to_route_sample(stats, NULL, DIRECTLINK_TRANSPORT_DIRECT_UDP, 1,
                                        &sample))
        return false;
    return sample.available && sample.reachable == reachable &&
           sample.loss_pct_x100 == loss && sample.rtt_us == rtt &&
           sample.observed_at_ms == UINT64_C(1);
}

static int route_bridge_invalid(void)
{
    int failures = 0;
    TEST_CASE("directlink route: live sample bridge fails closed") {
        struct gamelink_stats stats = {.pings_sent = 1, .pongs_recv = 1, .rtt_us = 5};
        struct gamelink_stats after = {.pings_sent = 1, .pongs_recv = 1, .rtt_us = 5};
        struct gamelink_stats back = {.pings_sent = 2, .pongs_recv = 1};
        struct directlink_route_sample sample;
        struct directlink_route_tracker tr;
        struct gamelink link;
        struct directlink_route_decision d;
        memset(&sample, 0xa5, sizeof sample);
        ASSERT(!gamelink_stats_to_route_sample(NULL, NULL, DIRECTLINK_TRANSPORT_DIRECT_UDP,
                                               1, &sample));
        ASSERT(!sample.available && !sample.reachable);
        ASSERT_EQ(sample.rtt_us, UINT64_C(0));
        ASSERT_EQ(sample.loss_pct_x100, 0u);
        ASSERT_EQ(sample.observed_at_ms, UINT64_C(0));
        ASSERT(!gamelink_stats_to_route_sample(&stats, NULL, DIRECTLINK_TRANSPORT_DIRECT_UDP,
                                               1, NULL));
        memset(&sample, 0xa5, sizeof sample);
        ASSERT(!gamelink_stats_to_route_sample(
            &stats, NULL, DIRECTLINK_TRANSPORT_COUNT, 1, &sample));
        ASSERT_EQ(sample.observed_at_ms, UINT64_C(0));
        memset(&sample, 0xa5, sizeof sample);
        ASSERT(!gamelink_stats_to_route_sample(
            &stats, NULL, (enum directlink_transport)-1, 1, &sample));
        ASSERT(!sample.available);
        ASSERT(!gamelink_stats_to_route_sample(&stats, NULL, DIRECTLINK_TRANSPORT_ONION,
                                               0, &sample));
        memset(&sample, 0xa5, sizeof sample);
        ASSERT(!gamelink_stats_to_route_sample(&after, &back,
                                               DIRECTLINK_TRANSPORT_DIRECT_UDP,
                                               1, &sample));
        ASSERT(!sample.available && !sample.reachable);
        ASSERT_EQ(sample.rtt_us, UINT64_C(0));
        ASSERT_EQ(sample.loss_pct_x100, 0u);
        back = (struct gamelink_stats){.pings_sent = 1, .pongs_recv = 2};
        memset(&sample, 0xa5, sizeof sample);
        ASSERT(!gamelink_stats_to_route_sample(&after, &back,
                                               DIRECTLINK_TRANSPORT_DIRECT_UDP,
                                               1, &sample));
        ASSERT(!sample.available);
        directlink_route_tracker_init(&tr, NULL, paired.identity);
        route_arm(&link, 1000, 1, 1);
        d = gamelink_probe_update_route(NULL, &link, DIRECTLINK_TRANSPORT_DIRECT_UDP,
                                        NULL, &allowed, &paired, 1);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_INVALID);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_COUNT);
        ASSERT(!d.has_route);
        d = gamelink_probe_update_route(&tr, NULL, DIRECTLINK_TRANSPORT_DIRECT_UDP,
                                        NULL, &allowed, &paired, 1);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_INVALID);
        d = gamelink_probe_update_route(&tr, &link, DIRECTLINK_TRANSPORT_COUNT,
                                        NULL, &allowed, &paired, 1);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_INVALID);
        d = gamelink_probe_update_route(&tr, &link, DIRECTLINK_TRANSPORT_DIRECT_UDP,
                                        NULL, &allowed, &paired, 0);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_INVALID);
        ASSERT_EQ(tr.last_eval_ms, UINT64_C(0));
        ASSERT_EQ(tr.candidates[DIRECTLINK_TRANSPORT_DIRECT_UDP].consecutive_failures,
                  0u);
        ASSERT_EQ(tr.candidates[DIRECTLINK_TRANSPORT_DIRECT_UDP].sample.observed_at_ms,
                  UINT64_C(0));
        d = gamelink_probe_update_route(&tr, &link, DIRECTLINK_TRANSPORT_DIRECT_UDP,
                                        &back, &allowed, &paired, 1);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_INVALID);
        ASSERT_EQ(tr.candidates[DIRECTLINK_TRANSPORT_DIRECT_UDP].consecutive_failures,
                  0u);
        ASSERT_EQ(tr.candidates[DIRECTLINK_TRANSPORT_DIRECT_UDP].sample.observed_at_ms,
                  UINT64_C(0));
    } TEST_END;
    return failures;
}

static int route_bridge_ratios(void)
{
    int failures = 0;
    TEST_CASE("directlink route: probe loss is an exact percentage times 100") {
        struct gamelink_stats stats = {.pings_sent = 3, .pongs_recv = 1, .rtt_us = 1500};
        ASSERT(route_sample_loss(&stats, 6666u, true, 1500));
        stats = (struct gamelink_stats){.pings_sent = 4, .pongs_recv = 4, .rtt_us = 2000};
        ASSERT(route_sample_loss(&stats, 0u, true, 2000));
        stats = (struct gamelink_stats){.pings_sent = 2, .pongs_recv = 5, .rtt_us = 8};
        ASSERT(route_sample_loss(&stats, 0u, true, 8));
        stats = (struct gamelink_stats){.pings_sent = 8, .rtt_us = 40};
        ASSERT(route_sample_loss(&stats, 10000u, false, 40));
        stats = (struct gamelink_stats){.pings_sent = 0, .pongs_recv = 0, .loss_ppm = 250000};
        ASSERT(route_sample_loss(&stats, 2500u, false, 0));
        stats = (struct gamelink_stats){.pongs_recv = 2, .loss_ppm = 250000, .rtt_us = 9};
        ASSERT(route_sample_loss(&stats, 2500u, true, 9));
        stats = (struct gamelink_stats){.loss_ppm = 1000000};
        ASSERT(route_sample_loss(&stats, 10000u, false, 0));
        stats = (struct gamelink_stats){.pings_sent = UINT64_MAX,
                                        .pongs_recv = UINT64_MAX / 2u, .rtt_us = 1};
        ASSERT(route_sample_loss(&stats, 5000u, true, 1));
    } TEST_END;
    return failures;
}

static int route_bridge_live(void)
{
    int failures = 0;
    struct gamelink a = {.socket = -1};
    struct gamelink b = {.socket = -1};
    struct route_live live = {0};
    TEST_CASE("directlink route: a 1 ms probe selects udp only when direct is allowed") {
        struct directlink_policy off;
        struct directlink_route_tracker held;
        struct directlink_route_tracker open_tr;
        struct directlink_route_sample sample;
        struct directlink_route_decision d;
        struct gamelink slow;
        struct gamelink_stats stats;
        size_t pongs = 0;
        directlink_policy_default(&off);
        ASSERT_EQ(off.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET], DIRECTLINK_SETTING_OFF);
        ASSERT(route_probe_pair(&live, &a, &b, 0, false, 4, &pongs));
        ASSERT_EQ(pongs, (size_t)4);
        gamelink_stats(&a, &stats);
        ASSERT_EQ(stats.pings_sent, UINT64_C(4));
        ASSERT_EQ(stats.pongs_recv, UINT64_C(4));
        ASSERT_EQ(stats.rtt_us, UINT64_C(2000));
        ASSERT(gamelink_stats_to_route_sample(&stats, NULL, DIRECTLINK_TRANSPORT_DIRECT_UDP, 5,
                                              &sample));
        ASSERT(sample.available && sample.reachable);
        ASSERT_EQ(sample.rtt_us, UINT64_C(2000));
        ASSERT_EQ(sample.loss_pct_x100, 0u);
        ASSERT_EQ(sample.observed_at_ms, UINT64_C(5));

        directlink_route_tracker_init(&held, NULL, paired.identity);
        route_arm(&slow, UINT64_C(90000), 4, 4);
        d = gamelink_probe_update_route(&held, &slow, DIRECTLINK_TRANSPORT_ONION, NULL,
                                        &off, &paired, 1);
        ASSERT(d.has_route);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_ONION);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_POLICY_ONION_ONLY);
        d = gamelink_probe_update_route(&held, &a, DIRECTLINK_TRANSPORT_DIRECT_UDP, NULL,
                                        &off, &paired, 2);
        ASSERT(d.has_route && !d.probe_due);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_ONION);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_POLICY_ONION_ONLY);
        ASSERT_EQ(d.probe_transport, DIRECTLINK_TRANSPORT_COUNT);
        ASSERT_EQ(held.candidates[DIRECTLINK_TRANSPORT_DIRECT_UDP].sample.rtt_us,
                  UINT64_C(2000));
        ASSERT(held.candidates[DIRECTLINK_TRANSPORT_DIRECT_UDP].sample.reachable);

        directlink_route_tracker_init(&open_tr, NULL, paired.identity);
        d = gamelink_probe_update_route(&open_tr, &a, DIRECTLINK_TRANSPORT_DIRECT_UDP,
                                        NULL, &allowed, &paired, 1);
        ASSERT(d.has_route);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_DIRECT_UDP);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_SELECTED_DIRECT_UDP);
    } TEST_END;
    gamelink_close(&a);
    gamelink_close(&b);
    return failures;
}

static int route_bridge_failover(void)
{
    int failures = 0;
    struct gamelink a = {.socket = -1};
    struct gamelink b = {.socket = -1};
    struct route_live live = {0};
    TEST_CASE("directlink route: loss and a zero-pong outage fail over immediately") {
        struct directlink_route_config cfg;
        struct directlink_route_tracker tr;
        struct directlink_route_decision d;
        struct gamelink tcp;
        struct gamelink onion;
        struct gamelink_stats stats;
        enum directlink_transport udp = DIRECTLINK_TRANSPORT_DIRECT_UDP;
        size_t pongs = 0;
        directlink_route_config_default(&cfg);
        cfg.min_hold_ms = 0;
        directlink_route_tracker_init(&tr, &cfg, paired.identity);
        route_arm(&tcp, UINT64_C(40000), 4, 4);
        route_arm(&onion, UINT64_C(90000), 4, 4);
        d = gamelink_probe_update_route(&tr, &tcp, DIRECTLINK_TRANSPORT_DIRECT_TCP,
                                        NULL, &allowed, &paired, 1);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_DIRECT_TCP);
        d = gamelink_probe_update_route(&tr, &onion, DIRECTLINK_TRANSPORT_ONION,
                                        NULL, &allowed, &paired, 1);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_DIRECT_TCP);
        ASSERT(route_probe_pair(&live, &a, &b, 0, false, 4, &pongs));
        ASSERT_EQ(pongs, (size_t)4);
        d = gamelink_probe_update_route(&tr, &a, udp, NULL, &allowed, &paired, 2);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_DIRECT_TCP);
        for (uint64_t now = 3; now <= 4; now++) {
            gamelink_stats(&a, &stats);
            ASSERT_EQ(gamelink_probe_run(&a, &b, 1, 0), (size_t)1);
            d = gamelink_probe_update_route(&tr, &a, udp, &stats, &allowed, &paired, now);
        }
        ASSERT_EQ(d.selected, udp);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_SELECTED_DIRECT_UDP);
        gamelink_close(&a);
        gamelink_close(&b);

        ASSERT(route_probe_pair(&live, &a, &b, 0, true, 4, &pongs));
        ASSERT_EQ(pongs, (size_t)0);
        gamelink_stats(&a, &stats);
        ASSERT_EQ(stats.pings_sent, UINT64_C(4));
        ASSERT_EQ(stats.pongs_recv, UINT64_C(0));
        d = gamelink_probe_update_route(&tr, &a, udp, NULL, &allowed, &paired, 5);
        ASSERT_EQ(tr.candidates[udp].consecutive_failures, 1u);
        ASSERT(!tr.candidates[udp].sample.reachable);
        ASSERT_EQ(tr.candidates[udp].sample.loss_pct_x100, 10000u);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_DIRECT_TCP);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_SELECTED_DIRECT_TCP);
        gamelink_close(&a);
        gamelink_close(&b);

        ASSERT(route_probe_pair(&live, &a, &b, 4, false, 4, &pongs));
        ASSERT_EQ(pongs, (size_t)3);
        gamelink_stats(&a, &stats);
        ASSERT_EQ(stats.rtt_us, UINT64_C(2000));
        ASSERT(route_sample_loss(&stats, 2500u, true, 2000));
        d = gamelink_probe_update_route(&tr, &a, DIRECTLINK_TRANSPORT_DIRECT_TCP,
                                        NULL, &allowed, &paired, 6);
        ASSERT_EQ(tr.candidates[DIRECTLINK_TRANSPORT_DIRECT_TCP].consecutive_failures, 0u);
        ASSERT_EQ(tr.candidates[DIRECTLINK_TRANSPORT_DIRECT_TCP].sample.loss_pct_x100, 2500u);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_ONION);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_FALLBACK_ONION);
    } TEST_END;
    gamelink_close(&a);
    gamelink_close(&b);
    return failures;
}

static int route_bridge_dark(void)
{
    int failures = 0;
    struct gamelink a = {.socket = -1};
    struct gamelink b = {.socket = -1};
    struct route_live live = {0};
    TEST_CASE("directlink route: a dark window on the same link fails over") {
        struct directlink_route_config cfg;
        struct directlink_route_tracker tr;
        struct directlink_route_decision d;
        struct directlink_route_sample blind;
        struct gamelink tcp = {.socket = -1};
        struct gamelink_stats baseline;
        struct gamelink_stats stats;
        enum directlink_transport udp = DIRECTLINK_TRANSPORT_DIRECT_UDP;
        uint64_t session;
        size_t pongs;
        directlink_route_config_default(&cfg);
        cfg.min_hold_ms = 0;
        directlink_route_tracker_init(&tr, &cfg, paired.identity);
        route_arm(&tcp, UINT64_C(40000), 4, 4);
        d = gamelink_probe_update_route(&tr, &tcp, DIRECTLINK_TRANSPORT_DIRECT_TCP,
                                        NULL, &allowed, &paired, 1);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_DIRECT_TCP);
        ASSERT(route_live_open(&live, &a, &b));
        session = a.session_id;
        ASSERT(a.open);
        pongs = gamelink_probe_run(&a, &b, 4, 0);
        ASSERT_EQ(pongs, (size_t)4);
        d = gamelink_probe_update_route(&tr, &a, udp, NULL, &allowed, &paired, 2);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_DIRECT_TCP);
        for (uint64_t now = 3; now <= 4; now++) {
            gamelink_stats(&a, &baseline);
            ASSERT_EQ(gamelink_probe_run(&a, &b, 1, 0), (size_t)1);
            d = gamelink_probe_update_route(&tr, &a, udp, &baseline, &allowed, &paired, now);
        }
        ASSERT_EQ(d.selected, udp);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_SELECTED_DIRECT_UDP);
        ASSERT(tr.candidates[udp].sample.reachable);
        ASSERT_EQ(tr.candidates[udp].consecutive_failures, 0u);
        gamelink_stats(&a, &baseline);
        ASSERT(baseline.pongs_recv > UINT64_C(0));
        live.end_a.blackhole = true;
        pongs = gamelink_probe_run(&a, &b, 4, 0);
        ASSERT_EQ(pongs, (size_t)0);
        ASSERT(a.open);
        ASSERT_EQ(a.session_id, session);
        gamelink_stats(&a, &stats);
        ASSERT_EQ(stats.pongs_recv, baseline.pongs_recv);
        ASSERT(stats.pongs_recv > UINT64_C(0));
        ASSERT_EQ(stats.pings_sent, baseline.pings_sent + UINT64_C(4));
        ASSERT_EQ(stats.rtt_us, UINT64_C(2000));
        /* Cumulative pongs still look live. Only the window sees the outage. */
        ASSERT(gamelink_stats_to_route_sample(&stats, NULL, udp, 5, &blind));
        ASSERT(blind.reachable);
        d = gamelink_probe_update_route(&tr, &a, udp, &baseline, &allowed, &paired, 5);
        ASSERT(tr.candidates[udp].sample.available);
        ASSERT(!tr.candidates[udp].sample.reachable);
        ASSERT_EQ(tr.candidates[udp].sample.rtt_us, UINT64_C(0));
        ASSERT_EQ(tr.candidates[udp].sample.loss_pct_x100, 10000u);
        ASSERT_EQ(tr.candidates[udp].consecutive_failures, 1u);
        ASSERT(tr.candidates[udp].cooldown_until_ms > UINT64_C(5));
        ASSERT(tr.candidates[DIRECTLINK_TRANSPORT_DIRECT_TCP].sample.reachable);
        ASSERT_EQ(d.selected, DIRECTLINK_TRANSPORT_DIRECT_TCP);
        ASSERT_EQ(d.reason, DIRECTLINK_ROUTE_SELECTED_DIRECT_TCP);
        ASSERT(a.open);
        ASSERT_EQ(a.session_id, session);
    } TEST_END;
    gamelink_close(&a);
    gamelink_close(&b);
    return failures;
}

int test_directlink_route(void)
{
    int failures = 0;
    failures += route_simulation();
    failures += route_loss_sequence();
    failures += route_clock_edges();
    failures += route_ping_expiry();
    failures += route_privacy();
    failures += route_ladder();
    failures += route_hysteresis();
    failures += route_transport_rtt();
    failures += route_ewma();
    failures += route_confirm_challenger();
    failures += route_refresh_confirmation();
    failures += route_ladder_confirmation();
    failures += route_probe_validation();
    failures += route_backoff();
    failures += route_channel();
    failures += route_network();
    failures += route_invalid();
    failures += route_bridge_invalid();
    failures += route_bridge_ratios();
    failures += route_bridge_live();
    failures += route_bridge_failover();
    failures += route_bridge_dark();
    return failures;
}
