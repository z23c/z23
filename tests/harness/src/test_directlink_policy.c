/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * directlink policy: the decision table over every scope, pairing state,
 * join state and setting. The default configuration refuses everything. */

#include "test/test_core.h"

#include "gamelink/directlink_policy.h"

#include <string.h>

static enum directlink_refusal expected(bool paired, bool joining,
                                        enum directlink_setting setting)
{
    if (joining)
        return DIRECTLINK_REFUSE_JOIN_IN_PROGRESS;
    if (!paired)
        return DIRECTLINK_REFUSE_NOT_PAIRED;
    if (setting == DIRECTLINK_SETTING_OFF)
        return DIRECTLINK_REFUSE_SCOPE_OFF;
    return DIRECTLINK_ALLOW;
}

static int dlp_case_table(void)
{
    int failures = 0;
    TEST_CASE("directlink policy: every scope/paired/join/setting combination") {
        size_t rows = 0;
        for (unsigned scope = 0; scope < DIRECTLINK_SCOPE_COUNT; scope++)
            for (int paired = 0; paired < 2; paired++)
                for (int joining = 0; joining < 2; joining++)
                    for (int setting = 0; setting < 2; setting++) {
                        enum directlink_refusal got = directlink_may_offer_direct(
                            (enum directlink_scope)scope, paired != 0,
                            joining != 0, (enum directlink_setting)setting);
                        enum directlink_refusal want = expected(
                            paired != 0, joining != 0,
                            (enum directlink_setting)setting);
                        ASSERT_EQ((int)got, (int)want);
                        rows++;
                    }
        ASSERT_EQ(rows, (size_t)16);
    } TEST_END;
    return failures;
}

static int dlp_case_default_refuses(void)
{
    int failures = 0;
    TEST_CASE("directlink policy: the default configuration refuses everything") {
        struct directlink_policy zeroed;
        memset(&zeroed, 0, sizeof zeroed);
        struct directlink_policy def;
        memset(&def, 0xAB, sizeof def);
        directlink_policy_default(&def);
        ASSERT(memcmp(&zeroed, &def, sizeof def) == 0);
        for (unsigned scope = 0; scope < DIRECTLINK_SCOPE_COUNT; scope++)
            for (int paired = 0; paired < 2; paired++) {
                struct directlink_peer peer;
                memset(&peer, 0, sizeof peer);
                peer.identity[0] = 1;
                peer.scope = (enum directlink_scope)scope;
                peer.paired = paired != 0;
                ASSERT(directlink_policy_decide(&def, &peer) != DIRECTLINK_ALLOW);
            }
        /* A paired peer is refused for the setting, not for the pairing. */
        struct directlink_peer paired_peer = {.scope = DIRECTLINK_SCOPE_INTRA_FLEET,
                                              .paired = true};
        ASSERT_EQ((int)directlink_policy_decide(&def, &paired_peer),
                  (int)DIRECTLINK_REFUSE_SCOPE_OFF);
    } TEST_END;
    return failures;
}

static int dlp_case_scopes_independent(void)
{
    int failures = 0;
    TEST_CASE("directlink policy: the two scope settings are independent") {
        struct directlink_policy policy;
        directlink_policy_default(&policy);
        policy.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] =
            DIRECTLINK_SETTING_DIRECT_ALLOWED;
        struct directlink_peer intra = {.scope = DIRECTLINK_SCOPE_INTRA_FLEET,
                                        .paired = true};
        struct directlink_peer inter = {.scope = DIRECTLINK_SCOPE_INTER_FLEET,
                                        .paired = true};
        ASSERT_EQ((int)directlink_policy_decide(&policy, &intra),
                  (int)DIRECTLINK_ALLOW);
        ASSERT_EQ((int)directlink_policy_decide(&policy, &inter),
                  (int)DIRECTLINK_REFUSE_SCOPE_OFF);
        policy.scope_setting[DIRECTLINK_SCOPE_INTER_FLEET] =
            DIRECTLINK_SETTING_DIRECT_ALLOWED;
        policy.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] =
            DIRECTLINK_SETTING_OFF;
        ASSERT_EQ((int)directlink_policy_decide(&policy, &intra),
                  (int)DIRECTLINK_REFUSE_SCOPE_OFF);
        ASSERT_EQ((int)directlink_policy_decide(&policy, &inter),
                  (int)DIRECTLINK_ALLOW);
        /* A join in progress overrides an allowed setting. */
        inter.join_in_progress = true;
        ASSERT_EQ((int)directlink_policy_decide(&policy, &inter),
                  (int)DIRECTLINK_REFUSE_JOIN_IN_PROGRESS);
    } TEST_END;
    return failures;
}

static int dlp_case_invalid_fails_closed(void)
{
    int failures = 0;
    TEST_CASE("directlink policy: invalid input refuses") {
        struct directlink_policy policy;
        directlink_policy_default(&policy);
        struct directlink_peer peer = {.paired = true};
        ASSERT_EQ((int)directlink_policy_decide(NULL, &peer),
                  (int)DIRECTLINK_REFUSE_INVALID);
        ASSERT_EQ((int)directlink_policy_decide(&policy, NULL),
                  (int)DIRECTLINK_REFUSE_INVALID);
        peer.scope = (enum directlink_scope)7;
        ASSERT_EQ((int)directlink_policy_decide(&policy, &peer),
                  (int)DIRECTLINK_REFUSE_INVALID);
        ASSERT_EQ((int)directlink_may_offer_direct(DIRECTLINK_SCOPE_INTRA_FLEET,
                                                   true, false,
                                                   (enum directlink_setting)2),
                  (int)DIRECTLINK_REFUSE_INVALID);
        ASSERT_STR_EQ(directlink_refusal_label(DIRECTLINK_REFUSE_NOT_PAIRED),
                      "not_paired");
        ASSERT_STR_EQ(directlink_refusal_label(DIRECTLINK_REFUSE_SCOPE_OFF),
                      "scope_off");
        ASSERT_STR_EQ(
            directlink_refusal_label(DIRECTLINK_REFUSE_JOIN_IN_PROGRESS),
            "join_in_progress");
        ASSERT_STR_EQ(
            directlink_refusal_label(DIRECTLINK_REFUSE_ONION_ONLY),
            "onion_only");
    } TEST_END;
    return failures;
}

static int dlp_case_onion_only_overrides_consent(void)
{
    int failures = 0;
    TEST_CASE("directlink policy: onion_only overrides direct consent on every scope") {
        struct directlink_policy policy;
        directlink_policy_default(&policy);
        policy.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] =
            DIRECTLINK_SETTING_DIRECT_ALLOWED;
        policy.scope_setting[DIRECTLINK_SCOPE_INTER_FLEET] =
            DIRECTLINK_SETTING_DIRECT_ALLOWED;
        policy.onion_only = true;
        for (unsigned scope = 0; scope < DIRECTLINK_SCOPE_COUNT; scope++) {
            struct directlink_peer peer;
            memset(&peer, 0, sizeof peer);
            peer.scope = (enum directlink_scope)scope;
            peer.paired = true;
            ASSERT_EQ((int)directlink_policy_decide(&policy, &peer),
                      (int)DIRECTLINK_REFUSE_ONION_ONLY);
        }
    } TEST_END;
    return failures;
}

static int dlp_case_intersection(void)
{
    int failures = 0;
    TEST_CASE("directlink policy: both peers constrain every fallback") {
        struct directlink_peer peer = {.identity = {1}, .paired = true};
        struct directlink_policy all = {
            .scope_setting = {DIRECTLINK_SETTING_DIRECT_ALLOWED,
                              DIRECTLINK_SETTING_DIRECT_ALLOWED},
            .allow_relay = true, .allow_tor = true};
        struct directlink_policy tor = all;
        tor.onion_only = true;
        struct directlink_policy relay = {.allow_relay = true};
        unsigned paths = DIRECTLINK_PATH_LAN | DIRECTLINK_PATH_WAN |
                         DIRECTLINK_PATH_RELAY | DIRECTLINK_PATH_TOR;
        struct directlink_decision d = directlink_negotiate(&all, &tor, &peer, paths);
        ASSERT_EQ(d.path, DIRECTLINK_PATH_TOR);
        ASSERT_EQ(d.reason, DIRECTLINK_SELECT_TOR);
        ASSERT_EQ(d.exposure, DIRECTLINK_EXPOSURE_ONION);
        ASSERT_EQ(d.common_paths, (unsigned)DIRECTLINK_PATH_TOR);
        d = directlink_negotiate(&tor, &all, &peer, DIRECTLINK_PATH_WAN);
        ASSERT_EQ(d.path, DIRECTLINK_PATH_NONE);
        ASSERT_EQ(d.reason, DIRECTLINK_SELECT_UNAVAILABLE);
        d = directlink_negotiate(&all, &relay, &peer, paths);
        ASSERT_EQ(d.path, DIRECTLINK_PATH_RELAY);
        ASSERT_EQ(d.reason, DIRECTLINK_SELECT_RELAY);
        ASSERT_EQ(d.exposure, DIRECTLINK_EXPOSURE_RELAY);
        ASSERT_EQ(directlink_policy_decide(&d.offer_policy, &peer),
                  DIRECTLINK_REFUSE_SCOPE_OFF);
        d = directlink_negotiate(&relay, &all, &peer, DIRECTLINK_PATH_TOR);
        ASSERT_EQ(d.reason, DIRECTLINK_SELECT_UNAVAILABLE);
        d = directlink_negotiate(&tor, &relay, &peer, paths);
        ASSERT_EQ(d.reason, DIRECTLINK_SELECT_NO_COMMON_PATH);
        ASSERT_EQ(d.path, DIRECTLINK_PATH_NONE);
        ASSERT_EQ(d.exposure, DIRECTLINK_EXPOSURE_NONE);
    } TEST_END;
    return failures;
}

static int dlp_case_networks(void)
{
    int failures = 0;
    TEST_CASE("directlink policy: LAN and WAN require matching scope and consent") {
        struct directlink_peer peer = {.identity = {1}, .paired = true};
        struct directlink_policy lan = {
            .scope_setting = {DIRECTLINK_SETTING_DIRECT_ALLOWED,
                              DIRECTLINK_SETTING_DIRECT_ALLOWED},
            .network = DIRECTLINK_NETWORK_LAN, .allow_relay = true, .allow_tor = true};
        struct directlink_policy wan = lan;
        wan.network = DIRECTLINK_NETWORK_WAN;
        unsigned paths = DIRECTLINK_PATH_LAN | DIRECTLINK_PATH_WAN |
                         DIRECTLINK_PATH_RELAY | DIRECTLINK_PATH_TOR;
        struct directlink_decision d = directlink_negotiate(&lan, &lan, &peer, paths);
        ASSERT_EQ(d.path, DIRECTLINK_PATH_LAN);
        ASSERT_EQ(d.exposure, DIRECTLINK_EXPOSURE_PEER);
        ASSERT_EQ(d.offer_policy.network, DIRECTLINK_NETWORK_LAN);
        d = directlink_negotiate(&lan, &wan, &peer, paths);
        ASSERT_EQ(d.path, DIRECTLINK_PATH_RELAY);
        wan.allow_relay = false;
        d = directlink_negotiate(&wan, &lan, &peer, paths);
        ASSERT_EQ(d.path, DIRECTLINK_PATH_TOR);
        peer.scope = DIRECTLINK_SCOPE_INTER_FLEET;
        ASSERT_EQ(directlink_policy_decide(&lan, &peer), DIRECTLINK_REFUSE_NETWORK);
        d = directlink_negotiate(&wan, &wan, &peer, paths);
        ASSERT_EQ(d.path, DIRECTLINK_PATH_WAN);
        ASSERT_EQ(d.offer_policy.network, DIRECTLINK_NETWORK_WAN);
        peer.join_in_progress = true;
        ASSERT_EQ(directlink_negotiate(&wan, &wan, &peer, paths).reason,
                  DIRECTLINK_SELECT_INVALID);
        peer.join_in_progress = false;
        wan.network = (enum directlink_network)99;
        ASSERT_EQ(directlink_negotiate(&lan, &wan, &peer, paths).reason,
                  DIRECTLINK_SELECT_INVALID);
    } TEST_END;
    return failures;
}

int test_directlink_policy(void)
{
    int failures = 0;
    failures += dlp_case_intersection();
    failures += dlp_case_networks();
    failures += dlp_case_table();
    failures += dlp_case_default_refuses();
    failures += dlp_case_scopes_independent();
    failures += dlp_case_invalid_fails_closed();
    failures += dlp_case_onion_only_overrides_consent();
    return failures;
}
