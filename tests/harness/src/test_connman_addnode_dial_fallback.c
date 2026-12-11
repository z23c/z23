/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * connman addnode-fallback scenario checks: DHT-hint/loopback/onion-
 * redial dial fallback, zcl23 peer-source backoff ownership, addnodes-
 * before-addrman drain, remove/compact state, outbound health
 * diversity, and the addrman peer floor across cold start, height, and
 * subnets.
 *
 * Split out of test_connman_addnode_fallback.c (which keeps the
 * includes, the fixture helpers shared across siblings, and the group
 * entry point) so no family member crosses the 1,500-line ceiling. */

#include "platform/time_compat.h"
#include "test/test_core.h"
#include "coins/undo.h"
#include "net/connman.h"
#include "net/version.h"
#include "net/tor_integration.h"
#include "net/onion_v3_address.h"
#include "storage/census_read.h"
#include "util/blocker.h"
#include "platform/socket_compat.h"
#include <netinet/in.h>
#include <pthread.h>
#include <unistd.h>
#include "test/test_connman_addnode_fallback_priv.h"


struct test_known_zcl23_ctx {
    struct connman_known_peer peers[8];
    int count;
};

static int test_known_zcl23_peers(void *ctx,
                                  struct connman_known_peer *out,
                                  size_t max)
{
    struct test_known_zcl23_ctx *known = ctx;
    if (!known || !out || max == 0)
        return 0;
    size_t count = (size_t)known->count;
    if (count > max)
        count = max;
    memcpy(out, known->peers, count * sizeof(*out));
    return (int)count;
}

static void test_known_add_ipv4(struct test_known_zcl23_ctx *known,
                                uint8_t a, uint8_t b, uint8_t c, uint8_t d,
                                uint16_t port)
{
    if (!known || known->count >= 8)
        return;
    struct net_address addr;
    test_set_ipv4(&addr, a, b, c, d, port);
    struct connman_known_peer *peer = &known->peers[known->count++];
    memcpy(peer->ip, addr.svc.addr.ip, sizeof(peer->ip));
    peer->port = port;
    peer->services = NODE_NETWORK | NODE_ZCL23;
}

static bool addnode_dht_hint_wait_and_rate_ok(struct connman *cm)
{
    return cm->dht_hint_count == 1 && cm->num_addnodes == 0 &&
           connman_dht_hint_pending(cm) &&
           !connman_connect_only_wait_needed_for_test(true, 1, 1, true) &&
           connman_connect_only_wait_needed_for_test(true, 1, 1, false) &&
           connman_outbound_rate_allowed_for_test(false, false, true) &&
           connman_outbound_rate_allowed_for_test(true, false, false) &&
           connman_outbound_rate_allowed_for_test(false, true, false) &&
           !connman_outbound_rate_allowed_for_test(false, false, false);
}

/* ── connman_gather_dial_candidates branch pins (characterization) ────────
 * Each case drives the public gather through its gate order: anchors, then
 * DHT hints, then addrman draws. Addrman holds only the hints the case queues
 * (loopback or TEST-NET addresses), so the expected rows follow from the gates
 * alone and no random pick can change them. */

static void dialer_pin_init(struct connman *cm, bool *ok)
{
    chain_params_select(CHAIN_MAIN);
    const struct chain_params *params = chain_params_get();
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    *ok = connman_init(cm, params, &sigs);
}

static void dialer_pin_anchor(struct connman *cm, size_t i,
                              uint8_t a, uint8_t b, uint8_t c, uint8_t d,
                              uint16_t port)
{
    struct net_address addr;
    test_set_ipv4(&addr, a, b, c, d, port);
    cm->anchors.peers[i].addr = addr.svc.addr;
    cm->anchors.peers[i].port = port;
    cm->anchors.peers[i].services = NODE_NETWORK;
}

static void dialer_pin_anchors_reset(struct connman *cm)
{
    memset(&cm->anchors, 0, sizeof(cm->anchors));
    memset(cm->anchors_tried, 0, sizeof(cm->anchors_tried));
}

static void dialer_pin_hint(struct connman *cm, bool *ok,
                            uint8_t a, uint8_t b, uint8_t c, uint8_t d,
                            uint16_t port)
{
    struct net_address hint;
    test_set_ipv4(&hint, a, b, c, d, port);
    *ok = *ok && connman_queue_dht_hint(cm, &hint);
}

static bool dialer_pin_all_source(const struct connman_dial_candidate *c,
                                  size_t n,
                                  enum connman_outbound_target_source want)
{
    for (size_t i = 0; i < n; i++)
        if (c[i].source != want)
            return false;
    return true;
}

static int dialer_pin_report(const char *name, bool ok)
{
    printf("connman_gather pins: %s... %s\n", name, ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static int dialer_pin_null_and_zero(void)
{
    struct connman cm;
    bool ok = true;
    struct connman_dial_candidate out[4];
    dialer_pin_init(&cm, &ok);
    ok = ok && connman_gather_dial_candidates(NULL, out, 4) == 0 &&
         connman_gather_dial_candidates(&cm, NULL, 4) == 0 &&
         connman_gather_dial_candidates(&cm, out, 0) == 0;
    connman_free(&cm);
    return dialer_pin_report("null cm/out and zero max return 0", ok);
}

static int dialer_pin_clamp_to_batch_max(void)
{
    struct connman cm;
    bool ok = true;
    static const uint16_t ports[9] = { 20022, 20023, 20024, 20025, 20026,
                                       20027, 20028, 8033, 18033 };
    struct connman_dial_candidate out[12];
    dialer_pin_init(&cm, &ok);
    for (size_t i = 0; i < 9; i++)
        dialer_pin_hint(&cm, &ok, 127, 0, 0, 1, ports[i]);
    size_t n = ok ? connman_gather_dial_candidates(&cm, out, 12) : 0;
    ok = ok && n == 8 && out[0].addr.svc.port == 20022 &&
         out[7].addr.svc.port == 8033 &&
         dialer_pin_all_source(out, n, CONNMAN_TARGET_DHT_HINT) &&
         cm.dht_hint_count == 1;
    connman_free(&cm);
    return dialer_pin_report("max 12 clamps to the batch bound of 8", ok);
}

static int dialer_pin_connect_only_skips_anchors(void)
{
    extern bool g_connect_only; /* net/src/connman.c */
    struct connman cm;
    bool ok = true;
    struct connman_dial_candidate out[8];
    dialer_pin_init(&cm, &ok);
    dialer_pin_anchors_reset(&cm);
    dialer_pin_anchor(&cm, 0, 203, 0, 113, 21, 8033);
    dialer_pin_anchor(&cm, 1, 198, 51, 100, 22, 8033);
    cm.anchors.count = 2;
    bool saved = g_connect_only;
    g_connect_only = true;
    size_t n = ok ? connman_gather_dial_candidates(&cm, out, 8) : 1;
    g_connect_only = saved;
    ok = ok && n == 0 && !cm.anchors_tried[0] && !cm.anchors_tried[1];
    connman_free(&cm);
    return dialer_pin_report("connect-only skips anchors untouched", ok);
}

static int dialer_pin_anchor_port_zero_dropped(void)
{
    struct connman cm;
    bool ok = true;
    struct connman_dial_candidate out[8];
    dialer_pin_init(&cm, &ok);
    dialer_pin_anchors_reset(&cm);
    dialer_pin_anchor(&cm, 0, 203, 0, 113, 21, 0);
    dialer_pin_anchor(&cm, 1, 198, 51, 100, 22, 8033);
    dialer_pin_anchor(&cm, 2, 192, 0, 2, 23, 8033);
    cm.anchors.count = 3;
    size_t n = ok ? connman_gather_dial_candidates(&cm, out, 8) : 0;
    ok = ok && n == 2 && out[0].source == CONNMAN_TARGET_ANCHOR &&
         out[1].source == CONNMAN_TARGET_ANCHOR &&
         net_addr_eq(&out[0].addr.svc.addr, &cm.anchors.peers[1].addr) &&
         out[0].addr.svc.port == 8033 &&
         net_addr_eq(&out[1].addr.svc.addr, &cm.anchors.peers[2].addr) &&
         cm.anchors_tried[0] && cm.anchors_tried[1] && cm.anchors_tried[2];
    connman_free(&cm);
    return dialer_pin_report("port-0 anchor dropped but still marked tried", ok);
}

static int dialer_pin_anchor_group_cap(void)
{
    struct connman cm;
    bool ok = true;
    struct connman_dial_candidate out[8];
    dialer_pin_init(&cm, &ok);
    dialer_pin_anchors_reset(&cm);
    dialer_pin_anchor(&cm, 0, 203, 0, 113, 21, 8033);
    dialer_pin_anchor(&cm, 1, 203, 0, 113, 22, 8033);
    dialer_pin_anchor(&cm, 2, 203, 0, 113, 23, 8033);
    cm.anchors.count = 3;
    size_t n = ok ? connman_gather_dial_candidates(&cm, out, 8) : 0;
    ok = ok && n == 2 &&
         net_addr_eq(&out[0].addr.svc.addr, &cm.anchors.peers[0].addr) &&
         net_addr_eq(&out[1].addr.svc.addr, &cm.anchors.peers[1].addr) &&
         dialer_pin_all_source(out, n, CONNMAN_TARGET_ANCHOR) &&
         cm.anchors_tried[2];
    connman_free(&cm);
    return dialer_pin_report("third anchor in one /16 refused (cap 2)", ok);
}

static int dialer_pin_anchor_duplicate_once(void)
{
    struct connman cm;
    bool ok = true;
    struct connman_dial_candidate out[8];
    dialer_pin_init(&cm, &ok);
    dialer_pin_anchors_reset(&cm);
    dialer_pin_anchor(&cm, 0, 203, 0, 113, 21, 8033);
    dialer_pin_anchor(&cm, 1, 203, 0, 113, 21, 8033);
    dialer_pin_anchor(&cm, 2, 198, 51, 100, 22, 8033);
    cm.anchors.count = 3;
    size_t n = ok ? connman_gather_dial_candidates(&cm, out, 8) : 0;
    ok = ok && n == 2 &&
         net_addr_eq(&out[0].addr.svc.addr, &cm.anchors.peers[0].addr) &&
         net_addr_eq(&out[1].addr.svc.addr, &cm.anchors.peers[2].addr) &&
         cm.anchors_tried[1];
    connman_free(&cm);
    return dialer_pin_report("duplicate anchor yields one candidate", ok);
}

static int dialer_pin_dht_hint_filters(void)
{
    struct connman cm;
    bool ok = true;
    struct connman_dial_candidate out[8];
    dialer_pin_init(&cm, &ok);
    dialer_pin_hint(&cm, &ok, 127, 0, 0, 1, 20023);
    dialer_pin_hint(&cm, &ok, 127, 0, 0, 1, 9999);
    dialer_pin_hint(&cm, &ok, 203, 0, 113, 5, 8033);
    size_t n = ok ? connman_gather_dial_candidates(&cm, out, 8) : 0;
    ok = ok && n == 2 && out[0].addr.svc.port == 20023 &&
         out[1].addr.svc.port == 8033 &&
         dialer_pin_all_source(out, n, CONNMAN_TARGET_DHT_HINT) &&
         cm.dht_hint_count == 0;
    connman_free(&cm);
    return dialer_pin_report("unreachable-port hint dropped, others kept", ok);
}

static int dialer_pin_dht_hint_group_cap(void)
{
    struct connman cm;
    bool ok = true;
    struct connman_dial_candidate out[8];
    dialer_pin_init(&cm, &ok);
    dialer_pin_hint(&cm, &ok, 203, 0, 113, 5, 8033);
    dialer_pin_hint(&cm, &ok, 203, 0, 113, 6, 18033);
    dialer_pin_hint(&cm, &ok, 203, 0, 113, 7, 8034);
    size_t n = ok ? connman_gather_dial_candidates(&cm, out, 8) : 0;
    ok = ok && n == 2 && out[0].addr.svc.port == 8033 &&
         out[1].addr.svc.port == 18033 &&
         dialer_pin_all_source(out, n, CONNMAN_TARGET_DHT_HINT) &&
         cm.dht_hint_count == 0;
    connman_free(&cm);
    return dialer_pin_report("third non-local hint in one /16 refused", ok);
}

int check_connman_dialer_gather_pins(void)
{
    int failures = 0;
    failures += dialer_pin_null_and_zero();
    failures += dialer_pin_clamp_to_batch_max();
    failures += dialer_pin_connect_only_skips_anchors();
    failures += dialer_pin_anchor_port_zero_dropped();
    failures += dialer_pin_anchor_group_cap();
    failures += dialer_pin_anchor_duplicate_once();
    failures += dialer_pin_dht_hint_filters();
    failures += dialer_pin_dht_hint_group_cap();
    return failures;
}

int check_connman_addnode_dht_hint_priority_dial(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: signed DHT hints get one priority "
           "dial without becoming addnodes... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);
        struct net_address hint;
        test_set_ipv4(&hint, 127, 0, 0, 1, 20023);
        ok = ok && connman_queue_dht_hint(&cm, &hint);
        ok = ok && connman_queue_dht_hint(&cm, &hint);
        ok = ok && addnode_dht_hint_wait_and_rate_ok(&cm);
        struct connman_dial_candidate candidate;
        memset(&candidate, 0, sizeof(candidate));
        size_t n = ok ? connman_gather_dial_candidates(&cm, &candidate, 1) : 0;
        ok = ok && n == 1 &&
             candidate.source == CONNMAN_TARGET_DHT_HINT &&
             candidate.addr.svc.port == 20023 && cm.dht_hint_count == 0 &&
             !connman_dht_hint_pending(&cm) && cm.num_addnodes == 0;
        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool addnode_loopback_after_connect_pick(struct connman *cm, bool ok)
{
    cm->next_addnode_cursor = 0;
    struct connman_dial_candidate after_connect[2];
    memset(after_connect, 0, sizeof(after_connect));
    size_t after_n = ok ? connman_gather_dial_candidates(
                              cm, after_connect, 2) : 0;
    ok = ok && after_n == 1 &&
         after_connect[0].addr.svc.port == 20024;
    cm->next_addnode_cursor = 0;
    struct addr_info remaining;
    enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
    memset(&remaining, 0, sizeof(remaining));
    ok = ok && connman_pick_next_outbound_target(
                   cm, &cm->next_addnode_cursor, &remaining, &source,
                   NULL) &&
         source == CONNMAN_TARGET_ADDNODE &&
         remaining.addr.svc.port == 20024;
    return ok;
}

int check_connman_addnode_loopback_edges_distinct(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: explicit loopback edges remain distinct "
           "in one sparse-fixture batch... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);
        test_set_ipv4(&cm.addnodes[0], 127, 0, 0, 1, 20023);
        test_set_ipv4(&cm.addnodes[1], 127, 0, 0, 1, 20024);
        cm.num_addnodes = 2;
        struct connman_dial_candidate candidates[2];
        memset(candidates, 0, sizeof(candidates));
        size_t n = ok ? connman_gather_dial_candidates(&cm, candidates, 2) : 0;
        ok = ok && n == 2 &&
             candidates[0].source == CONNMAN_TARGET_ADDNODE &&
             candidates[1].source == CONNMAN_TARGET_ADDNODE &&
             candidates[0].addr.svc.port != candidates[1].addr.svc.port;
        struct p2p_node *first = add_test_peer(
            &cm, 127, 0, 0, 1, PEER_HANDSHAKE_COMPLETE, false, false);
        ok = ok && first != NULL;
        if (first)
            first->addr.svc.port = 20023;
        ok = addnode_loopback_after_connect_pick(&cm, ok);
        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_custom_port_onion_redial(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: explicit custom-port onion remains "
           "eligible for persistent redial... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        uint8_t pub[32];
        for (int i = 0; i < 32; i++)
            pub[i] = (uint8_t)(0x70 + i);
        char host[ONION_V3_ADDRESS_LEN + 1];
        ok = ok && onion_v3_address_from_pubkey(pub, host);

        struct net_address onion;
        net_address_init(&onion);
        ok = ok && net_addr_from_onion(host, &onion.svc.addr);
        onion.svc.port = 8055;
        cm.addnodes[cm.num_addnodes++] = onion;

        struct connman_dial_candidate candidate;
        memset(&candidate, 0, sizeof(candidate));
        size_t n = ok ? connman_gather_dial_candidates(
                            &cm, &candidate, 1) : 0;
        ok = ok && n == 1 &&
             candidate.source == CONNMAN_TARGET_ADDNODE &&
             net_addr_is_tor(&candidate.addr.svc.addr) &&
             candidate.addr.svc.port == 8055;

        /* The exception belongs only to operator authority.  The identical
         * custom-port endpoint, when merely learned through addrman, remains
         * outside the public reachable-port policy. */
        struct net_addr source;
        net_addr_init(&source);
        ok = ok && connman_remove_addnode(&cm, &onion) &&
             addrman_add(&cm.manager.addrman, &onion, &source, 0);
        memset(&candidate, 0, sizeof(candidate));
        n = ok ? connman_gather_dial_candidates(&cm, &candidate, 1) : 1;
        ok = ok && n == 0;

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool addnode_zcl23_first_pick_not_owned(size_t n,
    const struct connman_dial_candidate *candidate)
{
    return n == 1 &&
           !(candidate->source == CONNMAN_TARGET_ZCL23_DB &&
             candidate->addr.svc.addr.ip[12] == 140);
}

static bool addnode_zcl23_fell_through_to_general(struct connman *cm, size_t n,
    const struct connman_dial_candidate *candidate)
{
    return n == 1 &&
           candidate->source == CONNMAN_TARGET_ADDRMAN &&
           candidate->addr.svc.addr.ip[12] == 81 &&
           atomic_load(&cm->zcl23_backoff_skips) >= 1 &&
           atomic_load(&cm->zcl23_policy_skips) >= 1;
}

static bool addnode_zcl23_three_day_attempts_bounded(void)
{
    int simulated_attempts = 0;
    int64_t next_attempt = 0;
    for (int64_t second = 0; second < 3 * 86400; second++) {
        if (second < next_attempt)
            continue;
        simulated_attempts++;
        next_attempt = second +
            connman_addrman_retry_cooldown_for_test(simulated_attempts);
    }
    return simulated_attempts <= 20;
}

static bool addnode_zcl23_205_picked(size_t n,
    const struct connman_dial_candidate *candidate)
{
    return n == 1 &&
           candidate->source == CONNMAN_TARGET_ZCL23_DB &&
           candidate->addr.svc.addr.ip[12] == 205;
}

static bool addnode_zcl23_charged_eleven(struct connman *cm,
    const struct connman_dial_candidate *candidate)
{
    struct addr_info charged;
    memset(&charged, 0, sizeof(charged));
    return addrman_find_info(&cm->manager.addrman,
                             &candidate->addr.svc, &charged) &&
           charged.attempts == 11;
}

static bool addnode_zcl23_cooldown_then_recharge(struct connman *cm,
    struct connman_dial_candidate *candidate)
{
    /* The other known endpoint selected now owns an addrman attempt; put it
     * into the persisted six-hour tier and the next preferred turn falls
     * through to a healthy general peer. */
    int64_t now = (int64_t)platform_time_wall_time_t();
    bool ok = test_addrman_set_fail(cm, 205, 10, now);
    atomic_store(&cm->zcl23_preference_round, 0);
    memset(candidate, 0, sizeof(*candidate));
    size_t n = ok ? connman_gather_dial_candidates(cm, candidate, 1) : 0;
    ok = ok && addnode_zcl23_fell_through_to_general(cm, n, candidate);

    /* Three days of a peer that accepts TCP and immediately closes must stay
     * a small bounded number of scheduler assignments. */
    ok = ok && addnode_zcl23_three_day_attempts_bounded();

    /* After the durable cooldown expires, the same endpoint is eligible
     * through the shared scheduler again and is charged only once. */
    ok = ok && test_addrman_set_fail(cm, 205, 10, now - 21601);
    atomic_store(&cm->zcl23_preference_round, 0);
    memset(candidate, 0, sizeof(*candidate));
    n = ok ? connman_gather_dial_candidates(cm, candidate, 1) : 0;
    ok = ok && addnode_zcl23_205_picked(n, candidate);
    ok = ok && addnode_zcl23_charged_eleven(cm, candidate);
    return ok;
}

int check_connman_addnode_zcl23_backoff_ownership(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: discovered ZCL23 peers share durable "
           "backoff and reciprocal ownership... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        struct test_known_zcl23_ctx known;
        struct net_addr source;
        memset(&sigs, 0, sizeof(sigs));
        memset(&known, 0, sizeof(known));
        net_addr_init(&source);
        bool ok = connman_init(&cm, params, &sigs);

        test_known_add_ipv4(&known, 140, 174, 189, 3, 8033);
        test_known_add_ipv4(&known, 205, 209, 104, 118, 8033);
        connman_set_known_zcl23_peer_source(&cm, test_known_zcl23_peers,
                                            &known);

        /* A healthy general candidate proves a cooling/stable ZCL23 set
         * cannot starve the rest of addrman. */
        struct net_address general;
        test_set_ipv4(&general, 81, 214, 132, 20, 8033);
        general.nTime = (uint32_t)platform_time_wall_time_t();
        ok = ok && addrman_add(&cm.manager.addrman, &general, &source, 0);

        /* The first known endpoint is already connected inbound under an
         * ephemeral source port. Exact endpoint comparison would miss it;
         * the handshake-qualified IP ownership rule must suppress the
         * reciprocal outbound collision. */
        struct p2p_node *inbound = add_test_peer(
            &cm, 140, 174, 189, 3, PEER_HANDSHAKE_COMPLETE, true, false);
        ok = ok && inbound != NULL;
        if (inbound) {
            inbound->addr.svc.port = 49152;
            inbound->services = NODE_NETWORK | NODE_ZCL23;
            memcpy(inbound->advertised_service.addr.ip,
                   known.peers[0].ip,
                   sizeof(inbound->advertised_service.addr.ip));
            inbound->advertised_service.port = known.peers[0].port;
            inbound->advertised_service_valid = true;
        }

        struct connman_dial_candidate candidate;
        memset(&candidate, 0, sizeof(candidate));
        size_t n = ok ? connman_gather_dial_candidates(&cm, &candidate, 1) : 0;
        ok = ok && addnode_zcl23_first_pick_not_owned(n, &candidate);
        ok = ok && addnode_zcl23_cooldown_then_recharge(&cm, &candidate);

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool addnode_drain_pick_fields_ok(const struct addr_info *pick,
    enum connman_outbound_target_source source, size_t addnode_index, int i,
    const struct net_address *want)
{
    return source == CONNMAN_TARGET_ADDNODE &&
           addnode_index == (size_t)i &&
           net_addr_eq(&pick->addr.svc.addr, &want->svc.addr) &&
           pick->addr.svc.port == want->svc.port;
}

int check_connman_addnode_addnodes_drain_before_addrman(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: addnodes drain before addrman... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        for (int i = 0; ok && i < 10; i++) {
            struct net_address addr;
            test_set_ipv4(&addr, 203, 0, 113, (uint8_t)(10 + i), 8033);
            cm.addnodes[cm.num_addnodes++] = addr;
        }

        for (int i = 0; ok && i < 10; i++) {
            struct net_address want = cm.addnodes[i];
            struct addr_info pick;
            enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
            size_t addnode_index = SIZE_MAX;
            memset(&pick, 0, sizeof(pick));
            ok = connman_pick_next_outbound_target(&cm,
                                                   &cm.next_addnode_cursor,
                                                   &pick,
                                                   &source,
                                                   &addnode_index);
            ok = ok && addnode_drain_pick_fields_ok(&pick, source,
                                                    addnode_index, i, &want);

            /* Simulate a failed dial so the next pick advances instead of
             * returning the same addnode again within the cooldown window. */
            connman_record_addnode_attempt(&cm, addnode_index, false);
        }

        if (ok) {
            struct addr_info pick;
            enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
            struct connman_outbound_health health;
            memset(&pick, 0, sizeof(pick));
            ok = !connman_pick_next_outbound_target(&cm,
                                                    &cm.next_addnode_cursor,
                                                    &pick,
                                                    &source,
                                                    NULL);
            memset(&health, 0, sizeof(health));
            connman_get_outbound_health(&cm, &health);
            ok = ok && health.addnode_count == 10;
            ok = ok && health.addnode_backoff_active == 10;
            ok = ok && health.addnode_tcp_failures == 10;
            ok = ok && health.addnode_protocol_failures == 0;
            connman_record_addnode_failure(&cm, 0,
                                           CONNMAN_ADDNODE_FAILURE_PROTOCOL);
            memset(&health, 0, sizeof(health));
            connman_get_outbound_health(&cm, &health);
            ok = ok && health.addnode_tcp_failures == 10;
            ok = ok && health.addnode_protocol_failures == 1;
        }

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool addnode_remove_compacted_ok(struct connman *cm,
    const struct net_address *a, const struct net_address *c,
    const struct net_address *missing)
{
    return cm->num_addnodes == 2 &&
           net_addr_eq(&cm->addnodes[0].svc.addr, &a->svc.addr) &&
           cm->addnodes[0].svc.port == a->svc.port &&
           net_addr_eq(&cm->addnodes[1].svc.addr, &c->svc.addr) &&
           cm->addnodes[1].svc.port == c->svc.port &&
           cm->addnode_last_attempt[1] == 30 &&
           cm->addnode_backoff_sec[1] == 60 &&
           cm->addnode_tcp_failures[1] == 3 &&
           cm->addnode_protocol_failures[1] == 6 &&
           cm->next_addnode_cursor == 1 &&
           !connman_remove_addnode(cm, missing);
}

int check_connman_addnode_remove_compacts_state(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: addnode remove compacts state... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        struct net_address a;
        struct net_address b;
        struct net_address c;
        struct net_address missing;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        test_set_ipv4(&a, 203, 0, 113, 10, 8033);
        test_set_ipv4(&b, 203, 0, 113, 11, 20022);
        test_set_ipv4(&c, 203, 0, 113, 12, 8033);
        test_set_ipv4(&missing, 203, 0, 113, 99, 8033);

        cm.addnodes[cm.num_addnodes++] = a;
        cm.addnodes[cm.num_addnodes++] = b;
        cm.addnodes[cm.num_addnodes++] = c;
        cm.addnode_last_attempt[0] = 10;
        cm.addnode_last_attempt[1] = 20;
        cm.addnode_last_attempt[2] = 30;
        cm.addnode_backoff_sec[0] = 40;
        cm.addnode_backoff_sec[1] = 50;
        cm.addnode_backoff_sec[2] = 60;
        cm.addnode_tcp_failures[0] = 1;
        cm.addnode_tcp_failures[1] = 2;
        cm.addnode_tcp_failures[2] = 3;
        cm.addnode_protocol_failures[0] = 4;
        cm.addnode_protocol_failures[1] = 5;
        cm.addnode_protocol_failures[2] = 6;
        cm.next_addnode_cursor = 2;

        ok = ok && connman_remove_addnode(&cm, &b);
        ok = ok && addnode_remove_compacted_ok(&cm, &a, &c, &missing);

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool addnode_outbound_health_expected(struct connman *cm,
    const struct connman_outbound_health *health)
{
    return health->outbound_total == 4 &&
           health->inbound_total == 1 &&
           health->healthy == 3 &&
           health->inbound_healthy == 1 &&
           health->connecting == 1 &&
           health->handshake_incomplete == 1 &&
           health->inbound_handshake_incomplete == 0 &&
           health->ipv4_group_count == 3 &&
           health->ipv4_max_group_size == 2 &&
           connman_outbound_healthy_count(cm) == 3;
}

int check_connman_addnode_outbound_health_diversity(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: outbound health tracks diversity... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        struct connman_outbound_health health;
        memset(&sigs, 0, sizeof(sigs));
        memset(&health, 0, sizeof(health));
        bool ok = connman_init(&cm, params, &sigs);

        ok = ok && add_test_peer(&cm, 10, 1, 0, 1,
                                 PEER_HANDSHAKE_COMPLETE,
                                 false, false) != NULL;
        ok = ok && add_test_peer(&cm, 10, 1, 0, 2,
                                 PEER_ACTIVE,
                                 false, false) != NULL;
        ok = ok && add_test_peer(&cm, 172, 16, 0, 1,
                                 PEER_SYNCING_BLOCKS,
                                 false, false) != NULL;
        ok = ok && add_test_peer(&cm, 198, 51, 100, 5,
                                 PEER_CONNECTING,
                                 false, false) != NULL;
        ok = ok && add_test_peer(&cm, 203, 0, 113, 1,
                                 PEER_ACTIVE,
                                 true, false) != NULL;
        ok = ok && add_test_peer(&cm, 203, 0, 113, 2,
                                 PEER_ACTIVE,
                                 false, true) != NULL;

        connman_get_outbound_health(&cm, &health);
        ok = ok && addnode_outbound_health_expected(&cm, &health);

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_non_network_not_floor(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: non-network peers do not satisfy "
           "outbound floor... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        struct connman_outbound_health health;
        struct p2p_node *no_network = NULL;
        memset(&sigs, 0, sizeof(sigs));
        memset(&health, 0, sizeof(health));
        bool ok = connman_init(&cm, params, &sigs);

        ok = ok && add_test_peer(&cm, 10, 9, 0, 1,
                                 PEER_HANDSHAKE_COMPLETE,
                                 false, false) != NULL;
        ok = ok && add_test_peer(&cm, 172, 20, 0, 1,
                                 PEER_ACTIVE,
                                 false, false) != NULL;
        ok = ok && (no_network = add_test_peer(&cm, 198, 51, 100, 9,
                                               PEER_ACTIVE,
                                               false, false)) != NULL;
        if (ok)
            no_network->services = 0;

        connman_get_outbound_health(&cm, &health);
        ok = ok && health.outbound_total == 3;
        ok = ok && health.healthy == 2;
        ok = ok && connman_outbound_healthy_count(&cm) == 2;

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_cold_start_discovery_floor(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: cold-start discovery follows healthy "
           "outbound floor... ");
    {
        bool ok = true;
        ok = ok && connman_seed_discovery_needed_for_test(0);
        ok = ok && connman_seed_discovery_needed_for_test(1);
        ok = ok && connman_seed_discovery_needed_for_test(2);
        ok = ok && !connman_seed_discovery_needed_for_test(3);
        ok = ok && !connman_seed_discovery_needed_for_test(8);
        ok = ok && connman_seed_discovery_interval_for_test(0) == 30;
        ok = ok && connman_seed_discovery_interval_for_test(1) == 60;
        ok = ok && connman_seed_discovery_interval_for_test(2) == 60;
        ok = ok && connman_seed_discovery_interval_for_test(3) == 300;

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_max_height_ignores_unusable(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: max peer height ignores unusable slots... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        struct p2p_node *usable = NULL;
        struct p2p_node *connecting = NULL;
        struct p2p_node *disconnecting = NULL;
        struct p2p_node *no_network = NULL;
        ok = ok && (usable = add_test_peer(&cm, 10, 2, 0, 1,
                                           PEER_HANDSHAKE_COMPLETE,
                                           false, false)) != NULL;
        ok = ok && (connecting = add_test_peer(&cm, 10, 2, 0, 2,
                                               PEER_CONNECTING,
                                               false, false)) != NULL;
        ok = ok && (disconnecting = add_test_peer(&cm, 10, 2, 0, 3,
                                                  PEER_ACTIVE,
                                                  false, true)) != NULL;
        ok = ok && (no_network = add_test_peer(&cm, 10, 2, 0, 4,
                                               PEER_ACTIVE,
                                               false, false)) != NULL;
        if (ok) {
            usable->starting_height = 120;
            connecting->starting_height = 900;
            disconnecting->starting_height = 800;
            no_network->starting_height = 700;
            no_network->services = 0;
            ok = connman_max_peer_height(&cm) == 120;
        }

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_peer_floor_diverse_subnets(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: peer-floor addnodes prefer diverse "
           "subnets... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        ok = ok && add_test_peer(&cm, 10, 1, 0, 1,
                                 PEER_HANDSHAKE_COMPLETE,
                                 false, false) != NULL;
        ok = ok && add_test_peer(&cm, 10, 1, 0, 2,
                                 PEER_HANDSHAKE_COMPLETE,
                                 false, false) != NULL;

        if (ok) {
            struct net_address addr;
            test_set_ipv4(&addr, 10, 1, 0, 1, 8033);
            cm.addnodes[cm.num_addnodes++] = addr;
            test_set_ipv4(&addr, 10, 1, 0, 2, 8033);
            cm.addnodes[cm.num_addnodes++] = addr;
            test_set_ipv4(&addr, 10, 1, 0, 3, 8033);
            cm.addnodes[cm.num_addnodes++] = addr;
            test_set_ipv4(&addr, 172, 16, 0, 3, 8033);
            cm.addnodes[cm.num_addnodes++] = addr;
        }

        if (ok) {
            struct addr_info pick;
            enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
            size_t addnode_index = SIZE_MAX;
            memset(&pick, 0, sizeof(pick));
            ok = connman_pick_next_outbound_target(&cm,
                                                   &cm.next_addnode_cursor,
                                                   &pick,
                                                   &source,
                                                   &addnode_index);
            ok = ok && source == CONNMAN_TARGET_ADDNODE;
            ok = ok && addnode_index == 3;
            ok = ok && net_addr_is_ipv4(&pick.addr.svc.addr);
            ok = ok && pick.addr.svc.addr.ip[12] == 172;
            ok = ok && pick.addr.svc.addr.ip[13] == 16;
        }

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool addnode_saturated_attempt_recorded(struct connman *cm)
{
    for (int i = 0; i < cm->manager.addrman.id_count; i++) {
        struct addr_info *info = &cm->manager.addrman.entries[i];
        if (!info->used)
            continue;
        if (info->addr.svc.addr.ip[12] == 47 &&
            info->addr.svc.addr.ip[13] == 88) {
            return info->attempts == 1 && info->last_try > 0;
        }
    }
    return false;
}

static bool addnode_saturated_pick_is_diverse(struct connman *cm)
{
    struct addr_info pick;
    enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
    memset(&pick, 0, sizeof(pick));
    bool ok = connman_pick_next_outbound_target(cm,
                                               &cm->next_addnode_cursor,
                                               &pick,
                                               &source,
                                               NULL);
    ok = ok && source == CONNMAN_TARGET_ADDRMAN;
    ok = ok && net_addr_is_ipv4(&pick.addr.svc.addr);
    ok = ok && pick.addr.svc.addr.ip[12] == 47;
    ok = ok && pick.addr.svc.addr.ip[13] == 88;
    ok = ok && addnode_saturated_attempt_recorded(cm);
    memset(&pick, 0, sizeof(pick));
    source = CONNMAN_TARGET_NONE;
    ok = ok && !connman_pick_next_outbound_target(
        cm, &cm->next_addnode_cursor, &pick, &source, NULL);
    return ok;
}

int check_connman_addnode_addrman_skips_saturated(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: addrman skips saturated subnets... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        struct net_addr src;
        memset(&sigs, 0, sizeof(sigs));
        net_addr_init(&src);
        bool ok = connman_init(&cm, params, &sigs);

        ok = ok && add_test_peer(&cm, 51, 178, 0, 1,
                                 PEER_HANDSHAKE_COMPLETE,
                                 false, false) != NULL;
        ok = ok && add_test_peer(&cm, 51, 178, 0, 2,
                                 PEER_HANDSHAKE_COMPLETE,
                                 false, false) != NULL;

        if (ok) {
            struct net_address addr;
            test_set_ipv4(&addr, 51, 178, 0, 3, 8033);
            ok = ok && addrman_add(&cm.manager.addrman, &addr, &src, 0);
            test_set_ipv4(&addr, 51, 178, 0, 4, 8033);
            ok = ok && addrman_add(&cm.manager.addrman, &addr, &src, 0);
            test_set_ipv4(&addr, 47, 88, 87, 154, 8033);
            ok = ok && addrman_add(&cm.manager.addrman, &addr, &src, 0);
        }

        ok = ok && addnode_saturated_pick_is_diverse(&cm);

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── connman_dial_batch, reached through the dialer thread ────────────────
 * connman_dial_batch() is static in connman_dialer.c. Its only caller is the
 * dialer thread body thread_open_connections(), which gathers candidates
 * for one pass and hands them to the batch. The checks below start that
 * thread against loopback addnodes (and one onion addnode with Tor absent),
 * let its first pass run, stop and join it, and only then read the
 * per-addnode counters and the peer table. */
void *thread_open_connections(void *arg);

#define DIAL_BATCH_STEP_MS 50
#define DIAL_BATCH_SETTLE_STEPS 6   /* 300 ms: the first pass runs at once */
#define DIAL_BATCH_NODE_WAIT_STEPS 40 /* at most 2 s for a registered peer */

static bool dial_batch_run_start(pthread_t *thread, struct connman *cm)
{
    connman_set_stop_for_test(false);
    return pthread_create(thread, NULL, thread_open_connections, cm) == 0;
}

static void dial_batch_run_stop(pthread_t thread)
{
    connman_set_stop_for_test(true);
    pthread_join(thread, NULL);
    connman_set_stop_for_test(false);
}

static void dial_batch_settle(void)
{
    for (int i = 0; i < DIAL_BATCH_SETTLE_STEPS; i++)
        platform_sleep_ms(DIAL_BATCH_STEP_MS);
}

static bool dial_batch_node_registered(struct connman *cm)
{
    zcl_mutex_lock(&cm->manager.cs_nodes);
    bool registered = cm->manager.num_nodes >= 1;
    zcl_mutex_unlock(&cm->manager.cs_nodes);
    return registered;
}

static void dial_batch_wait_for_node(struct connman *cm)
{
    for (int i = 0; i < DIAL_BATCH_NODE_WAIT_STEPS &&
                    !dial_batch_node_registered(cm); i++)
        platform_sleep_ms(DIAL_BATCH_STEP_MS);
}

/* Loopback listener on an OS-assigned port. The kernel backlog completes the
 * TCP handshake, so a client connect succeeds without any accept(). */
static bool dial_batch_listen(platform_socket_t *fd, uint16_t *port)
{
    *fd = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (*fd == PLATFORM_SOCKET_INVALID)
        return false;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    size_t slen = sizeof(sa);
    if (platform_socket_bind(*fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        platform_socket_listen(*fd, 8) != 0 ||
        platform_socket_local_address(*fd, (struct sockaddr *)&sa,
                                      &slen) != 0) {
        (void)platform_socket_close(*fd);
        *fd = PLATFORM_SOCKET_INVALID;
        return false;
    }
    *port = ntohs(sa.sin_port);
    return true;
}

/* A loopback port with no listener behind it: a connect there is refused. */
static bool dial_batch_closed_port(uint16_t *port)
{
    platform_socket_t fd = PLATFORM_SOCKET_INVALID;
    if (!dial_batch_listen(&fd, port))
        return false;
    (void)platform_socket_close(fd);
    return true;
}

static void dial_batch_loopback_addnode(struct connman *cm, uint16_t port)
{
    test_set_ipv4(&cm->addnodes[0], 127, 0, 0, 1, port);
    cm->num_addnodes = 1;
}

/* Refused loopback connect: one pass charges the addnode one TCP failure and
 * registers no peer. */
int check_connman_addnode_dial_batch_refused_loopback(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: dial batch charges a refused loopback "
           "addnode and registers no peer... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);
        char datadir[512];
        test_make_tmpdir(datadir, sizeof(datadir), "connman_dial_batch",
                         "refused");
        cm.datadir = datadir;
        uint16_t port = 0;
        ok = ok && dial_batch_closed_port(&port);
        bool started = false;
        pthread_t thread;
        if (ok) {
            dial_batch_loopback_addnode(&cm, port);
            started = dial_batch_run_start(&thread, &cm);
        }
        if (started) {
            dial_batch_settle();
            dial_batch_run_stop(thread);
        }
        ok = started && cm.addnode_tcp_failures[0] >= 1 &&
             cm.manager.num_nodes == 0;
        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* Accepted loopback connect: the batch registers one outbound peer and
 * clears the addnode's failure streak with a success stamp. */
int check_connman_addnode_dial_batch_accepted_loopback(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: dial batch registers an accepted "
           "loopback addnode as one outbound peer... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);
        char datadir[512];
        test_make_tmpdir(datadir, sizeof(datadir), "connman_dial_batch",
                         "accepted");
        cm.datadir = datadir;
        platform_socket_t listener = PLATFORM_SOCKET_INVALID;
        uint16_t port = 0;
        ok = ok && dial_batch_listen(&listener, &port);
        bool started = false;
        pthread_t thread;
        if (ok) {
            dial_batch_loopback_addnode(&cm, port);
            started = dial_batch_run_start(&thread, &cm);
        }
        if (started) {
            dial_batch_wait_for_node(&cm);
            dial_batch_run_stop(thread);
        }
        ok = started && cm.manager.num_nodes == 1 &&
             !cm.manager.nodes[0]->inbound &&
             cm.addnode_tcp_failures[0] == 0 &&
             cm.addnode_last_attempt[0] != 0;
        connman_free(&cm);
        if (listener != PLATFORM_SOCKET_INVALID)
            (void)platform_socket_close(listener);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* Onion addnode with Tor absent: the batch skips it without dialing and
 * without charging its TCP backoff, so no peer and no failure appear. */
int check_connman_addnode_dial_batch_onion_tor_absent(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: dial batch holds an onion addnode "
           "uncharged while Tor is absent... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        char datadir[512];
        test_make_tmpdir(datadir, sizeof(datadir), "connman_dial_batch",
                         "onion");
        cm.datadir = datadir;
        uint8_t pub[32];
        for (int i = 0; i < 32; i++)
            pub[i] = (uint8_t)(0x90 + i);
        char host[ONION_V3_ADDRESS_LEN + 1];
        ok = ok && onion_v3_address_from_pubkey(pub, host);

        struct net_address onion;
        net_address_init(&onion);
        ok = ok && net_addr_from_onion(host, &onion.svc.addr);
        onion.svc.port = 8056;
        bool started = false;
        pthread_t thread;
        if (ok) {
            cm.addnodes[0] = onion;
            cm.num_addnodes = 1;
            started = dial_batch_run_start(&thread, &cm);
        }
        if (started) {
            dial_batch_settle();
            dial_batch_run_stop(thread);
        }
        ok = started && cm.addnode_tcp_failures[0] == 0 &&
             cm.manager.num_nodes == 0;
        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_inbound_ephemeral_not_block(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: inbound ephemeral does not block "
           "advertised addrman dial... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        struct net_addr src;
        memset(&sigs, 0, sizeof(sigs));
        net_addr_init(&src);
        bool ok = connman_init(&cm, params, &sigs);

        struct p2p_node *inbound = NULL;
        ok = ok && (inbound = add_test_peer(&cm, 66, 70, 182, 44,
                                            PEER_ACTIVE, true, false)) != NULL;
        if (ok)
            inbound->addr.svc.port = 44554;

        if (ok) {
            struct net_address addr;
            test_set_ipv4(&addr, 66, 70, 182, 44, 8033);
            ok = ok && addrman_add(&cm.manager.addrman, &addr, &src, 0);
        }

        if (ok) {
            struct addr_info pick;
            enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
            memset(&pick, 0, sizeof(pick));
            ok = connman_pick_next_outbound_target(&cm,
                                                   &cm.next_addnode_cursor,
                                                   &pick,
                                                   &source,
                                                   NULL);
            ok = ok && source == CONNMAN_TARGET_ADDRMAN;
            ok = ok && net_addr_is_ipv4(&pick.addr.svc.addr);
            ok = ok && pick.addr.svc.addr.ip[12] == 66;
            ok = ok && pick.addr.svc.addr.ip[13] == 70;
            ok = ok && pick.addr.svc.port == 8033;
        }

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── Characterization pins: connman_pick_next_outbound_target,
 * connman_get_outbound_health and connman_run_message_cycle. Every
 * expectation is read off the current core code; the pins hold the
 * observable behaviour still while connman.c is split. Local fixtures
 * only: no sockets, no dials, no real peers. */

extern bool g_connect_only; /* core/modules/net/src/connman.c */

static int outbound_pin_report(const char *name, bool ok)
{
    printf("connman_addnode_fallback: %s... %s\n", name, ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static bool outbound_pin_init(struct connman *cm, struct node_signals *sigs)
{
    chain_params_select(CHAIN_MAIN);
    return connman_init(cm, chain_params_get(), sigs);
}

static void outbound_pin_add_addnode(struct connman *cm, uint8_t a,
                                     uint8_t b, uint8_t c, uint8_t d)
{
    struct net_address addr;
    test_set_ipv4(&addr, a, b, c, d, 8033);
    cm->addnodes[cm->num_addnodes++] = addr;
}

static int outbound_pin_addrman_attempts(struct connman *cm,
                                         uint8_t first, uint8_t second)
{
    for (int i = 0; i < cm->manager.addrman.id_count; i++) {
        const struct addr_info *info = &cm->manager.addrman.entries[i];
        if (info->used && info->addr.svc.addr.ip[12] == first &&
            info->addr.svc.addr.ip[13] == second)
            return info->attempts;
    }
    return -1;
}

static void outbound_pin_add_addrman_47_88(struct connman *cm)
{
    struct net_address addr;
    struct net_addr src;
    net_addr_init(&src);
    test_set_ipv4(&addr, 47, 88, 87, 154, 8033);
    addrman_add(&cm->manager.addrman, &addr, &src, 0);
}

static bool outbound_pin_pick_null_args(void)
{
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = outbound_pin_init(&cm, &sigs);
    struct addr_info pick;
    enum connman_outbound_target_source source = CONNMAN_TARGET_ADDRMAN;
    size_t cursor = 0;
    size_t index = 5;
    memset(&pick, 0, sizeof(pick));
    ok = ok && !connman_pick_next_outbound_target(NULL, &cursor, &pick,
                                                  &source, &index);
    ok = ok && !connman_pick_next_outbound_target(&cm, NULL, &pick,
                                                  &source, &index);
    ok = ok && !connman_pick_next_outbound_target(&cm, &cursor, NULL,
                                                  &source, &index);
    ok = ok && !connman_pick_next_outbound_target(&cm, &cursor, &pick,
                                                  NULL, &index);
    ok = ok && source == CONNMAN_TARGET_ADDRMAN && index == 5 && cursor == 0;
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_pick_empty_yields_none(void)
{
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = outbound_pin_init(&cm, &sigs);
    struct addr_info pick;
    enum connman_outbound_target_source source = CONNMAN_TARGET_ADDRMAN;
    size_t cursor = 7;
    size_t index = 5;
    memset(&pick, 0xAA, sizeof(pick));
    ok = ok && !connman_pick_next_outbound_target(&cm, &cursor, &pick,
                                                  &source, &index);
    ok = ok && source == CONNMAN_TARGET_NONE && index == SIZE_MAX &&
         cursor == 7;
    ok = ok && pick.addr.svc.port == 0 && pick.addr.svc.addr.ip[0] == 0 &&
         pick.addr.svc.addr.ip[15] == 0;
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_pick_connect_only_gates_addrman(void)
{
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = outbound_pin_init(&cm, &sigs);
    outbound_pin_add_addrman_47_88(&cm);
    struct addr_info pick;
    enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
    size_t cursor = 0;
    size_t index = SIZE_MAX;
    memset(&pick, 0, sizeof(pick));
    g_connect_only = true;
    ok = ok && !connman_pick_next_outbound_target(&cm, &cursor, &pick,
                                                  &source, &index);
    g_connect_only = false;
    ok = ok && source == CONNMAN_TARGET_NONE && index == SIZE_MAX;
    ok = ok && outbound_pin_addrman_attempts(&cm, 47, 88) == 0;
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_pick_skips_retired_and_cooling(void)
{
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = outbound_pin_init(&cm, &sigs);
    outbound_pin_add_addnode(&cm, 203, 0, 113, 10);
    outbound_pin_add_addnode(&cm, 198, 51, 100, 7);
    outbound_pin_add_addnode(&cm, 192, 0, 2, 9);
    cm.addnode_retired[0] = true;
    cm.addnode_last_attempt[1] = (int64_t)platform_time_wall_time_t() + 1000;
    struct addr_info pick;
    enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
    size_t cursor = 0;
    size_t index = SIZE_MAX;
    memset(&pick, 0, sizeof(pick));
    ok = ok && connman_pick_next_outbound_target(&cm, &cursor, &pick,
                                                 &source, &index);
    ok = ok && source == CONNMAN_TARGET_ADDNODE && index == 2 &&
         cursor == 0;
    ok = ok && net_addr_eq(&pick.addr.svc.addr,
                           &cm.addnodes[2].svc.addr);
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_pick_cursor_wraps(void)
{
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = outbound_pin_init(&cm, &sigs);
    outbound_pin_add_addnode(&cm, 203, 0, 113, 10);
    outbound_pin_add_addnode(&cm, 198, 51, 100, 7);
    outbound_pin_add_addnode(&cm, 192, 0, 2, 9);
    struct addr_info pick;
    enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
    size_t cursor = 4;
    size_t index = SIZE_MAX;
    memset(&pick, 0, sizeof(pick));
    /* cursor 4 starts the walk at 4 % 3 == 1 */
    ok = ok && connman_pick_next_outbound_target(&cm, &cursor, &pick,
                                                 &source, &index);
    ok = ok && source == CONNMAN_TARGET_ADDNODE && index == 1 && cursor == 2;
    ok = ok && connman_pick_next_outbound_target(&cm, &cursor, &pick,
                                                 &source, &index);
    ok = ok && index == 2 && cursor == 0;
    ok = ok && connman_pick_next_outbound_target(&cm, &cursor, &pick,
                                                 &source, &index);
    ok = ok && index == 0 && cursor == 1;
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_pick_connected_clears_backoff(void)
{
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = outbound_pin_init(&cm, &sigs);
    ok = ok && add_test_peer(&cm, 203, 0, 113, 10,
                             PEER_HANDSHAKE_COMPLETE, false, false) != NULL;
    outbound_pin_add_addnode(&cm, 203, 0, 113, 10);
    outbound_pin_add_addnode(&cm, 198, 51, 100, 7);
    cm.addnode_backoff_sec[0] = 120;
    struct addr_info pick;
    enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
    size_t cursor = 0;
    size_t index = SIZE_MAX;
    memset(&pick, 0, sizeof(pick));
    ok = ok && connman_pick_next_outbound_target(&cm, &cursor, &pick,
                                                 &source, &index);
    ok = ok && source == CONNMAN_TARGET_ADDNODE && index == 1 && cursor == 0;
    ok = ok && cm.addnode_backoff_sec[0] == 0;
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_pick_backoff_window(void)
{
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = outbound_pin_init(&cm, &sigs);
    outbound_pin_add_addnode(&cm, 203, 0, 113, 10);
    outbound_pin_add_addnode(&cm, 198, 51, 100, 7);
    int64_t now = (int64_t)platform_time_wall_time_t();
    /* 100 s ago inside a 300 s backoff: cooling. 40 s ago with no backoff
     * uses the 30 s default: ready. */
    cm.addnode_backoff_sec[0] = 300;
    cm.addnode_last_attempt[0] = now - 100;
    cm.addnode_backoff_sec[1] = 0;
    cm.addnode_last_attempt[1] = now - 40;
    struct addr_info pick;
    enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
    size_t cursor = 0;
    size_t index = SIZE_MAX;
    memset(&pick, 0, sizeof(pick));
    ok = ok && connman_pick_next_outbound_target(&cm, &cursor, &pick,
                                                 &source, &index);
    ok = ok && source == CONNMAN_TARGET_ADDNODE && index == 1 && cursor == 0;
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_pick_saturated_group(void)
{
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = outbound_pin_init(&cm, &sigs);
    ok = ok && add_test_peer(&cm, 203, 0, 113, 50,
                             PEER_HANDSHAKE_COMPLETE, false, false) != NULL;
    ok = ok && add_test_peer(&cm, 203, 0, 113, 51,
                             PEER_HANDSHAKE_COMPLETE, false, false) != NULL;
    outbound_pin_add_addnode(&cm, 203, 0, 113, 10);
    outbound_pin_add_addnode(&cm, 198, 51, 100, 7);
    struct addr_info pick;
    enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
    size_t cursor = 0;
    size_t index = SIZE_MAX;
    memset(&pick, 0, sizeof(pick));
    /* Group 203.0 holds MAX_OUTBOUND_PER_GROUP16 outbound peers, so its
     * addnode is deferred while 198.51's addnode is ready. */
    ok = ok && connman_pick_next_outbound_target(&cm, &cursor, &pick,
                                                 &source, &index);
    ok = ok && source == CONNMAN_TARGET_ADDNODE && index == 1 && cursor == 0;
    /* Retire the only other ready addnode: nothing else is ready, so the
     * saturated addnode is dialled anyway. */
    cm.addnode_retired[1] = true;
    cursor = 0;
    index = SIZE_MAX;
    ok = ok && connman_pick_next_outbound_target(&cm, &cursor, &pick,
                                                 &source, &index);
    ok = ok && source == CONNMAN_TARGET_ADDNODE && index == 0 && cursor == 1;
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_pick_addrman_fallthrough(void)
{
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = outbound_pin_init(&cm, &sigs);
    outbound_pin_add_addnode(&cm, 203, 0, 113, 10);
    cm.addnode_last_attempt[0] = (int64_t)platform_time_wall_time_t() + 1000;
    outbound_pin_add_addrman_47_88(&cm);
    struct addr_info pick;
    enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
    size_t cursor = 0;
    size_t index = SIZE_MAX;
    memset(&pick, 0, sizeof(pick));
    ok = ok && connman_pick_next_outbound_target(&cm, &cursor, &pick,
                                                 &source, &index);
    ok = ok && source == CONNMAN_TARGET_ADDRMAN && index == SIZE_MAX &&
         cursor == 0;
    ok = ok && pick.addr.svc.addr.ip[12] == 47 &&
         pick.addr.svc.addr.ip[13] == 88 && pick.addr.svc.port == 8033;
    ok = ok && outbound_pin_addrman_attempts(&cm, 47, 88) == 1;
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_health_is_zero(const struct connman_outbound_health *h)
{
    struct connman_outbound_health zero;
    memset(&zero, 0, sizeof(zero));
    return memcmp(h, &zero, sizeof(zero)) == 0;
}

static bool outbound_pin_health_null_args(void)
{
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = outbound_pin_init(&cm, &sigs);
    struct connman_outbound_health h;
    memset(&h, 0xff, sizeof(h));
    connman_get_outbound_health(NULL, &h);
    ok = ok && outbound_pin_health_is_zero(&h);
    /* NULL out: nothing to write, must simply return. */
    connman_get_outbound_health(&cm, NULL);
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_health_addnode_ledger(void)
{
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = outbound_pin_init(&cm, &sigs);
    outbound_pin_add_addnode(&cm, 203, 0, 113, 10);
    outbound_pin_add_addnode(&cm, 198, 51, 100, 7);
    outbound_pin_add_addnode(&cm, 192, 0, 2, 9);
    cm.addnode_tcp_failures[0] = 3;
    cm.addnode_tcp_failures[1] = 0;
    cm.addnode_tcp_failures[2] = 0;
    cm.addnode_protocol_failures[0] = 0;
    cm.addnode_protocol_failures[1] = 2;
    cm.addnode_protocol_failures[2] = 0;
    cm.addnode_backoff_sec[0] = 60;
    cm.addnode_backoff_sec[1] = 120;
    cm.addnode_backoff_sec[2] = 0;
    cm.addnode_retired[0] = false;
    cm.addnode_retired[1] = false;
    cm.addnode_retired[2] = true;
    struct connman_outbound_health h;
    memset(&h, 0, sizeof(h));
    connman_get_outbound_health(&cm, &h);
    ok = ok && h.addnode_count == 3 && h.addnode_tcp_failures == 3 &&
         h.addnode_protocol_failures == 2 && h.addnode_backoff_active == 2 &&
         h.addnode_backoff_max_sec == 120 && h.addnode_retired_count == 1;
    ok = ok && h.outbound_total == 0 && h.inbound_total == 0 &&
         h.ipv4_group_count == 0;
    connman_free(&cm);
    return ok;
}

/* Feeler and disconnected peers are excluded. The handshaked outbound peer
 * without NODE_NETWORK is neither healthy nor handshake-pending. */
static bool outbound_pin_health_classes_expected(
    const struct connman_outbound_health *h)
{
    return h->outbound_total == 1 && h->healthy == 0 &&
           h->handshake_incomplete == 0 && h->connecting == 0 &&
           h->ipv4_group_count == 1 && h->healthy_ipv4_group_count == 0 &&
           h->inbound_total == 2 && h->inbound_healthy == 1 &&
           h->inbound_handshake_incomplete == 1;
}

static bool outbound_pin_health_peer_classes(void)
{
    struct connman cm;
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    bool ok = outbound_pin_init(&cm, &sigs);
    struct p2p_node *feeler = add_test_peer(&cm, 203, 0, 113, 60,
                                            PEER_ACTIVE, false, false);
    struct p2p_node *quiet = add_test_peer(&cm, 198, 51, 100, 8,
                                           PEER_ACTIVE, false, false);
    ok = ok && feeler != NULL && quiet != NULL;
    ok = ok && add_test_peer(&cm, 192, 0, 2, 20, PEER_CONNECTING,
                             true, false) != NULL;
    ok = ok && add_test_peer(&cm, 192, 0, 2, 21, PEER_ACTIVE,
                             true, false) != NULL;
    ok = ok && add_test_peer(&cm, 10, 0, 0, 5, PEER_ACTIVE,
                             false, true) != NULL;
    if (feeler)
        feeler->is_feeler = true;
    if (quiet)
        quiet->services = 0;
    struct connman_outbound_health h;
    memset(&h, 0, sizeof(h));
    connman_get_outbound_health(&cm, &h);
    ok = ok && outbound_pin_health_classes_expected(&h);
    connman_free(&cm);
    return ok;
}

struct outbound_pin_cycle_ctx {
    char log[8];
    size_t len;
};

struct outbound_pin_expect {
    bool ret;
    uint64_t snapshotted;
    uint64_t sends;
    uint64_t processes;
    uint64_t ready;
    const char *log;
};

static void outbound_pin_log(struct outbound_pin_cycle_ctx *c, char tag)
{
    if (c->len < sizeof(c->log))
        c->log[c->len++] = tag;
}

static bool outbound_pin_cycle_send(void *ctx, struct p2p_node *node,
                                    bool send_trickle)
{
    (void)node;
    (void)send_trickle;
    outbound_pin_log(ctx, 'S');
    return true;
}

static bool outbound_pin_cycle_process(void *ctx, struct p2p_node *node)
{
    (void)node;
    outbound_pin_log(ctx, 'P');
    return true;
}

static bool outbound_pin_cycle_setup(struct connman *cm,
    struct node_signals *sigs, struct outbound_pin_cycle_ctx *ctx,
    bool with_send, bool with_process)
{
    memset(sigs, 0, sizeof(*sigs));
    memset(ctx, 0, sizeof(*ctx));
    sigs->ctx = ctx;
    if (with_send)
        sigs->send_messages = outbound_pin_cycle_send;
    if (with_process)
        sigs->process_messages = outbound_pin_cycle_process;
    return outbound_pin_init(cm, sigs);
}

static bool outbound_pin_cycle_expect(struct connman *cm,
    const struct outbound_pin_cycle_ctx *ctx, bool got,
    const struct outbound_pin_expect *want)
{
    struct connman_message_cycle_stats st;
    connman_get_message_cycle_stats(cm, &st);
    size_t n = strlen(want->log);
    return got == want->ret && st.cycles == 1 &&
           st.nodes_snapshotted == want->snapshotted &&
           st.send_calls == want->sends &&
           st.process_calls == want->processes &&
           st.recv_ready == want->ready &&
           ctx->len == n && memcmp(ctx->log, want->log, n) == 0;
}

static bool outbound_pin_seed_recv(struct connman *cm, struct p2p_node *node,
                                   size_t count)
{
    struct msg_header hdr;
    msg_header_init_full(&hdr, cm->manager.message_start, "verack", 0);
    for (size_t i = 0; i < count; i++)
        if (!p2p_node_receive_bytes(node, (const char *)&hdr, MSG_HEADER_SIZE,
                                    cm->manager.message_start))
            return false;
    return true;
}

static bool outbound_pin_cycle_no_peers(void)
{
    struct connman cm;
    struct node_signals sigs;
    struct outbound_pin_cycle_ctx ctx;
    bool ok = outbound_pin_cycle_setup(&cm, &sigs, &ctx, true, true);
    bool got = connman_run_message_cycle(&cm);
    const struct outbound_pin_expect want = {false, 0, 0, 0, 0, ""};
    ok = ok && outbound_pin_cycle_expect(&cm, &ctx, got, &want);
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_cycle_disconnected_only(void)
{
    struct connman cm;
    struct node_signals sigs;
    struct outbound_pin_cycle_ctx ctx;
    bool ok = outbound_pin_cycle_setup(&cm, &sigs, &ctx, true, true);
    ok = ok && add_test_peer(&cm, 203, 0, 113, 70, PEER_ACTIVE,
                             false, true) != NULL;
    bool got = connman_run_message_cycle(&cm);
    const struct outbound_pin_expect want = {false, 0, 0, 0, 0, ""};
    ok = ok && outbound_pin_cycle_expect(&cm, &ctx, got, &want);
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_cycle_serving_sends_only(void)
{
    struct connman cm;
    struct node_signals sigs;
    struct outbound_pin_cycle_ctx ctx;
    bool ok = outbound_pin_cycle_setup(&cm, &sigs, &ctx, true, true);
    ok = ok && add_test_peer(&cm, 203, 0, 113, 71, PEER_SNAPSHOT_SERVING,
                             false, false) != NULL;
    bool got = connman_run_message_cycle(&cm);
    /* Serving counts as work from the send phase alone. */
    const struct outbound_pin_expect want = {true, 1, 1, 0, 0, "S"};
    ok = ok && outbound_pin_cycle_expect(&cm, &ctx, got, &want);
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_cycle_active_idle_no_work(void)
{
    struct connman cm;
    struct node_signals sigs;
    struct outbound_pin_cycle_ctx ctx;
    bool ok = outbound_pin_cycle_setup(&cm, &sigs, &ctx, true, true);
    ok = ok && add_test_peer(&cm, 203, 0, 113, 72, PEER_ACTIVE,
                             false, false) != NULL;
    bool got = connman_run_message_cycle(&cm);
    const struct outbound_pin_expect want = {false, 1, 1, 0, 0, "S"};
    ok = ok && outbound_pin_cycle_expect(&cm, &ctx, got, &want);
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_cycle_recv_processed(void)
{
    struct connman cm;
    struct node_signals sigs;
    struct outbound_pin_cycle_ctx ctx;
    bool ok = outbound_pin_cycle_setup(&cm, &sigs, &ctx, true, true);
    struct p2p_node *n = add_test_peer(&cm, 203, 0, 113, 73, PEER_ACTIVE,
                                       false, false);
    ok = ok && n && outbound_pin_seed_recv(&cm, n, 2);
    bool got = connman_run_message_cycle(&cm);
    const struct outbound_pin_expect want = {true, 1, 1, 1, 1, "SP"};
    ok = ok && outbound_pin_cycle_expect(&cm, &ctx, got, &want);
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_cycle_recv_without_process(void)
{
    struct connman cm;
    struct node_signals sigs;
    struct outbound_pin_cycle_ctx ctx;
    bool ok = outbound_pin_cycle_setup(&cm, &sigs, &ctx, true, false);
    struct p2p_node *n = add_test_peer(&cm, 203, 0, 113, 74, PEER_ACTIVE,
                                       false, false);
    ok = ok && n && outbound_pin_seed_recv(&cm, n, 2);
    bool got = connman_run_message_cycle(&cm);
    const struct outbound_pin_expect want = {false, 1, 1, 0, 0, "S"};
    ok = ok && outbound_pin_cycle_expect(&cm, &ctx, got, &want);
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_cycle_process_without_send(void)
{
    struct connman cm;
    struct node_signals sigs;
    struct outbound_pin_cycle_ctx ctx;
    bool ok = outbound_pin_cycle_setup(&cm, &sigs, &ctx, false, true);
    struct p2p_node *n = add_test_peer(&cm, 203, 0, 113, 75, PEER_ACTIVE,
                                       false, false);
    ok = ok && n && outbound_pin_seed_recv(&cm, n, 1);
    bool got = connman_run_message_cycle(&cm);
    const struct outbound_pin_expect want = {true, 1, 0, 1, 1, "P"};
    ok = ok && outbound_pin_cycle_expect(&cm, &ctx, got, &want);
    connman_free(&cm);
    return ok;
}

static bool outbound_pin_cycle_all_sends_before_processing(void)
{
    struct connman cm;
    struct node_signals sigs;
    struct outbound_pin_cycle_ctx ctx;
    bool ok = outbound_pin_cycle_setup(&cm, &sigs, &ctx, true, true);
    struct p2p_node *a = add_test_peer(&cm, 203, 0, 113, 76, PEER_ACTIVE,
                                       false, false);
    struct p2p_node *b = add_test_peer(&cm, 203, 0, 113, 77, PEER_ACTIVE,
                                       false, false);
    struct p2p_node *gone = add_test_peer(&cm, 203, 0, 113, 78, PEER_ACTIVE,
                                          false, true);
    ok = ok && a && b && gone &&
         outbound_pin_seed_recv(&cm, a, 1) &&
         outbound_pin_seed_recv(&cm, b, 1) &&
         outbound_pin_seed_recv(&cm, gone, 1);
    bool got = connman_run_message_cycle(&cm);
    /* The disconnected peer is neither sent to nor processed. */
    const struct outbound_pin_expect want = {true, 2, 2, 2, 2, "SSPP"};
    ok = ok && outbound_pin_cycle_expect(&cm, &ctx, got, &want);
    connman_free(&cm);
    return ok;
}

int check_connman_outbound_pin_characterization(void)
{
    int failures = 0;
    failures += outbound_pin_report("pick refuses null arguments",
                                    outbound_pin_pick_null_args());
    failures += outbound_pin_report("pick on empty connman yields none",
                                    outbound_pin_pick_empty_yields_none());
    failures += outbound_pin_report("pick gates addrman on connect-only",
                                    outbound_pin_pick_connect_only_gates_addrman());
    failures += outbound_pin_report("pick skips retired and cooling addnodes",
                                    outbound_pin_pick_skips_retired_and_cooling());
    failures += outbound_pin_report("pick walks cursor with wraparound",
                                    outbound_pin_pick_cursor_wraps());
    failures += outbound_pin_report("pick clears backoff of connected addnode",
                                    outbound_pin_pick_connected_clears_backoff());
    failures += outbound_pin_report("pick honours per-addnode backoff window",
                                    outbound_pin_pick_backoff_window());
    failures += outbound_pin_report("pick defers saturated-group addnode",
                                    outbound_pin_pick_saturated_group());
    failures += outbound_pin_report("pick falls through to addrman",
                                    outbound_pin_pick_addrman_fallthrough());
    failures += outbound_pin_report("outbound health null arguments",
                                    outbound_pin_health_null_args());
    failures += outbound_pin_report("outbound health addnode ledger",
                                    outbound_pin_health_addnode_ledger());
    failures += outbound_pin_report("outbound health peer classes",
                                    outbound_pin_health_peer_classes());
    failures += outbound_pin_report("message cycle with no peers",
                                    outbound_pin_cycle_no_peers());
    failures += outbound_pin_report("message cycle skips disconnected only",
                                    outbound_pin_cycle_disconnected_only());
    failures += outbound_pin_report("message cycle serving peer is work",
                                    outbound_pin_cycle_serving_sends_only());
    failures += outbound_pin_report("message cycle idle active peer",
                                    outbound_pin_cycle_active_idle_no_work());
    failures += outbound_pin_report("message cycle processes received",
                                    outbound_pin_cycle_recv_processed());
    failures += outbound_pin_report("message cycle recv without processor",
                                    outbound_pin_cycle_recv_without_process());
    failures += outbound_pin_report("message cycle process without send",
                                    outbound_pin_cycle_process_without_send());
    failures += outbound_pin_report("message cycle sends before processing",
                                    outbound_pin_cycle_all_sends_before_processing());
    return failures;
}

/* Charge an addrman entry (matched by ip[12]) with a failure streak while
 * keeping whatever success history it has. */
static bool starving_set_streak(struct connman *cm, uint8_t first_octet,
                                int attempts, int64_t last_try)
{
    for (int i = 0; i < cm->manager.addrman.id_count; i++) {
        struct addr_info *info = &cm->manager.addrman.entries[i];
        if (info->used && info->addr.svc.addr.ip[12] == first_octet) {
            info->attempts = attempts;
            info->last_try = last_try;
            return true;
        }
    }
    return false;
}

/* An outage charges every peer. Once the network returns, a peer this node
 * has handshaken with must be redialed within a minute while no outbound peer
 * is healthy, not after its six-hour streak cooldown; an address never reached
 * keeps its cooldown, and so does the proven peer once any peer is healthy. */
int check_connman_addnode_starving_redials_proven_peer(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: with no healthy peer a proven peer is "
           "redialed within a minute... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        struct net_addr src;
        memset(&sigs, 0, sizeof(sigs));
        net_addr_init(&src);
        bool ok = connman_init(&cm, params, &sigs);
        int64_t now = (int64_t)platform_time_wall_time_t();

        struct net_address proven, stranger;
        test_set_ipv4(&proven, 82, 165, 1, 1, 8033);
        proven.nTime = (uint32_t)now;
        test_set_ipv4(&stranger, 83, 169, 1, 1, 8033);
        stranger.nTime = (uint32_t)now;
        ok = ok && addrman_add(&cm.manager.addrman, &proven, &src, 0) &&
             addrman_add(&cm.manager.addrman, &stranger, &src, 0);
        if (ok)
            addrman_good(&cm.manager.addrman, &proven.svc, now - 3600);
        ok = ok && starving_set_streak(&cm, 82, 10, now - 120) &&
             starving_set_streak(&cm, 83, 10, now - 120);

        struct connman_dial_candidate batch[4];
        size_t n = ok ? connman_gather_dial_candidates(&cm, batch, 4) : 0;
        ok = ok && n == 1 && batch[0].source == CONNMAN_TARGET_ADDRMAN &&
             batch[0].addr.svc.addr.ip[12] == 82;

        ok = ok && starving_set_streak(&cm, 82, 10, now - 120) &&
             add_test_peer(&cm, 84, 200, 1, 1, PEER_HANDSHAKE_COMPLETE,
                           false, false) != NULL;
        n = ok ? connman_gather_dial_candidates(&cm, batch, 4) : 1;
        ok = ok && n == 0;

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── connman_gather_known_zcl23_candidate branch pins (characterization) ──
 * The ZCL23 step is reached through connman_gather_dial_candidates, its public
 * caller. Each case forces an even preference round so this step runs first.
 * Refusal rows use max 8, so an empty anchor/addrman step cannot hide a ZCL23
 * refusal behind a general pick. Success rows use max 1. Peers are public
 * routable addresses: RFC 5737 space is not routable, so addrman would refuse
 * it and the row would test the wrong gate. */

static void zcl23_pin_init(struct connman *cm,
                           struct test_known_zcl23_ctx *known, bool *ok)
{
    chain_params_select(CHAIN_MAIN);
    const struct chain_params *params = chain_params_get();
    struct node_signals sigs;
    memset(&sigs, 0, sizeof(sigs));
    memset(known, 0, sizeof(*known));
    *ok = connman_init(cm, params, &sigs);
    connman_set_known_zcl23_peer_source(cm, test_known_zcl23_peers, known);
}

static size_t zcl23_pin_gather(struct connman *cm,
                               struct connman_dial_candidate *out, size_t max)
{
    atomic_store(&cm->zcl23_preference_round, 0);
    return connman_gather_dial_candidates(cm, out, max);
}

static bool zcl23_pin_counts(struct connman *cm, uint64_t seen,
                             uint64_t policy, uint64_t backoff,
                             uint64_t dials)
{
    return atomic_load(&cm->zcl23_candidates_seen) == seen &&
           atomic_load(&cm->zcl23_policy_skips) == policy &&
           atomic_load(&cm->zcl23_backoff_skips) == backoff &&
           atomic_load(&cm->zcl23_dials_scheduled) == dials;
}

/* Recorded addrman attempts for the public IPv4 endpoint, or -1 when addrman
 * holds no entry for it. */
static int zcl23_pin_attempts(struct connman *cm, uint8_t a, uint8_t b,
                              uint8_t c, uint8_t d)
{
    struct net_address addr;
    struct addr_info info;
    memset(&info, 0, sizeof(info));
    test_set_ipv4(&addr, a, b, c, d, 8033);
    if (!addrman_find_info(&cm->manager.addrman, &addr.svc, &info))
        return -1;
    return info.attempts;
}

static void zcl23_pin_add(struct connman *cm, uint8_t a, uint8_t b,
                          uint8_t c, uint8_t d, int64_t nTime)
{
    struct net_address addr;
    struct net_addr source;
    test_set_ipv4(&addr, a, b, c, d, 8033);
    addr.nTime = (uint32_t)nTime;
    net_addr_init(&source);
    (void)addrman_add(&cm->manager.addrman, &addr, &source, 0);
}

static struct p2p_node *zcl23_pin_inbound_ephemeral(struct connman *cm,
                                                    uint64_t services)
{
    struct net_address adv;
    struct p2p_node *node = add_test_peer(
        cm, 140, 174, 189, 3, PEER_HANDSHAKE_COMPLETE, true, false);
    if (!node)
        return NULL;
    test_set_ipv4(&adv, 140, 174, 189, 3, 8033);
    node->addr.svc.port = 49152;
    node->services = services;
    node->advertised_service = adv.svc;
    node->advertised_service_valid = true;
    return node;
}

static int zcl23_pin_negative_peers(void *ctx,
                                    struct connman_known_peer *out,
                                    size_t max)
{
    (void)ctx;
    (void)out;
    (void)max;
    return -1;
}

static int zcl23_pin_report(const char *name, bool ok)
{
    printf("connman_zcl23 pins: %s... %s\n", name, ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static int zcl23_pin_no_source(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    connman_set_known_zcl23_peer_source(&cm, NULL, NULL);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 0 && zcl23_pin_counts(&cm, 0, 0, 0, 0);
    connman_free(&cm);
    return zcl23_pin_report("no peer source returns nothing, counts nothing",
                            ok);
}

static int zcl23_pin_empty_source(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 0 && zcl23_pin_counts(&cm, 0, 0, 0, 0);
    connman_free(&cm);
    return zcl23_pin_report("source reporting zero peers is a no-op", ok);
}

static int zcl23_pin_negative_source(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    connman_set_known_zcl23_peer_source(&cm, zcl23_pin_negative_peers, NULL);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 0 && zcl23_pin_counts(&cm, 0, 0, 0, 0);
    connman_free(&cm);
    return zcl23_pin_report("source reporting a negative count is a no-op",
                            ok);
}

static int zcl23_pin_unreachable_port(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    test_known_add_ipv4(&known, 60, 1, 1, 1, 9999);
    test_known_add_ipv4(&known, 60, 1, 1, 2, 9999);
    test_known_add_ipv4(&known, 60, 1, 1, 3, 9999);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 0 && zcl23_pin_counts(&cm, 3, 3, 0, 0) &&
         zcl23_pin_attempts(&cm, 60, 1, 1, 1) == -1;
    connman_free(&cm);
    return zcl23_pin_report("unreachable port skipped as policy, not added",
                            ok);
}

static int zcl23_pin_loopback_not_routable(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    test_known_add_ipv4(&known, 127, 0, 0, 1, 8033);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 0 && zcl23_pin_counts(&cm, 1, 1, 0, 0);
    connman_free(&cm);
    return zcl23_pin_report("non-routable endpoint refused by addrman", ok);
}

static int zcl23_pin_local_host(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    struct net_address self;
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    test_set_ipv4(&self, 140, 174, 189, 3, 8033);
    ok = ok && add_local(&cm.manager, &self.svc, 1);
    test_known_add_ipv4(&known, 140, 174, 189, 3, 8033);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 0 && zcl23_pin_counts(&cm, 1, 1, 0, 0);
    connman_free(&cm);
    return zcl23_pin_report("own local host endpoint is not dialed", ok);
}

static int zcl23_pin_inbound_zcl23_suppresses(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    test_known_add_ipv4(&known, 140, 174, 189, 3, 8033);
    ok = ok && zcl23_pin_inbound_ephemeral(&cm, NODE_NETWORK | NODE_ZCL23);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 0 && zcl23_pin_counts(&cm, 1, 1, 0, 0);
    connman_free(&cm);
    return zcl23_pin_report("handshaked ZCL23 inbound owns its endpoint", ok);
}

static int zcl23_pin_inbound_plain_not_suppressed(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    test_known_add_ipv4(&known, 140, 174, 189, 3, 8033);
    ok = ok && zcl23_pin_inbound_ephemeral(&cm, NODE_NETWORK);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 1) : 0;
    ok = ok && n == 1 && out[0].addr.svc.port == 8033 &&
         out[0].source == CONNMAN_TARGET_ZCL23_DB &&
         zcl23_pin_counts(&cm, 1, 0, 0, 1);
    connman_free(&cm);
    return zcl23_pin_report("non-ZCL23 inbound does not suppress the dial", ok);
}

static int zcl23_pin_outbound_connected(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    test_known_add_ipv4(&known, 140, 174, 189, 3, 8033);
    ok = ok && add_test_peer(&cm, 140, 174, 189, 3, PEER_HANDSHAKE_COMPLETE,
                             false, false);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 0 && zcl23_pin_counts(&cm, 1, 1, 0, 0);
    connman_free(&cm);
    return zcl23_pin_report("endpoint already connected outbound is skipped",
                            ok);
}

static int zcl23_pin_batch_has_candidate(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    dialer_pin_hint(&cm, &ok, 140, 174, 10, 7, 8033);
    test_known_add_ipv4(&known, 140, 174, 10, 7, 8033);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 1 && out[0].source == CONNMAN_TARGET_DHT_HINT &&
         out[0].addr.svc.port == 8033 && zcl23_pin_counts(&cm, 1, 1, 0, 0);
    connman_free(&cm);
    return zcl23_pin_report("endpoint already in batch is not repeated", ok);
}

static int zcl23_pin_batch_group_saturated(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    dialer_pin_hint(&cm, &ok, 140, 174, 10, 5, 8033);
    dialer_pin_hint(&cm, &ok, 140, 174, 10, 6, 18033);
    test_known_add_ipv4(&known, 140, 174, 10, 7, 8033);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 2 && dialer_pin_all_source(out, n,
                                               CONNMAN_TARGET_DHT_HINT) &&
         zcl23_pin_counts(&cm, 1, 1, 0, 0);
    connman_free(&cm);
    return zcl23_pin_report("full /16 in batch refuses a ZCL23 endpoint", ok);
}

static int zcl23_pin_batch_group_room(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    dialer_pin_hint(&cm, &ok, 140, 174, 10, 5, 8033);
    test_known_add_ipv4(&known, 140, 174, 10, 7, 8033);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 2 && out[0].source == CONNMAN_TARGET_DHT_HINT &&
         out[1].source == CONNMAN_TARGET_ZCL23_DB &&
         out[1].addr.svc.addr.ip[15] == 7 && zcl23_pin_counts(&cm, 1, 0, 0, 1);
    connman_free(&cm);
    return zcl23_pin_report("one /16 batch member leaves room for ZCL23", ok);
}

static int zcl23_pin_backoff_active(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    int64_t now = (int64_t)platform_time_wall_time_t();
    zcl23_pin_init(&cm, &known, &ok);
    zcl23_pin_add(&cm, 150, 1, 1, 1, now);
    ok = ok && test_addrman_set_fail(&cm, 150, 1, now);
    test_known_add_ipv4(&known, 150, 1, 1, 1, 8033);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 0 && zcl23_pin_counts(&cm, 1, 0, 1, 0) &&
         zcl23_pin_attempts(&cm, 150, 1, 1, 1) == 1;
    connman_free(&cm);
    return zcl23_pin_report("endpoint inside its cooldown counts as backoff",
                            ok);
}

static int zcl23_pin_backoff_elapsed(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    struct addr_info info;
    bool ok = true;
    int64_t now = (int64_t)platform_time_wall_time_t();
    zcl23_pin_init(&cm, &known, &ok);
    zcl23_pin_add(&cm, 151, 1, 1, 1, now);
    ok = ok && test_addrman_set_fail(&cm, 151, 1, now - 61);
    test_known_add_ipv4(&known, 151, 1, 1, 1, 8033);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 1) : 0;
    memset(&info, 0, sizeof(info));
    struct net_address want;
    test_set_ipv4(&want, 151, 1, 1, 1, 8033);
    ok = ok && n == 1 && out[0].source == CONNMAN_TARGET_ZCL23_DB &&
         zcl23_pin_counts(&cm, 1, 0, 0, 1) &&
         addrman_find_info(&cm.manager.addrman, &want.svc, &info) &&
         info.attempts == 2 && info.last_try >= now;
    connman_free(&cm);
    return zcl23_pin_report("elapsed cooldown dials and is charged once", ok);
}

static int zcl23_pin_external_refused(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    msg_version_set_external_ip("160.1.1.1", 8033);
    test_known_add_ipv4(&known, 160, 1, 1, 1, 8033);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 8) : 1;
    ok = ok && n == 0 && zcl23_pin_counts(&cm, 1, 1, 0, 0);
    msg_version_clear_external_ip_for_test();
    connman_free(&cm);
    return zcl23_pin_report("our own advertised external endpoint refused", ok);
}

static int zcl23_pin_external_other_port(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    msg_version_set_external_ip("160.1.1.1", 9999);
    test_known_add_ipv4(&known, 160, 1, 1, 1, 8033);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 1) : 0;
    ok = ok && n == 1 && out[0].source == CONNMAN_TARGET_ZCL23_DB &&
         zcl23_pin_counts(&cm, 1, 0, 0, 1);
    msg_version_clear_external_ip_for_test();
    connman_free(&cm);
    return zcl23_pin_report("external IP on another port does not refuse", ok);
}

static int zcl23_pin_success_fields(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    struct net_address want;
    bool ok = true;
    int64_t now = (int64_t)platform_time_wall_time_t();
    zcl23_pin_init(&cm, &known, &ok);
    test_set_ipv4(&want, 205, 209, 104, 118, 8033);
    test_known_add_ipv4(&known, 205, 209, 104, 118, 8033);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 1) : 0;
    ok = ok && n == 1 && net_service_eq(&out[0].addr.svc, &want.svc) &&
         (int64_t)out[0].addr.nTime >= now &&
         out[0].source == CONNMAN_TARGET_ZCL23_DB &&
         out[0].addnode_index == SIZE_MAX && !out[0].is_feeler &&
         zcl23_pin_counts(&cm, 1, 0, 0, 1) &&
         zcl23_pin_attempts(&cm, 205, 209, 104, 118) == 1;
    connman_free(&cm);
    return zcl23_pin_report("success fills the candidate and charges addrman",
                            ok);
}

static int zcl23_pin_two_eligible(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    test_known_add_ipv4(&known, 60, 1, 1, 1, 8033);
    test_known_add_ipv4(&known, 61, 1, 1, 1, 8033);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 1) : 0;
    int a = zcl23_pin_attempts(&cm, 60, 1, 1, 1);
    int b = zcl23_pin_attempts(&cm, 61, 1, 1, 1);
    ok = ok && n == 1 && zcl23_pin_counts(&cm, 2, 0, 0, 1) &&
         ((a == 1 && b == -1) || (a == -1 && b == 1));
    connman_free(&cm);
    return zcl23_pin_report("first eligible peer wins, the other is untouched",
                            ok);
}

static int zcl23_pin_skip_then_eligible(void)
{
    struct connman cm;
    struct test_known_zcl23_ctx known;
    struct connman_dial_candidate out[8];
    bool ok = true;
    zcl23_pin_init(&cm, &known, &ok);
    test_known_add_ipv4(&known, 60, 1, 1, 1, 9999);
    test_known_add_ipv4(&known, 61, 1, 1, 1, 8033);
    size_t n = ok ? zcl23_pin_gather(&cm, out, 1) : 0;
    ok = ok && n == 1 && out[0].addr.svc.addr.ip[12] == 61 &&
         out[0].source == CONNMAN_TARGET_ZCL23_DB &&
         atomic_load(&cm.zcl23_policy_skips) <= 1 &&
         atomic_load(&cm.zcl23_dials_scheduled) == 1;
    connman_free(&cm);
    return zcl23_pin_report("unreachable peer skipped, eligible one dialed", ok);
}

int check_connman_zcl23_gather_pins(void)
{
    int failures = 0;
    failures += zcl23_pin_no_source();
    failures += zcl23_pin_empty_source();
    failures += zcl23_pin_negative_source();
    failures += zcl23_pin_unreachable_port();
    failures += zcl23_pin_loopback_not_routable();
    failures += zcl23_pin_local_host();
    failures += zcl23_pin_inbound_zcl23_suppresses();
    failures += zcl23_pin_inbound_plain_not_suppressed();
    failures += zcl23_pin_outbound_connected();
    failures += zcl23_pin_batch_has_candidate();
    failures += zcl23_pin_batch_group_saturated();
    failures += zcl23_pin_batch_group_room();
    failures += zcl23_pin_backoff_active();
    failures += zcl23_pin_backoff_elapsed();
    failures += zcl23_pin_external_refused();
    failures += zcl23_pin_external_other_port();
    failures += zcl23_pin_success_fields();
    failures += zcl23_pin_two_eligible();
    failures += zcl23_pin_skip_then_eligible();
    return failures;
}
