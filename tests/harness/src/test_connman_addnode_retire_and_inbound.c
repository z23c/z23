/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * connman addnode-fallback scenario checks: retire-threshold gating and
 * revival, census harvest into addrman, fixed-seed onion no-ops, relay-
 * block handshake gating, noise capability upgrade, and inbound
 * eviction/serial-dial policy.
 *
 * Split out of test_connman_addnode_fallback.c (which keeps the
 * includes, the fixture helpers shared across siblings, and the group
 * entry point) so no family member crosses the 1,500-line ceiling. */

#include "platform/time_compat.h"
#include "test/test_core.h"
#include "coins/undo.h"
#include "net/connman.h"
#include "services/private_applied_relay.h"
#include "services/chain_activation_service.h"
#include "validation/main_state.h"
#include "base/safe_alloc.h"
#include "net/tor_integration.h"
#include "net/onion_v3_address.h"
#include "storage/census_read.h"
#include "util/blocker.h"
#include <stdatomic.h>
#ifndef _WIN32
#include <sys/wait.h>
#endif
#include <unistd.h>
#include "test/test_connman_addnode_fallback_priv.h"


int check_connman_addnode_retire_both_thresholds(void)
{
    int failures = 0;
    /* ── addnode self-healing: RETIRE + HARVEST (net/connman.h) ─────────── */

    printf("connman_addnode_fallback: addnode retirement fires past BOTH "
           "thresholds and excludes it from dial rotation... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        if (ok) {
            struct net_address addr;
            test_set_ipv4(&addr, 198, 51, 100, 200, 8033);
            cm.addnodes[cm.num_addnodes++] = addr;
        }

        int64_t now = (int64_t)platform_time_wall_time_t();
        if (ok) {
            cm.addnode_tcp_failures[0] = ZCL_ADDNODE_RETIRE_MIN_TCP_FAILURES;
            cm.addnode_first_failure_ts[0] =
                now - ZCL_ADDNODE_RETIRE_MIN_WINDOW_SECS - 10;
        }

        /* Healthy outbound AT the floor: retirement is allowed to fire. */
        if (ok)
            connman_retire_dead_addnodes(&cm, (size_t)ZCL_PEER_FLOOR_HEALTHY);

        ok = ok && cm.addnode_retired[0];
        ok = ok && cm.addnode_retired_at[0] > 0;
        ok = ok && cm.addnode_retirements_total == 1;

        /* Idempotent: a second pass over an already-retired entry does not
         * double-count the lifetime counter. */
        if (ok)
            connman_retire_dead_addnodes(&cm, (size_t)ZCL_PEER_FLOOR_HEALTHY);
        ok = ok && cm.addnode_retirements_total == 1;

        /* Excluded from dial rotation: the only addnode present is retired,
         * addrman is empty, so no target is pickable. */
        if (ok) {
            struct addr_info pick;
            enum connman_outbound_target_source source = CONNMAN_TARGET_NONE;
            memset(&pick, 0, sizeof(pick));
            bool got = connman_pick_next_outbound_target(
                &cm, &cm.next_addnode_cursor, &pick, &source, NULL);
            ok = ok && !got;
        }

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_retire_needs_both_gates(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: addnode retirement needs BOTH the "
           "failure-count AND window thresholds, neither alone... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        if (ok) {
            struct net_address addr;
            test_set_ipv4(&addr, 198, 51, 100, 201, 8033);
            cm.addnodes[cm.num_addnodes++] = addr;
            test_set_ipv4(&addr, 198, 51, 100, 202, 8033);
            cm.addnodes[cm.num_addnodes++] = addr;
        }

        int64_t now = (int64_t)platform_time_wall_time_t();
        if (ok) {
            /* addnode[0]: window satisfied, count one short of the floor. */
            cm.addnode_tcp_failures[0] =
                ZCL_ADDNODE_RETIRE_MIN_TCP_FAILURES - 1;
            cm.addnode_first_failure_ts[0] =
                now - ZCL_ADDNODE_RETIRE_MIN_WINDOW_SECS - 10;
            /* addnode[1]: count satisfied, streak just started (window not
             * yet satisfied). */
            cm.addnode_tcp_failures[1] = ZCL_ADDNODE_RETIRE_MIN_TCP_FAILURES;
            cm.addnode_first_failure_ts[1] = now;
        }

        if (ok)
            connman_retire_dead_addnodes(&cm, (size_t)ZCL_PEER_FLOOR_HEALTHY);

        ok = ok && !cm.addnode_retired[0];
        ok = ok && !cm.addnode_retired[1];
        ok = ok && cm.addnode_retirements_total == 0;

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_retire_suppressed_below_floor(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: addnode retirement is suppressed "
           "below the healthy-outbound floor... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        if (ok) {
            struct net_address addr;
            test_set_ipv4(&addr, 198, 51, 100, 203, 8033);
            cm.addnodes[cm.num_addnodes++] = addr;
        }

        int64_t now = (int64_t)platform_time_wall_time_t();
        if (ok) {
            cm.addnode_tcp_failures[0] = ZCL_ADDNODE_RETIRE_MIN_TCP_FAILURES;
            cm.addnode_first_failure_ts[0] =
                now - ZCL_ADDNODE_RETIRE_MIN_WINDOW_SECS - 10;
        }

        /* Below the floor (ZCL_PEER_FLOOR_HEALTHY - 1 healthy outbound):
         * this addnode is a dial-of-last-resort and must NOT be retired
         * no matter how dead it looks. */
        if (ok)
            connman_retire_dead_addnodes(
                &cm, (size_t)ZCL_PEER_FLOOR_HEALTHY - 1);
        ok = ok && !cm.addnode_retired[0];
        ok = ok && cm.addnode_retirements_total == 0;

        /* Once the floor is met the same state retires, so the suppression
         * above was the floor guard. */
        if (ok)
            connman_retire_dead_addnodes(&cm, (size_t)ZCL_PEER_FLOOR_HEALTHY);
        ok = ok && cm.addnode_retired[0];

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_retire_revive_on_success(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: retired addnode revives on one "
           "successful dial... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        if (ok) {
            struct net_address addr;
            test_set_ipv4(&addr, 198, 51, 100, 204, 8033);
            cm.addnodes[cm.num_addnodes++] = addr;
        }

        int64_t now = (int64_t)platform_time_wall_time_t();
        if (ok) {
            cm.addnode_tcp_failures[0] = ZCL_ADDNODE_RETIRE_MIN_TCP_FAILURES;
            cm.addnode_first_failure_ts[0] =
                now - ZCL_ADDNODE_RETIRE_MIN_WINDOW_SECS - 10;
            connman_retire_dead_addnodes(&cm, (size_t)ZCL_PEER_FLOOR_HEALTHY);
        }
        ok = ok && cm.addnode_retired[0];

        if (ok)
            connman_record_addnode_attempt(&cm, 0, true);

        ok = ok && !cm.addnode_retired[0];
        ok = ok && cm.addnode_tcp_failures[0] == 0;
        ok = ok && cm.addnode_first_failure_ts[0] == 0;
        ok = ok && cm.addnode_backoff_sec[0] == 0;
        /* The lifetime counter is NOT decremented by a revival — it counts
         * retirement events, not "currently retired". */
        ok = ok && cm.addnode_retirements_total == 1;

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_retire_revive_on_readd(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: retired addnode revives on operator "
           "addnode re-add... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        struct net_address addr;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        /* Loopback, unused high port: connect_node's real connect() fails
         * (refused) near-instantly instead of hanging — the revival logic
         * under test runs before that connect attempt either way. */
        test_set_ipv4(&addr, 127, 0, 0, 1, 18921);
        if (ok)
            cm.addnodes[cm.num_addnodes++] = addr;

        int64_t now = (int64_t)platform_time_wall_time_t();
        if (ok) {
            cm.addnode_tcp_failures[0] = ZCL_ADDNODE_RETIRE_MIN_TCP_FAILURES;
            cm.addnode_first_failure_ts[0] =
                now - ZCL_ADDNODE_RETIRE_MIN_WINDOW_SECS - 10;
            cm.addnode_backoff_sec[0] = 1800;
            connman_retire_dead_addnodes(&cm, (size_t)ZCL_PEER_FLOOR_HEALTHY);
        }
        ok = ok && cm.addnode_retired[0];

        if (ok)
            connman_open_connection(&cm, &addr);

        ok = ok && !cm.addnode_retired[0];
        ok = ok && cm.addnode_backoff_sec[0] == 0;
        ok = ok && cm.addnode_tcp_failures[0] == 0;
        /* Re-adding an address already on the list must never duplicate
         * the entry. */
        ok = ok && cm.num_addnodes == 1;

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool addnode_census_found_only_good(struct connman *cm)
{
    bool found_good1 = false, found_good2 = false, found_bad = false;
    zcl_mutex_lock(&cm->manager.addrman.cs);
    for (int i = 0; i < cm->manager.addrman.id_count; i++) {
        struct addr_info *info = &cm->manager.addrman.entries[i];
        if (!info->used || !net_addr_is_ipv4(&info->addr.svc.addr))
            continue;
        const uint8_t *ip = info->addr.svc.addr.ip;
        if (ip[12] == 45 && ip[13] == 33 && ip[14] == 10) {
            if (ip[15] == 1) found_good1 = true;
            else if (ip[15] == 2) found_good2 = true;
            else if (ip[15] == 3 || ip[15] == 4) found_bad = true;
        }
    }
    zcl_mutex_unlock(&cm->manager.addrman.cs);
    return found_good1 && found_good2 && !found_bad;
}

int check_connman_addnode_census_harvest_to_addrman(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: census harvest adds proven-reachable "
           "candidates to addrman as discovery entries, not pinned "
           "addnodes... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        const bool initialized = connman_init(&cm, params, &sigs);
        char tmpdir[PATH_MAX];
        const bool have_dir = initialized &&
            test_mkdtemp(tmpdir, sizeof(tmpdir), "zcl_connman_harvest") != NULL;
        bool ok = have_dir;
        if (ok)
            cm.datadir = tmpdir;

        ok = ok && census_read_test_create_schema(tmpdir);

        int64_t now = (int64_t)platform_time_wall_time_t();
        if (ok) {
            /* Two good candidates: reachable (dial_success_count>0) with a
             * recent last_success, as census_read.c's ev_node_census_observed
             * fold produces. */
            struct census_node good1;
            memset(&good1, 0, sizeof(good1));
            snprintf(good1.ip, sizeof(good1.ip), "45.33.10.1");
            good1.port = 8033;
            good1.services = 1;
            good1.reported_height = 3200000;
            good1.first_seen = now - 100000;
            good1.last_seen = now - 30;
            good1.last_success = now - 30;
            good1.dial_success_count = 4;
            good1.dial_fail_count = 1;
            ok = ok && census_read_test_insert_node(tmpdir, &good1);

            struct census_node good2 = good1;
            snprintf(good2.ip, sizeof(good2.ip), "45.33.10.2");
            ok = ok && census_read_test_insert_node(tmpdir, &good2);

            /* Never-dialed: seen only via gossip, dial_success_count==0 —
             * must NOT be harvested (no proof it's actually reachable). */
            struct census_node never_dialed = good1;
            snprintf(never_dialed.ip, sizeof(never_dialed.ip), "45.33.10.3");
            never_dialed.dial_success_count = 0;
            never_dialed.last_success = 0;
            ok = ok && census_read_test_insert_node(tmpdir, &never_dialed);

            /* Stale: reachable once, but its last success is older than
             * ZCL_ADDNODE_HARVEST_RECENT_SUCCESS_SECS, so not harvested. */
            struct census_node stale = good1;
            snprintf(stale.ip, sizeof(stale.ip), "45.33.10.4");
            stale.last_seen = now - 30;   /* passes the coarse list filter */
            stale.last_success =
                now - ZCL_ADDNODE_HARVEST_RECENT_SUCCESS_SECS - 3600;
            ok = ok && census_read_test_insert_node(tmpdir, &stale);
        }

        size_t harvested = 0;
        if (ok)
            harvested = connman_harvest_census_candidates(&cm, -1);
        ok = ok && harvested == 2;

        /* Discovery candidates land in addrman, NEVER in the pinned addnode
         * list — that is the whole point of HARVEST vs a raw addnode add. */
        ok = ok && cm.num_addnodes == 0;

        ok = ok && addnode_census_found_only_good(&cm);

        if (initialized)
            connman_free(&cm);
        if (have_dir && test_rm_rf_recursive(tmpdir) != 0)
            ok = false;

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_fixed_seeds_onion_noop(void)
{
    int failures = 0;
    printf("connman seed discovery: hardcoded fixed seeds load into addrman, "
           "onion bootstrap is a safe no-op without Tor... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        /* NULL-safety: neither entry point may crash on an unwired call. */
        connman_kick_seed_discovery(NULL);
        connman_kick_onion_seeds(NULL);

        ok = ok && addrman_size(&cm.manager.addrman) == 0;

        /* connman_kick_seed_discovery re-adds the compiled fixed seeds
         * (in-memory only) and re-resolves DNS seeds (nSeeds == 0 on mainnet).
         * nFixedSeeds books each IP under two ports and addrman keys on IP
         * alone, so the landed count is <= nFixedSeeds. */
        connman_kick_seed_discovery(&cm);
        size_t after_fixed = addrman_size(&cm.manager.addrman);
        ok = ok && params->nFixedSeeds > 0;
        ok = ok && after_fixed > 0 && after_fixed <= (size_t)params->nFixedSeeds;

        /* connman_kick_onion_seeds is the operator/peer-of-last-resort
         * remedy for the /directory.json onion-directory bootstrap
         * (engine/conditions/src/peer_floor_violated.c). Without Tor
         * bootstrapped (the default state here) it must be a safe,
         * addrman-preserving no-op — never a crash, never a partial write. */
        ok = ok && !tor_integration_is_ready();
        connman_kick_onion_seeds(&cm);
        ok = ok && addrman_size(&cm.manager.addrman) == after_fixed;

        connman_free(&cm);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_onion_seed_pass_early_returns(void)
{
    int failures = 0;
    /* connman_run_onion_seed_pass() (core/modules/net/src/connman_onion_seeds.c)
     * returns at its first gates, in order: !cm, !cm->params, g_stop,
     * g_connect_only and !tor_integration_is_dial_ready(). Every tier, the
     * seed race and the apply step sit behind those gates, so without a
     * bootstrapped Tor the observable contract is: return, no crash, and no
     * addrman or addnode state change. Each row restores what it touched. */
    printf("connman seed discovery: onion seed pass returns early (NULL cm, "
           "NULL params, stop flag, connect-only, Tor not dial-ready) and "
           "leaves addrman untouched... ");
    {
        extern _Atomic bool g_stop;        /* connman_internal.h */
        extern bool g_connect_only;        /* connman_internal.h */
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);
        ok = ok && addrman_size(&cm.manager.addrman) == 0;
        ok = ok && !tor_integration_is_dial_ready();

        /* Row 1: no connman at all. */
        connman_run_onion_seed_pass(NULL);
        ok = ok && addrman_size(&cm.manager.addrman) == 0;

        /* Row 2: connman without chain params. */
        const struct chain_params *saved_params = cm.params;
        cm.params = NULL;
        connman_run_onion_seed_pass(&cm);
        cm.params = saved_params;
        ok = ok && cm.params == params;
        ok = ok && addrman_size(&cm.manager.addrman) == 0;

        /* Row 3: shutdown already requested. */
        bool saved_stop = atomic_load(&g_stop);
        atomic_store(&g_stop, true);
        connman_run_onion_seed_pass(&cm);
        atomic_store(&g_stop, saved_stop);
        ok = ok && addrman_size(&cm.manager.addrman) == 0;

        /* Row 4: -connect= mode (no onion dialing at all). */
        bool saved_connect_only = g_connect_only;
        g_connect_only = true;
        connman_run_onion_seed_pass(&cm);
        g_connect_only = saved_connect_only;
        ok = ok && addrman_size(&cm.manager.addrman) == 0;

        /* Row 5: default state, Tor not dial-ready, so the pass is a no-op. */
        connman_run_onion_seed_pass(&cm);
        ok = ok && addrman_size(&cm.manager.addrman) == 0;
        ok = ok && cm.num_addnodes == 0;

        connman_free(&cm);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool check_private_relay_new_peer(struct connman *cm,
                                         struct p2p_node *peer,
                                         const struct uint256 *hash)
{
    /* The real send tick drains the pending queue without adding known. */
    zcl_mutex_lock(&peer->cs_inventory);
    peer->inventory_to_send_count = 0;
    zcl_mutex_unlock(&peer->cs_inventory);
    struct p2p_node *new_peer = add_test_peer(cm, 203, 0, 113, 8,
                                              PEER_HANDSHAKE_COMPLETE,
                                              false, false);
    if (!new_peer) return false;
    bool ok = private_applied_relay_now(cm, hash) &&
              peer->inventory_to_send_count == 0 &&
              new_peer->inventory_to_send_count == 1;
    ok = ok && private_applied_relay_now(cm, hash) &&
         peer->inventory_to_send_count == 0 && new_peer->inventory_to_send_count == 1;
    struct uint256 replacement = *hash;
    replacement.data[1] = 1;
    return ok && private_applied_relay_now(cm, &replacement) &&
           peer->inventory_to_send_count == 1 &&
           new_peer->inventory_to_send_count == 2 &&
           uint256_eq(&peer->inventory_to_send[0].hash, &replacement);
}

static bool check_private_relay_retry(void)
{
    struct connman cm;
    struct node_signals sigs = {0};
    struct chain_activation_controller ctl = {0};
    struct uint256 hash = {0};
    hash.data[0] = 0x57;
    private_applied_relay_reset();
    chain_params_select(CHAIN_MAIN);
    if (!connman_init(&cm, chain_params_get(), &sigs)) return false;
    bool ok = private_applied_relay_check(NULL, &cm) &&
              !private_applied_relay_now(&cm, &hash);
    struct p2p_node *peer = add_test_peer(&cm, 203, 0, 113, 7,
                                         PEER_HANDSHAKE_COMPLETE, false, false);
    if (peer) {
        ok = ok && private_applied_relay_check(&ctl, &cm) &&
             peer->inventory_to_send_count == 0;
        zcl_alloc_fault_fail_next("inv_to_send");
        ok = ok && !private_applied_relay_now(&cm, &hash);
        ok = ok && peer->inventory_to_send_count == 0;
        ok = ok && private_applied_relay_now(&cm, &hash);
        ok = ok && peer->inventory_to_send_count == 1;
        ok = ok && check_private_relay_new_peer(&cm, peer, &hash);
    } else {
        ok = false;
    }
    zcl_alloc_fault_clear();
    private_applied_relay_reset();
    connman_free(&cm);
    return ok;
}

#ifndef _WIN32
struct relay_reorg_fixture {
    struct main_state *ms;
    struct block_index *replacement;
    bool moved;
};

static int64_t relay_test_authority_height(void) { return 1; }
static bool relay_test_authoritative(void) { return true; }

static void relay_reorg_before_recheck(void *ctx)
{
    struct relay_reorg_fixture *f = ctx;
    zcl_mutex_lock(&f->ms->cs_main);
    f->moved = active_chain_move_window_tip(&f->ms->chain_active, f->replacement);
    zcl_mutex_unlock(&f->ms->cs_main);
}

static bool check_private_relay_binding(struct connman *cm,
    struct chain_activation_controller *ctl, struct p2p_node *peer,
    enum chain_research_profile profile)
{
    const struct chain_research_descriptor *other = chain_research_profile_get(
        profile == CHAIN_RESEARCH_IRONWOOD ? CHAIN_RESEARCH_IRONWOOD_RELEASE2 : CHAIN_RESEARCH_IRONWOOD);
    const struct chain_params *selected = ctl->params;
    private_applied_relay_test_evidence(true);
    ctl->params = other ? other->chain : NULL;
    bool mismatched = other && peer && private_applied_relay_check(ctl, cm) &&
                      peer->inventory_to_send_count == 0;
    ctl->params = selected;
    const struct chain_params *network = cm->params;
    cm->params = other ? other->chain : NULL;
    mismatched = mismatched && !private_applied_relay_check(ctl, cm) &&
                 peer->inventory_to_send_count == 0;
    cm->params = network;
    return mismatched;
}

static bool check_private_relay_profile(struct connman *cm,
    struct chain_activation_controller *ctl, struct p2p_node *peer,
    struct relay_reorg_fixture *f, enum chain_research_profile profile)
{
    bool mismatched = check_private_relay_binding(cm, ctl, peer, profile);
    private_applied_relay_test_evidence(false);
    bool withheld = mismatched && !private_applied_relay_check(ctl, cm) &&
                    peer->inventory_to_send_count == 0;
    private_applied_relay_test_evidence(true);
    private_applied_relay_test_before_recheck(relay_reorg_before_recheck, f);
    bool ok = withheld && !private_applied_relay_check(ctl, cm) && f->moved &&
              peer->inventory_to_send_count == 0;
    private_applied_relay_test_before_recheck(NULL, NULL);
    return ok && private_applied_relay_check(ctl, cm) &&
           peer->inventory_to_send_count == 1 &&
           uint256_eq(&peer->inventory_to_send[0].hash, &f->replacement->hashBlock) &&
           private_applied_relay_check(ctl, cm) && peer->inventory_to_send_count == 1;
}

static bool check_private_relay_reorg_child(enum chain_research_profile profile)
{
    const struct active_chain_authority authority = {
        .get_height = relay_test_authority_height,
        .is_authoritative = relay_test_authoritative,
    };
    active_chain_register_authority(&authority);
    if (!chain_research_profile_select(profile)) return false;
    struct main_state ms;
    main_state_init(&ms);
    struct chain_activation_controller ctl = { .ms = &ms, .params = chain_params_get() };
    zcl_mutex_init(&ctl.mutex);
    struct block_index genesis, first, replacement;
    block_index_init(&genesis);
    block_index_init(&first);
    block_index_init(&replacement);
    genesis.phashBlock = &genesis.hashBlock;
    first.phashBlock = &first.hashBlock;
    replacement.phashBlock = &replacement.hashBlock;
    first.nHeight = replacement.nHeight = 1;
    first.pprev = replacement.pprev = &genesis;
    first.hashBlock.data[0] = 1;
    replacement.hashBlock.data[0] = 2;
    struct connman cm;
    struct node_signals sigs = {0};
    bool ready = active_chain_move_window_tip(&ms.chain_active, &first) &&
                 connman_init(&cm, chain_params_get(), &sigs);
    bool ok = false;
    if (ready) {
        struct p2p_node *peer = add_test_peer(&cm, 203, 0, 113, 9,
                                               PEER_HANDSHAKE_COMPLETE,
                                               false, false);
        struct relay_reorg_fixture f = { &ms, &replacement, false };
        ok = check_private_relay_profile(&cm, &ctl, peer, &f, profile);
        private_applied_relay_reset();
        connman_free(&cm);
    }
    zcl_mutex_destroy(&ctl.mutex);
    main_state_free(&ms);
    return ok;
}

static bool check_private_relay_reorg(enum chain_research_profile profile)
{
    pid_t child = fork();
    if (child < 0) return false;
    if (child == 0) _exit(check_private_relay_reorg_child(profile) ? 0 : 1);
    int status = 0;
    return waitpid(child, &status, 0) == child && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}
#endif

static int check_private_relay_controls(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: private relay retries and deduplicates... ");
    if (check_private_relay_retry()) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
#ifndef _WIN32
    printf("connman_addnode_fallback: reorg before private relay selection... ");
    if (check_private_relay_reorg(CHAIN_RESEARCH_IRONWOOD) &&
        check_private_relay_reorg(CHAIN_RESEARCH_IRONWOOD_RELEASE2)) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
#endif
    return failures;
}

int check_connman_addnode_relay_block_handshaked_only(void)
{
    int failures = check_private_relay_controls();
    /* connman_relay_block announces a new tip to handshaked peers only, and
     * is idempotent per peer. This is the miner/submitblock announce seam:
     * a locally-accepted tip never travels the P2P receive-relay path, so
     * connman_relay_block is what makes an already-connected follower hear
     * about it. */
    printf("connman_addnode_fallback: relay_block -> handshaked peers only... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        /* Three peers: one fully handshaked (must receive the announce), one
         * still mid-handshake (must NOT), one handshaked but disconnecting
         * (must NOT). */
        struct p2p_node *ready =
            add_test_peer(&cm, 203, 0, 113, 1, PEER_HANDSHAKE_COMPLETE,
                          false, false);
        struct p2p_node *early =
            add_test_peer(&cm, 203, 0, 113, 2, PEER_CONNECTED, false, false);
        struct p2p_node *leaving =
            add_test_peer(&cm, 203, 0, 113, 3, PEER_HANDSHAKE_COMPLETE,
                          false, true);
        ok = ok && ready && early && leaving;

        struct uint256 blk;
        uint256_set_null(&blk);
        blk.data[0] = 0xab;
        blk.data[31] = 0xcd;

        if (ok) {
            connman_relay_block(&cm, &blk);
            /* Only the fully-handshaked, non-disconnecting peer is queued. */
            ok = ok && ready->inventory_to_send_count == 1;
            ok = ok && early->inventory_to_send_count == 0;
            ok = ok && leaving->inventory_to_send_count == 0;
            /* And it is a MSG_BLOCK inv for exactly this hash. */
            ok = ok && ready->inventory_to_send[0].type == MSG_BLOCK;
            ok = ok && uint256_eq(&ready->inventory_to_send[0].hash, &blk);
        }

        /* Idempotent: once the peer knows the hash, re-announcing the same
         * tip does not enqueue a duplicate inv (no announce storm). */
        if (ok) {
            p2p_node_add_inventory_known(ready, &ready->inventory_to_send[0]);
            connman_relay_block(&cm, &blk);
            ok = ok && ready->inventory_to_send_count == 1;
        }

        /* NULL args are a safe no-op, never a crash. */
        if (ok) {
            connman_relay_block(NULL, &blk);
            connman_relay_block(&cm, NULL);
        }

        connman_free(&cm);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool addnode_noise_first_upgrade_ok(struct connman *cm,
    struct p2p_node *node)
{
    return connman_request_noise_upgrade(cm, node) &&
           node->disconnect &&
           (node->addr.nServices & NODE_NOISE_HYBRID) != 0 &&
           (cm->addnodes[0].nServices & NODE_NOISE_HYBRID) != 0 &&
           cm->addnode_last_attempt[0] == 0 &&
           cm->addnode_backoff_sec[0] == 0;
}

/* Dial rule: only bit 26 opens Noise; the retired bit 25 and a disabled local
 * setting both stay on the plaintext path with no upgrade request. */
static int check_noise_hybrid_dial_rule(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: Noise dials only peers advertising "
           "NODE_NOISE_HYBRID... ");
    {
        chain_params_select(CHAIN_MAIN);
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, chain_params_get(), &sigs);
        cm.manager.noise_enabled = true;
        const uint64_t retired_bit25 = UINT64_C(1) << 25;
        ok = ok && NODE_NOISE_HYBRID == (UINT64_C(1) << 26) &&
             noise_hybrid_dial_allowed(true, NODE_NETWORK | NODE_NOISE_HYBRID) &&
             !noise_hybrid_dial_allowed(true, NODE_NETWORK | retired_bit25) &&
             !noise_hybrid_dial_allowed(true, NODE_NETWORK) &&
             !noise_hybrid_dial_allowed(false, NODE_NOISE_HYBRID);
        struct p2p_node *node = add_test_peer(
            &cm, 127, 0, 0, 1, PEER_VERSION_RECEIVED, false, false);
        ok = ok && node != NULL;
        if (node) {
            node->services = NODE_NETWORK | retired_bit25;
            ok = ok && !connman_request_noise_upgrade(&cm, node) &&
                 !node->disconnect;
        }
        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_noise_capability_upgrade(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: one-shot Noise capability upgrade... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);
        cm.manager.noise_enabled = true;

        struct net_address pinned;
        test_set_ipv4(&pinned, 127, 0, 0, 1, 18444);
        cm.addnodes[cm.num_addnodes++] = pinned;
        cm.addnode_last_attempt[0] = 99;
        cm.addnode_backoff_sec[0] = 60;
        struct p2p_node *node = add_test_peer(
            &cm, 127, 0, 0, 1, PEER_VERSION_RECEIVED, false, false);
        ok = ok && node != NULL;
        if (node) {
            node->addr.svc.port = pinned.svc.port;
            node->services |= NODE_NOISE_HYBRID;
            ok = ok && addnode_noise_first_upgrade_ok(&cm, node);

            /* The learned bit makes this the only reconnect request.  The
             * next dial snapshot enters Noise in net.c immediately. */
            node->disconnect = false;
            ok = ok && !connman_request_noise_upgrade(&cm, node);

            /* A non-addnode learned hop must retain the exact endpoint for
             * its one controlled Noise reconnect.  In -connect mode addrman
             * is not consulted, and without this queue entry the iterative
             * lookup would leave the candidate permanently unverified. */
            cm.num_addnodes = 0;
            node->addr.svc.port = 18445;
            node->addr.nServices &= ~NODE_NOISE_HYBRID;
            node->disconnect = false;
            struct net_address learned_reconnect;
            memset(&learned_reconnect, 0, sizeof(learned_reconnect));
            ok = ok && connman_request_noise_upgrade(&cm, node);
            ok = ok && connman_dht_hint_pending(&cm);
            ok = ok && connman_take_dht_hint(&cm, &learned_reconnect);
            ok = ok && net_service_eq(&learned_reconnect.svc,
                                      &node->addr.svc);
            ok = ok &&
                (learned_reconnect.nServices & NODE_NOISE_HYBRID) != 0;

            node->inbound = true;
            node->addr.nServices &= ~NODE_NOISE_HYBRID;
            ok = ok && !connman_request_noise_upgrade(&cm, node);
        }

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    failures += check_noise_hybrid_dial_rule();
    return failures;
}

int check_connman_addnode_evict_inbound_when_outbound(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: inbound from a host with a "
           "handshaked outbound is evicted... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        struct p2p_node *outbound = NULL;
        struct p2p_node *inbound = NULL;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        ok = ok && (outbound = add_test_peer(&cm, 205, 209, 104, 118,
                                             PEER_HANDSHAKE_COMPLETE,
                                             false, false)) != NULL;
        ok = ok && (inbound = add_test_peer(&cm, 205, 209, 104, 118,
                                            PEER_HANDSHAKE_COMPLETE,
                                            true, false)) != NULL;
        if (inbound)
            inbound->addr.svc.port = 49152;
        connman_evict_same_ip_inbound_when_outbound(&cm, outbound);
        ok = ok && outbound && !outbound->disconnect;
        ok = ok && inbound && inbound->disconnect;

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_inbound_only_same_ip_stays(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: inbound-only same-IP stays... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        struct p2p_node *inbound = NULL;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        ok = ok && (inbound = add_test_peer(&cm, 140, 174, 189, 17,
                                            PEER_HANDSHAKE_COMPLETE,
                                            true, false)) != NULL;
        connman_evict_same_ip_inbound_when_outbound(&cm, inbound);
        ok = ok && inbound && !inbound->disconnect;

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_operator_local_sockets_stay(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: operator-local mixed sockets stay... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        struct p2p_node *outbound = NULL;
        struct p2p_node *inbound = NULL;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        ok = ok && (outbound = add_test_peer(&cm, 127, 0, 0, 1,
                                             PEER_HANDSHAKE_COMPLETE,
                                             false, false)) != NULL;
        ok = ok && (inbound = add_test_peer(&cm, 127, 0, 0, 1,
                                            PEER_HANDSHAKE_COMPLETE,
                                            true, false)) != NULL;
        if (inbound)
            inbound->addr.svc.port = 49152;
        connman_evict_same_ip_inbound_when_outbound(&cm, outbound);
        ok = ok && outbound && !outbound->disconnect;
        ok = ok && inbound && !inbound->disconnect;

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_feeler_does_not_evict(void)
{
    int failures = 0;
    printf("connman_addnode_fallback: feeler outbound does not evict "
           "inbound... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        struct p2p_node *feeler = NULL;
        struct p2p_node *inbound = NULL;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);

        ok = ok && (feeler = add_test_peer(&cm, 140, 174, 189, 3,
                                           PEER_HANDSHAKE_COMPLETE,
                                           false, false)) != NULL;
        ok = ok && (inbound = add_test_peer(&cm, 140, 174, 189, 3,
                                            PEER_HANDSHAKE_COMPLETE,
                                            true, false)) != NULL;
        if (feeler)
            feeler->is_feeler = true;
        if (inbound)
            inbound->addr.svc.port = 49152;
        connman_evict_same_ip_inbound_when_outbound(&cm, feeler);
        ok = ok && inbound && !inbound->disconnect;

        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

int check_connman_addnode_unreserved_dial_serial(void)
{
    int failures = 0;
    /* free_slots/free_nodes are observations, not locked reservations. A
     * positive scheduler decision therefore admits exactly one attempt. */
    printf("connman_addnode_fallback: unreserved dial admission stays serial... ");
    {
        bool ok = true;
        size_t want_cold = connman_dial_scheduler_want_for_test(
            true, 0, true, MAX_OUTBOUND_CONNECTIONS,
            DEFAULT_MAX_PEER_CONNECTIONS);
        ok = ok && want_cold == 1;
        ok = ok && connman_dial_scheduler_want_for_test(
                       true, 0, true, 2, DEFAULT_MAX_PEER_CONNECTIONS) == 1;
        ok = ok && connman_dial_scheduler_want_for_test(
                       true, 0, true, MAX_OUTBOUND_CONNECTIONS, 1) == 1;
        ok = ok && connman_dial_scheduler_want_for_test(
                       false, 0, true, MAX_OUTBOUND_CONNECTIONS,
                       DEFAULT_MAX_PEER_CONNECTIONS) == 0;
        ok = ok && connman_dial_scheduler_want_for_test(
                       true, ZCL_PEER_FLOOR_HEALTHY, false,
                       MAX_OUTBOUND_CONNECTIONS,
                       DEFAULT_MAX_PEER_CONNECTIONS) == 1;
        ok = ok && connman_dial_scheduler_want_for_test(
                       true, 0, true, 0,
                       DEFAULT_MAX_PEER_CONNECTIONS) == 0;
        ok = ok && connman_dial_scheduler_want_for_test(
                       true, 0, true, MAX_OUTBOUND_CONNECTIONS, 0) == 0;
        if (ok) printf("OK\n");
        else {
            printf("FAIL (want_cold=%zu)\n", want_cold);
            failures++;
        }
    }
    return failures;
}

