/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "test/windows_compat.h"
#include "test/test_core.h"

#include "conditions/peer_floor_violated.h"
#include "conditions/snapshot_offer_ready.h"
#include "conditions/sync_violation_lag.h"
#include "config/boot_zcode_swarm_membership.h"
#include "config/state_offer_link_session.h"
#include "config/state_offer_peer.h"
#include "config/state_offer_store.h"
#include "framework/condition.h"
#include "net/msgprocessor.h"
#include "platform/clock.h"
#include "jobs/header_admit_stage.h"
#include "net/protocol.h"
#include "net/snapshot_sync_contract.h"
#include "services/sync_monitor.h"
#include "jobs/validate_headers_stage.h"
#include "sync/sync_state.h"
#include "validation/chainstate.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define PEER_SNAPSHOT_CHECK(name, expr) do { \
    printf("peer_snapshot_conditions: %s... ", (name)); \
    if (expr) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

struct fake_clock_peer_snapshot {
    _Atomic int64_t wall_ms;
};

static int64_t fake_now_mono(void *self)
{
    (void)self;
    return 1;
}

static int64_t fake_now_wall(void *self)
{
    struct fake_clock_peer_snapshot *c =
        (struct fake_clock_peer_snapshot *)self;
    return atomic_load(&c->wall_ms);
}

static void fake_clock_install(struct fake_clock_peer_snapshot *c,
                               int64_t unix_s)
{
    atomic_store(&c->wall_ms, unix_s * 1000);
    static clock_iface_t iface;
    iface.now_monotonic_ns = fake_now_mono;
    iface.now_wall_ms = fake_now_wall;
    iface.self = c;
    clock_set_default(&iface);
}

static void fake_clock_set(struct fake_clock_peer_snapshot *c, int64_t unix_s)
{
    atomic_store(&c->wall_ms, unix_s * 1000);
}

static void reset_peer_snapshot_conditions(struct connman *cm,
                                           struct download_manager *dm,
                                           struct main_state *ms)
{
    condition_engine_reset_for_testing();
    peer_floor_violated_test_reset();
    sync_violation_lag_test_reset();
    snapshot_offer_ready_test_reset();
    memset(cm, 0, sizeof(*cm));
    memset(dm, 0, sizeof(*dm));
    main_state_init(ms);
    zcl_mutex_init(&cm->manager.cs_nodes);
    zcl_mutex_init(&dm->cs);
    static struct chain_params params;
    memset(&params, 0, sizeof(params));
    cm->params = &params;
    sync_monitor_init();
    sync_monitor_set_context(cm, dm, ms);
}

static void cleanup_peer_snapshot_conditions(void)
{
    condition_engine_reset_for_testing();
    sync_monitor_set_context(NULL, NULL, NULL);
    clock_reset_default();
    unsetenv("ZCL_PEERLESS_OK");
    if (sync_get_state() != SYNC_IDLE)
        sync_set_state(SYNC_IDLE, "test cleanup");
}

static int run_peer_floor_connect_only_case(void)
{
    int failures = 0;
    /* Operator-pinned topology (-connect=): the fleet floor does not
     * apply. With the flag set the exact setup that fires the remedy
     * above must stay quiet; with the flag cleared again the SAME setup
     * must fire — the exemption is the cause, not a vacuous fixture. */
    struct fake_clock_peer_snapshot clock;
    fake_clock_install(&clock, 2500);
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    reset_peer_snapshot_conditions(&cm, &dm, &ms);
    bool ok = true;
    register_peer_floor_violated();

    struct p2p_node stuck = {0};
    stuck.id = 1;
    stuck.state = PEER_CONNECTED;
    struct p2p_node *peers[1] = { &stuck };
    cm.manager.nodes = peers;
    cm.manager.num_nodes = 1;

    peer_floor_violated_set_connect_only(true);
    condition_engine_tick();
    fake_clock_set(&clock, 2561);
    condition_engine_tick();
    ok = ok && peer_floor_violated_test_remedy_calls() == 0;
    ok = ok && !stuck.disconnect;
    PEER_SNAPSHOT_CHECK("peer floor honors connect-only mode", ok);

    /* Control: flag cleared, identical topology — remedy must fire. */
    peer_floor_violated_test_reset();
    condition_engine_reset_for_testing();
    register_peer_floor_violated();
    condition_engine_tick();
    fake_clock_set(&clock, 2622);
    condition_engine_tick();
    ok = ok && peer_floor_violated_test_remedy_calls() == 1;
    ok = ok && stuck.disconnect;
    PEER_SNAPSHOT_CHECK("peer floor fires again once connect-only clears",
                        ok);
    cleanup_peer_snapshot_conditions();
    main_state_free(&ms);
    return failures;
}

static void begin_peer_snapshot_condition_case(
    struct fake_clock_peer_snapshot *clock, struct connman *cm,
    struct download_manager *dm, struct main_state *ms, int64_t unix_s)
{
    fake_clock_install(clock, unix_s);
    reset_peer_snapshot_conditions(cm, dm, ms);
}

static int run_peer_floor_kicks_unhealthy_slots_case(void)
{
    int failures = 0;
    struct fake_clock_peer_snapshot clock;
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    begin_peer_snapshot_condition_case(&clock, &cm, &dm, &ms, 1000);
    bool ok = true;
    register_peer_floor_violated();

    struct p2p_node stuck = {0};
    stuck.id = 1;
    stuck.state = PEER_CONNECTED;
    struct p2p_node *peers[1] = { &stuck };
    cm.manager.nodes = peers;
    cm.manager.num_nodes = 1;

    condition_engine_tick();
    ok = ok && peer_floor_violated_test_remedy_calls() == 0;
    fake_clock_set(&clock, 1061);
    condition_engine_tick();
    ok = ok && peer_floor_violated_test_remedy_calls() == 1;
    ok = ok && stuck.disconnect;
    PEER_SNAPSHOT_CHECK("peer floor kicks unhealthy outbound slots", ok);
    cleanup_peer_snapshot_conditions();
    main_state_free(&ms);
    return failures;
}

static int run_peer_floor_preserves_inbound_case(void)
{
    int failures = 0;
    /* outbound=1, inbound=13: the remedy must never shed inbound peers to
     * chase an OUTBOUND floor deficit. It acts on the side that can clear
     * the condition: an addnode with only pure-TCP failure history has its
     * backoff/last attempt cleared so the dialer retries it immediately
     * (engine/conditions/src/peer_floor_violated.c). */
    struct fake_clock_peer_snapshot clock;
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    begin_peer_snapshot_condition_case(&clock, &cm, &dm, &ms, 1500);
    bool ok = true;
    register_peer_floor_violated();

    struct p2p_node healthy_outbound = {0};
    healthy_outbound.id = 1;
    healthy_outbound.state = PEER_ACTIVE;
    healthy_outbound.services = NODE_NETWORK;

    enum { N_INBOUND = 13, N_NODES = 1 + N_INBOUND };
    struct p2p_node inbound[N_INBOUND] = {0};
    for (int i = 0; i < N_INBOUND; i++) {
        inbound[i].id = (uint64_t)(100 + i);
        inbound[i].inbound = true;
        /* Peer 0 is a brand-new joiner still mid-handshake (version_sent). */
        inbound[i].state = (i == 0) ? PEER_VERSION_SENT : PEER_ACTIVE;
    }

    struct p2p_node *peers[N_NODES];
    peers[0] = &healthy_outbound;
    for (int i = 0; i < N_INBOUND; i++)
        peers[1 + i] = &inbound[i];
    cm.manager.nodes = peers;
    cm.manager.num_nodes = N_NODES;

    /* One addnode whose only history is pure-TCP failures — the case
     * the remedy forgives above zero healthy outbound. */
    cm.num_addnodes = 1;
    cm.addnode_tcp_failures[0] = 3;
    cm.addnode_protocol_failures[0] = 0;
    cm.addnode_backoff_sec[0] = 900;
    cm.addnode_last_attempt[0] = 1500;

    condition_engine_tick();
    ok = ok && peer_floor_violated_test_remedy_calls() == 0;
    fake_clock_set(&clock, 1561);
    condition_engine_tick();
    ok = ok && peer_floor_violated_test_remedy_calls() == 1;

    for (int i = 0; i < N_INBOUND; i++)
        ok = ok && !inbound[i].disconnect;
    ok = ok && !healthy_outbound.disconnect;
    ok = ok && cm.addnode_backoff_sec[0] == 0;
    ok = ok && cm.addnode_last_attempt[0] == 0;
    PEER_SNAPSHOT_CHECK(
        "peer floor keeps all inbound and requests an outbound dial",
        ok);
    cleanup_peer_snapshot_conditions();
    main_state_free(&ms);
    return failures;
}

static int run_peer_floor_honors_peerless_mode_case(void)
{
    int failures = 0;
    struct fake_clock_peer_snapshot clock;
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    begin_peer_snapshot_condition_case(&clock, &cm, &dm, &ms, 2000);
    bool ok = true;
    register_peer_floor_violated();
    setenv("ZCL_PEERLESS_OK", "1", 1);

    condition_engine_tick();
    fake_clock_set(&clock, 2061);
    condition_engine_tick();
    ok = ok && peer_floor_violated_test_remedy_calls() == 0;
    PEER_SNAPSHOT_CHECK("peer floor honors peerless test mode", ok);
    cleanup_peer_snapshot_conditions();
    main_state_free(&ms);
    return failures;
}

static int run_sync_violation_rotates_peers_case(void)
{
    int failures = 0;
    struct fake_clock_peer_snapshot clock;
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    begin_peer_snapshot_condition_case(&clock, &cm, &dm, &ms, 3000);
    bool ok = true;
    register_sync_violation_lag();

    struct block_index tip = {0};
    tip.nHeight = 100;
    ok = ok && active_chain_move_window_tip(&ms.chain_active, &tip);
    struct p2p_node peer = {0};
    peer.id = 1;
    peer.starting_height = 250;
    peer.state = PEER_ACTIVE;
    peer.services = NODE_NETWORK;
    struct p2p_node *peers[1] = { &peer };
    cm.manager.nodes = peers;
    cm.manager.num_nodes = 1;

    condition_engine_tick();
    ok = ok && sync_violation_lag_test_remedy_calls() == 0;
    fake_clock_set(&clock, 3601);
    condition_engine_tick();
    ok = ok && sync_violation_lag_test_remedy_calls() == 1;
    ok = ok && peer.disconnect;
    ok = ok && condition_engine_get_active_count() == 0;
    ok = ok && condition_engine_get_unresolved_count() == 0;
    condition_engine_tick();
    ok = ok && sync_violation_lag_test_remedy_calls() == 1;
    PEER_SNAPSHOT_CHECK("sync violation rotates peers and clears", ok);
    cleanup_peer_snapshot_conditions();
    main_state_free(&ms);
    return failures;
}

static int run_sync_violation_timer_resets_case(void)
{
    int failures = 0;
    struct fake_clock_peer_snapshot clock;
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    begin_peer_snapshot_condition_case(&clock, &cm, &dm, &ms, 5000);
    bool ok = true;
    register_sync_violation_lag();

    struct block_index tip1 = {0};
    tip1.nHeight = 100;
    ok = ok && active_chain_move_window_tip(&ms.chain_active, &tip1);
    struct p2p_node peer = {0};
    peer.id = 1;
    peer.starting_height = 250;
    peer.state = PEER_ACTIVE;
    peer.services = NODE_NETWORK;
    struct p2p_node *peers[1] = { &peer };
    cm.manager.nodes = peers;
    cm.manager.num_nodes = 1;

    condition_engine_tick();
    fake_clock_set(&clock, 5601);
    struct block_index tip2 = {0};
    tip2.nHeight = 101;  /* still >100 behind, but visibly progressing */
    tip2.pprev = &tip1;
    ok = ok && active_chain_move_window_tip(&ms.chain_active, &tip2);
    condition_engine_tick();
    ok = ok && sync_violation_lag_test_remedy_calls() == 0;
    ok = ok && !peer.disconnect;

    fake_clock_set(&clock, 6202);
    condition_engine_tick();
    ok = ok && sync_violation_lag_test_remedy_calls() == 1;
    ok = ok && peer.disconnect;
    PEER_SNAPSHOT_CHECK("sync violation timer resets on local progress", ok);
    cleanup_peer_snapshot_conditions();
    main_state_free(&ms);
    return failures;
}

static int run_sync_violation_rearms_on_cooldown_case(void)
{
    int failures = 0;
    /* An INBOUND peer stays far ahead of local height. The remedy only
     * disconnects OUTBOUND peers, so this is a persistent fault reaching
     * max_attempts=1 on the first call. The engine must re-arm (via
     * cooldown_secs / cooldown_max_rearms) and call the remedy again
     * rather than latch EV_OPERATOR_NEEDED. */
    struct fake_clock_peer_snapshot clock;
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    begin_peer_snapshot_condition_case(&clock, &cm, &dm, &ms, 6000);
    bool ok = true;
    register_sync_violation_lag();

    struct block_index tip = {0};
    tip.nHeight = 100;
    ok = ok && active_chain_move_window_tip(&ms.chain_active, &tip);
    struct p2p_node peer = {0};
    peer.id = 7;
    peer.starting_height = 250;
    peer.state = PEER_ACTIVE;
    peer.services = NODE_NETWORK;
    peer.inbound = true;  /* survives connman_force_outbound_rotation */
    struct p2p_node *peers[1] = { &peer };
    cm.manager.nodes = peers;
    cm.manager.num_nodes = 1;

    condition_engine_tick();  /* primes first_seen/last_local baseline */
    ok = ok && sync_violation_lag_test_remedy_calls() == 0;

    fake_clock_set(&clock, 6601);  /* past SYNC_VIOLATION_SECS (600) */
    condition_engine_tick();  /* attempt 1/1 -- hits max_attempts */
    ok = ok && sync_violation_lag_test_remedy_calls() == 1;
    ok = ok && !peer.disconnect;  /* inbound peer is never rotated away */
    ok = ok && condition_engine_get_active_count() == 1;  /* unwitnessed */

    struct condition_runtime_snapshot snap;
    memset(&snap, 0, sizeof(snap));
    ok = ok && condition_engine_get_registered_snapshot(
        "sync_violation_lag", &snap);
    ok = ok && snap.max_attempts == 1;
    ok = ok && snap.attempts == 1;
    ok = ok && snap.operator_needed_emitted;
    ok = ok && snap.cooldown_secs == 600;
    ok = ok && snap.cooldown_max_rearms == 0;

    /* The same fault persists well past the engine cooldown_secs (600) and
     * the remedy's SYNC_VIOLATION_COOLDOWN_SECS (3600), past max_attempts;
     * without cooldown_secs it would stay latched at operator_needed. */
    fake_clock_set(&clock, 10202);
    condition_engine_tick();
    ok = ok && sync_violation_lag_test_remedy_calls() == 2;
    ok = ok && condition_engine_get_active_count() == 1;

    PEER_SNAPSHOT_CHECK(
        "sync violation lag re-arms on cooldown past max_attempts "
        "instead of latching forever",
        ok);
    cleanup_peer_snapshot_conditions();
    main_state_free(&ms);
    return failures;
}

static bool peer_snapshot_hold(void) { return true; }

/* Run F3: a fresh node held for 41 min while the rung bundle streamed fine
 * and still paged sync_violation_lag. While the FlySync header hold is on and
 * a peer streams the rung with bytes inside the progress window the lag is
 * expected and not detected; when the fetch stalls past that window it is
 * detected again and the rotation cuts every outbound peer. */
static int run_sync_violation_quiet_during_held_fetch_case(void)
{
    int failures = 0;
    struct fake_clock_peer_snapshot clock;
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    begin_peer_snapshot_condition_case(&clock, &cm, &dm, &ms, 7000);
    bool ok = true;
    register_sync_violation_lag();

    struct block_index tip = {0};
    tip.nHeight = 100;
    ok = ok && active_chain_move_window_tip(&ms.chain_active, &tip);
    struct p2p_node server = {0}, idle = {0};
    server.id = 11;
    idle.id = 12;
    server.starting_height = idle.starting_height = 250;
    server.state = idle.state = PEER_ACTIVE;
    server.services = idle.services = NODE_NETWORK;
    struct p2p_node *peers[2] = { &idle, &server };
    cm.manager.nodes = peers;
    cm.manager.num_nodes = 2;
    msg_processor_set_header_sync_hold(peer_snapshot_hold);
    uint64_t link = boot_zcode_swarm_peer_id(&server);
    ok = ok && state_offer_peer_begin(link);
    sol_client_test_note_part(); /* a part lands */
    ok = ok && state_offer_peer_serving_held_fetch(&server) &&
         !state_offer_peer_serving_held_fetch(&idle);

    condition_engine_tick();
    fake_clock_set(&clock, 7601);  /* past SYNC_VIOLATION_SECS (600) */
    condition_engine_tick();
    ok = ok && sync_violation_lag_test_remedy_calls() == 0;
    ok = ok && !idle.disconnect && !server.disconnect;
    ok = ok && condition_engine_get_active_count() == 0;

    /* The fetch stalls: no byte for the whole progress window. */
    sol_client_test_age_progress(STATE_OFFER_FETCH_PROGRESS_WINDOW_MS);
    ok = ok && !state_offer_peer_serving_held_fetch(&server);
    fake_clock_set(&clock, 7610);  /* next poll (poll_secs 5) */
    condition_engine_tick();
    ok = ok && sync_violation_lag_test_remedy_calls() == 1;
    ok = ok && idle.disconnect && server.disconnect;
    state_offer_peer_end(link);
    msg_processor_set_header_sync_hold(NULL);
    PEER_SNAPSHOT_CHECK("sync violation is quiet while a held rung fetch progresses, "
                        "detected once it stalls", ok);
    cleanup_peer_snapshot_conditions();
    main_state_free(&ms);
    return failures;
}

/* A hold with no fetch in progress (no link session) gives no exemption. */
static int run_sync_violation_hold_without_fetch_case(void)
{
    int failures = 0;
    struct fake_clock_peer_snapshot clock;
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    begin_peer_snapshot_condition_case(&clock, &cm, &dm, &ms, 8000);
    bool ok = true;
    register_sync_violation_lag();

    struct block_index tip = {0};
    tip.nHeight = 100;
    ok = ok && active_chain_move_window_tip(&ms.chain_active, &tip);
    struct p2p_node peer = {0};
    peer.id = 21;
    peer.starting_height = 250;
    peer.state = PEER_ACTIVE;
    peer.services = NODE_NETWORK;
    struct p2p_node *peers[1] = { &peer };
    cm.manager.nodes = peers;
    cm.manager.num_nodes = 1;
    msg_processor_set_header_sync_hold(peer_snapshot_hold);

    condition_engine_tick();
    fake_clock_set(&clock, 8601);
    condition_engine_tick();
    ok = ok && sync_violation_lag_test_remedy_calls() == 1;
    ok = ok && peer.disconnect;
    msg_processor_set_header_sync_hold(NULL);
    PEER_SNAPSHOT_CHECK("sync violation is detected under a hold with no fetch", ok);
    cleanup_peer_snapshot_conditions();
    main_state_free(&ms);
    return failures;
}

static int run_snapshot_offer_reasserts_receive_case(void)
{
    int failures = 0;
    struct fake_clock_peer_snapshot clock;
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    begin_peer_snapshot_condition_case(&clock, &cm, &dm, &ms, 4000);
    bool ok = true;
    register_snapshot_offer_ready();

    struct block_index tip = {0};
    tip.nHeight = 100;
    ok = ok && active_chain_move_window_tip(&ms.chain_active, &tip);

    struct snapshot_sync_service svc;
    memset(&svc, 0, sizeof(svc));
    svc.state = SNAPSYNC_NEGOTIATING;
    svc.offered_height = 2000;
    svc.offered_count = 100;
    svc.serving_peer_id = 42;
    snapshot_offer_ready_test_set_service(&svc);

    ok = ok && sync_get_state() == SYNC_IDLE;
    condition_engine_tick();
    ok = ok && snapshot_offer_ready_test_remedy_calls() == 1;
    ok = ok && sync_get_state() == SYNC_SNAPSHOT_RECEIVE;
    ok = ok && condition_engine_get_active_count() == 0;

    condition_engine_tick();
    ok = ok && snapshot_offer_ready_test_remedy_calls() == 1;
    PEER_SNAPSHOT_CHECK("snapshot offer ready reasserts snapshot receive", ok);
    cleanup_peer_snapshot_conditions();
    main_state_free(&ms);
    return failures;
}

static int run_snapshot_offer_ignores_at_tip_case(void)
{
    int failures = 0;
    struct fake_clock_peer_snapshot clock;
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    begin_peer_snapshot_condition_case(&clock, &cm, &dm, &ms, 4500);
    bool ok = true;
    register_snapshot_offer_ready();

    struct block_index tip = {0};
    tip.nHeight = 100;
    ok = ok && active_chain_move_window_tip(&ms.chain_active, &tip);

    ok = ok && sync_set_state(SYNC_FINDING_PEERS,
                              "test snapshot at-tip setup");
    ok = ok && sync_set_state(SYNC_HEADERS_DOWNLOAD,
                              "test snapshot at-tip setup");
    ok = ok && sync_set_state(SYNC_AT_TIP,
                              "test snapshot at-tip setup");

    struct snapshot_sync_service svc;
    memset(&svc, 0, sizeof(svc));
    svc.state = SNAPSYNC_NEGOTIATING;
    svc.offered_height = 2000;
    svc.offered_count = 100;
    svc.serving_peer_id = 43;
    snapshot_offer_ready_test_set_service(&svc);

    condition_engine_tick();
    ok = ok && snapshot_offer_ready_test_remedy_calls() == 0;
    ok = ok && sync_get_state() == SYNC_AT_TIP;
    ok = ok && condition_engine_get_active_count() == 0;
    PEER_SNAPSHOT_CHECK("snapshot offer ready ignores at-tip state", ok);
    cleanup_peer_snapshot_conditions();
    main_state_free(&ms);
    return failures;
}

int test_peer_snapshot_conditions(void)
{
    printf("\n=== peer and snapshot condition tests ===\n");
    int failures = 0;

    failures += run_peer_floor_kicks_unhealthy_slots_case();
    failures += run_peer_floor_preserves_inbound_case();
    failures += run_peer_floor_honors_peerless_mode_case();
    failures += run_peer_floor_connect_only_case();
    failures += run_sync_violation_rotates_peers_case();
    failures += run_sync_violation_timer_resets_case();
    failures += run_sync_violation_rearms_on_cooldown_case();
    failures += run_sync_violation_quiet_during_held_fetch_case();
    failures += run_sync_violation_hold_without_fetch_case();
    failures += run_snapshot_offer_reasserts_receive_case();
    failures += run_snapshot_offer_ignores_at_tip_case();

    cleanup_peer_snapshot_conditions();
    return failures;
}
