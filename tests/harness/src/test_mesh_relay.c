/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0 */

#include "test/test_core.h"
#include "test/mesh_stream_fixture.h"
#include "test/mesh_stream_loopback.h"
#include "test/mesh_term_fixture.h"
#include "base/safe_alloc.h"
#include "chain/chainparams.h"
#include "config/boot_internal.h"
#include "config/mesh_relay.h"
#include "config/runtime.h"
#include "platform/clock.h"
#include "net/protocol.h"
#include "../../../engine/composition/src/mesh_relay_internal.h"
#include "../../../engine/composition/src/mesh_receive_ring.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

int test_mesh_relay(void);

static int relay_ring_capacity_case(void)
{
    int failures = 0;
    const uint8_t peer[32] = {1};
    const uint8_t data[] = {1, 2, 3, 4, 5, 6, 7, 8};
    const struct mesh_buffer_budget_config config = {.bulk_limit_bytes = 12};
    struct mesh_receive_ring ring = {0}, drain = {0};
    struct mesh_buffer_budget_stats stats = {0};
    bool started = false;
    TEST("mesh relay ring: reserve refusal, OOM rollback, partial wrap growth and drain transfer") {
        started = mesh_receive_budget_start(&config);
        ASSERT(started);
        ASSERT(!mesh_receive_ring_reserve(&ring, peer, MESH_BUFFER_TIER_PAIRED,
                                          13, 13));
        zcl_alloc_fault_fail_next("mesh_receive_ring");
        ASSERT(!mesh_receive_ring_reserve(&ring, peer, MESH_BUFFER_TIER_PAIRED,
                                          8, 8));
        ASSERT(mesh_receive_budget_stats(&stats));
        ASSERT_EQ(stats.active_leases, 0u);

        ASSERT(mesh_receive_ring_reserve(&ring, peer, MESH_BUFFER_TIER_PAIRED, 8, 8));
        ASSERT(mesh_receive_ring_append(&ring, data, sizeof(data)));
        mesh_receive_ring_consume(&ring, 6);
        ASSERT(mesh_receive_ring_append(&ring, data, 5));
        zcl_alloc_fault_fail_next("mesh_receive_ring");
        ASSERT(!mesh_receive_ring_reserve(&ring, peer, MESH_BUFFER_TIER_PAIRED, 1, 8));
        ASSERT_EQ(ring.capacity, 8u);
        ASSERT_EQ(ring.lease.reserved_bytes, 8u);
        ASSERT(mesh_receive_ring_reserve(&ring, peer, MESH_BUFFER_TIER_PAIRED, 1, 8));
        ASSERT_EQ(ring.capacity, 12u);
        ASSERT_EQ(ring.lease.reserved_bytes, 12u);
        ASSERT_EQ(mesh_receive_ring_span(&ring), 2u);
        ASSERT(memcmp(ring.data + ring.offset, data + 6, 2) == 0);
        mesh_receive_ring_consume(&ring, 2);
        ASSERT_EQ(mesh_receive_ring_span(&ring), 5u);
        ASSERT(memcmp(ring.data + ring.offset, data, 5) == 0);

        ASSERT(mesh_receive_ring_move(&ring, &drain));
        ASSERT_EQ(ring.lease.reserved_bytes, 0u);
        ASSERT_EQ(drain.lease.reserved_bytes, 12u);
        mesh_receive_ring_clear(&drain);
        ASSERT(mesh_receive_budget_stats(&stats));
        ASSERT_EQ(stats.active_leases, 0u);
        ASSERT_EQ(stats.bulk_reserved_bytes, 0u);
        PASS();
    }
_test_next:
    zcl_alloc_fault_clear();
    mesh_receive_ring_clear(&ring);
    mesh_receive_ring_clear(&drain);
    if (started)
        mesh_receive_budget_stop();
    return failures;
}

static _Atomic int64_t g_relay_drain_test_us;

static int64_t relay_drain_test_monotonic(void *ctx)
{
    (void)ctx;
    return atomic_load(&g_relay_drain_test_us);
}

static _Atomic int64_t g_relay_wall;

static int64_t relay_drain_test_wall(void *ctx)
{
    (void)ctx;
    return atomic_load(&g_relay_wall);
}

static struct platform_clock_source g_relay_drain_test_clock = {
    .monotonic_us = relay_drain_test_monotonic,
    .wall_unix = relay_drain_test_wall,
};

enum relay_case { DRAIN_DEADLINE, REVOKE_A, REVOKE_B, REVOKE_DRAIN, REVOKE_ORIGIN,
                  EXPIRE_B, DROP_TUNNEL, REVOKE_SPLIT_HOP };

static bool relay_add_compile_grant(struct mesh_term_fixture *f)
{
    struct db_mesh_pairing compile = f->status_peer.pairing;
    compile.peer_master_pubkey[0] ^= 1u;
    compile.paired_at++;
    compile.capability_mask |= MESH_PAIRING_CAP_COMPILE;
    return mesh_pairing_id_derive(compile.network_genesis, compile.peer_master_pubkey,
                                  compile.peer_noise_pubkey, compile.pairing_id) &&
           db_mesh_pairing_insert(&f->ndb, &compile);
}

static bool relay_prepare_delivery(struct mesh_term_fixture *f, enum relay_case scenario,
                                   struct mesh_term_peer **withdraw)
{
    *withdraw = scenario == REVOKE_ORIGIN ? &f->status_peer : NULL;
    if (scenario == REVOKE_ORIGIN)
        return relay_add_compile_grant(f);
    if (scenario != REVOKE_SPLIT_HOP)
        return true;
    *withdraw = &f->term_peer;
    struct db_mesh_pairing owner = f->term_peer.pairing;
    owner.auth_mode = MESH_PAIR_AUTH_OWNER_KEY;
    owner.capability_mask = MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_COMPILE;
    memcpy(owner.peer_master_pubkey, f->resp_noise_pub, 32);
    return mesh_pairing_id_derive(owner.network_genesis, owner.peer_master_pubkey,
                                  owner.peer_noise_pubkey, owner.pairing_id) &&
           db_mesh_pairing_insert(&f->ndb, &owner);
}

static bool relay_refusal(struct p2p_node *node, struct send_segment *queue,
                          struct noise_transport *transport, uint64_t expected)
{
    bool more = false;
    uint8_t wire[MESH_LOOP_WIRE_MAX], kind;
    uint64_t id;
    size_t n = mesh_loop_take(node, queue, transport, wire, sizeof(wire), &more);
    return more && n == MESH_STREAM_FRAME_PREFIX_LEN + 12u &&
           mesh_stream_test_read_header(wire, n, &kind, &id) &&
           kind == MESH_STREAM_KIND_CLOSE && id == expected &&
           wire[n - 3] == MESH_STREAM_REFUSED_PEER_UNPAIRED && !queue->next;
}

static bool relay_capture_handle(const uint8_t origin[32], const uint8_t relay[32],
                                 uint32_t handle, void *ctx)
{
    (void)origin;
    (void)relay;
    *(uint32_t *)ctx = handle;
    return true;
}

static bool relay_drain_stall_target(struct mesh_stream *st, void *ctx)
{
    uint64_t *target = ctx;
    if (st->local_initiator && !st->ended) {
        st->send_credit = 0;
        *target = st->id;
    }
    return true;
}

static bool relay_data(struct msg_processor *mp, struct p2p_node *node, uint64_t id)
{
    const uint8_t bytes[] = {1, 2, 3};
    uint8_t frame[128];
    size_t n = mesh_stream_test_data_frame(id, bytes, sizeof(bytes), frame, sizeof(frame));
    return n && mesh_stream_frame(mp, node, frame, n, NULL);
}

static bool relay_resume(struct msg_processor *mp, struct p2p_node *node, uint64_t id)
{
    uint8_t frame[128];
    size_t n = mesh_stream_test_window_frame(id, 12, frame, sizeof(frame));
    return n && mesh_stream_frame(mp, node, frame, n, NULL);
}

static bool relay_live_withdrawal(enum relay_case scenario, struct mesh_term_fixture *f,
                                  struct msg_processor *mp, struct p2p_node **nodes,
                                  struct send_segment **queues, uint64_t target,
                                  const uint8_t *open)
{
    int failures = 0;
    struct mesh_relay_stats relay;
    uint8_t frame[128];
    ASSERT(mesh_relay_dispatch_tick());
    mesh_stream_test_pump_tick();
    uint64_t wakes = mesh_stream_test_credit_wakes();
    ASSERT(relay_data(mp, nodes[0], 0));
    ASSERT(!mesh_relay_dispatch_tick());
    ASSERT_EQ(mesh_stream_test_credit_wakes(), wakes);
    ASSERT(relay_resume(mp, nodes[1], target));
    ASSERT_EQ(mesh_stream_test_credit_wakes(), wakes + 1u);
    ASSERT(relay_data(mp, nodes[1], target));
    mesh_stream_test_pump_tick();
    mesh_relay_get_stats(&relay);
    ASSERT_EQ(relay.bytes_relayed, 9u);
    mesh_loop_discard(nodes[0], queues[0], f->term_peer.ini);
    mesh_loop_discard(nodes[1], queues[1], f->status_peer.ini);
    ASSERT(relay_data(mp, nodes[0], 0));
    ASSERT(relay_data(mp, nodes[1], target));
    struct mesh_term_peer *peer = scenario == REVOKE_A ? &f->term_peer : &f->status_peer;
    if (scenario == EXPIRE_B) {
        atomic_fetch_add(&g_relay_wall, 1);
    } else if (scenario == DROP_TUNNEL) {
        ASSERT(db_mesh_pairing_delete(&f->ndb, f->term_peer.pairing.pairing_id));
        ASSERT(mesh_term_pair_row(f, &f->term_peer, MESH_PAIRING_CAP_STATUS_READ,
                                  1, INT64_C(4102444800)));
    } else {
        ASSERT(db_mesh_pairing_revoke(&f->ndb, peer->pairing.pairing_id, 2));
    }
    if (scenario == REVOKE_A)
        ASSERT(relay_data(mp, nodes[1], target));
    else
        mesh_stream_test_pump_tick();
    ASSERT_EQ(mesh_stream_test_live_count(MESH_RELAY_SERVICE_NAME), 0u);
    ASSERT(relay_refusal(nodes[0], queues[0], f->term_peer.ini, 0));
    ASSERT(relay_refusal(nodes[1], queues[1], f->status_peer.ini, target));
    size_t n = mesh_stream_test_open_frame(2, MESH_RELAY_WINDOW,
        MESH_RELAY_SERVICE_NAME, open, MESH_RELAY_OPEN_LEN, frame, sizeof(frame));
    ASSERT(n && mesh_stream_frame(mp, nodes[0], frame, n, NULL));
    ASSERT(relay_refusal(nodes[0], queues[0], f->term_peer.ini, 2));
_test_next:
    return failures == 0;
}

static bool relay_queue_delivery(enum relay_case scenario, uint32_t handle,
                                 struct p2p_node *node, struct send_segment *queue,
                                 struct noise_transport *transport, const uint8_t *open)
{
    if (scenario == REVOKE_SPLIT_HOP || scenario == REVOKE_ORIGIN) {
        if (!mesh_relay_send(handle, open, MESH_RELAY_OPEN_LEN))
            return false;
        mesh_stream_test_pump_tick();
        uint8_t expected[128], wire[sizeof(expected)];
        bool more = false;
        size_t n = mesh_stream_test_data_frame(0, open, MESH_RELAY_OPEN_LEN,
                                               expected, sizeof(expected));
        if (!n || mesh_loop_take(node, queue, transport, wire, sizeof(wire), &more) != n ||
            !more || memcmp(wire, expected, n) != 0)
            return false;
    }
    /* Leave DATA pending so revocation must suppress it on the next pump. */
    return mesh_relay_send(handle, open, MESH_RELAY_OPEN_LEN);
}

static int relay_splice_case(enum relay_case scenario, const char *name)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_relay", "splice_drain");
    struct mesh_term_fixture f = {0};
    struct p2p_node *nodes[2] = {0};
    struct send_segment *queues[2] = {0};
    struct net_manager net = {.nodes = nodes, .num_nodes = 2};
    struct msg_processor mp = {.net_mgr = &net, .params = chain_params_get()};
    struct boot_svc_ctx svc = {.msg_processor = &mp, .datadir = dir};
    struct db_service db = {.node_db = &f.ndb, .started = true};
    struct app_runtime_context runtime = {.db_service = &db};
    bool bound = false;
    zcl_mutex_init(&net.cs_nodes);
    zcl_mutex_init(&net.cs_last_node_id);

    TEST(name) {
        ASSERT(mesh_term_fixture_open(&f, dir));
        uint64_t caps = MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL;
        ASSERT(mesh_term_pair_row(&f, &f.term_peer, caps, 1, INT64_C(4102444800)));
        struct mesh_term_peer *withdraw = NULL;
        int64_t expiry = scenario == EXPIRE_B ? INT64_C(2000000001) : INT64_C(4102444800);
        ASSERT(mesh_term_pair_row(&f, &f.status_peer, caps, 1, expiry));
        ASSERT(relay_prepare_delivery(&f, scenario, &withdraw));
        struct noise_transport *transports[] = {f.res_term, f.res_status};
        const struct net_address addr = {0};
        for (size_t i = 0; i < 2; i++) {
            nodes[i] = p2p_node_create(&net, ZCL_INVALID_SOCKET, &addr, "splice-drain", true);
            ASSERT(nodes[i]);
            queues[i] = mesh_loop_sentinel(nodes[i]);
            ASSERT(queues[i]);
            nodes[i]->transport = transports[i];
            nodes[i]->state = PEER_HANDSHAKE_COMPLETE;
        }
        app_runtime_set_current(&runtime);
        mesh_stream_test_bind(&svc);
        mesh_stream_test_reset();
        mesh_relay_test_bind(&svc);
        mesh_relay_test_reset();
        mesh_relay_test_set_local_pubkey(f.resp_noise_pub);
        bound = true;
        atomic_store(&g_relay_drain_test_us, INT64_C(1000000));
        atomic_store(&g_relay_wall, INT64_C(2000000000));
        platform_clock_set_source(&g_relay_drain_test_clock);

        uint8_t open[MESH_RELAY_OPEN_LEN];
        struct mesh_buffer_budget_stats baseline, budget;
        ASSERT(mesh_receive_budget_stats(&baseline));
        uint32_t handle = 0;
        struct mesh_relay_hooks hooks = {.on_deliver = relay_capture_handle, .ctx = &handle};
        mesh_relay_set_hooks(&hooks);
        if (withdraw) {
            ASSERT_EQ(mesh_relay_encode_deliver(f.status_peer.noise_pub, open), MESH_RELAY_OK);
        } else {
            ASSERT_EQ(mesh_relay_encode_open(f.status_peer.noise_pub, open), MESH_RELAY_OK);
        }
        uint8_t frame[128];
        size_t n = mesh_stream_test_open_frame(0, MESH_RELAY_WINDOW,
            MESH_RELAY_SERVICE_NAME, open, sizeof(open), frame, sizeof(frame));
        ASSERT(n && mesh_stream_frame(&mp, nodes[0], frame, n, NULL));
        mesh_relay_step();
        ASSERT(mesh_receive_budget_stats(&budget));
        ASSERT_EQ(budget.active_leases, baseline.active_leases + 2u);
        ASSERT(budget.bulk_reserved_bytes > baseline.bulk_reserved_bytes);
        struct mesh_relay_stats relay;
        uint64_t target = UINT64_MAX;
        uint64_t forwarded = 0;
        if (withdraw) {
            ASSERT(handle);
            ASSERT(relay_queue_delivery(scenario, handle, nodes[0], queues[0],
                                        f.term_peer.ini, open));
            ASSERT(db_mesh_pairing_revoke(&f.ndb, withdraw->pairing.pairing_id, 2));
            mesh_stream_test_pump_tick();
            ASSERT(!mesh_relay_send(handle, open, sizeof(open)));
            ASSERT(relay_refusal(nodes[0], queues[0], f.term_peer.ini, 0));
        } else {
            ASSERT_EQ(mesh_stream_test_live_count(MESH_RELAY_SERVICE_NAME), 2u);
            mesh_stream_visit(MESH_RELAY_SERVICE_NAME, relay_drain_stall_target, &target);
            ASSERT(target != UINT64_MAX);
            mesh_loop_discard(nodes[1], queues[1], f.status_peer.ini);
            ASSERT(relay_data(&mp, nodes[0], 0));
        }
        if (scenario == DRAIN_DEADLINE || scenario == REVOKE_DRAIN) {
            n = mesh_stream_test_close_frame(0, MESH_STREAM_CLOSED_BY_SERVICE,
                                             NULL, 0, frame, sizeof(frame));
            ASSERT(n && mesh_stream_frame(&mp, nodes[0], frame, n, NULL));
            atomic_fetch_add(&g_relay_drain_test_us, INT64_C(4999000));
            mesh_stream_test_pump_tick();
            ASSERT_EQ(mesh_stream_test_live_count(MESH_RELAY_SERVICE_NAME), 1u);
            ASSERT(mesh_receive_budget_stats(&budget));
            ASSERT_EQ(budget.active_leases, 2u);
            if (scenario == REVOKE_DRAIN) {
                ASSERT(db_mesh_pairing_revoke(&f.ndb, f.term_peer.pairing.pairing_id, 2));
                ASSERT(relay_resume(&mp, nodes[1], target));
            } else {
                atomic_fetch_add(&g_relay_drain_test_us, INT64_C(1000));
            }
            mesh_stream_test_pump_tick();
            if (scenario == REVOKE_DRAIN)
                ASSERT(relay_refusal(nodes[1], queues[1], f.status_peer.ini, target));
        } else if (!withdraw) {
            ASSERT(relay_live_withdrawal(scenario, &f, &mp, nodes, queues, target, open));
            forwarded = 9;
        }
        ASSERT_EQ(mesh_stream_test_live_count(MESH_RELAY_SERVICE_NAME), 0u);
        ASSERT(mesh_receive_budget_stats(&budget));
        ASSERT_EQ(budget.active_leases, baseline.active_leases);
        ASSERT_EQ(budget.bulk_reserved_bytes, baseline.bulk_reserved_bytes);
        ASSERT_EQ(budget.interactive_reserved_bytes, baseline.interactive_reserved_bytes);
        mesh_relay_get_stats(&relay);
        ASSERT_EQ(relay.active_sessions, 0u);
        ASSERT_EQ(relay.bytes_relayed, forwarded);
        PASS();
    }
_test_next:
    platform_clock_clear_source();
    if (bound) {
        mesh_relay_test_bind(NULL);
        mesh_stream_test_reset();
        mesh_stream_test_bind(NULL);
        app_runtime_set_current(NULL);
    }
    for (size_t i = 0; i < 2; i++) {
        mesh_loop_free_queue(nodes[i], queues[i]);
        free(queues[i]);
        if (nodes[i])
            p2p_node_release(nodes[i]);
    }
    zcl_mutex_destroy(&net.cs_last_node_id);
    zcl_mutex_destroy(&net.cs_nodes);
    mesh_term_fixture_close(&f);
    test_rm_rf_recursive(dir);
    return failures;
}

int test_mesh_relay(void)
{
    int failures = relay_ring_capacity_case();
    failures += relay_splice_case(DRAIN_DEADLINE,
        "mesh relay splice: a zero-credit surviving leg closes at the drain deadline");
    failures += relay_splice_case(REVOKE_A,
        "mesh relay: initiator revoked before target DATA closes both legs");
    failures += relay_splice_case(REVOKE_B,
        "mesh relay: target revoked before pump discards both queues");
    failures += relay_splice_case(EXPIRE_B,
        "mesh relay: cached target expires at the wall clock boundary");
    failures += relay_splice_case(DROP_TUNNEL,
        "mesh relay: replacing initiator grant with status only closes both legs");
    failures += relay_splice_case(REVOKE_DRAIN,
        "mesh relay: initiator revoked after FIN cannot drain on WINDOW");
    failures += relay_splice_case(REVOKE_ORIGIN,
        "mesh relay: delivered origin cannot switch to a second live grant after revocation");
    failures += relay_splice_case(REVOKE_SPLIT_HOP,
        "mesh relay: separate compile authority cannot carry DATA after tunnel revocation");
    return failures;
}
