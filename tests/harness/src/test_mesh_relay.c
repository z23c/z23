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

static int64_t relay_drain_test_wall(void *ctx)
{
    (void)ctx;
    const clock_iface_t *clock = clock_default();
    return clock->now_wall_ms(clock->self) / 1000;
}

static struct platform_clock_source g_relay_drain_test_clock = {
    .monotonic_us = relay_drain_test_monotonic,
    .wall_unix = relay_drain_test_wall,
};

static bool relay_drain_stall_target(struct mesh_stream *st, void *ctx)
{
    bool *found = ctx;
    if (st->local_initiator && !st->ended) {
        st->send_credit = 0;
        *found = true;
    }
    return true;
}

static int relay_splice_drain_deadline_case(void)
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

    TEST("mesh relay splice: a zero-credit surviving leg closes at the drain deadline") {
        ASSERT(mesh_term_fixture_open(&f, dir));
        uint64_t caps = MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL;
        ASSERT(mesh_term_pair_row(&f, &f.term_peer, caps, 1, INT64_C(4102444800)));
        ASSERT(mesh_term_pair_row(&f, &f.status_peer, caps, 1, INT64_C(4102444800)));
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

        uint8_t open[MESH_RELAY_OPEN_LEN];
        ASSERT_EQ(mesh_relay_encode_open(f.status_peer.noise_pub, open), MESH_RELAY_OK);
        uint8_t frame[128];
        size_t n = mesh_stream_test_open_frame(0, MESH_RELAY_WINDOW,
            MESH_RELAY_SERVICE_NAME, open, sizeof(open), frame, sizeof(frame));
        ASSERT(n && mesh_stream_frame(&mp, nodes[0], frame, n, NULL));
        mesh_relay_step();
        ASSERT_EQ(mesh_stream_test_live_count(MESH_RELAY_SERVICE_NAME), 2u);
        bool found = false;
        mesh_stream_visit(MESH_RELAY_SERVICE_NAME, relay_drain_stall_target, &found);
        ASSERT(found);

        atomic_store(&g_relay_drain_test_us, INT64_C(1000000));
        platform_clock_set_source(&g_relay_drain_test_clock);
        const uint8_t payload[] = {1, 2, 3};
        n = mesh_stream_test_data_frame(0, payload, sizeof(payload), frame, sizeof(frame));
        ASSERT(n && mesh_stream_frame(&mp, nodes[0], frame, n, NULL));
        n = mesh_stream_test_close_frame(0, MESH_STREAM_CLOSED_BY_SERVICE,
                                        NULL, 0, frame, sizeof(frame));
        ASSERT(n && mesh_stream_frame(&mp, nodes[0], frame, n, NULL));
        atomic_fetch_add(&g_relay_drain_test_us, INT64_C(4999000));
        mesh_stream_test_pump_tick();
        ASSERT_EQ(mesh_stream_test_live_count(MESH_RELAY_SERVICE_NAME), 1u);
        struct mesh_buffer_budget_stats budget;
        ASSERT(mesh_receive_budget_stats(&budget));
        ASSERT_EQ(budget.active_leases, 2u);

        atomic_fetch_add(&g_relay_drain_test_us, INT64_C(1000));
        mesh_stream_test_pump_tick();
        ASSERT_EQ(mesh_stream_test_live_count(MESH_RELAY_SERVICE_NAME), 0u);
        ASSERT(mesh_receive_budget_stats(&budget));
        ASSERT_EQ(budget.active_leases, 0u);
        ASSERT_EQ(budget.bulk_reserved_bytes, 0u);
        struct mesh_relay_stats relay;
        mesh_relay_get_stats(&relay);
        ASSERT_EQ(relay.active_sessions, 0u);
        ASSERT_EQ(relay.bytes_relayed, 0u);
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
    return failures + relay_splice_drain_deadline_case();
}
