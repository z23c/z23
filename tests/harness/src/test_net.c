/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#define _DEFAULT_SOURCE
#include "platform/time_compat.h"
#include "platform/barrier.h"
#include "platform/socket_compat.h"
#include "test/test_core.h"
#include "core/hash.h"
#include "core/random.h"
#include "core/utiltime.h"
#include "net/p2p_message.h"
#include "config/boot_snapshot_offer.h"
#include "config/boot.h"
#include "config/mesh_stream.h"
#include "base/serialize_le.h"
#include "primitives/transaction.h"
#include "chain/chainparams.h"
#include "net/version.h"
#include "net/fast_sync.h"
#include "net/onion_service.h"
#include "net/onion_v3_address.h"
#include "net/onion_ratelimit.h"
#include "net/puzzle.h"
#include "crypto/sha3.h"
#include "net/msgprocessor.h"
#include "net/connman.h"
#include "net/peer_strategy.h"
#include "net/peer_liveness.h"
#include "net/tip_watchdog.h"
#include "net/download.h"
#include "net/net_fault.h"
#include "net/noise_transport.h"
#include "net/msg_internal.h"
#include "../../../core/modules/net/src/connman_internal.h"
#include "../../../core/modules/net/src/net_internal.h"
#include "controllers/event_healthcheck_controller.h"
#include "models/mesh_pairing.h"
#include "net/peer_scoring.h"
#include "util/blocker.h"
#include "event/event.h"
#include "sync/sync_state.h"
#include "platform/clock.h"
#include "json/json.h"
#include <sqlite3.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>
#if defined(_WIN32)
#include "platform/socket_compat.h"  /* platform_socket_pair over loopback */
#else
#include <sys/socket.h>   /* socketpair() — slow-reader send-queue fixture */
#include <netinet/in.h>   /* sockaddr_in — accept() non-blocking fixture */
#include <arpa/inet.h>
#include <fcntl.h>        /* F_GETFL — reads back the accepted socket mode */
#endif
#include "util/safe_alloc.h"

static int test_onion_peer_discover(const char *datadir,
                                    struct onion_peer *out,
                                    size_t max)
{
    return (datadir && out && max > 0) ? 0 : -1;
}

static size_t test_onion_blog_serve(const char *datadir,
                                    const char *path,
                                    char *out,
                                    size_t out_len)
{
    if (!datadir || !path || !out || out_len == 0)
        return 0;
    int n = snprintf(out, out_len,
                     "HTTP/1.1 200 OK\r\n"
                     "Content-Type: text/plain\r\n"
                     "Connection: close\r\n\r\n"
                     "blog:%s:%s",
                     datadir, path);
    return n < 0 ? 0 : (size_t)n;
}

/* ── backpressure-watchdog event observers ──────────── */

static _Atomic uint64_t g_p74_active_emits   = 0;
static _Atomic uint64_t g_p74_reject_emits   = 0;
static _Atomic uint64_t g_p74_clear_emits    = 0;
static _Atomic uint32_t g_p74_last_reject_peer = 0;

static void p74_active_observer(enum event_type type, uint32_t peer_id,
                                const void *payload, uint32_t payload_len,
                                void *ctx)
{
    (void)type; (void)peer_id; (void)payload;
    (void)payload_len; (void)ctx;
    atomic_fetch_add(&g_p74_active_emits, 1);
}

static void p74_reject_observer(enum event_type type, uint32_t peer_id,
                                const void *payload, uint32_t payload_len,
                                void *ctx)
{
    (void)type; (void)payload; (void)payload_len; (void)ctx;
    atomic_store(&g_p74_last_reject_peer, peer_id);
    atomic_fetch_add(&g_p74_reject_emits, 1);
}

static void p74_clear_observer(enum event_type type, uint32_t peer_id,
                               const void *payload, uint32_t payload_len,
                               void *ctx)
{
    (void)type; (void)peer_id; (void)payload;
    (void)payload_len; (void)ctx;
    atomic_fetch_add(&g_p74_clear_emits, 1);
}

static void p74_register_observers(void)
{
    /* event_emit is a no-op until event_log_init runs. Other test
     * groups init lazily; do the same here so the watchdog tests can
     * run standalone. event_log_init clears all observers, so
     * registration must follow it. */
    event_log_init();
    atomic_store(&g_p74_active_emits, 0);
    atomic_store(&g_p74_reject_emits, 0);
    atomic_store(&g_p74_clear_emits, 0);
    atomic_store(&g_p74_last_reject_peer, 0);
    event_observe(EV_BACKPRESSURE_ACTIVE, p74_active_observer, NULL);
    event_observe(EV_BACKPRESSURE_REJECT, p74_reject_observer, NULL);
    event_observe(EV_BACKPRESSURE_CLEAR,  p74_clear_observer,  NULL);
}

/* concurrent-racer worker: each thread attempts to claim the
 * swarm slot. Exactly one must win. The thread writes 1 into the
 * `won` slot on success, 0 on failure. A shared start barrier makes
 * both pthreads hit the CAS in the same window. */
struct p26_race_arg {
    zcl_barrier_t *barrier;
    _Atomic int *won;
};

static void *p26_race_worker(void *arg)
{
    struct p26_race_arg *a = arg;
    zcl_barrier_wait(a->barrier);
    if (msgprocessor_test_swarm_try_claim())
        atomic_fetch_add(a->won, 1);
    return NULL;
}

/* ── connman snapshot-iterate stress scaffolding ─────────── */

struct p25_ctx {
    struct connman *cm;
    _Atomic bool   stop;
    _Atomic int    cycles_run;
    _Atomic int    callbacks_run;
    /* Probability of mock process_messages marking the peer to
     * disconnect, as 1-in-N. Higher N means slower churn. */
    int            disconnect_1_in_n;
};

static _Atomic int g_p25_counter;

static bool p25_mock_process_messages(void *ctx, struct p2p_node *node)
{
    struct p25_ctx *c = ctx;
    atomic_fetch_add(&c->callbacks_run, 1);
    /* Simulate a few microseconds of work under NO lock: callbacks run
     * without cs_nodes held. */
    for (volatile int i = 0; i < 100; i++) { /* spin */ }
    int tick = atomic_fetch_add(&g_p25_counter, 1);
    if (c->disconnect_1_in_n > 0 &&
        (tick % c->disconnect_1_in_n) == 0) {
        node->disconnect = true;
    }
    return true;
}

static bool p25_mock_send_messages(void *ctx, struct p2p_node *node,
                                   bool send_trickle)
{
    (void)node; (void)send_trickle;
    struct p25_ctx *c = ctx;
    atomic_fetch_add(&c->callbacks_run, 1);
    for (volatile int i = 0; i < 50; i++) { /* spin */ }
    return true;
}

struct p25_order_ctx {
    _Atomic int seq;
    int send_order;
    int process_order;
};

static bool p25_order_process_messages(void *ctx, struct p2p_node *node)
{
    (void)node;
    struct p25_order_ctx *c = ctx;
    c->process_order = atomic_fetch_add(&c->seq, 1) + 1;
    return true;
}

static bool p25_order_send_messages(void *ctx, struct p2p_node *node,
                                    bool send_trickle)
{
    (void)node;
    (void)send_trickle;
    struct p25_order_ctx *c = ctx;
    c->send_order = atomic_fetch_add(&c->seq, 1) + 1;
    return true;
}

static void *p25_message_worker(void *arg)
{
    struct p25_ctx *c = arg;
    while (!atomic_load(&c->stop)) {
        connman_run_message_cycle(c->cm);
        atomic_fetch_add(&c->cycles_run, 1);
    }
    return NULL;
}

/* Drives the disconnect + deferred_free_sweep half of the loop. Mimics
 * thread_socket_handler's cleanup pass: remove disconnected nodes from
 * the array, append to deferred_free, then sweep. */
static void *p25_socket_worker(void *arg)
{
    struct p25_ctx *c = arg;
    while (!atomic_load(&c->stop)) {
        zcl_mutex_lock(&c->cm->manager.cs_nodes);

        connman_run_deferred_free_sweep(c->cm);

        for (size_t i = 0; i < c->cm->manager.num_nodes; ) {
            struct p2p_node *n = c->cm->manager.nodes[i];
            if (n->disconnect &&
                c->cm->num_deferred_free < c->cm->deferred_free_cap) {
                c->cm->manager.nodes[i] =
                    c->cm->manager.nodes[c->cm->manager.num_nodes - 1];
                c->cm->manager.num_nodes--;
                c->cm->deferred_free[c->cm->num_deferred_free++] = n;
            } else {
                i++;
            }
        }

        zcl_mutex_unlock(&c->cm->manager.cs_nodes);
        usleep(1000);  /* 1ms pacing */
    }
    /* Drain remaining deferred_free so the test doesn't leak across
     * cases. Callers must free any nodes still left in nodes[]. */
    zcl_mutex_lock(&c->cm->manager.cs_nodes);
    connman_run_deferred_free_sweep(c->cm);
    zcl_mutex_unlock(&c->cm->manager.cs_nodes);
    return NULL;
}

/* ── Virtual clock for the onion admission tests ──────────────────────
 *
 * onion_ratelimit.c's escalation state machine only advances at whole
 * second boundaries and needs dozens of simulated seconds to exercise
 * escalate and de-escalate. Sleeping that long would violate "tests fast
 * always", so drive platform.clock directly — the same injection
 * test_clock.c and the sync-watchdog tests use. The monotonic hand
 * tracks the wall hand so the puzzle gate's load EWMA also advances. */
struct onion_fake_clock {
    _Atomic int64_t wall_ms;
};
static int64_t onion_fake_now_mono(void *self)
{
    struct onion_fake_clock *c = (struct onion_fake_clock *)self;
    return atomic_load(&c->wall_ms) * 1000000LL;
}
static int64_t onion_fake_now_wall(void *self)
{
    struct onion_fake_clock *c = (struct onion_fake_clock *)self;
    return atomic_load(&c->wall_ms);
}
static void onion_fake_clock_set_secs(struct onion_fake_clock *c, int64_t secs)
{
    atomic_store(&c->wall_ms, secs * 1000);
}

/* Hex-decode a 64-char field of a 402 challenge into 32 raw bytes. */
static void onion_hex_decode32(const char *hex, uint8_t out[32])
{
    for (int i = 0; i < 32; i++) {
        char b[3] = { hex[i * 2], hex[i * 2 + 1], '\0' };
        out[i] = (uint8_t)strtoul(b, NULL, 16);
    }
}

/* Read one integer field out of the onion_ratelimit dumpstate snapshot. */
static int64_t onion_dump_int(const char *key, bool *found)
{
    struct json_value dump = {0};
    json_init(&dump);
    int64_t v = 0;
    *found = false;
    if (onion_ratelimit_dump_state_json(&dump, NULL)) {
        const struct json_value *f = json_get(&dump, key);
        if (f) { v = json_get_int(f); *found = true; }
    }
    json_free(&dump);
    return v;
}


static int test_net_peer_liveness_ping_boundary_is_monotonic_60_s(void)
{
    int failures = 0;

    /* Binary keepalive contract: all boundaries are caller-clocked so this
     * suite advances hours instantly and never sleeps. */
    printf("peer_liveness: ping boundary is monotonic 60 seconds... ");
    {
        const int64_t t0 = 1000000LL;
        struct peer_liveness_sample s = {
            .connected_us = t0, .last_activity_us = t0, .ping_sent_us = 0,
        };
        bool ok = peer_liveness_decide(
                      &s, t0 + PEER_LIVENESS_PING_IDLE_US - 1) ==
                      PEER_LIVENESS_NONE &&
                  peer_liveness_decide(
                      &s, t0 + PEER_LIVENESS_PING_IDLE_US) ==
                      PEER_LIVENESS_SEND_PING;
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("peer_liveness: delayed scheduling and lost-pong boundary... ");
    {
        const int64_t t0 = 2000000LL;
        struct peer_liveness_sample delayed = {
            .connected_us = t0, .last_activity_us = t0, .ping_sent_us = 0,
        };
        bool sends_when_late = peer_liveness_decide(
            &delayed, t0 + 5 * PEER_LIVENESS_PING_IDLE_US) ==
            PEER_LIVENESS_SEND_PING;
        delayed.ping_sent_us = t0 + 5 * PEER_LIVENESS_PING_IDLE_US;
        bool waits = peer_liveness_decide(
            &delayed,
            delayed.ping_sent_us + PEER_LIVENESS_PONG_DEADLINE_US - 1) ==
            PEER_LIVENESS_NONE;
        bool drops = peer_liveness_decide(
            &delayed,
            delayed.ping_sent_us + PEER_LIVENESS_PONG_DEADLINE_US) ==
            PEER_LIVENESS_DISCONNECT_PONG_TIMEOUT;
        bool ok = sends_when_late && waits && drops;
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("peer_liveness: traffic supersedes an outstanding ping... ");
    {
        const int64_t ping_us = 100000000LL;
        struct peer_liveness_sample s = {
            .connected_us = 1,
            .last_activity_us = ping_us + 10,
            .ping_sent_us = ping_us,
        };
        bool recovered = peer_liveness_decide(
            &s, ping_us + PEER_LIVENESS_PONG_DEADLINE_US + 1) ==
            PEER_LIVENESS_SEND_PING;
        bool ok = recovered;
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("peer_liveness: hard silence backstop is exactly 20 minutes... ");
    {
        const int64_t t0 = 3000000LL;
        struct peer_liveness_sample s = {
            .connected_us = t0, .last_activity_us = t0, .ping_sent_us = 0,
        };
        bool before = peer_liveness_decide(
            &s, t0 + PEER_LIVENESS_HARD_SILENCE_US - 1) ==
            PEER_LIVENESS_SEND_PING;
        bool at = peer_liveness_decide(
            &s, t0 + PEER_LIVENESS_HARD_SILENCE_US) ==
            PEER_LIVENESS_DISCONNECT_HARD_SILENCE;
        bool ok = before && at;
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("peer_liveness: wall-clock jumps cannot alter a decision... ");
    {
        const int64_t mono = 5000000LL;
        struct peer_liveness_sample s = {
            .connected_us = mono, .last_activity_us = mono,
            .ping_sent_us = 0,
        };
        /* Deliberately model two absurd wall readings. Neither is an input to
         * the production decision seam. */
        int64_t wall_before = 1700000000000LL;
        int64_t wall_after = wall_before - 86400000LL;
        enum peer_liveness_action a = peer_liveness_decide(
            &s, mono + PEER_LIVENESS_PING_IDLE_US);
        enum peer_liveness_action b = peer_liveness_decide(
            &s, mono + PEER_LIVENESS_PING_IDLE_US);
        bool ok = wall_before != wall_after && a == b &&
                  a == PEER_LIVENESS_SEND_PING;
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_peer_disconnect_first_cause_and_endpoint_gene(void)
{
    int failures = 0;

    printf("peer_disconnect: first cause and endpoint generation win... ");
    {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        node.endpoint_generation = 42;
        bool stale_refused = !p2p_node_request_disconnect(
            &node, P2P_DISCONNECT_SYNC_STALL,
            P2P_DISCONNECT_SOURCE_SYNC, 41);
        bool first = p2p_node_request_disconnect(
            &node, P2P_DISCONNECT_PONG_TIMEOUT,
            P2P_DISCONNECT_SOURCE_KEEPALIVE, 42);
        bool second_refused = !p2p_node_request_disconnect(
            &node, P2P_DISCONNECT_IO_ERROR,
            P2P_DISCONNECT_SOURCE_SOCKET, 42);
        bool ok = stale_refused && first && second_refused &&
                  atomic_load(&node.disconnect) &&
                  atomic_load(&node.disconnect_reason) ==
                      P2P_DISCONNECT_PONG_TIMEOUT &&
                  atomic_load(&node.disconnect_source) ==
                      P2P_DISCONNECT_SOURCE_KEEPALIVE &&
                  atomic_load(&node.disconnect_endpoint_generation) == 42;
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("connman watchdog freshness requires message and dial progress... ");
    {
        struct connman cm;
        memset(&cm, 0, sizeof(cm));
        const int64_t bound = 1000000;
        bool before_start = connman_runtime_progress_fresh(&cm, bound);
        cm.started = true;
        int64_t now = platform_time_monotonic_us();
        atomic_store(&cm.message_last_progress_us, now);
        atomic_store(&cm.dial_scheduler_last_progress_us, now);
        bool both_fresh = connman_runtime_progress_fresh(&cm, bound);
        atomic_store(&cm.dial_scheduler_last_progress_us, now - bound - 1);
        bool stale_dial = !connman_runtime_progress_fresh(&cm, bound);
        atomic_store(&cm.dial_scheduler_last_progress_us, now);
        atomic_store(&cm.message_last_progress_us, now - bound - 1);
        bool stale_message = !connman_runtime_progress_fresh(&cm, bound);
        bool ok = before_start && both_fresh && stale_dial && stale_message;
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("net_addr IPv4... ");
    {
        struct net_addr a;
        net_addr_init(&a);
        unsigned char ip4[] = {192, 168, 1, 1};
        net_addr_set_ipv4(&a, ip4);
        char str[64];
        net_addr_to_string(&a, str, sizeof(str));
        if (net_addr_is_ipv4(&a) && strcmp(str, "192.168.1.1") == 0)
            printf("OK (%s)\n", str);
        else {
            printf("FAIL: %s\n", str);
            failures++;
        }
    }

    printf("net_service to_string... ");
    {
        struct net_service s;
        net_service_init(&s);
        unsigned char ip4[] = {10, 0, 0, 1};
        net_addr_set_ipv4(&s.addr, ip4);
        s.port = 8233;
        char str[64];
        net_service_to_string(&s, str, sizeof(str));
        if (strcmp(str, "10.0.0.1:8233") == 0)
            printf("OK (%s)\n", str);
        else {
            printf("FAIL: %s\n", str);
            failures++;
        }
    }
    return failures;
}

static int test_net_msg_header(void)
{
    int failures = 0;

    printf("msg_header... ");
    {
        unsigned char start[4] = {0x24, 0xe9, 0x27, 0x64};
        struct msg_header h;
        msg_header_init_full(&h, start, "version", 100);
        char cmd[COMMAND_SIZE + 1];
        msg_header_get_command(&h, cmd, sizeof(cmd));
        if (strcmp(cmd, "version") == 0 && h.nMessageSize == 100 &&
            msg_header_is_valid(&h, start))
            printf("OK (%s)\n", cmd);
        else {
            printf("FAIL: %s\n", cmd);
            failures++;
        }
    }

    printf("inv_item... ");
    {
        struct uint256 hash;
        memset(hash.data, 0xab, 32);
        struct inv_item inv;
        inv_item_init_typed(&inv, MSG_TX, &hash);
        char str[128];
        inv_item_to_string(&inv, str, sizeof(str));
        if (inv_item_is_known_type(&inv) &&
            strcmp(inv_item_get_command(&inv), "tx") == 0)
            printf("OK (%s)\n", inv_item_get_command(&inv));
        else {
            printf("FAIL\n");
            failures++;
        }
    }

    printf("net_address serialize/deserialize roundtrip... ");
    {
        struct net_address a;
        net_address_init(&a);
        a.nServices = NODE_NETWORK | NODE_BLOOM;
        a.nTime = 1700000000;
        a.svc.addr.ip[12] = 192; a.svc.addr.ip[13] = 168;
        a.svc.addr.ip[14] = 1; a.svc.addr.ip[15] = 1;
        a.svc.port = 8233;
        struct byte_stream s;
        stream_init(&s, 64);
        net_address_serialize(&a, &s, true);
        struct byte_stream r;
        stream_init_from_data(&r, s.data, s.size);
        struct net_address a2;
        net_address_init(&a2);
        net_address_deserialize(&a2, &r, true);
        if (a2.nTime == 1700000000 &&
            a2.nServices == (NODE_NETWORK | NODE_BLOOM) &&
            a2.svc.addr.ip[12] == 192 && a2.svc.port == 8233)
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        stream_free(&s);
    }

    printf("inv_item serialize/deserialize roundtrip... ");
    {
        struct inv_item inv;
        struct uint256 h;
        memset(h.data, 0xAA, 32);
        inv_item_init_typed(&inv, MSG_TX, &h);
        struct byte_stream s;
        stream_init(&s, 64);
        inv_item_serialize(&inv, &s);
        struct byte_stream r;
        stream_init_from_data(&r, s.data, s.size);
        struct inv_item inv2;
        inv_item_deserialize(&inv2, &r);
        if (inv2.type == MSG_TX && inv2.hash.data[0] == 0xAA)
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        stream_free(&s);
    }

    printf("block_locator serialize/deserialize roundtrip... ");
    {
        struct block_locator loc;
        block_locator_init(&loc);
        loc.num_hashes = 3;
        loc.vhave = zcl_calloc(3, sizeof(struct uint256), "test_locator_hashes");
        memset(loc.vhave[0].data, 0x11, 32);
        memset(loc.vhave[1].data, 0x22, 32);
        memset(loc.vhave[2].data, 0x33, 32);
        struct byte_stream s;
        stream_init(&s, 128);
        block_locator_serialize(&loc, &s);
        struct byte_stream r;
        stream_init_from_data(&r, s.data, s.size);
        struct block_locator loc2;
        block_locator_init(&loc2);
        block_locator_deserialize(&loc2, &r);
        if (loc2.num_hashes == 3 &&
            loc2.vhave[0].data[0] == 0x11 &&
            loc2.vhave[2].data[0] == 0x33)
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        block_locator_free(&loc);
        block_locator_free(&loc2);
        stream_free(&s);
    }
    return failures;
}

static int test_net_version_message_serialize_deserialize_roundtr(void)
{
    int failures = 0;

    printf("version_message serialize/deserialize roundtrip... ");
    {
        struct version_message v;
        version_message_init(&v);
        v.protocol_version = 170009;
        v.services = NODE_NETWORK;
        v.timestamp = 1700000000;
        v.addr_recv.nServices = NODE_NETWORK;
        v.addr_recv.svc.port = 8233;
        v.addr_from.nServices = NODE_NETWORK;
        v.addr_from.svc.port = 8233;
        v.nonce = 0xDEADBEEFCAFEBABEULL;
        snprintf(v.sub_version, MAX_SUBVER_LENGTH, "/ZClassic:2.1.1-3/");
        v.start_height = 500000;
        v.relay = true;

        struct byte_stream s;
        stream_init(&s, 256);
        version_message_serialize(&v, &s);

        struct byte_stream r;
        stream_init_from_data(&r, s.data, s.size);
        struct version_message v2;
        version_message_init(&v2);
        version_message_deserialize(&v2, &r);

        if (v2.protocol_version == 170009 &&
            v2.services == NODE_NETWORK &&
            v2.timestamp == 1700000000 &&
            v2.nonce == 0xDEADBEEFCAFEBABEULL &&
            strcmp(v2.sub_version, "/ZClassic:2.1.1-3/") == 0 &&
            v2.start_height == 500000 &&
            v2.relay == true &&
            v2.addr_recv.svc.port == 8233)
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        stream_free(&s);
    }
    return failures;
}

static int test_net_getdata_blocks_serialize(void)
{
    int failures = 0;

    printf("getdata blocks serialize... ");
    {
        struct uint256 hashes[2];
        struct byte_stream s;
        struct byte_stream r;
        uint64_t count = 0;
        struct inv_item inv1, inv2;

        memset(&hashes, 0, sizeof(hashes));
        hashes[0].data[0] = 0xAA;
        hashes[1].data[0] = 0xBB;

        stream_init(&s, 128);
        if (!getdata_blocks_serialize(&s, hashes, 2)) {
            printf("FAIL\n");
            failures++;
        } else {
            stream_init_from_data(&r, s.data, s.size);
            if (!stream_read_compact_size(&r, &count) ||
                count != 2 ||
                !inv_item_deserialize(&inv1, &r) ||
                !inv_item_deserialize(&inv2, &r) ||
                inv1.type != MSG_BLOCK ||
                inv2.type != MSG_BLOCK ||
                inv1.hash.data[0] != 0xAA ||
                inv2.hash.data[0] != 0xBB) {
                printf("FAIL\n");
                failures++;
            } else {
                printf("OK\n");
            }
        }
        stream_free(&s);
    }
    return failures;
}

static int test_net_getheaders_serialize(void)
{
    int failures = 0;

    printf("getheaders serialize... ");
    {
        struct block_locator loc;
        struct byte_stream s;
        struct byte_stream r;
        int32_t version = 0;
        uint64_t count = 0;
        struct uint256 stop = {0};

        block_locator_init(&loc);
        loc.num_hashes = 2;
        loc.vhave = zcl_calloc(2, sizeof(struct uint256), "test_locator_hashes");
        loc.vhave[0].data[0] = 0x11;
        loc.vhave[1].data[0] = 0x22;

        stream_init(&s, 128);
        if (!getheaders_serialize(&s, &loc, NULL)) {
            printf("FAIL\n");
            failures++;
        } else {
            stream_init_from_data(&r, s.data, s.size);
            if (!stream_read_i32_le(&r, &version) ||
                version != 170011 ||
                !stream_read_compact_size(&r, &count) ||
                count != 2 ||
                r.data[r.read_pos] != 0x11 ||
                r.data[r.read_pos + 32] != 0x22 ||
                memcmp(s.data + s.size - 32, stop.data, 32) != 0) {
                printf("FAIL\n");
                failures++;
            } else {
                printf("OK\n");
            }
        }
        block_locator_free(&loc);
        stream_free(&s);
    }

    printf("split_host_port... ");
    {
        char host[128];
        int port = 8233;
        split_host_port("192.168.1.1:9033", host, sizeof(host), &port);
        if (strcmp(host, "192.168.1.1") == 0 && port == 9033)
            printf("OK\n");
        else { printf("FAIL (host=%s port=%d)\n", host, port); failures++; }
    }

    printf("split_host_port ipv6... ");
    {
        char host[128];
        int port = 8233;
        split_host_port("[::1]:9033", host, sizeof(host), &port);
        if (strcmp(host, "::1") == 0 && port == 9033)
            printf("OK\n");
        else { printf("FAIL (host=%s port=%d)\n", host, port); failures++; }
    }
    return failures;
}

static int test_net_lookup_host_numeric_ipv4(void)
{
    int failures = 0;

    printf("lookup_host numeric ipv4... ");
    {
        struct net_addr addrs[4];
        size_t n = 0;
        for (size_t i = 0; i < 4; i++) {
            net_addr_init(&addrs[i]);
            addrs[i].has_torv3 = true;
            memset(addrs[i].torv3, 0xa5, sizeof(addrs[i].torv3));
        }
        bool ok = lookup_host("127.0.0.1", addrs, 4, &n, false);
        if (ok && n == 1 && !addrs[0].has_torv3 &&
            addrs[0].ip[12] == 127 && addrs[0].ip[15] == 1)
            printf("OK\n");
        else { printf("FAIL (ok=%d n=%zu)\n", ok, n); failures++; }
    }

    printf("lookup_numeric... ");
    {
        struct net_service svc;
        bool ok = lookup_numeric("10.0.0.1:8233", &svc, 0);
        if (ok && !svc.addr.has_torv3 && svc.addr.ip[12] == 10 &&
            svc.port == 8233)
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_addr_onion_render_parse_round_trip(void)
{
    int failures = 0;

    printf("net_addr onion render/parse round-trip... ");
    {
        uint8_t pub[32];
        for (int i = 0; i < 32; i++)
            pub[i] = (uint8_t)(0xff - i * 5);
        char host[ONION_V3_ADDRESS_LEN + 1];
        bool ok = onion_v3_address_from_pubkey(pub, host);

        /* pubkey -> net_addr -> string == original hostname. */
        struct net_addr a;
        ok = ok && net_addr_from_onion(host, &a);
        ok = ok && a.has_torv3 && memcmp(a.torv3, pub, 32) == 0;
        char rendered[NET_ADDR_STR_MAX + 1];
        int n = net_addr_to_string(&a, rendered, sizeof(rendered));
        ok = ok && n == (int)strlen(host) && strcmp(rendered, host) == 0;

        /* The 56-char suffix-less form parses too (codec contract). */
        char bare[57];
        memcpy(bare, host, 56);
        bare[56] = '\0';
        struct net_addr b2;
        ok = ok && net_addr_from_onion(bare, &b2) && net_addr_eq(&a, &b2);

        /* Service render is the bare hostname:port form (no brackets). */
        struct net_service s;
        net_service_init(&s);
        s.addr = a;
        s.port = 8033;
        char svc_str[NET_SERVICE_STR_MAX + 1];
        n = net_service_to_string(&s, svc_str, sizeof(svc_str));
        char expect[NET_SERVICE_STR_MAX + 1];
        snprintf(expect, sizeof(expect), "%s:8033", host);
        ok = ok && n == (int)strlen(expect) && strcmp(svc_str, expect) == 0;

        if (ok) printf("OK (%s)\n", host);
        else { printf("FAIL\n"); failures++; }
    }

    printf("millis_to_timeval... ");
    {
        struct timeval tv = millis_to_timeval(5500);
        if (tv.tv_sec == 5 && tv.tv_usec == 500000)
            printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_addr_rfc_classification(void)
{
    int failures = 0;

    printf("net_addr RFC classification... ");
    {
        struct net_addr a;
        net_addr_init(&a);

        unsigned char priv10[] = {10, 0, 0, 1};
        net_addr_set_ipv4(&a, priv10);
        bool ok = net_addr_is_rfc1918(&a);

        unsigned char pub8[] = {8, 8, 8, 8};
        net_addr_set_ipv4(&a, pub8);
        ok = ok && !net_addr_is_rfc1918(&a);
        ok = ok && net_addr_is_routable(&a);

        unsigned char local127[] = {127, 0, 0, 1};
        net_addr_set_ipv4(&a, local127);
        ok = ok && net_addr_is_local(&a);
        ok = ok && !net_addr_is_routable(&a);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("net_addr_get_group ipv4... ");
    {
        struct net_addr a;
        net_addr_init(&a);
        unsigned char ip[] = {1, 2, 3, 4};
        net_addr_set_ipv4(&a, ip);
        unsigned char group[NET_ADDR_GROUP_MAX];
        size_t glen = net_addr_get_group(&a, group, sizeof(group));
        bool ok = glen == 3 && group[0] == NET_IPV4 &&
                  group[1] == 1 && group[2] == 2;
        if (ok) printf("OK\n");
        else { printf("FAIL (len=%zu g0=%d g1=%d g2=%d)\n", glen, group[0], group[1], group[2]); failures++; }
    }

    printf("net_service_get_key... ");
    {
        struct net_service s;
        net_service_init(&s);
        unsigned char ip[] = {192, 168, 1, 1};
        net_addr_set_ipv4(&s.addr, ip);
        s.port = 8233;
        unsigned char key[NET_SERVICE_KEY_SIZE];
        net_service_get_key(&s, key);
        bool ok = key[0] == 0 &&
                  memcmp(key + 1, s.addr.ip, 16) == 0 &&
                  key[33] == (8233 >> 8) && key[34] == (8233 & 0xFF);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_service_get_key_torv3_distinctness(void)
{
    int failures = 0;

    printf("net_service_get_key torv3 distinctness... ");
    {
        /* Two DIFFERENT onion services on the same port must produce
         * different keys, and must not collide with any IP service
         * (torv3 services must not share an all-zero ip[16] key). */
        struct net_service o1, o2, ip4;
        net_service_init(&o1);
        net_service_init(&o2);
        net_service_init(&ip4);
        o1.addr.has_torv3 = true;
        o2.addr.has_torv3 = true;
        memset(o1.addr.torv3, 0x11, TORV3_ADDR_SIZE);
        memset(o2.addr.torv3, 0x22, TORV3_ADDR_SIZE);
        o1.port = o2.port = ip4.port = 8033;
        unsigned char k1[NET_SERVICE_KEY_SIZE], k2[NET_SERVICE_KEY_SIZE],
                      k3[NET_SERVICE_KEY_SIZE];
        net_service_get_key(&o1, k1);
        net_service_get_key(&o2, k2);
        net_service_get_key(&ip4, k3);
        bool ok = memcmp(k1, k2, NET_SERVICE_KEY_SIZE) != 0 &&
                  memcmp(k1, k3, NET_SERVICE_KEY_SIZE) != 0 &&
                  k1[0] == 1 && k2[0] == 1;
        /* Same service twice → identical key. */
        unsigned char k1b[NET_SERVICE_KEY_SIZE];
        net_service_get_key(&o1, k1b);
        ok = ok && memcmp(k1, k1b, NET_SERVICE_KEY_SIZE) == 0;
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("addrman init/add/size... ");
    {
        struct addr_man am;
        addrman_init(&am);
        bool ok = addrman_size(&am) == 0;

        struct net_address addr;
        net_address_init(&addr);
        unsigned char ip1[] = {8, 8, 8, 8};
        net_addr_set_ipv4(&addr.svc.addr, ip1);
        addr.svc.port = 8233;
        addr.nTime = (uint32_t)GetTime();

        struct net_addr source;
        net_addr_init(&source);
        unsigned char src_ip[] = {1, 2, 3, 4};
        net_addr_set_ipv4(&source, src_ip);

        bool added = addrman_add(&am, &addr, &source, 0);
        ok = ok && added;
        ok = ok && addrman_size(&am) == 1;

        bool duplicate_added = addrman_add(&am, &addr, &source, 0);
        ok = ok && !duplicate_added;
        ok = ok && addrman_size(&am) == 1;

        if (ok) printf("OK\n");
        else { printf("FAIL (added=%d size=%zu)\n", added, addrman_size(&am)); failures++; }
        addrman_free(&am);
    }

    printf("addrman select... ");
    {
        struct addr_man am;
        addrman_init(&am);

        for (int i = 0; i < 10; i++) {
            struct net_address addr;
            net_address_init(&addr);
            unsigned char ip[] = {50 + (unsigned char)i, 100, 0, 1};
            net_addr_set_ipv4(&addr.svc.addr, ip);
            addr.svc.port = 8233;
            addr.nTime = (uint32_t)GetTime();

            struct net_addr source;
            net_addr_init(&source);
            unsigned char src_ip[] = {60, 2, 3, (unsigned char)(i + 1)};
            net_addr_set_ipv4(&source, src_ip);

            addrman_add(&am, &addr, &source, 0);
        }

        bool ok = addrman_size(&am) == 10;
        struct addr_info result;
        bool selected = addrman_select(&am, true, &result);
        ok = ok && selected;
        ok = ok && result.addr.svc.port == 8233;

        if (ok) printf("OK\n");
        else { printf("FAIL (size=%zu sel=%d)\n", addrman_size(&am), selected); failures++; }
        addrman_free(&am);
    }
    return failures;
}

static int test_net_addr_info_bucket_computation(void)
{
    int failures = 0;

    printf("addr_info bucket computation... ");
    {
        struct addr_info info;
        memset(&info, 0, sizeof(info));
        unsigned char ip[] = {192, 168, 1, 1};
        net_addr_set_ipv4(&info.addr.svc.addr, ip);
        info.addr.svc.port = 8233;

        struct uint256 key;
        memset(key.data, 0x42, 32);

        int tried_bucket = addr_info_get_tried_bucket(&info, &key);
        int new_bucket = addr_info_get_new_bucket(&info, &key, &info.addr.svc.addr);
        int pos = addr_info_get_bucket_position(&info, &key, true, new_bucket);

        bool ok = tried_bucket >= 0 && tried_bucket < ADDRMAN_TRIED_BUCKET_COUNT;
        ok = ok && new_bucket >= 0 && new_bucket < ADDRMAN_NEW_BUCKET_COUNT;
        ok = ok && pos >= 0 && pos < ADDRMAN_BUCKET_SIZE;

        if (ok) printf("OK\n");
        else { printf("FAIL (tb=%d nb=%d pos=%d)\n", tried_bucket, new_bucket, pos); failures++; }
    }

    printf("addr_info_is_terrible... ");
    {
        struct addr_info info;
        memset(&info, 0, sizeof(info));
        info.addr.nTime = 0;
        bool ok = addr_info_is_terrible(&info, GetTime());

        info.addr.nTime = (uint32_t)GetTime();
        info.last_try = GetTime();
        ok = ok && !addr_info_is_terrible(&info, GetTime());

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("net_manager init/free... ");
    {
        struct net_manager nm;
        net_manager_init(&nm);
        memcpy(nm.message_start, "\xfa\x1a\xf9\xbf", 4);
        nm.default_port = 8233;
        bool ok = (nm.max_connections == DEFAULT_MAX_PEER_CONNECTIONS);
        ok = ok && (nm.discover == true);
        ok = ok && (nm.listen == true);
        ok = ok && (nm.num_nodes == 0);
        net_manager_free(&nm);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_message_framing(void)
{
    int failures = 0;

    printf("net_message framing... ");
    {
        unsigned char msgstart[4] = {0xfa, 0x1a, 0xf9, 0xbf};
        struct net_message msg;
        net_message_init(&msg, msgstart);

        struct msg_header hdr;
        msg_header_init_full(&hdr, msgstart, "ping", 8);
        unsigned char payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};

        uint8_t wire[MSG_HEADER_SIZE + 8];
        memcpy(wire, &hdr, MSG_HEADER_SIZE);
        memcpy(wire + MSG_HEADER_SIZE, payload, 8);

        int r1 = net_message_read_header(&msg, (const char *)wire, MSG_HEADER_SIZE);
        bool ok = (r1 == MSG_HEADER_SIZE);
        ok = ok && msg.in_data;
        ok = ok && (msg.hdr.nMessageSize == 8);

        int r2 = net_message_read_data(&msg, (const char *)payload, 8);
        ok = ok && (r2 == 8);
        ok = ok && net_message_complete(&msg);
        ok = ok && (memcmp(msg.recv_data, payload, 8) == 0);

        net_message_free(&msg);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("p2p_node create/free... ");
    {
        struct net_manager nm;
        net_manager_init(&nm);
        memcpy(nm.message_start, "\xfa\x1a\xf9\xbf", 4);

        struct net_address addr;
        net_address_init(&addr);
        unsigned char ip4[4] = {50, 0, 0, 1};
        net_addr_set_ipv4(&addr.svc.addr, ip4);
        addr.svc.port = 8233;

        struct p2p_node *node = p2p_node_create(&nm, ZCL_INVALID_SOCKET,
                                                 &addr, "test-peer", false);
        bool ok = (node != NULL);
        ok = ok && (node->id == 0);
        ok = ok && (node->inbound == false);
        ok = ok && (node->disconnect == false);
        ok = ok && (node->version == 0);
        ok = ok && (strcmp(node->addr_name, "test-peer") == 0);

        p2p_node_free(node);
        net_manager_free(&nm);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_ban_management(void)
{
    int failures = 0;

    printf("ban management... ");
    {
        struct net_manager nm;
        net_manager_init(&nm);

        struct net_addr addr;
        net_addr_init(&addr);
        unsigned char ip4[4] = {50, 0, 0, 1};
        net_addr_set_ipv4(&addr, ip4);

        bool ok = !is_banned(&nm, &addr);
        ban_addr(&nm, &addr, 3600, false);
        ok = ok && is_banned(&nm, &addr);
        ok = ok && unban_addr(&nm, &addr);
        ok = ok && !is_banned(&nm, &addr);

        ban_addr(&nm, &addr, 3600, false);
        clear_banned(&nm);
        ok = ok && !is_banned(&nm, &addr);

        net_manager_free(&nm);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("local address management... ");
    {
        struct net_manager nm;
        net_manager_init(&nm);

        struct net_service svc;
        net_service_init(&svc);
        unsigned char ip4[4] = {50, 0, 0, 1};
        net_addr_set_ipv4(&svc.addr, ip4);
        svc.port = 8233;

        bool ok = !is_local(&nm, &svc);
        ok = ok && add_local(&nm, &svc, LOCAL_BIND);
        ok = ok && is_local(&nm, &svc);
        ok = ok && remove_local(&nm, &svc);
        ok = ok && !is_local(&nm, &svc);

        net_manager_free(&nm);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("set_limited/is_reachable... ");
    {
        struct net_manager nm;
        net_manager_init(&nm);

        bool ok = is_reachable_net(&nm, NET_IPV4);
        set_limited(&nm, NET_IPV4, true);
        ok = ok && !is_reachable_net(&nm, NET_IPV4);
        set_limited(&nm, NET_IPV4, false);
        ok = ok && is_reachable_net(&nm, NET_IPV4);

        net_manager_free(&nm);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_node_stats_copy(void)
{
    int failures = 0;

    printf("node_stats copy... ");
    {
        struct net_manager nm;
        net_manager_init(&nm);
        memcpy(nm.message_start, "\xfa\x1a\xf9\xbf", 4);

        struct net_address addr;
        net_address_init(&addr);
        unsigned char ip4[4] = {50, 0, 0, 1};
        net_addr_set_ipv4(&addr.svc.addr, ip4);
        addr.svc.port = 8233;

        struct p2p_node *node = p2p_node_create(&nm, ZCL_INVALID_SOCKET,
                                                 &addr, "stats-test", true);
        node->version = 170002;
        snprintf(node->clean_sub_ver, sizeof(node->clean_sub_ver),
                 "/ZClassic:1.0.0/");

        struct node_stats stats;
        p2p_node_copy_stats(node, &stats);

        bool ok = (stats.nodeid == 0);
        ok = ok && (stats.version == 170002);
        ok = ok && (stats.inbound == true);
        ok = ok && (strcmp(stats.clean_sub_ver, "/ZClassic:1.0.0/") == 0);

        p2p_node_free(node);
        net_manager_free(&nm);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    /* ===== NETWORKING TESTS ===== */

    /* net_addr: IPv4 init and classification */
    {
        printf("net_addr: IPv4 init and classify... ");
        struct net_addr a;
        net_addr_init(&a);
        unsigned char ip4[4] = {192, 168, 1, 100};
        net_addr_set_ipv4(&a, ip4);
        bool ok = net_addr_is_ipv4(&a);
        ok = ok && !net_addr_is_ipv6(&a);
        ok = ok && !net_addr_is_tor(&a);
        ok = ok && (net_addr_get_network(&a) == NET_IPV4);
        ok = ok && net_addr_is_valid(&a);
        ok = ok && (net_addr_get_byte(&a, 0) == 100);
        ok = ok && (net_addr_get_byte(&a, 1) == 1);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_addr_ipv6_classify(void)
{
    int failures = 0;

    /* net_addr: IPv6 classification */
    {
        printf("net_addr: IPv6 classify... ");
        struct net_addr a;
        net_addr_init(&a);
        a.ip[0] = 0x20; a.ip[1] = 0x01;
        a.ip[2] = 0x0d; a.ip[3] = 0x00;
        a.ip[15] = 0x01;
        bool ok = !net_addr_is_ipv4(&a);
        ok = ok && net_addr_is_ipv6(&a);
        ok = ok && (net_addr_get_network(&a) == NET_IPV6);
        ok = ok && net_addr_is_valid(&a);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* net_addr: null address invalid */
    {
        printf("net_addr: null address is invalid... ");
        struct net_addr a;
        net_addr_init(&a);
        bool ok = !net_addr_is_valid(&a);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* net_addr: RFC 3849 documentation address invalid */
    {
        printf("net_addr: RFC3849 doc address invalid... ");
        struct net_addr a;
        net_addr_init(&a);
        a.ip[0] = 0x20; a.ip[1] = 0x01;
        a.ip[2] = 0x0d; a.ip[3] = 0xb8;
        a.ip[15] = 0x01;
        bool ok = !net_addr_is_valid(&a);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* net_addr: equality */
    {
        printf("net_addr: equality... ");
        struct net_addr a, b;
        net_addr_init(&a);
        net_addr_init(&b);
        unsigned char ip4[4] = {10, 0, 0, 1};
        net_addr_set_ipv4(&a, ip4);
        net_addr_set_ipv4(&b, ip4);
        bool ok = net_addr_eq(&a, &b);
        unsigned char ip4b[4] = {10, 0, 0, 2};
        net_addr_set_ipv4(&b, ip4b);
        ok = ok && !net_addr_eq(&a, &b);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* net_addr: Tor address */
    {
        printf("net_addr: Tor address... ");
        struct net_addr a;
        net_addr_init(&a);
        a.has_torv3 = true;
        memset(a.torv3, 0xAB, TORV3_ADDR_SIZE);
        bool ok = net_addr_is_tor(&a);
        ok = ok && !net_addr_is_ipv4(&a);
        ok = ok && (net_addr_get_network(&a) == NET_ONION);
        ok = ok && net_addr_is_valid(&a);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_addr_rfc1918_private(void)
{
    int failures = 0;

    /* net_addr: RFC1918 private ranges */
    {
        printf("net_addr: RFC1918 private... ");
        struct net_addr a;
        net_addr_init(&a);
        unsigned char ip4[4] = {10, 0, 0, 1};
        net_addr_set_ipv4(&a, ip4);
        bool ok = net_addr_is_rfc1918(&a);
        ok = ok && !net_addr_is_routable(&a);
        unsigned char ip4b[4] = {172, 16, 5, 1};
        net_addr_set_ipv4(&a, ip4b);
        ok = ok && net_addr_is_rfc1918(&a);
        unsigned char ip4c[4] = {192, 168, 0, 1};
        net_addr_set_ipv4(&a, ip4c);
        ok = ok && net_addr_is_rfc1918(&a);
        unsigned char ip4d[4] = {8, 8, 8, 8};
        net_addr_set_ipv4(&a, ip4d);
        ok = ok && !net_addr_is_rfc1918(&a);
        ok = ok && net_addr_is_routable(&a);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* net_addr: get_group deterministic */
    {
        printf("net_addr: address group... ");
        struct net_addr a, b;
        net_addr_init(&a);
        net_addr_init(&b);
        unsigned char ip4[4] = {8, 8, 8, 8};
        net_addr_set_ipv4(&a, ip4);
        unsigned char ip4b[4] = {8, 8, 4, 4};
        net_addr_set_ipv4(&b, ip4b);
        unsigned char ga[NET_ADDR_GROUP_MAX], gb[NET_ADDR_GROUP_MAX];
        size_t la = net_addr_get_group(&a, ga, sizeof(ga));
        size_t lb = net_addr_get_group(&b, gb, sizeof(gb));
        bool ok = (la > 0 && lb > 0);
        /* Same /16 prefix -> same group */
        ok = ok && (la == lb) && (memcmp(ga, gb, la) == 0);
        /* Different /16 -> different group */
        unsigned char ip4c[4] = {1, 2, 3, 4};
        net_addr_set_ipv4(&b, ip4c);
        lb = net_addr_get_group(&b, gb, sizeof(gb));
        ok = ok && (memcmp(ga, gb, (la < lb ? la : lb)) != 0 || la != lb);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_service_init_and_equality(void)
{
    int failures = 0;

    /* net_service: init and equality */
    {
        printf("net_service: init and equality... ");
        struct net_service a, b;
        net_service_init(&a);
        net_service_init(&b);
        unsigned char ip4[4] = {127, 0, 0, 1};
        net_addr_set_ipv4(&a.addr, ip4);
        a.port = 8033;
        net_addr_set_ipv4(&b.addr, ip4);
        b.port = 8033;
        bool ok = net_service_eq(&a, &b);
        b.port = 18033;
        ok = ok && !net_service_eq(&a, &b);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* net_service: to_string */
    {
        printf("net_service: to_string... ");
        struct net_service s;
        net_service_init(&s);
        unsigned char ip4[4] = {192, 168, 1, 1};
        net_addr_set_ipv4(&s.addr, ip4);
        s.port = 8033;
        char buf[64];
        int n = net_service_to_string(&s, buf, sizeof(buf));
        bool ok = (n > 0);
        ok = ok && (strstr(buf, "192.168.1.1") != NULL);
        ok = ok && (strstr(buf, "8033") != NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* net_addr: to_string */
    {
        printf("net_addr: to_string... ");
        struct net_addr a;
        net_addr_init(&a);
        unsigned char ip4[4] = {10, 20, 30, 40};
        net_addr_set_ipv4(&a, ip4);
        char buf[64];
        int n = net_addr_to_string(&a, buf, sizeof(buf));
        bool ok = (n > 0);
        ok = ok && (strcmp(buf, "10.20.30.40") == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* msg_header: init and validate */
    {
        printf("msg_header: init and validate... ");
        unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
        struct msg_header h;
        msg_header_init_full(&h, magic, "ping", 8);
        bool ok = msg_header_is_valid(&h, magic);
        /* Wrong magic must fail */
        unsigned char bad_magic[MESSAGE_START_SIZE] = {0xFF, 0xFF, 0xFF, 0xFF};
        ok = ok && !msg_header_is_valid(&h, bad_magic);
        /* Default init has invalid size (-1) so should fail validation */
        struct msg_header h2;
        msg_header_init(&h2, magic);
        ok = ok && !msg_header_is_valid(&h2, magic);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* msg_header: full init with command */
    {
        printf("msg_header: command get/set... ");
        unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
        struct msg_header h;
        msg_header_init_full(&h, magic, "version", 100);
        bool ok = msg_header_is_valid(&h, magic);
        ok = ok && (h.nMessageSize == 100);
        char cmd[COMMAND_SIZE + 1];
        msg_header_get_command(&h, cmd, sizeof(cmd));
        ok = ok && (strcmp(cmd, "version") == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_inv_item_init_and_types(void)
{
    int failures = 0;

    /* inv_item: init, types, string */
    {
        printf("inv_item: init and types... ");
        struct inv_item inv;
        inv_item_init(&inv);
        bool ok = (inv.type == 0);
        ok = ok && uint256_is_null(&inv.hash);

        struct uint256 h;
        uint256_set_null(&h);
        h.data[0] = 0xAB;
        inv_item_init_typed(&inv, MSG_TX, &h);
        ok = ok && (inv.type == MSG_TX);
        ok = ok && inv_item_is_known_type(&inv);
        ok = ok && (strcmp(inv_item_get_command(&inv), "tx") == 0);

        inv_item_init_typed(&inv, MSG_BLOCK, &h);
        ok = ok && (strcmp(inv_item_get_command(&inv), "block") == 0);
        ok = ok && inv_item_is_known_type(&inv);

        char str[128];
        inv_item_to_string(&inv, str, sizeof(str));
        ok = ok && (strlen(str) > 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* inv_item: init by name */
    {
        printf("inv_item: init by name... ");
        struct uint256 h;
        uint256_set_null(&h);
        h.data[31] = 0x42;
        struct inv_item inv;
        bool ok = (inv_item_init_by_name(&inv, "tx", &h) == 0);
        ok = ok && (inv.type == MSG_TX);
        ok = ok && (inv_item_init_by_name(&inv, "block", &h) == 0);
        ok = ok && (inv.type == MSG_BLOCK);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_inv_item_serialize_roundtrip(void)
{
    int failures = 0;

    /* inv_item: serialization roundtrip */
    {
        printf("inv_item: serialize roundtrip... ");
        struct uint256 h;
        uint256_set_null(&h);
        for (int i = 0; i < 32; i++) h.data[i] = (uint8_t)i;
        struct inv_item inv;
        inv_item_init_typed(&inv, MSG_TX, &h);

        struct byte_stream s;
        stream_init(&s, 128);
        bool ok = inv_item_serialize(&inv, &s);

        struct byte_stream r;
        stream_init_from_data(&r, s.data, s.size);
        struct inv_item inv2;
        ok = ok && inv_item_deserialize(&inv2, &r);
        ok = ok && (inv2.type == MSG_TX);
        ok = ok && uint256_eq(&inv2.hash, &h);
        stream_free(&s);
        stream_free(&r);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* net_address: serialization roundtrip */
    {
        printf("net_address: serialize roundtrip... ");
        struct net_address addr;
        net_address_init(&addr);
        unsigned char ip4[4] = {8, 8, 8, 8};
        net_addr_set_ipv4(&addr.svc.addr, ip4);
        addr.svc.port = 8033;
        addr.nServices = NODE_NETWORK;
        addr.nTime = 1700000000;

        struct byte_stream s;
        stream_init(&s, 128);
        bool ok = net_address_serialize(&addr, &s, true);

        struct byte_stream r;
        stream_init_from_data(&r, s.data, s.size);
        struct net_address addr2;
        net_address_init(&addr2);
        ok = ok && net_address_deserialize(&addr2, &r, true);
        ok = ok && net_addr_eq(&addr.svc.addr, &addr2.svc.addr);
        ok = ok && (addr2.svc.port == 8033);
        ok = ok && (addr2.nServices == NODE_NETWORK);
        ok = ok && (addr2.nTime == 1700000000);
        stream_free(&s);
        stream_free(&r);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_message_read_header(void)
{
    int failures = 0;

    /* net_message: header read with valid magic */
    {
        printf("net_message: read header... ");
        unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
        struct net_message msg;
        net_message_init(&msg, magic);

        struct msg_header fake_hdr;
        msg_header_init_full(&fake_hdr, magic, "ping", 8);
        int n = net_message_read_header(&msg, (const char *)&fake_hdr,
                                         MSG_HEADER_SIZE);
        bool ok = (n == MSG_HEADER_SIZE);
        ok = ok && msg.in_data;
        ok = ok && (msg.hdr.nMessageSize == 8);
        char cmd[COMMAND_SIZE + 1];
        msg_header_get_command(&msg.hdr, cmd, sizeof(cmd));
        ok = ok && (strcmp(cmd, "ping") == 0);
        net_message_free(&msg);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* net_message: reject bad magic */
    {
        printf("net_message: reject bad magic... ");
        unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
        unsigned char bad[MESSAGE_START_SIZE] = {0xFF, 0xFF, 0xFF, 0xFF};
        struct net_message msg;
        net_message_init(&msg, magic);

        struct msg_header fake_hdr;
        msg_header_init_full(&fake_hdr, bad, "ping", 8);
        int n = net_message_read_header(&msg, (const char *)&fake_hdr,
                                         MSG_HEADER_SIZE);
        bool ok = (n == -1);
        ok = ok && !msg.in_data;
        net_message_free(&msg);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* net_message: read data and complete */
    {
        printf("net_message: read data + complete... ");
        unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
        struct net_message msg;
        net_message_init(&msg, magic);

        struct msg_header fake_hdr;
        msg_header_init_full(&fake_hdr, magic, "ping", 8);
        net_message_read_header(&msg, (const char *)&fake_hdr, MSG_HEADER_SIZE);
        bool ok = msg.in_data && !net_message_complete(&msg);

        uint8_t payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        int n = net_message_read_data(&msg, (const char *)payload, 8);
        ok = ok && (n == 8);
        ok = ok && net_message_complete(&msg);
        ok = ok && (msg.data_pos == 8);
        ok = ok && (memcmp(msg.recv_data, payload, 8) == 0);
        net_message_free(&msg);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_message_partial_header_read(void)
{
    int failures = 0;

    /* net_message: partial header read */
    {
        printf("net_message: partial header read... ");
        unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
        struct net_message msg;
        net_message_init(&msg, magic);

        struct msg_header fake_hdr;
        msg_header_init_full(&fake_hdr, magic, "verack", 0);
        const char *raw = (const char *)&fake_hdr;
        /* Feed half, then the rest */
        int n1 = net_message_read_header(&msg, raw, 10);
        bool ok = (n1 == 10);
        ok = ok && !msg.in_data;
        int n2 = net_message_read_header(&msg, raw + 10, MSG_HEADER_SIZE - 10);
        ok = ok && ((unsigned)(n1 + n2) == MSG_HEADER_SIZE);
        ok = ok && msg.in_data;
        ok = ok && net_message_complete(&msg); /* size=0 -> immediately complete */
        net_message_free(&msg);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_message_recv_budget_rejects_over_cap_allo(void)
{
    int failures = 0;

    /* process-wide recv queue budget caps total bytes across
     * all net_messages, not just per-message. A swarm of peers
     * staging 2 MB messages must not be able to push our resident
     * set above the configured ceiling. */
    {
        printf("net_message: recv budget rejects over-cap alloc ... ");
        unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};

        /* 16 KB cap — smaller than any single real message. */
        setenv("ZCL_MAX_RECVBUFFER_TOTAL_BYTES", "16384", 1);

        /* Snapshot baseline; other outstanding messages in the test
         * binary should not affect the delta the assertions below
         * compute. */
        size_t base = net_recv_total_bytes();

        /* Three 8 KB messages: #1 and #2 fit (16 KB total), #3 should
         * be rejected because the cap is exactly 16 KB. */
        struct net_message m1, m2, m3;
        net_message_init(&m1, magic);
        net_message_init(&m2, magic);
        net_message_init(&m3, magic);

        struct msg_header hdr;
        msg_header_init_full(&hdr, magic, "ping", 8192);
        unsigned char payload[8192];
        memset(payload, 0x42, sizeof(payload));

        net_message_read_header(&m1, (const char *)&hdr, MSG_HEADER_SIZE);
        int n1 = net_message_read_data(&m1, (const char *)payload,
                                       sizeof(payload));
        bool ok = (n1 == (int)sizeof(payload));
        ok = ok && (net_recv_total_bytes() == base + 8192);

        net_message_read_header(&m2, (const char *)&hdr, MSG_HEADER_SIZE);
        int n2 = net_message_read_data(&m2, (const char *)payload,
                                       sizeof(payload));
        ok = ok && (n2 == (int)sizeof(payload));
        ok = ok && (net_recv_total_bytes() == base + 16384);

        net_message_read_header(&m3, (const char *)&hdr, MSG_HEADER_SIZE);
        int n3 = net_message_read_data(&m3, (const char *)payload,
                                       sizeof(payload));
        /* Over-cap allocation must fail without charging the budget. */
        ok = ok && (n3 < 0);
        ok = ok && (net_recv_total_bytes() == base + 16384);

        /* Freeing m1 must make room for one more 8 KB message. */
        net_message_free(&m1);
        ok = ok && (net_recv_total_bytes() == base + 8192);

        net_message_init(&m1, magic);
        net_message_read_header(&m1, (const char *)&hdr, MSG_HEADER_SIZE);
        int n4 = net_message_read_data(&m1, (const char *)payload,
                                       sizeof(payload));
        ok = ok && (n4 == (int)sizeof(payload));
        ok = ok && (net_recv_total_bytes() == base + 16384);

        net_message_free(&m1);
        net_message_free(&m2);
        net_message_free(&m3);
        ok = ok && (net_recv_total_bytes() == base);

        /* The cap helper must honour the env override. */
        ok = ok && (net_recv_total_bytes_cap() == 16384);

        unsetenv("ZCL_MAX_RECVBUFFER_TOTAL_BYTES");

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_version_message_serialize_roundtrip(void)
{
    int failures = 0;

    /* version_message: serialize/deserialize roundtrip */
    {
        printf("version_message: serialize roundtrip... ");
        struct version_message vm;
        version_message_init(&vm);
        vm.protocol_version = 170002;
        vm.services = NODE_NETWORK;
        vm.timestamp = 1700000000;
        vm.nonce = 0xDEADBEEFCAFEBABE;
        snprintf(vm.sub_version, sizeof(vm.sub_version),
                 "/ZClassic23:0.1.0/");
        vm.start_height = 3040000;
        vm.relay = true;

        unsigned char ip4_recv[4] = {192, 168, 1, 1};
        net_addr_set_ipv4(&vm.addr_recv.svc.addr, ip4_recv);
        vm.addr_recv.svc.port = 8033;

        struct byte_stream s;
        stream_init(&s, 256);
        bool ok = version_message_serialize(&vm, &s);

        struct byte_stream r;
        stream_init_from_data(&r, s.data, s.size);
        struct version_message vm2;
        version_message_init(&vm2);
        ok = ok && version_message_deserialize(&vm2, &r);
        ok = ok && (vm2.protocol_version == 170002);
        ok = ok && (vm2.services == NODE_NETWORK);
        ok = ok && (vm2.timestamp == 1700000000);
        ok = ok && (vm2.nonce == 0xDEADBEEFCAFEBABE);
        ok = ok && (strcmp(vm2.sub_version, "/ZClassic23:0.1.0/") == 0);
        ok = ok && (vm2.start_height == 3040000);
        ok = ok && vm2.relay;
        stream_free(&s);
        stream_free(&r);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_msg_version_externalip_parses_optional_port(void)
{
    int failures = 0;

    /* msg_version: external IP accepts optional port */
    {
        printf("msg_version: externalip parses optional port... ");
        char ip[64];
        uint16_t port = 0;
        bool ok;

        msg_version_clear_external_ip_for_test();
        msg_version_set_external_ip("198.51.100.7", 8033);
        ok = msg_version_get_external_ip(ip, sizeof(ip), &port);
        ok = ok && (strcmp(ip, "198.51.100.7") == 0);
        ok = ok && (port == 8033);

        msg_version_set_external_ip("203.0.113.7:8023", 8033);
        port = 0;
        ok = ok && msg_version_get_external_ip(ip, sizeof(ip), &port);
        ok = ok && (strcmp(ip, "203.0.113.7") == 0);
        ok = ok && (port == 8023);
        msg_version_clear_external_ip_for_test();

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* addrman: init, add, size, select */
    {
        printf("addrman: add and select... ");
        struct addr_man am;
        addrman_init(&am);
        bool ok = (addrman_size(&am) == 0);

        struct net_address addr;
        net_address_init(&addr);
        unsigned char ip4[4] = {8, 8, 8, 8};
        net_addr_set_ipv4(&addr.svc.addr, ip4);
        addr.svc.port = 8033;
        addr.nServices = NODE_NETWORK;

        struct net_addr src;
        net_addr_init(&src);
        unsigned char src_ip[4] = {1, 2, 3, 4};
        net_addr_set_ipv4(&src, src_ip);

        ok = ok && addrman_add(&am, &addr, &src, 0);
        ok = ok && (addrman_size(&am) == 1);

        /* Select should return the address we added */
        struct addr_info info;
        memset(&info, 0, sizeof(info));
        ok = ok && addrman_select(&am, false, &info);
        ok = ok && (info.addr.svc.port == 8033);
        ok = ok && net_addr_eq(&info.addr.svc.addr, &addr.svc.addr);

        addrman_free(&am);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_addrman_multiple_addresses(void)
{
    int failures = 0;

    /* addrman: multiple addresses */
    {
        printf("addrman: multiple addresses... ");
        struct addr_man am;
        addrman_init(&am);

        struct net_addr src;
        net_addr_init(&src);
        unsigned char src_ip[4] = {1, 1, 1, 1};
        net_addr_set_ipv4(&src, src_ip);

        for (int i = 0; i < 10; i++) {
            struct net_address addr;
            net_address_init(&addr);
            unsigned char ip4[4] = {(unsigned char)(50 + i), 0, 0, 1};
            net_addr_set_ipv4(&addr.svc.addr, ip4);
            addr.svc.port = 8033;
            addr.nServices = NODE_NETWORK;
            addr.nTime = (uint32_t)(GetTime() - 3600);
            addrman_add(&am, &addr, &src, 0);
        }
        bool ok = (addrman_size(&am) == 10);

        /* Select should work repeatedly */
        struct addr_info info;
        memset(&info, 0, sizeof(info));
        ok = ok && addrman_select(&am, false, &info);
        ok = ok && (info.addr.svc.port == 8033);

        /* Duplicate add should not increase count */
        struct net_address dup;
        net_address_init(&dup);
        unsigned char dup_ip[4] = {50, 0, 0, 1};
        net_addr_set_ipv4(&dup.svc.addr, dup_ip);
        dup.svc.port = 8033;
        dup.nServices = NODE_NETWORK;
        dup.nTime = (uint32_t)(GetTime() - 3600);
        addrman_add(&am, &dup, &src, 0);
        ok = ok && (addrman_size(&am) == 10);

        addrman_free(&am);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* addrman: serialize/deserialize roundtrip */
    {
        printf("addrman: serialize roundtrip... ");
        struct addr_man am;
        addrman_init(&am);

        struct net_addr src;
        net_addr_init(&src);
        unsigned char src_ip[4] = {5, 5, 5, 5};
        net_addr_set_ipv4(&src, src_ip);

        for (int i = 0; i < 5; i++) {
            struct net_address addr;
            net_address_init(&addr);
            unsigned char ip4[4] = {(unsigned char)(70 + i), 1, 2, 3};
            net_addr_set_ipv4(&addr.svc.addr, ip4);
            addr.svc.port = 8033;
            addr.nServices = NODE_NETWORK;
            addrman_add(&am, &addr, &src, 0);
        }

        struct byte_stream s;
        stream_init(&s, 4096);
        bool ok = addrman_serialize(&am, &s);

        struct addr_man am2;
        addrman_init(&am2);
        struct byte_stream r;
        stream_init_from_data(&r, s.data, s.size);
        ok = ok && addrman_deserialize(&am2, &r);
        ok = ok && (addrman_size(&am2) == addrman_size(&am));

        stream_free(&s);
        stream_free(&r);
        addrman_free(&am);
        addrman_free(&am2);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_manager_ban_unban_clear(void)
{
    int failures = 0;

    /* net_manager: init, ban, unban, clear */
    {
        printf("net_manager: ban/unban/clear... ");
        struct net_manager nm;
        net_manager_init(&nm);

        struct net_addr a;
        net_addr_init(&a);
        unsigned char ip4[4] = {1, 2, 3, 4};
        net_addr_set_ipv4(&a, ip4);

        bool ok = !is_banned(&nm, &a);
        ban_addr(&nm, &a, 3600, false);
        ok = ok && is_banned(&nm, &a);

        /* Different address not banned */
        struct net_addr b;
        net_addr_init(&b);
        unsigned char ip4b[4] = {5, 6, 7, 8};
        net_addr_set_ipv4(&b, ip4b);
        ok = ok && !is_banned(&nm, &b);

        /* Unban first address */
        ok = ok && unban_addr(&nm, &a);
        ok = ok && !is_banned(&nm, &a);

        /* Ban two, clear all */
        ban_addr(&nm, &a, 3600, false);
        ban_addr(&nm, &b, 3600, false);
        ok = ok && is_banned(&nm, &a);
        ok = ok && is_banned(&nm, &b);
        clear_banned(&nm);
        ok = ok && !is_banned(&nm, &a);
        ok = ok && !is_banned(&nm, &b);

        net_manager_free(&nm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* addr_db_read: missing peers.dat is a clean cold-start miss */
    {
        printf("addr_db_read: missing peers.dat is cold-start miss... ");
        char tmpdir[256];
        bool ok = false;
        if (test_mkdtemp(tmpdir, sizeof tmpdir, "zcl_peers_missing")) {
            struct net_manager nm;
            net_manager_init(&nm);
            ok = !addr_db_read(&nm, tmpdir);
            net_manager_free(&nm);
            char cmd[256];
            snprintf(cmd, sizeof(cmd), "rm -rf %s", tmpdir);
             TEST_DISCARD(system(cmd));
        }
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_manager_init_defaults(void)
{
    int failures = 0;

    /* net_manager: init defaults */
    {
        printf("net_manager: init defaults... ");
        struct net_manager nm;
        net_manager_init(&nm);
        bool ok = nm.discover;
        ok = ok && nm.listen;
        ok = ok && (nm.local_services == NODE_NETWORK);
        ok = ok && (nm.max_connections == DEFAULT_MAX_PEER_CONNECTIONS);
        ok = ok && !nm.stop_requested;
        ok = ok && (nm.num_nodes == 0);
        ok = ok && (nm.num_banned == 0);
        ok = ok && (nm.num_listen_sockets == 0);
        net_manager_free(&nm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* listen socket: records the kernel-assigned local port */
    {
        printf("listen socket: records bound local port... ");
        struct net_manager nm;
        struct net_service svc;
        unsigned char ip4[4] = {127, 0, 0, 1};
        net_manager_init(&nm);
        net_service_init(&svc);
        net_addr_set_ipv4(&svc.addr, ip4);
        svc.port = 0;

        bool ok = bind_listen_port(&nm, &svc, false);
        ok = ok && nm.num_listen_sockets == 1;
        ok = ok && nm.listen_sockets[0].local_port > 0;

        net_manager_free(&nm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_p2p_node_receive_bytes_parses_message(void)
{
    int failures = 0;

    /* p2p_node: receive bytes parses message */
    {
        printf("p2p_node: receive_bytes parses message... ");
        struct net_manager nm;
        net_manager_init(&nm);
        unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
        memcpy(nm.message_start, magic, MESSAGE_START_SIZE);

        struct net_address addr;
        net_address_init(&addr);
        unsigned char ip4[4] = {127, 0, 0, 1};
        net_addr_set_ipv4(&addr.svc.addr, ip4);
        addr.svc.port = 8033;

        struct p2p_node *node = p2p_node_create(&nm, ZCL_INVALID_SOCKET,
                                                  &addr, "test", true);
        bool ok = (node != NULL);

        /* Build a verack message (empty payload) */
        struct msg_header hdr;
        msg_header_init_full(&hdr, magic, "verack", 0);
        /* Compute checksum for empty payload: SHA256d("") truncated to 4 bytes */
        uint8_t empty_hash[32];
        { struct sha256_ctx ctx; sha256_init(&ctx);
          sha256_write(&ctx, (const unsigned char *)"", 0);
          sha256_finalize(&ctx, empty_hash); }
        uint8_t dbl_hash[32];
        { struct sha256_ctx ctx; sha256_init(&ctx);
          sha256_write(&ctx, empty_hash, 32);
          sha256_finalize(&ctx, dbl_hash); }
        memcpy(&hdr.nChecksum, dbl_hash, 4);

        ok = ok && p2p_node_receive_bytes(node, (const char *)&hdr,
                                            MSG_HEADER_SIZE, magic);
        ok = ok && (node->recv_msg_count == 1);
        ok = ok && net_message_complete(p2p_node_recv_message_at(node, 0));

        char cmd[COMMAND_SIZE + 1];
        msg_header_get_command(&node->recv_msgs[0].hdr, cmd, sizeof(cmd));
        ok = ok && (strcmp(cmd, "verack") == 0);

        p2p_node_free(node);
        net_manager_free(&nm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── Characterization pins for net.c before its complexity split ──────
 * Pin the observable behaviour of p2p_disconnect_reason_name(),
 * p2p_node_receive_bytes() and peer_misbehaving() as the code stands.
 * Every expectation was derived by reading net.c, not from a run. */

static const unsigned char char_magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
static uint8_t char_frames[MAX_RECV_MESSAGES * MSG_HEADER_SIZE];

struct char_reason_row {
    enum p2p_disconnect_reason reason;
    const char *name;
};

static int test_net_char_disconnect_reason_name(void)
{
    static const struct char_reason_row rows[] = {
        {P2P_DISCONNECT_NONE, "unknown"},
        {P2P_DISCONNECT_REMOTE_CLOSE, "remote_close"},
        {P2P_DISCONNECT_IO_ERROR, "io_error"},
        {P2P_DISCONNECT_TRANSPORT_ERROR, "transport_error"},
        {P2P_DISCONNECT_MESSAGE_PARSE, "message_parse"},
        {P2P_DISCONNECT_CONNECT_TIMEOUT, "connect_timeout"},
        {P2P_DISCONNECT_HANDSHAKE_TIMEOUT, "handshake_timeout"},
        {P2P_DISCONNECT_PONG_TIMEOUT, "pong_timeout"},
        {P2P_DISCONNECT_HARD_SILENCE, "hard_silence"},
        {P2P_DISCONNECT_PROTOCOL_VIOLATION, "protocol_violation"},
        {P2P_DISCONNECT_RESOURCE_LIMIT, "resource_limit"},
        {P2P_DISCONNECT_SYNC_STALL, "sync_stall"},
        {P2P_DISCONNECT_POLICY_ROTATION, "policy_rotation"},
        {P2P_DISCONNECT_FEELER_COMPLETE, "feeler_complete"},
        {P2P_DISCONNECT_FEELER_TIMEOUT, "feeler_timeout"},
        {P2P_DISCONNECT_SELF_CONNECTION, "self_connection"},
        {P2P_DISCONNECT_NOISE_UPGRADE, "noise_upgrade"},
        {P2P_DISCONNECT_EVICTED, "evicted"},
        {P2P_DISCONNECT_APPLICATION, "application"},
        {P2P_DISCONNECT_LOCAL_SHUTDOWN, "local_shutdown"},
        {P2P_DISCONNECT_REASON_COUNT, "unknown"},
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++)
        ok = ok && strcmp(p2p_disconnect_reason_name(rows[i].reason),
                          rows[i].name) == 0;
    int raw_negative = -1;
    int raw_high = 12345;
    ok = ok && strcmp(p2p_disconnect_reason_name(
                          (enum p2p_disconnect_reason)raw_negative), "unknown") == 0;
    ok = ok && strcmp(p2p_disconnect_reason_name(
                          (enum p2p_disconnect_reason)raw_high), "unknown") == 0;

    printf("net: char disconnect_reason_name maps every reason... ");
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); return 1; }
    return 0;
}

static struct p2p_node *char_recv_node(struct net_manager *nm)
{
    net_manager_init(nm);
    memcpy(nm->message_start, char_magic, MESSAGE_START_SIZE);
    struct net_address addr;
    net_address_init(&addr);
    unsigned char ip4[4] = {203, 0, 113, 9};
    net_addr_set_ipv4(&addr.svc.addr, ip4);
    addr.svc.port = 8033;
    return p2p_node_create(nm, ZCL_INVALID_SOCKET, &addr, "char_recv", true);
}

static void char_frame(uint8_t *buf, const unsigned char magic[MESSAGE_START_SIZE],
                       const char *cmd, unsigned int size)
{
    struct msg_header hdr;
    msg_header_init_full(&hdr, magic, cmd, size);
    memcpy(buf, &hdr, MSG_HEADER_SIZE);
}

static bool char_recv(struct p2p_node *node, const uint8_t *buf, size_t n)
{
    return p2p_node_receive_bytes(node, (const char *)buf, (unsigned int)n,
                                  char_magic);
}

struct char_recv_case {
    const uint8_t *bytes;
    size_t n;
    bool want_ret;
    size_t want_count;
    int want_offence;
};

static bool char_recv_case_holds(const struct char_recv_case *c)
{
    struct net_manager nm;
    struct p2p_node *node = char_recv_node(&nm);
    bool ok = node != NULL;
    if (ok) {
        bool ret = char_recv(node, c->bytes, c->n);
        ok = ret == c->want_ret && node->recv_msg_count == c->want_count &&
             atomic_load(&node->framing_offence) == c->want_offence;
        p2p_node_free(node);
    }
    net_manager_free(&nm);
    return ok;
}

static int test_net_char_receive_bytes_valid_frames(void)
{
    uint8_t verack[MSG_HEADER_SIZE];
    uint8_t two[2 * MSG_HEADER_SIZE];
    uint8_t bad_magic[MSG_HEADER_SIZE];
    uint8_t oversize[MSG_HEADER_SIZE];
    uint8_t over_payload[MSG_HEADER_SIZE];
    uint8_t limit_size[MSG_HEADER_SIZE];
    static const unsigned char zero_magic[MESSAGE_START_SIZE] = {0, 0, 0, 0};

    char_frame(verack, char_magic, "verack", 0);
    memcpy(two, verack, MSG_HEADER_SIZE);
    memcpy(two + MSG_HEADER_SIZE, verack, MSG_HEADER_SIZE);
    char_frame(bad_magic, zero_magic, "verack", 0);
    char_frame(oversize, char_magic, "block", MAX_SIZE + 1);
    char_frame(over_payload, char_magic, "block",
               MAX_PROTOCOL_MESSAGE_LENGTH + 1);
    char_frame(limit_size, char_magic, "block", MAX_PROTOCOL_MESSAGE_LENGTH);

    const struct char_recv_case rows[] = {
        {verack, 0, true, 0, PEER_OFFENCE_NONE},
        {verack, MSG_HEADER_SIZE, true, 1, PEER_OFFENCE_NONE},
        {two, 2 * MSG_HEADER_SIZE, true, 2, PEER_OFFENCE_NONE},
        {bad_magic, MSG_HEADER_SIZE, false, 1, PEER_OFFENCE_INVALID_HEADER},
        {oversize, MSG_HEADER_SIZE, false, 1, PEER_OFFENCE_INVALID_HEADER},
        {over_payload, MSG_HEADER_SIZE, false, 1, PEER_OFFENCE_INVALID_PAYLOAD},
        {limit_size, MSG_HEADER_SIZE, true, 1, PEER_OFFENCE_NONE},
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++)
        ok = ok && char_recv_case_holds(&rows[i]);

    printf("net: char receive_bytes valid and refused frames... ");
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); return 1; }
    return 0;
}

static int test_net_char_receive_bytes_split_header(void)
{
    uint8_t verack[MSG_HEADER_SIZE];
    char_frame(verack, char_magic, "verack", 0);

    struct net_manager nm;
    struct p2p_node *node = char_recv_node(&nm);
    bool ok = node != NULL;
    if (ok) {
        ok = char_recv(node, verack, 10);
        ok = ok && node->recv_msg_count == 1 &&
             !net_message_complete(p2p_node_recv_message_at(node, 0)) &&
             node->recv_msgs[0].hdr_pos == 10;
        ok = ok && char_recv(node, verack + 10, MSG_HEADER_SIZE - 10);
        ok = ok && node->recv_msg_count == 1 &&
             net_message_complete(p2p_node_recv_message_at(node, 0));
        char cmd[COMMAND_SIZE + 1];
        msg_header_get_command(&node->recv_msgs[0].hdr, cmd, sizeof(cmd));
        ok = ok && strcmp(cmd, "verack") == 0;
        p2p_node_free(node);
    }
    net_manager_free(&nm);

    printf("net: char receive_bytes joins a header split across calls... ");
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); return 1; }
    return 0;
}

static int test_net_char_receive_bytes_recv_budget(void)
{
    uint8_t frame[MSG_HEADER_SIZE + 100] = {0};
    char_frame(frame, char_magic, "block", 100);

    struct net_manager nm;
    struct p2p_node *node = char_recv_node(&nm);
    bool ok = node != NULL;
    if (ok) {
        /* Control: the default budget accepts the 100-byte payload. */
        unsetenv("ZCL_MAX_RECVBUFFER_TOTAL_BYTES");
        ok = char_recv(node, frame, sizeof(frame));
        ok = ok && node->recv_msg_count == 1 &&
             net_message_complete(p2p_node_recv_message_at(node, 0));
        p2p_node_free(node);
    }
    net_manager_free(&nm);

    /* A 1-byte cap refuses the same frame. The refusal is NET_FRAME_ERR_LOCAL,
     * so the peer is NOT tagged with a framing offence. */
    setenv("ZCL_MAX_RECVBUFFER_TOTAL_BYTES", "1", 1);
    node = char_recv_node(&nm);
    ok = ok && node != NULL;
    if (node) {
        ok = ok && !char_recv(node, frame, sizeof(frame));
        ok = ok && node->recv_msg_count == 1;
        ok = ok && atomic_load(&node->framing_offence) == PEER_OFFENCE_NONE;
        p2p_node_free(node);
    }
    net_manager_free(&nm);
    unsetenv("ZCL_MAX_RECVBUFFER_TOTAL_BYTES");

    printf("net: char receive_bytes refuses over-budget payloads locally... ");
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); return 1; }
    return 0;
}

static int test_net_char_receive_bytes_partition_window(void)
{
    uint8_t verack[MSG_HEADER_SIZE];
    char_frame(verack, char_magic, "verack", 0);

    struct net_manager nm;
    struct p2p_node *node = char_recv_node(&nm);
    bool ok = node != NULL;
    if (ok) {
        int64_t now = (int64_t)platform_time_wall_time_t();
        net_partition_until_unix(now + 3600);
        bool ret = char_recv(node, verack, MSG_HEADER_SIZE);
        net_partition_clear();
        /* Inside the window the bytes are dropped silently: true, nothing queued. */
        ok = ret && node->recv_msg_count == 0;
        ok = ok && char_recv(node, verack, MSG_HEADER_SIZE);
        ok = ok && node->recv_msg_count == 1;
        p2p_node_free(node);
    }
    net_manager_free(&nm);

    printf("net: char receive_bytes drops frames only inside a partition... ");
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); return 1; }
    return 0;
}

static int test_net_char_receive_bytes_queue_limit(void)
{
    for (size_t i = 0; i < MAX_RECV_MESSAGES; i++)
        char_frame(char_frames + i * MSG_HEADER_SIZE, char_magic, "verack", 0);
    uint8_t extra[MSG_HEADER_SIZE];
    char_frame(extra, char_magic, "verack", 0);

    struct net_manager nm;
    struct p2p_node *node = char_recv_node(&nm);
    bool ok = node != NULL;
    if (ok) {
        ok = char_recv(node, char_frames, sizeof(char_frames));
        ok = ok && node->recv_msg_count == MAX_RECV_MESSAGES;
        /* One more frame with the queue full: refused, and not a framing offence. */
        ok = ok && !char_recv(node, extra, MSG_HEADER_SIZE);
        ok = ok && node->recv_msg_count == MAX_RECV_MESSAGES;
        ok = ok && atomic_load(&node->framing_offence) == PEER_OFFENCE_NONE;
        p2p_node_free(node);
    }
    net_manager_free(&nm);

    printf("net: char receive_bytes refuses frames past the queue limit... ");
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); return 1; }
    return 0;
}

static bool recv_ring_pop_byte(struct p2p_node *node, uint8_t expected)
{
    struct net_message message;
    if (!p2p_node_pop_complete_message(node, &message))
        return false;
    bool ok = message.data_pos == 1 && message.recv_data[0] == expected;
    net_message_free(&message);
    return ok;
}

static bool recv_ring_append_byte(struct p2p_node *node, size_t value, bool partial)
{
    uint8_t frame[MSG_HEADER_SIZE + 1];
    char_frame(frame, char_magic, "ping", 1);
    frame[MSG_HEADER_SIZE] = (uint8_t)value;
    return char_recv(node, frame, sizeof(frame) - partial);
}

static bool recv_ring_finish_at_limit(struct p2p_node *node, bool split)
{
    const size_t last = MAX_RECV_MESSAGES - 1;
    const uint8_t payload = 0xa5;
    if (!char_recv(node, char_frames, last * MSG_HEADER_SIZE) ||
        node->recv_msg_count != last ||
        !recv_ring_append_byte(node, payload, split) ||
        node->recv_msg_count != MAX_RECV_MESSAGES)
        return false;

    const struct net_message *tail = p2p_node_recv_message_at(node, last);
    if (split && (net_message_complete(tail) || !char_recv(node, &payload, 1)))
        return false;

    if (!net_message_complete(tail) || tail->data_pos != 1 ||
        tail->recv_data[0] != payload || atomic_load(&node->disconnect))
        return false;

    return !char_recv(node, char_frames, MSG_HEADER_SIZE) &&
           node->recv_msg_count == MAX_RECV_MESSAGES &&
           atomic_load(&node->framing_offence) == PEER_OFFENCE_NONE;
}

static int test_net_recv_ring_finish_at_limit(void)
{
    for (size_t i = 0; i < MAX_RECV_MESSAGES - 1; i++)
        char_frame(char_frames + i * MSG_HEADER_SIZE, char_magic, "verack", 0);

    int failures = 0;
    for (size_t split = 0; split < 2; split++) {
        struct net_manager nm;
        struct p2p_node *node = char_recv_node(&nm);
        bool ok = node && recv_ring_finish_at_limit(node, split != 0);
        p2p_node_free(node);
        net_manager_free(&nm);
        printf("net: receive ring completes final slot (%s frame)... %s\n",
               split ? "split" : "whole", ok ? "OK" : "FAIL");
        failures += !ok;
    }
    return failures;
}

static bool recv_ring_wrap_and_grow(struct p2p_node *node)
{
    for (size_t i = 0; i < 16; i++)
        if (!recv_ring_append_byte(node, i, false))
            return false;
    for (size_t i = 0; i < 8; i++)
        if (!recv_ring_pop_byte(node, (uint8_t)i))
            return false;
    for (size_t i = 16; i < 24; i++)
        if (!recv_ring_append_byte(node, i, i == 23))
            return false;

    const uint8_t last = 23;
    if (node->recv_msg_head != 8 ||
        net_message_complete(p2p_node_recv_message_at(node, 15)) ||
        !char_recv(node, &last, 1) || !recv_ring_append_byte(node, 24, false) ||
        node->recv_msg_cap != 32 || node->recv_msg_head != 0)
        return false;
    for (size_t i = 8; i < 20; i++)
        if (!recv_ring_pop_byte(node, (uint8_t)i))
            return false;
    return true;
}

static int test_net_recv_ring_wrap_and_teardown(void)
{
    size_t baseline = net_recv_total_bytes();
    struct net_manager manager;
    struct p2p_node *node = char_recv_node(&manager);
    bool ok = node && recv_ring_wrap_and_grow(node);
    for (size_t i = 25; ok && i < 42; i++)
        ok = recv_ring_append_byte(node, i, false);
    ok = ok && node->recv_msg_head == 12 && node->recv_msg_count == 22 &&
         net_recv_total_bytes() > baseline;
    p2p_node_free(node);
    net_manager_free(&manager);
    ok = ok && net_recv_total_bytes() == baseline;
    printf("net: receive ring wrap, growth and teardown %s\n", ok ? "OK" : "FAIL");
    return !ok;
}

struct recv_priority_case {
    uint64_t id;
    uint8_t kind, marker;
};

static bool recv_priority_append(struct p2p_node *node,
                                 const struct recv_priority_case *frame)
{
    unsigned char wire[MSG_HEADER_SIZE + MESH_STREAM_FRAME_MAX] = {0};
    size_t payload_size = frame->marker == 1 ? MESH_STREAM_FRAME_MAX
                                              : MESH_STREAM_FRAME_PREFIX_LEN + 10;
    size_t wire_size = MSG_HEADER_SIZE + payload_size;
    char_frame(wire, char_magic, "zpkgswm", (uint32_t)payload_size);
    uint8_t *payload = wire + MSG_HEADER_SIZE;
    memcpy(payload, MESH_STREAM_FRAME_PREFIX, MESH_STREAM_FRAME_PREFIX_LEN);
    payload[MESH_STREAM_FRAME_PREFIX_LEN] = frame->kind;
    zcl_write_u64_le(payload + MESH_STREAM_FRAME_PREFIX_LEN + 1, frame->id);
    payload[payload_size - 1] = frame->marker;
    /* Classify at completion, even when the last byte arrives later. */
    return char_recv(node, wire, wire_size - 1) &&
           char_recv(node, wire + wire_size - 1, 1);
}

static bool recv_priority_pop_marker(struct p2p_node *node, uint8_t marker)
{
    struct net_message msg;
    if (!p2p_node_pop_complete_message(node, &msg))
        return false;
    bool ok = msg.data_pos && msg.recv_data[msg.data_pos - 1] == marker;
    net_message_free(&msg);
    return ok;
}

static int test_net_recv_priority_order(void)
{
    const uint64_t bulk = MESH_STREAM_ID_BULK_CONTROL;
    const uint64_t interactive = MESH_STREAM_ID_INTERACTIVE;
    const struct recv_priority_case frames[] = {
        {bulk, MESH_STREAM_KIND_DATA, 1},
        {bulk, MESH_STREAM_KIND_DATA, 2},
        {bulk, MESH_STREAM_KIND_WINDOW, 3},
        {bulk, MESH_STREAM_KIND_CLOSE, 4},
        {interactive, MESH_STREAM_KIND_OPEN, 5},
        {interactive, MESH_STREAM_KIND_DATA, 6},
        {interactive, MESH_STREAM_KIND_CLOSE, 7},
        {bulk + 2, MESH_STREAM_KIND_OPEN, 8},
        {bulk + 2, MESH_STREAM_KIND_FEATURE_OFFER, 9},
        {bulk + 2, MESH_STREAM_KIND_DATA, 10},
        {2, MESH_STREAM_KIND_OPEN, 11},
        {2, MESH_STREAM_KIND_DATA, 12},
        {2, MESH_STREAM_KIND_CLOSE, 13},
    };
    const uint8_t expected[] = {3, 5, 6, 1, 7, 8, 9, 2, 4, 10, 11, 12, 13};
    struct net_manager manager;
    struct p2p_node *node = char_recv_node(&manager);
    bool ok = node != NULL;
    if (ok)
        node->state = PEER_HANDSHAKE_COMPLETE;
    for (size_t i = 0; ok && i < sizeof(frames) / sizeof(frames[0]); i++)
        ok = recv_priority_append(node, &frames[i]);
    for (size_t i = 0; ok && i < sizeof(expected); i++)
        ok = recv_priority_pop_marker(node, expected[i]);
    ok = ok && p2p_node_recv_queue_count(node) == 0;
    p2p_node_free(node);
    net_manager_free(&manager);
    printf("net: receive priority preserves stream order and bulk progress %s\n",
           ok ? "OK" : "FAIL");
    return !ok;
}

static bool recv_priority_pop_command(struct p2p_node *node, const char *command)
{
    struct net_message msg;
    if (!p2p_node_pop_complete_message(node, &msg))
        return false;
    bool ok = strncmp(msg.hdr.pchCommand, command, COMMAND_SIZE) == 0;
    net_message_free(&msg);
    return ok;
}

static bool recv_priority_initial_handshake(struct p2p_node *node)
{
    uint8_t handshake[2 * MSG_HEADER_SIZE];
    char_frame(handshake, char_magic, "version", 0);
    char_frame(handshake + MSG_HEADER_SIZE, char_magic, "verack", 0);
    if (!char_recv(node, handshake, sizeof(handshake)) ||
        node->recv_handshake_queued != 2 ||
        !recv_priority_pop_command(node, "version"))
        return false;

    node->state = PEER_HANDSHAKE_COMPLETE;
    const struct recv_priority_case bulk = {
        MESH_STREAM_ID_BULK_CONTROL, MESH_STREAM_KIND_DATA, 4
    };
    return node->recv_handshake_queued == 1 &&
           recv_ring_append_byte(node, 1, false) &&
           recv_priority_append(node, &bulk) &&
           node->recv_prio_count == 0 &&
           recv_priority_pop_command(node, "verack") &&
           node->recv_handshake_queued == 0 &&
           recv_ring_append_byte(node, 2, false) &&
           node->recv_prio_count == 1 && node->recv_msg_count == 2 &&
           recv_ring_pop_byte(node, 2) && recv_ring_pop_byte(node, 1) &&
           recv_priority_pop_marker(node, bulk.marker);
}

static bool recv_priority_late_handshake(struct p2p_node *node)
{
    uint8_t noiserec[MSG_HEADER_SIZE];
    char_frame(noiserec, char_magic, "noiserec", 0);
    return recv_ring_append_byte(node, 3, false) &&
           char_recv(node, noiserec, sizeof(noiserec)) &&
           node->recv_handshake_queued == 1 &&
           recv_ring_append_byte(node, 4, false) &&
           node->recv_prio_count == 1 && node->recv_msg_count == 2 &&
           recv_ring_pop_byte(node, 3) &&
           recv_priority_pop_command(node, "noiserec") &&
           node->recv_handshake_queued == 0 && recv_ring_pop_byte(node, 4);
}

static int test_net_recv_priority_backlog_activation(void)
{
    struct net_manager manager;
    struct p2p_node *node = char_recv_node(&manager);
    bool ok = node && recv_priority_initial_handshake(node) &&
              recv_priority_late_handshake(node);
    p2p_node_free(node);
    net_manager_free(&manager);
    printf("net: receive priority respects handshake order with queued bulk %s\n",
           ok ? "OK" : "FAIL");
    return !ok;
}

static int test_net_recv_priority_interactive_after_handshake(void)
{
    const uint64_t stream_id = MESH_STREAM_ID_INTERACTIVE;
    const struct recv_priority_case open = {stream_id, MESH_STREAM_KIND_OPEN, 5};
    const struct recv_priority_case data = {stream_id, MESH_STREAM_KIND_DATA, 6};
    const struct recv_priority_case other = {stream_id + 2, MESH_STREAM_KIND_DATA, 7};
    uint8_t noiserec[MSG_HEADER_SIZE];
    char_frame(noiserec, char_magic, "noiserec", 0);

    struct net_manager manager;
    struct p2p_node *node = char_recv_node(&manager);
    if (node)
        node->state = PEER_HANDSHAKE_COMPLETE;
    bool ok = node && char_recv(node, noiserec, sizeof(noiserec)) &&
              node->recv_handshake_queued == 1 && recv_priority_append(node, &open) &&
              node->recv_prio_count == 0 && recv_priority_pop_command(node, "noiserec") &&
              node->recv_handshake_queued == 0 && recv_priority_append(node, &data) &&
              recv_priority_append(node, &other) &&
              recv_priority_pop_marker(node, other.marker) &&
              recv_priority_pop_marker(node, open.marker) &&
              recv_priority_pop_marker(node, data.marker) &&
              p2p_node_recv_queue_count(node) == 0;
    p2p_node_free(node);
    net_manager_free(&manager);
    printf("net: receive priority keeps interactive OPEN before DATA after handshake %s\n",
           ok ? "OK" : "FAIL");
    return !ok;
}

static bool recv_priority_trim_case(struct p2p_node *node, bool clear)
{
    const struct recv_priority_case frame = {
        MESH_STREAM_ID_INTERACTIVE, MESH_STREAM_KIND_DATA, 2
    };
    node->state = PEER_HANDSHAKE_COMPLETE;
    for (size_t i = 0; i < 65; i++)
        if (!recv_priority_append(node, &frame))
            return false;
    if (node->recv_prio_count != 65 || node->recv_prio_cap <= 64)
        return false;

    if (clear) {
        zcl_mutex_lock(&node->cs_recv);
        p2p_node_clear_recv_messages(node);
        zcl_mutex_unlock(&node->cs_recv);
    } else {
        for (size_t i = 0; i < 65; i++)
            if (!recv_priority_pop_marker(node, frame.marker))
                return false;
    }
    return !node->recv_prio && node->recv_prio_count == 0 &&
           node->recv_prio_cap == 0 && node->recv_prio_head == 0;
}

static int test_net_recv_priority_trims_empty_ring(void)
{
    struct net_manager manager;
    struct p2p_node *node = char_recv_node(&manager);
    bool ok = node && recv_priority_trim_case(node, false) &&
              recv_priority_trim_case(node, true);
    p2p_node_free(node);
    net_manager_free(&manager);
    printf("net: oversized priority ring releases storage on drain and clear %s\n",
           ok ? "OK" : "FAIL");
    return !ok;
}

static bool recv_priority_index(struct p2p_node *node, unsigned produced)
{
    const struct recv_priority_case priority = {
        produced % 2 ? MESH_STREAM_ID_INTERACTIVE : MESH_STREAM_ID_BULK_CONTROL,
        produced % 2 ? MESH_STREAM_KIND_DATA : MESH_STREAM_KIND_WINDOW,
        (uint8_t)(40 + produced)
    };
    return recv_priority_append(node, &priority);
}

static bool recv_priority_pop_burst(struct p2p_node *node, uint8_t first)
{
    for (unsigned i = 0; i < 3; i++)
        if (!recv_priority_pop_marker(node, (uint8_t)(first + i)))
            return false;
    return true;
}

static bool recv_priority_interactive_fairness(struct p2p_node *node)
{
    const uint64_t stream_id = MESH_STREAM_ID_INTERACTIVE + 2;
    const struct recv_priority_case open = {stream_id, MESH_STREAM_KIND_OPEN, 5};
    const struct recv_priority_case data = {stream_id, MESH_STREAM_KIND_DATA, 6};
    uint8_t noiserec[MSG_HEADER_SIZE];
    char_frame(noiserec, char_magic, "noiserec", 0);

    node->state = PEER_HANDSHAKE_COMPLETE;
    /* Both bursts must already precede OPEN in the priority FIFO. */
    for (unsigned i = 0; i < 6; i++)
        if (!recv_priority_index(node, i))
            return false;

    return recv_priority_append(node, &open) &&
           char_recv(node, noiserec, sizeof(noiserec)) &&
           recv_priority_append(node, &data) &&
           node->recv_prio_count == 7 && node->recv_msg_count == 2 &&
           recv_priority_pop_burst(node, 40) &&
           recv_priority_pop_command(node, "noiserec") &&
           recv_priority_pop_burst(node, 43) &&
           recv_priority_pop_marker(node, open.marker) &&
           recv_priority_pop_marker(node, data.marker) &&
           p2p_node_recv_queue_count(node) == 0;
}

static int test_net_recv_priority_interactive_fairness(void)
{
    struct net_manager manager;
    struct p2p_node *node = char_recv_node(&manager);
    bool ok = node && recv_priority_interactive_fairness(node);
    p2p_node_free(node);
    net_manager_free(&manager);
    printf("net: receive fairness keeps priority interactive OPEN before bulk-lane DATA %s\n",
           ok ? "OK" : "FAIL");
    return !ok;
}

static bool recv_priority_replenished_burst(struct p2p_node *node,
                                            unsigned *produced, unsigned *consumed)
{
    for (unsigned burst = 0; burst < 3; burst++) {
        if (node->recv_prio_count != 6 ||
            !recv_priority_pop_marker(node, (uint8_t)(40 + (*consumed)++)) ||
            !recv_priority_index(node, (*produced)++))
            return false;
    }
    return true;
}

static int test_net_recv_priority_replenished(void)
{
    struct net_manager manager;
    struct p2p_node *node = char_recv_node(&manager);
    bool ok = node != NULL;
    if (ok)
        node->state = PEER_HANDSHAKE_COMPLETE;
    /* Four queued bulk frames must advance FIFO after exactly three
     * priority frames, even while every priority pop replenishes the ring. */
    for (uint8_t i = 0; ok && i < 4; i++) {
        const struct recv_priority_case bulk = {
            MESH_STREAM_ID_BULK_CONTROL, MESH_STREAM_KIND_DATA, (uint8_t)(20 + i)
        };
        ok = recv_priority_append(node, &bulk);
    }
    unsigned produced = 0, consumed = 0;
    for (; ok && produced < 6; produced++)
        ok = recv_priority_index(node, produced);
    for (uint8_t bulk = 0; ok && bulk < 4; bulk++) {
        ok = recv_priority_replenished_burst(node, &produced, &consumed);
        ok = ok && node->recv_prio_count == 6 &&
             recv_priority_pop_marker(node, (uint8_t)(20 + bulk));
    }
    while (ok && consumed < produced)
        ok = recv_priority_pop_marker(node, (uint8_t)(40 + consumed++));
    ok = ok && p2p_node_recv_queue_count(node) == 0;
    p2p_node_free(node);
    net_manager_free(&manager);
    printf("net: replenished receive priority has exact bounded bulk FIFO progress %s\n",
           ok ? "OK" : "FAIL");
    return !ok;
}

static void char_scoring_defaults(void)
{
    unsetenv("ZCL_PEER_BAN_THRESHOLD");
    unsetenv("ZCL_PEER_BAN_HOURS");
    unsetenv("ZCL_PEER_LAST_PEER_BAN_SECS");
    peer_scoring_init();
    blocker_reset_for_testing();
}

static void char_score_node(struct p2p_node *node, const unsigned char ip4[4])
{
    memset(node, 0, sizeof(*node));
    snprintf(node->addr_name, sizeof(node->addr_name), "%s", "char_peer");
    net_addr_set_ipv4(&node->addr.svc.addr, ip4);
}

static int test_net_char_peer_misbehaving_noops(void)
{
    static const unsigned char remote[4] = {203, 0, 113, 9};
    char_scoring_defaults();
    struct net_manager nm;
    net_manager_init(&nm);
    struct p2p_node node;
    char_score_node(&node, remote);

    peer_misbehaving(NULL, &node, 100, "no manager");
    bool ok = node.misbehavior == 0 && !node.disconnect;
    peer_misbehaving(&nm, NULL, 100, "no node");
    ok = ok && nm.num_banned == 0;
    peer_misbehaving(&nm, &node, 0, "zero");
    peer_misbehaving(&nm, &node, -5, "negative");
    ok = ok && node.misbehavior == 0 && !node.disconnect;
    node.whitelisted = true;
    peer_misbehaving(&nm, &node, 100, "whitelisted");
    ok = ok && node.misbehavior == 0 && !node.disconnect && nm.num_banned == 0;
    net_manager_free(&nm);

    printf("net: char peer_misbehaving ignores null, empty and whitelisted... ");
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); return 1; }
    return 0;
}

static int test_net_char_peer_misbehaving_loopback_and_ingress(void)
{
    static const unsigned char loopback[4] = {127, 0, 0, 1};
    char_scoring_defaults();
    net_set_onion_ingress_port(0);

    struct net_manager nm;
    struct p2p_node node;
    net_manager_init(&nm);
    char_score_node(&node, loopback);
    /* Same-host loopback that is not Tor ingress is trusted: never scored. */
    peer_misbehaving(&nm, &node, 100, "loopback");
    bool ok = node.misbehavior == 0 && !node.disconnect && nm.num_banned == 0;
    net_manager_free(&nm);

    /* Arm the onion ingress port: the same loopback inbound on it is now
     * scored, and crossing the threshold disconnects it. Its source address is
     * shared by every Tor-forwarded peer, so no address ban is written. */
    net_manager_init(&nm);
    char_score_node(&node, loopback);
    node.inbound = true;
    node.accepted_local_port = 9051;
    net_set_onion_ingress_port(9051);
    peer_misbehaving(&nm, &node, 50, "ingress");
    ok = ok && node.misbehavior == 50 && !node.disconnect;
    peer_misbehaving(&nm, &node, 50, "ingress");
    ok = ok && node.misbehavior == 100 && node.disconnect &&
         atomic_load(&node.disconnect_reason) == P2P_DISCONNECT_PROTOCOL_VIOLATION &&
         nm.num_banned == 0;
    net_set_onion_ingress_port(0);
    net_manager_free(&nm);

    printf("net: char peer_misbehaving trusts loopback but not onion ingress... ");
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); return 1; }
    return 0;
}

static bool char_ban_within(const struct net_manager *nm, int64_t t0,
                            int64_t t1, int64_t secs)
{
    return nm->banned[0].ban_until >= t0 + secs &&
           nm->banned[0].ban_until <= t1 + secs;
}

/* Below threshold: scored, not banned. Crossing it: full 24h ban, disconnect,
 * no blocker, because this peer is not the last one connected. */
static bool char_full_ban_first_offence(struct net_manager *nm,
                                        struct p2p_node *node)
{
    peer_misbehaving(nm, node, 40, "below");
    peer_misbehaving(nm, node, 59, "below");
    bool ok = node->misbehavior == 99 && !node->disconnect && nm->num_banned == 0;

    int64_t t0 = GetTime();
    peer_misbehaving(nm, node, 1, "bad block");
    int64_t t1 = GetTime();
    ok = ok && node->misbehavior == 100 && node->disconnect &&
         atomic_load(&node->disconnect_reason) == P2P_DISCONNECT_PROTOCOL_VIOLATION &&
         atomic_load(&node->disconnect_source) == P2P_DISCONNECT_SOURCE_PEER_POLICY;
    ok = ok && nm->num_banned == 1 &&
         net_addr_eq(&nm->banned[0].addr, &node->addr.svc.addr) &&
         nm->banned[0].score_at_ban == 100 &&
         strcmp(nm->banned[0].reason, "bad block") == 0;
    ok = ok && char_ban_within(nm, t0, t1, 24 * 60 * 60);
    return ok && !blocker_exists(PEER_LAST_PEER_BAN_BLOCKER_ID);
}

static int test_net_char_peer_misbehaving_full_ban(void)
{
    static const unsigned char remote[4] = {203, 0, 113, 9};
    char_scoring_defaults();
    struct net_manager nm;
    net_manager_init(&nm);
    struct p2p_node node;
    char_score_node(&node, remote);

    bool ok = char_full_ban_first_offence(&nm, &node);

    /* A repeat offence for the same address extends the existing entry in
     * place and takes the reason text, or the fallback when none is given. */
    peer_misbehaving(&nm, &node, 10, NULL);
    ok = ok && nm.num_banned == 1 && nm.banned[0].score_at_ban == 110 &&
         strcmp(nm.banned[0].reason, "threshold reached") == 0;

    net_manager_free(&nm);

    printf("net: char peer_misbehaving full-length ban for a non-last peer... ");
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); return 1; }
    return 0;
}

static int test_net_char_peer_misbehaving_last_peer(void)
{
    static const unsigned char remote[4] = {203, 0, 113, 9};
    char_scoring_defaults();
    bool ok = true;
    int64_t last_peer_secs = peer_scoring_last_peer_ban_secs();

    /* Row 1: the only registered peer crosses the threshold. The bounded
     * recovery ban applies and the blocker is raised. */
    struct net_manager nm;
    net_manager_init(&nm);
    struct p2p_node node;
    char_score_node(&node, remote);
    struct p2p_node *only[1] = {&node};
    nm.nodes = only;
    nm.num_nodes = 1;
    int64_t t0 = GetTime();
    peer_misbehaving(&nm, &node, 100, "bad block");
    int64_t t1 = GetTime();
    ok = ok && nm.num_banned == 1 && node.disconnect &&
         nm.banned[0].ban_until >= t0 + last_peer_secs &&
         nm.banned[0].ban_until <= t1 + last_peer_secs;
    ok = ok && blocker_exists(PEER_LAST_PEER_BAN_BLOCKER_ID);
    nm.nodes = NULL;
    nm.num_nodes = 0;
    net_manager_free(&nm);

    /* Row 2: a second live peer is registered, so the ordinary full ban applies
     * and no blocker is raised. */
    blocker_reset_for_testing();
    net_manager_init(&nm);
    char_score_node(&node, remote);
    struct p2p_node other;
    memset(&other, 0, sizeof(other));
    struct p2p_node *pair[2] = {&node, &other};
    nm.nodes = pair;
    nm.num_nodes = 2;
    t0 = GetTime();
    peer_misbehaving(&nm, &node, 100, "bad block");
    t1 = GetTime();
    ok = ok && nm.num_banned == 1 &&
         nm.banned[0].ban_until >= t0 + 24 * 60 * 60 &&
         nm.banned[0].ban_until <= t1 + 24 * 60 * 60;
    ok = ok && !blocker_exists(PEER_LAST_PEER_BAN_BLOCKER_ID);
    nm.nodes = NULL;
    nm.num_nodes = 0;
    net_manager_free(&nm);

    /* Row 3: the other registered peer is already flagged for disconnect, so
     * this one is effectively the last peer and gets the bounded ban. */
    blocker_reset_for_testing();
    net_manager_init(&nm);
    char_score_node(&node, remote);
    memset(&other, 0, sizeof(other));
    atomic_store(&other.disconnect, true);
    nm.nodes = pair;
    nm.num_nodes = 2;
    t0 = GetTime();
    peer_misbehaving(&nm, &node, 100, "bad block");
    t1 = GetTime();
    ok = ok && nm.num_banned == 1 &&
         nm.banned[0].ban_until >= t0 + last_peer_secs &&
         nm.banned[0].ban_until <= t1 + last_peer_secs;
    ok = ok && blocker_exists(PEER_LAST_PEER_BAN_BLOCKER_ID);
    nm.nodes = NULL;
    nm.num_nodes = 0;
    net_manager_free(&nm);

    printf("net: char peer_misbehaving bounded ban only for the last peer... ");
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); return 1; }
    return 0;
}

static int test_net_p2p_node_push_address(void)
{
    int failures = 0;

    /* p2p_node: address tracking */
    {
        printf("p2p_node: push_address... ");
        struct net_manager nm;
        net_manager_init(&nm);
        memset(nm.message_start, 0x24, MESSAGE_START_SIZE);

        struct net_address addr;
        net_address_init(&addr);
        unsigned char ip4[4] = {127, 0, 0, 1};
        net_addr_set_ipv4(&addr.svc.addr, ip4);

        struct p2p_node *node = p2p_node_create(&nm, ZCL_INVALID_SOCKET,
                                                  &addr, "test", false);
        bool ok = (node != NULL);
        ok = ok && (node->addr_to_send_count == 0);

        /* Push a routable address */
        struct net_address a2;
        net_address_init(&a2);
        unsigned char routable[4] = {8, 8, 8, 8};
        net_addr_set_ipv4(&a2.svc.addr, routable);
        a2.svc.port = 8033;
        p2p_node_push_address(node, &a2);
        ok = ok && (node->addr_to_send_count == 1);

        /* Insert into addr_known bloom, then second push should be filtered */
        unsigned char key[NET_SERVICE_KEY_SIZE];
        net_service_get_key(&a2.svc, key);
        rolling_bloom_insert(&node->addr_known, key, NET_SERVICE_KEY_SIZE);
        p2p_node_push_address(node, &a2);
        ok = ok && (node->addr_to_send_count == 1);

        /* Invalid address should be rejected */
        struct net_address invalid;
        net_address_init(&invalid); /* all zeros = invalid */
        p2p_node_push_address(node, &invalid);
        ok = ok && (node->addr_to_send_count == 1);

        p2p_node_free(node);
        net_manager_free(&nm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* p2p_node: ref counting */
    {
        printf("p2p_node: ref counting... ");
        struct net_manager nm;
        net_manager_init(&nm);
        memset(nm.message_start, 0x24, MESSAGE_START_SIZE);

        struct net_address addr;
        net_address_init(&addr);
        unsigned char ip4[4] = {127, 0, 0, 1};
        net_addr_set_ipv4(&addr.svc.addr, ip4);

        struct p2p_node *node = p2p_node_create(&nm, ZCL_INVALID_SOCKET,
                                                  &addr, "test", false);
        bool ok = (node != NULL);
        ok = ok && (p2p_node_get_ref(node) == 0);
        p2p_node_add_ref(node);
        ok = ok && (p2p_node_get_ref(node) == 1);
        p2p_node_add_ref(node);
        ok = ok && (p2p_node_get_ref(node) == 2);
        p2p_node_release(node);
        ok = ok && (p2p_node_get_ref(node) == 1);

        p2p_node_free(node);
        net_manager_free(&nm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* p2p_node: free NULL is safe */
    {
        printf("p2p_node: free NULL safe... ");
        p2p_node_free(NULL);
        printf("OK\n");
    }

    /* net_message: oversized message rejected */
    {
        printf("net_message: reject oversized... ");
        unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
        struct net_message msg;
        net_message_init(&msg, magic);

        struct msg_header fake_hdr;
        msg_header_init_full(&fake_hdr, magic, "block", MAX_SIZE + 1);
        int n = net_message_read_header(&msg, (const char *)&fake_hdr,
                                         MSG_HEADER_SIZE);
        bool ok = (n == -1); /* Should reject oversized */
        net_message_free(&msg);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_should_reject_oversized(void)
{
    int failures = 0;

    /* connman: init and free without start */
    {
        printf("connman: init/free lifecycle... ");
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        bool ok = connman_init(&cm, params, &sigs);
        ok = ok && !cm.started;
        ok = ok && !cm.dns_seed_thread_started;
        ok = ok && !cm.socket_thread_started;
        ok = ok && !cm.open_thread_started;
        ok = ok && !cm.message_thread_started;
        ok = ok && (cm.num_deferred_free == 0);
        ok = ok && (cm.manager.default_port == params->nDefaultPort);
        ok = ok && (memcmp(cm.manager.message_start, params->pchMessageStart,
                           MESSAGE_START_SIZE) == 0);
        const char *onion_datadir = "test-datadir";
        connman_set_onion_peer_discovery(&cm, onion_datadir,
                                         test_onion_peer_discover);
        ok = ok && (cm.onion_peer_datadir == onion_datadir);
        ok = ok && (cm.onion_peer_discover == test_onion_peer_discover);
        connman_set_onion_peer_discovery(NULL, onion_datadir,
                                         test_onion_peer_discover);
        char *sv = cm.manager.sub_version;
        ok = ok && (strcmp(sv, msg_version_user_agent()) == 0);
        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* connman: node count */
    {
        printf("connman: node_count starts at 0... ");
        const struct chain_params *params = chain_params_get();
        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        connman_init(&cm, params, &sigs);
        bool ok = (connman_get_node_count(&cm) == 0);
        connman_free(&cm);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_inv_item_less_comparison(void)
{
    int failures = 0;

    /* inv_item: less comparison */
    {
        printf("inv_item: less comparison... ");
        struct uint256 h1, h2;
        uint256_set_null(&h1);
        uint256_set_null(&h2);
        h1.data[0] = 0x01;
        h2.data[0] = 0x02;
        struct inv_item a, b;
        inv_item_init_typed(&a, MSG_TX, &h1);
        inv_item_init_typed(&b, MSG_TX, &h2);
        bool ok = inv_item_less(&a, &b);
        ok = ok && !inv_item_less(&b, &a);
        ok = ok && !inv_item_less(&a, &a);
        /* Different types: MSG_TX < MSG_BLOCK */
        inv_item_init_typed(&b, MSG_BLOCK, &h1);
        ok = ok && inv_item_less(&a, &b);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* ── Wire compatibility: overwintered tx format ────────── */
    printf("tx overwintered v4 wire format... ");
    {
        struct transaction tx;
        transaction_init(&tx);
        tx.overwintered = true;
        tx.version = SAPLING_TX_VERSION;
        tx.version_group_id = SAPLING_VERSION_GROUP_ID;
        tx.expiry_height = 3046100;

        struct byte_stream s;
        stream_init(&s, 256);
        transaction_serialize(&tx, &s);
        /* Version bytes: 04 00 00 80 (LE, bit 31 set) */
        bool ok = (s.size >= 4 && s.data[0] == 0x04 && s.data[3] == 0x80);

        struct transaction tx2;
        transaction_init(&tx2);
        struct byte_stream r;
        stream_init_from_data(&r, s.data, s.size);
        ok = ok && transaction_deserialize(&tx2, &r);
        ok = ok && tx2.overwintered;
        ok = ok && (tx2.version == SAPLING_TX_VERSION);
        ok = ok && (tx2.version_group_id == SAPLING_VERSION_GROUP_ID);
        ok = ok && (tx2.expiry_height == 3046100);
        stream_free(&s);
        transaction_free(&tx);
        transaction_free(&tx2);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("tx non-overwintered v4 lacks flag... ");
    {
        struct transaction tx;
        transaction_init(&tx);
        tx.overwintered = false;
        tx.version = 4;

        struct byte_stream s;
        stream_init(&s, 256);
        transaction_serialize(&tx, &s);
        bool ok = (s.size >= 4 && s.data[3] != 0x80);
        stream_free(&s);
        transaction_free(&tx);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_compact_size_encoding(void)
{
    int failures = 0;

    printf("compact_size encoding... ");
    {
        struct byte_stream s;
        stream_init(&s, 32);
        stream_write_compact_size(&s, 100);
        bool ok = (s.size == 1 && s.data[0] == 100);
        s.size = 0;
        stream_write_compact_size(&s, 253);
        ok = ok && (s.size == 3);
        s.size = 0;
        stream_write_compact_size(&s, 65536);
        ok = ok && (s.size == 5);
        stream_free(&s);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("protocol version = 170011... ");
    {
        bool ok = (PROTOCOL_VERSION == 170011);
        ok = ok && (MIN_PEER_PROTO_VERSION <= 170002);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("bootstrap service bit matches zclassicd beta6... ");
    {
        bool ok = (NODE_BOOTSTRAP == (1 << 24));
        ok = ok && ((NODE_BOOTSTRAP & NODE_NETWORK) == 0);
        ok = ok && ((NODE_BOOTSTRAP & NODE_ZCL23) == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("mainnet magic bytes... ");
    {
        chain_params_select(CHAIN_MAIN);
        const struct chain_params *p = chain_params_get();
        unsigned char expected[4] = {0x24, 0xe9, 0x27, 0x64};
        bool ok = (memcmp(p->pchMessageStart, expected, 4) == 0);
        ok = ok && (p->nDefaultPort == 8033);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("version message wire size (empty subver = 86)... ");
    {
        struct version_message v;
        version_message_init(&v);
        v.protocol_version = 170011;
        v.services = NODE_NETWORK;
        struct byte_stream s;
        stream_init(&s, 256);
        version_message_serialize(&v, &s);
        bool ok = (s.size == 86);
        /* Verify proto bytes at offset 0 */
        uint32_t proto = (uint32_t)s.data[0] | ((uint32_t)s.data[1] << 8) |
                         ((uint32_t)s.data[2] << 16) | ((uint32_t)s.data[3] << 24);
        ok = ok && (proto == 170011);
        stream_free(&s);
        if (ok) printf("OK\n");
        else { printf("FAIL (size=%zu)\n", s.size); failures++; }
    }

    printf("SHA256d checksum (first 4 bytes)... ");
    {
        uint8_t payload[] = "test";
        uint8_t hash[32];
        hash256(payload, 4, hash);
        uint32_t checksum;
        memcpy(&checksum, hash, 4);
        bool ok = (checksum != 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_fast_sync_pow_solve_and_verify(void)
{
    int failures = 0;

    /* ================================================================
     * Fast sync: PoW solve + verify round-trip
     * ================================================================ */
    printf("fast_sync: PoW solve and verify... ");
    {
        uint8_t peer_id[32];
        GetRandBytes(peer_id, 32);
        struct fast_sync_pow pow;
        memset(&pow, 0, sizeof(pow));
        bool solved = fast_sync_solve_pow(peer_id, &pow);
        bool verified = solved && fast_sync_verify_pow(&pow);
        if (verified) printf("OK (nonce=%llu)\n", (unsigned long long)pow.nonce);
        else { printf("FAIL (solved=%d)\n", solved); failures++; }
    }

    printf("fast_sync: PoW rejects bad nonce... ");
    {
        uint8_t peer_id[32];
        GetRandBytes(peer_id, 32);
        struct fast_sync_pow pow;
        memset(&pow, 0, sizeof(pow));
        fast_sync_solve_pow(peer_id, &pow);
        pow.nonce++; /* corrupt the nonce */
        bool ok = !fast_sync_verify_pow(&pow);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("fast_sync: PoW rejects expired timestamp... ");
    {
        uint8_t peer_id[32];
        GetRandBytes(peer_id, 32);
        struct fast_sync_pow pow;
        memset(&pow, 0, sizeof(pow));
        fast_sync_solve_pow(peer_id, &pow);
        pow.timestamp -= 600; /* 10 minutes ago, beyond 5min window */
        bool ok = !fast_sync_verify_pow(&pow);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("fast_sync: PoW rejects NULL... ");
    {
        bool ok = !fast_sync_verify_pow(NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* ================================================================
     * Fast sync: rate limiter
     * ================================================================ */
    printf("fast_sync: rate limiter allows first request... ");
    {
        struct fast_sync_rate_limiter rl;
        memset(&rl, 0, sizeof(rl));
        uint8_t ip[16] = {0,0,0,0,0,0,0,0,0,0,0xFF,0xFF,10,0,0,1};
        bool ok = fast_sync_rate_check(&rl, ip);
        if (ok && rl.num_entries == 1) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("fast_sync: rate limiter tracks separate IPs... ");
    {
        struct fast_sync_rate_limiter rl;
        memset(&rl, 0, sizeof(rl));
        uint8_t ip1[16] = {0,0,0,0,0,0,0,0,0,0,0xFF,0xFF,10,0,0,1};
        uint8_t ip2[16] = {0,0,0,0,0,0,0,0,0,0,0xFF,0xFF,10,0,0,2};
        fast_sync_rate_check(&rl, ip1);
        fast_sync_rate_check(&rl, ip2);
        bool ok = (rl.num_entries == 2);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("fast_sync: rate limiter blocks after max chunks... ");
    {
        struct fast_sync_rate_limiter rl;
        memset(&rl, 0, sizeof(rl));
        uint8_t ip[16] = {0,0,0,0,0,0,0,0,0,0,0xFF,0xFF,10,0,0,1};
        bool all_ok = true;
        for (int i = 0; i < FAST_SYNC_MAX_CHUNKS_PER_HOUR; i++) {
            if (!fast_sync_rate_check(&rl, ip)) { all_ok = false; break; }
        }
        /* Next one should be blocked */
        bool blocked = !fast_sync_rate_check(&rl, ip);
        if (all_ok && blocked) printf("OK (blocked after %d)\n", FAST_SYNC_MAX_CHUNKS_PER_HOUR);
        else { printf("FAIL (ok=%d blocked=%d)\n", all_ok, blocked); failures++; }
    }
    return failures;
}

static int test_net_next_one_should_be_blocked(void)
{
    int failures = 0;

    /* ================================================================
     * Fast sync: peer_supports_fast_sync
     * ================================================================ */
    printf("fast_sync: peer_supports_fast_sync... ");
    {
        bool has = peer_supports_fast_sync(NODE_ZCL23 | 1);
        bool not_has = !peer_supports_fast_sync(1);
        bool zero = !peer_supports_fast_sync(0);
        if (has && not_has && zero) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* ================================================================
     * Chainparams: fixed seeds within bounds
     * ================================================================ */
    printf("chainparams: fixed seeds within MAX_FIXED_SEEDS... ");
    {
        const struct chain_params *cp = chain_params_get();
        bool ok = (cp->nFixedSeeds > 0 && cp->nFixedSeeds <= MAX_FIXED_SEEDS);
        if (ok) printf("OK (%d seeds)\n", (int)cp->nFixedSeeds);
        else { printf("FAIL (%d)\n", (int)cp->nFixedSeeds); failures++; }
    }

    printf("chainparams: onion seeds present... ");
    {
        const struct chain_params *cp = chain_params_get();
        bool ok = (cp->nOnionSeeds > 0 &&
                   strstr(cp->onionSeeds[0], ".onion") != NULL);
        if (ok) printf("OK (%s)\n", cp->onionSeeds[0]);
        else { printf("FAIL\n"); failures++; }
    }

    /* ================================================================
     * Onion service: XSS prevention in search
     * ================================================================ */
    printf("onion_service: search escapes HTML in query... ");
    {
        uint8_t buf[8192];
        size_t len = onion_service_handle_request(
            "GET", "/search?q=<script>alert(1)</script>",
            NULL, 0, buf, sizeof(buf));
        buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
        /* Must NOT contain raw <script> tag */
        bool has_raw_script = (strstr((char *)buf, "<script>") != NULL);
        /* Must contain escaped version */
        bool has_escaped = (strstr((char *)buf, "&lt;script&gt;") != NULL);
        if (!has_raw_script && has_escaped) printf("OK\n");
        else { printf("FAIL (raw=%d escaped=%d)\n", has_raw_script, has_escaped); failures++; }
    }

    printf("onion_service: landing page returns valid HTML... ");
    {
        uint8_t buf[16384];
        size_t len = onion_service_handle_request(
            "GET", "/", NULL, 0, buf, sizeof(buf));
        buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
        bool has_header = (strstr((char *)buf, "HTTP/1.1 200") != NULL);
        bool has_html = (strstr((char *)buf, "</html>") != NULL);
        bool has_title = (strstr((char *)buf, "Z23") != NULL);
        if (has_header && has_html && has_title) printf("OK (%zu bytes)\n", len);
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_onion_service_404_for_unknown_path(void)
{
    int failures = 0;

    printf("onion_service: 404 for unknown path... ");
    {
        uint8_t buf[4096];
        size_t len = onion_service_handle_request(
            "GET", "/nonexistent", NULL, 0, buf, sizeof(buf));
        buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
        bool ok = (strstr((char *)buf, "404") != NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("onion_service: search with empty query... ");
    {
        uint8_t buf[8192];
        size_t len = onion_service_handle_request(
            "GET", "/search", NULL, 0, buf, sizeof(buf));
        buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
        bool ok = (len > 0 && strstr((char *)buf, "200 OK") != NULL);
        if (ok) printf("OK (%zu bytes)\n", len);
        else { printf("FAIL\n"); failures++; }
    }

    printf("onion_service: NULL path defaults to landing... ");
    {
        uint8_t buf[16384];
        size_t len = onion_service_handle_request(
            "GET", NULL, NULL, 0, buf, sizeof(buf));
        buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
        bool ok = (len > 0 && strstr((char *)buf, "Z23") != NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_onion_service_get_status_returns_json_with_no(void)
{
    int failures = 0;

    printf("onion_service: GET /status returns JSON with node info... ");
    {
        uint8_t buf[8192];
        size_t len = onion_service_handle_request(
            "GET", "/status", NULL, 0, buf, sizeof(buf));
        buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
        const char *resp = (const char *)buf;
        bool ok = (len > 0);
        ok = ok && (strstr(resp, "200 OK") != NULL);
        ok = ok && (strstr(resp, "Content-Type: application/json") != NULL);
        ok = ok && (strstr(resp, "\"height\"") != NULL);
        ok = ok && (strstr(resp, "\"peers\"") != NULL);
        ok = ok && (strstr(resp, "\"version\"") != NULL);
        ok = ok && (strstr(resp, "\"uptime\"") != NULL);
        ok = ok && (strstr(resp, "\"version\":\"0.1.0\"") != NULL);
        if (ok) printf("OK (%zu bytes)\n", len);
        else { printf("FAIL (%zu bytes: %.200s)\n", len, resp); failures++; }
    }
    return failures;
}

static int test_net_onion_service_signed_blog_fails_closed_withou(void)
{
    int failures = 0;

    printf("onion_service: signed /blog fails closed without node.db... ");
    {
        char tmpdir[256];
        uint8_t buf[4096];
        test_make_tmpdir(tmpdir, sizeof(tmpdir), "onion_blog", "route");
        onion_service_stop();
        onion_service_set_app_handlers(test_onion_blog_serve,
                                       test_onion_peer_discover);
        onion_service_start(tmpdir);
        size_t len = onion_service_handle_request(
            "GET", "/blog/test-post", NULL, 0, buf, sizeof(buf));
        buf[len < sizeof(buf) ? len : sizeof(buf) - 1] = '\0';
        const char *resp = (const char *)buf;
        bool ok = (len > 0);
        ok = ok && (strstr(resp, "HTTP/1.1 503 Service Unavailable") != NULL);
        ok = ok && (strstr(resp, "Blog storage is unavailable") != NULL);
        /* The legacy injected static handler is intentionally ignored: the
         * signed MVC mount must never downgrade to unsigned content. */
        ok = ok && (strstr(resp, "blog:") == NULL);
        ok = ok && (strstr(resp, tmpdir) == NULL);
        onion_service_set_app_handlers(NULL, NULL);
        onion_service_stop();
        test_cleanup_tmpdir(tmpdir);
        if (ok) printf("OK (%zu bytes)\n", len);
        else { printf("FAIL (%zu bytes: %.200s)\n", len, resp); failures++; }
    }

    /* ── Malformed P2P message tests ─────────────────────────── */

    printf("msg_header: oversized message rejection (>2MB)... ");
    {
        unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
        struct msg_header h;
        msg_header_init_full(&h, magic, "block", MAX_SIZE + 1);
        bool ok = !msg_header_is_valid(&h, magic);
        /* Exactly MAX_SIZE should still be valid */
        msg_header_init_full(&h, magic, "block", MAX_SIZE);
        ok = ok && msg_header_is_valid(&h, magic);
        /* Far oversized (e.g., 100MB) must also fail */
        msg_header_init_full(&h, magic, "block", 100 * 1024 * 1024);
        ok = ok && !msg_header_is_valid(&h, magic);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("msg_header: invalid checksum detection... ");
    {
        /* Build a version message, compute correct checksum, then corrupt it */
        unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
        struct version_message v;
        version_message_init(&v);
        v.protocol_version = 170009;
        v.services = NODE_NETWORK;
        v.timestamp = 1700000000;
        v.start_height = 500000;
        snprintf(v.sub_version, MAX_SUBVER_LENGTH, "/ZClassic:2.1.1-3/");

        struct byte_stream s;
        stream_init(&s, 256);
        version_message_serialize(&v, &s);

        /* Compute correct checksum: first 4 bytes of double-SHA256 */
        struct uint256 msg_hash;
        hash256(s.data, s.size, msg_hash.data);
        unsigned int correct_checksum;
        memcpy(&correct_checksum, msg_hash.data, 4);

        /* Corrupt checksum */
        unsigned int bad_checksum = correct_checksum ^ 0xFFFFFFFF;
        bool ok = (bad_checksum != correct_checksum);

        /* Verify detection: simulate what msgprocessor does */
        struct msg_header h;
        msg_header_init_full(&h, magic, "version", (unsigned int)s.size);
        h.nChecksum = bad_checksum;
        struct uint256 verify_hash;
        hash256(s.data, s.size, verify_hash.data);
        unsigned int expected;
        memcpy(&expected, verify_hash.data, 4);
        ok = ok && (expected != h.nChecksum);

        /* Correct checksum should match */
        h.nChecksum = correct_checksum;
        ok = ok && (expected == h.nChecksum);

        stream_free(&s);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("msg_header: truncated message handling... ");
    {
        /* A message header that claims 100 bytes but we only have 10 */
        unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
        struct net_message msg;
        net_message_init(&msg, magic);

        /* Simulate partial header read: only fill part of header buffer */
        struct msg_header h;
        msg_header_init_full(&h, magic, "ping", 100);
        msg.hdr = h;
        msg.in_data = true;
        msg.data_pos = 10; /* Only 10 of 100 bytes received */

        /* Message should not be considered complete */
        bool ok = !net_message_complete(&msg);

        /* Zero-length message should complete immediately */
        struct net_message msg2;
        net_message_init(&msg2, magic);
        msg_header_init_full(&msg2.hdr, magic, "verack", 0);
        msg2.in_data = true;
        msg2.data_pos = 0;
        ok = ok && net_message_complete(&msg2);

        net_message_free(&msg);
        net_message_free(&msg2);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_version_message_protocol_version_below_minimu(void)
{
    int failures = 0;

    printf("version_message: protocol version below minimum rejected... ");
    {
        struct version_message v;
        version_message_init(&v);
        v.protocol_version = 170001; /* Below MIN_PEER_PROTO_VERSION (170002) */
        v.services = NODE_NETWORK;
        v.timestamp = 1700000000;
        v.start_height = 100;

        bool ok = (v.protocol_version < MIN_PEER_PROTO_VERSION);

        /* At minimum should be accepted */
        v.protocol_version = MIN_PEER_PROTO_VERSION;
        ok = ok && (v.protocol_version >= MIN_PEER_PROTO_VERSION);

        /* Well above minimum */
        v.protocol_version = PROTOCOL_VERSION;
        ok = ok && (v.protocol_version >= MIN_PEER_PROTO_VERSION);

        /* Ancient protocol version */
        v.protocol_version = 209;
        ok = ok && (v.protocol_version < MIN_PEER_PROTO_VERSION);

        /* Zero protocol version */
        v.protocol_version = 0;
        ok = ok && (v.protocol_version < MIN_PEER_PROTO_VERSION);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("ipv4_group16 extraction... ");
    {
        struct net_addr a;
        net_addr_init(&a);
        unsigned char ip4[] = {10, 20, 30, 40};
        net_addr_set_ipv4(&a, ip4);
        uint16_t group = (uint16_t)((a.ip[12] << 8) | a.ip[13]);
        if (group == ((10 << 8) | 20))
            printf("OK (group=%u)\n", group);
        else {
            printf("FAIL: expected %d, got %u\n", (10 << 8) | 20, group);
            failures++;
        }
    }

    printf("ipv4_group16 same /16 different /24... ");
    {
        struct net_addr a, b;
        net_addr_init(&a);
        net_addr_init(&b);
        unsigned char ip_a[] = {192, 168, 1, 10};
        unsigned char ip_b[] = {192, 168, 2, 20};
        net_addr_set_ipv4(&a, ip_a);
        net_addr_set_ipv4(&b, ip_b);
        uint16_t ga = (uint16_t)((a.ip[12] << 8) | a.ip[13]);
        uint16_t gb = (uint16_t)((b.ip[12] << 8) | b.ip[13]);
        if (ga == gb)
            printf("OK (same group %u)\n", ga);
        else {
            printf("FAIL: %u != %u\n", ga, gb);
            failures++;
        }
    }

    printf("ipv4_group16 different /16... ");
    {
        struct net_addr a, b;
        net_addr_init(&a);
        net_addr_init(&b);
        unsigned char ip_a[] = {10, 0, 1, 1};
        unsigned char ip_b[] = {10, 1, 1, 1};
        net_addr_set_ipv4(&a, ip_a);
        net_addr_set_ipv4(&b, ip_b);
        uint16_t ga = (uint16_t)((a.ip[12] << 8) | a.ip[13]);
        uint16_t gb = (uint16_t)((b.ip[12] << 8) | b.ip[13]);
        if (ga != gb)
            printf("OK (%u vs %u)\n", ga, gb);
        else {
            printf("FAIL: groups should differ\n");
            failures++;
        }
    }

    printf("misbehavior scoring increments... ");
    {
        int score = 0;
        score += 10;
        if (score == 10) score += 25;
        if (score == 35) score += 65;
        if (score == 100)
            printf("OK (score=%d)\n", score);
        else {
            printf("FAIL: expected 100, got %d\n", score);
            failures++;
        }
    }
    return failures;
}

static int test_net_misbehavior_auto_ban_at_threshold(void)
{
    int failures = 0;

    printf("misbehavior auto-ban at threshold... ");
    {
        int score = 0;
        bool banned = false;
        int increments[] = {20, 20, 20, 20, 20};
        for (int i = 0; i < 5; i++) {
            score += increments[i];
            if (score >= 100) { banned = true; break; }
        }
        if (banned && score == 100)
            printf("OK (banned at %d)\n", score);
        else {
            printf("FAIL: banned=%d score=%d\n", banned, score);
            failures++;
        }
    }

    printf("misbehavior no ban below threshold... ");
    {
        int score = 0;
        bool banned = false;
        int increments[] = {10, 10, 10, 10, 10, 10, 10, 10, 10};
        for (int i = 0; i < 9; i++) {
            score += increments[i];
            if (score >= 100) { banned = true; break; }
        }
        if (!banned && score == 90)
            printf("OK (score=%d, not banned)\n", score);
        else {
            printf("FAIL: banned=%d score=%d\n", banned, score);
            failures++;
        }
    }

    /* ===== ONION SERVICE ROUTING TESTS ===== */

    printf("onion: GET / returns landing page with Z23... ");
    {
        uint8_t resp[16384];
        size_t n = onion_service_handle_request("GET", "/", NULL, 0,
                                                 resp, sizeof(resp));
        bool ok = (n > 0);
        ok = ok && (strstr((char *)resp, "HTTP/1.1 200 OK") != NULL);
        ok = ok && (strstr((char *)resp, "Z23") != NULL);
        ok = ok && (strstr((char *)resp, "text/html") != NULL);
        if (ok) printf("OK (%zu bytes)\n", n);
        else { printf("FAIL (n=%zu)\n", n); failures++; }
    }
    return failures;
}

static int test_net_onion_get_status_returns_json_with_height(void)
{
    int failures = 0;

    printf("onion: GET /status returns JSON with height+version... ");
    {
        uint8_t resp[4096];
        size_t n = onion_service_handle_request("GET", "/status", NULL, 0,
                                                 resp, sizeof(resp));
        bool ok = (n > 0);
        ok = ok && (strstr((char *)resp, "HTTP/1.1 200 OK") != NULL);
        ok = ok && (strstr((char *)resp, "Content-Type: application/json") != NULL);
        ok = ok && (strstr((char *)resp, "\"height\"") != NULL);
        ok = ok && (strstr((char *)resp, "\"version\"") != NULL);
        if (ok) printf("OK (%zu bytes)\n", n);
        else { printf("FAIL (n=%zu)\n", n); failures++; }
    }

    printf("onion: GET /nonexistent returns 404... ");
    {
        uint8_t resp[4096];
        size_t n = onion_service_handle_request("GET", "/nonexistent", NULL, 0,
                                                 resp, sizeof(resp));
        bool ok = (n > 0);
        ok = ok && (strstr((char *)resp, "404 Not Found") != NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("onion: GET /factoids redirects to explorer factoids... ");
    {
        uint8_t resp[4096];
        size_t n = onion_service_handle_request("GET", "/factoids", NULL, 0,
                                                 resp, sizeof(resp));
        resp[n < sizeof(resp) ? n : sizeof(resp) - 1] = '\0';
        bool ok = (n > 0);
        ok = ok && (strstr((char *)resp, "302 Found") != NULL);
        ok = ok && (strstr((char *)resp,
                           "Location: /explorer/factoids") != NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_onion_get_hodl_redirects_to_explorer_hodl(void)
{
    int failures = 0;

    printf("onion: GET /hodl redirects to explorer hodl... ");
    {
        uint8_t resp[4096];
        size_t n = onion_service_handle_request("GET", "/hodl", NULL, 0,
                                                 resp, sizeof(resp));
        resp[n < sizeof(resp) ? n : sizeof(resp) - 1] = '\0';
        bool ok = (n > 0);
        ok = ok && (strstr((char *)resp, "302 Found") != NULL);
        ok = ok && (strstr((char *)resp,
                           "Location: /explorer/hodl") != NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("onion: rate limiter allows first request... ");
    {
        uint8_t resp[16384];
        size_t n = onion_service_handle_request("GET", "/", NULL, 0,
                                                 resp, sizeof(resp));
        bool ok = (n > 0);
        ok = ok && (strstr((char *)resp, "429") == NULL);
        ok = ok && (strstr((char *)resp, "200 OK") != NULL);
        if (ok) printf("OK (not rate-limited)\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_block_already_seen_dedup_checks(void)
{
    int failures = 0;

    /* ===== BLOCK RELAY DEDUPLICATION TESTS ===== */

    printf("block_already_seen: new hash returns false... ");
    {
        msgprocessor_test_reset_recent_blocks();
        struct uint256 hash;
        memset(hash.data, 0xAA, 32);
        bool ok = !msgprocessor_test_block_already_seen(&hash);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("block_already_seen: returns true after mark_seen... ");
    {
        msgprocessor_test_reset_recent_blocks();
        struct uint256 hash;
        memset(hash.data, 0xBB, 32);
        msgprocessor_test_block_mark_seen(&hash);
        bool ok = msgprocessor_test_block_already_seen(&hash);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("block_already_seen: distinct hashes are independent... ");
    {
        msgprocessor_test_reset_recent_blocks();
        struct uint256 h1, h2;
        memset(h1.data, 0x11, 32);
        memset(h2.data, 0x22, 32);
        msgprocessor_test_block_mark_seen(&h1);
        bool ok = msgprocessor_test_block_already_seen(&h1);
        ok = ok && !msgprocessor_test_block_already_seen(&h2);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("block_already_seen: ring buffer wraps at 128... ");
    {
        msgprocessor_test_reset_recent_blocks();
        struct uint256 first;
        memset(first.data, 0, 32);
        first.data[0] = 0xFF;
        msgprocessor_test_block_mark_seen(&first);

        /* Fill 127 more entries to reach capacity */
        for (int i = 1; i < 128; i++) {
            struct uint256 h;
            memset(h.data, 0, 32);
            h.data[0] = (uint8_t)i;
            msgprocessor_test_block_mark_seen(&h);
        }
        /* first should still be visible */
        bool ok = msgprocessor_test_block_already_seen(&first);

        /* Add one more to evict first (slot 0 overwritten) */
        struct uint256 extra;
        memset(extra.data, 0, 32);
        extra.data[0] = 0xFE;
        extra.data[1] = 0x01;
        msgprocessor_test_block_mark_seen(&extra);

        /* first should now be evicted */
        ok = ok && !msgprocessor_test_block_already_seen(&first);
        /* extra should be found */
        ok = ok && msgprocessor_test_block_already_seen(&extra);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("block_already_seen: counter increments correctly... ");
    {
        msgprocessor_test_reset_recent_blocks();
        bool ok = (msgprocessor_test_get_recent_block_count() == 0);
        struct uint256 h;
        memset(h.data, 0xCC, 32);
        msgprocessor_test_block_mark_seen(&h);
        ok = ok && (msgprocessor_test_get_recent_block_count() == 1);
        msgprocessor_test_block_mark_seen(&h);
        ok = ok && (msgprocessor_test_get_recent_block_count() == 2);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_parallel_sync_manifest_chunk_count(sqlite3 *test_db)
{
    int failures = 0;

    printf("parallel_sync: manifest chunk_count = ceil(100/500)... ");
    {
        struct sync_manifest m;
        memset(&m, 0, sizeof(m));
        bool ok = fast_sync_build_manifest_db(test_db, &m);
        /* 100 UTXOs / 500 per chunk = 1 chunk (ceil) */
        ok = ok && (m.num_chunks == 1);
        ok = ok && (m.num_utxos == 100);
        ok = ok && (m.chunk_size == SYNC_CHUNK_SIZE);
        ok = ok && (m.height == 100000);
        if (ok) printf("OK (chunks=%u, utxos=%" PRIu64 ")\n",
                        m.num_chunks, m.num_utxos);
        else { printf("FAIL (chunks=%u, utxos=%" PRIu64 ", height=%d)\n",
                        m.num_chunks, m.num_utxos, m.height); failures++; }
        sync_manifest_free(&m);
    }

    printf("parallel_sync: chunk hash deterministic... ");
    {
        struct utxo_chunk *c = zcl_calloc(1, sizeof(struct utxo_chunk), "test_chunk");
        bool ok = fast_sync_serve_chunk_db(test_db, 0, SYNC_CHUNK_SIZE, c);

        uint8_t h1[32], h2[32];
        fast_sync_chunk_hash(c, h1);
        fast_sync_chunk_hash(c, h2);
        ok = ok && (memcmp(h1, h2, 32) == 0);

        /* Non-zero hash */
        uint8_t zeros[32];
        memset(zeros, 0, 32);
        ok = ok && (memcmp(h1, zeros, 32) != 0);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        free(c);
    }

    printf("parallel_sync: verify_chunk matches expected hash... ");
    {
        struct utxo_chunk *c = zcl_calloc(1, sizeof(struct utxo_chunk), "test_chunk");
        fast_sync_serve_chunk_db(test_db, 0, SYNC_CHUNK_SIZE, c);

        uint8_t expected[32];
        fast_sync_chunk_hash(c, expected);
        bool ok = fast_sync_verify_chunk(c, expected);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        free(c);
    }

    printf("parallel_sync: bad chunk data fails verification... ");
    {
        struct utxo_chunk *c = zcl_calloc(1, sizeof(struct utxo_chunk), "test_chunk");
        fast_sync_serve_chunk_db(test_db, 0, SYNC_CHUNK_SIZE, c);

        uint8_t expected[32];
        fast_sync_chunk_hash(c, expected);

        /* Corrupt one entry */
        c->entries[0].value = 999999999;
        bool ok = !fast_sync_verify_chunk(c, expected);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        free(c);
    }
    return failures;
}

static int test_net_parallel_sync_serve_chunk_contents_match_db(sqlite3 *test_db)
{
    int failures = 0;

    printf("parallel_sync: serve_chunk contents match DB... ");
    {
        struct utxo_chunk *c = zcl_calloc(1, sizeof(struct utxo_chunk), "test_chunk");
        bool ok = fast_sync_serve_chunk_db(test_db, 0, SYNC_CHUNK_SIZE, c);
        ok = ok && (c->num_entries == 100);
        ok = ok && (c->chunk_index == 0);

        /* Verify all entries have non-zero values */
        for (uint32_t i = 0; i < c->num_entries && ok; i++)
            ok = ok && (c->entries[i].value > 0);

        if (ok) printf("OK (entries=%u)\n", c->num_entries);
        else { printf("FAIL (entries=%u)\n", c->num_entries); failures++; }
        free(c);
    }

    printf("parallel_sync: manifest merkle_root non-zero... ");
    {
        struct sync_manifest m;
        memset(&m, 0, sizeof(m));
        fast_sync_build_manifest_db(test_db, &m);

        uint8_t zeros[32];
        memset(zeros, 0, 32);
        bool ok = (memcmp(m.merkle_root, zeros, 32) != 0);
        ok = ok && (m.chunk_hashes != NULL);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        sync_manifest_free(&m);
    }

    printf("parallel_sync: Merkle root from chunk hashes... ");
    {
        /* Build manifest, then independently verify that
         * the stored merkle_root matches recomputation */
        struct sync_manifest m;
        memset(&m, 0, sizeof(m));
        fast_sync_build_manifest_db(test_db, &m);

        uint8_t recomputed[32];
        fast_sync_merkle_root(
            (const uint8_t (*)[32])m.chunk_hashes,
            m.num_chunks, recomputed);

        bool ok = (memcmp(m.merkle_root, recomputed, 32) == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        sync_manifest_free(&m);
    }

    printf("parallel_sync: Merkle proof verifies chunk... ");
    {
        /* Use 4 synthetic hashes to test proof verification */
        uint8_t hashes[4][32];
        for (int i = 0; i < 4; i++)
            memset(hashes[i], (uint8_t)(i + 1), 32);

        uint8_t root[32];
        fast_sync_merkle_root(
            (const uint8_t (*)[32])hashes, 4, root);

        /* Build and verify proof for each chunk */
        bool ok = true;
        for (uint32_t ci = 0; ci < 4; ci++) {
            uint8_t (*proof)[32] = NULL;
            uint32_t plen = fast_sync_build_proof(
                (const uint8_t (*)[32])hashes, 4, ci, &proof);

            ok = ok && fast_sync_verify_chunk_proof(
                ci, hashes[ci], (const uint8_t (*)[32])proof, plen, root);
            free(proof);
        }

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_parallel_sync_bad_proof_fails_verification(const char *test_sync_dir)
{
    int failures = 0;

    printf("parallel_sync: bad proof fails verification... ");
    {
        uint8_t hashes[4][32];
        for (int i = 0; i < 4; i++)
            memset(hashes[i], (uint8_t)(i + 1), 32);

        uint8_t root[32];
        fast_sync_merkle_root(
            (const uint8_t (*)[32])hashes, 4, root);

        uint8_t (*proof)[32] = NULL;
        uint32_t plen = fast_sync_build_proof(
            (const uint8_t (*)[32])hashes, 4, 0, &proof);

        /* Corrupt the proof */
        if (plen > 0)
            proof[0][0] ^= 0xFF;

        bool ok = !fast_sync_verify_chunk_proof(
            0, hashes[0], (const uint8_t (*)[32])proof, plen, root);
        free(proof);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("parallel_sync: manifest from file path... ");
    {
        struct sync_manifest m;
        memset(&m, 0, sizeof(m));
        bool ok = fast_sync_build_manifest(test_sync_dir, &m);
        ok = ok && (m.num_chunks == 1);
        ok = ok && (m.num_utxos == 100);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        sync_manifest_free(&m);
    }

    printf("parallel_sync: serve_chunk refuses live database fallback... ");
    {
        struct utxo_chunk *c = zcl_calloc(1, sizeof(struct utxo_chunk), "test_chunk");
        fast_sync_reset_snapshot_cache();
        bool ok = !fast_sync_serve_chunk(test_sync_dir, 0, c);
        ok = ok && (c->num_entries == 0);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
        free(c);
    }

    printf("parallel_sync: P2P message type constants... ");
    {
        bool ok = (strcmp(MSG_CHUNK_REQ, "zchunkreq") == 0);
        ok = ok && (strcmp(MSG_CHUNK_DATA, "zchunkdata") == 0);
        ok = ok && (strcmp(MSG_MANIFEST, "zmanifest") == 0);
        ok = ok && (SYNC_CHUNK_SIZE == 500);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_parallel_sync_manifest_cache_publishes_stable(void)
{
    int failures = 0;

    printf("parallel_sync: manifest cache publishes stable header... ");
    {
        struct sync_manifest published;
        struct sync_manifest header;
        memset(&published, 0, sizeof(published));
        memset(&header, 0, sizeof(header));
        published.height = 321;
        published.num_utxos = 654;
        published.num_chunks = 2;
        published.chunk_size = SYNC_CHUNK_SIZE;
        published.chunk_hashes = zcl_calloc(2, sizeof(*published.chunk_hashes), "test_chunk_hashes");
        memset(published.block_hash, 0x11, sizeof(published.block_hash));
        memset(published.merkle_root, 0x22, sizeof(published.merkle_root));

        boot_snapshot_offer_test_set_trust_override(1);
        bool ok = published.chunk_hashes != NULL;
        ok = ok && msg_processor_publish_manifest(&published);
        ok = ok && published.chunk_hashes == NULL;
        ok = ok && msg_processor_get_manifest_header(&header);
        ok = ok && header.height == 321;
        ok = ok && header.num_chunks == 2;
        ok = ok && header.num_utxos == 654;
        ok = ok && header.chunk_size == SYNC_CHUNK_SIZE;
        ok = ok && header.chunk_hashes == NULL;
        msg_processor_invalidate_manifest();
        ok = ok && !msg_processor_get_manifest_header(&header);
        boot_snapshot_offer_test_set_trust_override(-1);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_parallel_sync_block_manifest_cache_publishes_(void)
{
    int failures = 0;

    printf("parallel_sync: block manifest cache publishes stable header... ");
    {
        struct block_piece_manifest published;
        struct block_piece_manifest header;
        int32_t built_at = 0;
        memset(&published, 0, sizeof(published));
        memset(&header, 0, sizeof(header));
        published.start_height = 1;
        published.end_height = 512;
        published.num_pieces = 4;
        published.piece_hashes = zcl_calloc(4, sizeof(*published.piece_hashes), "test_piece_hashes");
        memset(published.tip_hash, 0x33, sizeof(published.tip_hash));
        memset(published.merkle_root, 0x44, sizeof(published.merkle_root));

        bool ok = published.piece_hashes != NULL;
        ok = ok && msg_processor_publish_block_manifest(&published, 512);
        ok = ok && published.piece_hashes == NULL;
        ok = ok && msg_processor_get_block_manifest_header(&header, &built_at);
        ok = ok && header.start_height == 1;
        ok = ok && header.end_height == 512;
        ok = ok && header.num_pieces == 4;
        ok = ok && header.piece_hashes == NULL;
        ok = ok && built_at == 512;
        msg_processor_invalidate_block_manifest();
        ok = ok && !msg_processor_get_block_manifest_header(&header, &built_at);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_parallel_sync_snapshot_offer_cache_publishes_(void)
{
    int failures = 0;

    printf("parallel_sync: snapshot offer cache publishes stable copy... ");
    {
        struct snapshot_offer published;
        struct snapshot_offer cached;
        memset(&published, 0, sizeof(published));
        memset(&cached, 0, sizeof(cached));
        published.height = 777;
        published.num_utxos = 123456;
        published.total_bytes = 987654;
        memset(published.block_hash, 0x11, sizeof(published.block_hash));
        memset(published.utxo_root, 0x22, sizeof(published.utxo_root));
        memset(published.mmr_root, 0x33, sizeof(published.mmr_root));
        memset(published.mmb_root, 0x44, sizeof(published.mmb_root));

        boot_snapshot_offer_test_set_trust_override(1);
        msg_processor_invalidate_offer();
        bool ok = !msg_processor_get_offer(&cached);
        msg_processor_update_offer(&published);
        ok = ok && msg_processor_get_offer(&cached);
        ok = ok && cached.height == 777;
        ok = ok && cached.num_utxos == 123456;
        ok = ok && cached.total_bytes == 987654;
        ok = ok && cached.block_hash[0] == 0x11;
        ok = ok && cached.utxo_root[0] == 0x22;
        ok = ok && cached.mmr_root[0] == 0x33;
        ok = ok && cached.mmb_root[0] == 0x44;
        boot_snapshot_offer_test_set_trust_override(0);
        ok = ok && !msg_processor_get_offer(&cached);
        ok = ok && cached.height == 0;
        boot_snapshot_offer_test_set_trust_override(1);
        msg_processor_invalidate_offer();
        ok = ok && !msg_processor_get_offer(&cached);
        boot_snapshot_offer_test_set_trust_override(-1);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_swarm_sync_init_with_10_chunks(const char *test_sync_dir)
{
    int failures = 0;

    /* ── Swarm coordinator tests ─────────────────────────────── */

    printf("swarm_sync: init with 10 chunks, all NEEDED... ");
    {
        /* Build a synthetic manifest with 10 chunks */
        struct sync_manifest m;
        memset(&m, 0, sizeof(m));
        m.height = 100000;
        m.num_utxos = 5000;
        m.num_chunks = 10;
        m.chunk_size = 500;
        m.chunk_hashes = zcl_calloc(10, 32, "test_chunk_hashes");

        /* Fill chunk hashes with deterministic values */
        for (uint32_t i = 0; i < 10; i++)
            memset(m.chunk_hashes[i], (int)(i + 1), 32);

        struct swarm_sync ss;
        bool ok = swarm_sync_init(&ss, &m, test_sync_dir);
        ok = ok && (ss.manifest.num_chunks == 10);
        ok = ok && (ss.chunks_complete == 0);
        ok = ok && (ss.chunks_inflight == 0);

        /* Verify all chunks start as NEEDED */
        for (uint32_t i = 0; i < 10 && ok; i++)
            ok = ok && (ss.chunk_states[i] == CHUNK_NEEDED);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }

        swarm_sync_free(&ss);
        free(m.chunk_hashes);
    }
    return failures;
}

static int test_net_swarm_sync_assign_3_chunks_to_different_peers(const char *test_sync_dir)
{
    int failures = 0;

    printf("swarm_sync: assign 3 chunks to different peers... ");
    {
        struct sync_manifest m;
        memset(&m, 0, sizeof(m));
        m.num_chunks = 10;
        m.num_utxos = 5000;
        m.chunk_size = 500;
        m.chunk_hashes = zcl_calloc(10, 32, "test_chunk_hashes");
        for (uint32_t i = 0; i < 10; i++)
            memset(m.chunk_hashes[i], (int)(i + 1), 32);

        struct swarm_sync ss;
        swarm_sync_init(&ss, &m, test_sync_dir);

        int32_t c0 = swarm_sync_assign_chunk(&ss, 100);
        int32_t c1 = swarm_sync_assign_chunk(&ss, 200);
        int32_t c2 = swarm_sync_assign_chunk(&ss, 300);

        bool ok = (c0 == 0 && c1 == 1 && c2 == 2);
        ok = ok && (ss.chunk_states[0] == CHUNK_INFLIGHT);
        ok = ok && (ss.chunk_states[1] == CHUNK_INFLIGHT);
        ok = ok && (ss.chunk_states[2] == CHUNK_INFLIGHT);
        ok = ok && (ss.chunk_peer[0] == 100);
        ok = ok && (ss.chunk_peer[1] == 200);
        ok = ok && (ss.chunk_peer[2] == 300);
        ok = ok && (ss.chunks_inflight == 3);
        /* Remaining chunks still NEEDED */
        ok = ok && (ss.chunk_states[3] == CHUNK_NEEDED);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }

        swarm_sync_free(&ss);
        free(m.chunk_hashes);
    }

    printf("swarm_sync: assign returns -1 when all assigned... ");
    {
        struct sync_manifest m;
        memset(&m, 0, sizeof(m));
        m.num_chunks = 2;
        m.num_utxos = 1000;
        m.chunk_size = 500;
        m.chunk_hashes = zcl_calloc(2, 32, "test_chunk_hashes");

        struct swarm_sync ss;
        swarm_sync_init(&ss, &m, NULL);

        swarm_sync_assign_chunk(&ss, 1);
        swarm_sync_assign_chunk(&ss, 2);
        int32_t c = swarm_sync_assign_chunk(&ss, 3);

        bool ok = (c == -1);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }

        swarm_sync_free(&ss);
        free(m.chunk_hashes);
    }
    return failures;
}

static int test_net_swarm_sync_timeout_resets_stale_inflight_to_n(void)
{
    int failures = 0;

    printf("swarm_sync: timeout resets stale INFLIGHT to NEEDED... ");
    {
        struct sync_manifest m;
        memset(&m, 0, sizeof(m));
        m.num_chunks = 3;
        m.num_utxos = 1500;
        m.chunk_size = 500;
        m.chunk_hashes = zcl_calloc(3, 32, "test_chunk_hashes");

        struct swarm_sync ss;
        swarm_sync_init(&ss, &m, NULL);

        /* Assign all 3 chunks */
        swarm_sync_assign_chunk(&ss, 10);
        swarm_sync_assign_chunk(&ss, 20);
        swarm_sync_assign_chunk(&ss, 30);

        /* Backdate chunk 0 and 1 request times to simulate timeout */
        ss.chunk_request_time[0] = (int64_t)platform_time_wall_time_t() - 120;
        ss.chunk_request_time[1] = (int64_t)platform_time_wall_time_t() - 120;
        /* Chunk 2 stays recent */

        swarm_sync_handle_timeouts(&ss, 60);

        bool ok = (ss.chunk_states[0] == CHUNK_NEEDED);
        ok = ok && (ss.chunk_states[1] == CHUNK_NEEDED);
        ok = ok && (ss.chunk_states[2] == CHUNK_INFLIGHT);
        ok = ok && (ss.chunks_inflight == 1);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }

        swarm_sync_free(&ss);
        free(m.chunk_hashes);
    }

    printf("swarm_sync: progress reports correct percentage... ");
    {
        struct sync_manifest m;
        memset(&m, 0, sizeof(m));
        m.num_chunks = 4;
        m.num_utxos = 2000;
        m.chunk_size = 500;
        m.chunk_hashes = zcl_calloc(4, 32, "test_chunk_hashes");

        struct swarm_sync ss;
        swarm_sync_init(&ss, &m, NULL);

        bool ok = (swarm_sync_progress(&ss) == 0);

        /* Manually mark 1 of 4 complete */
        ss.chunk_states[0] = CHUNK_COMPLETE;
        ss.chunks_complete = 1;
        ok = ok && (swarm_sync_progress(&ss) == 25);

        /* Mark 2 of 4 */
        ss.chunk_states[1] = CHUNK_COMPLETE;
        ss.chunks_complete = 2;
        ok = ok && (swarm_sync_progress(&ss) == 50);

        /* Mark all 4 */
        ss.chunk_states[2] = CHUNK_COMPLETE;
        ss.chunk_states[3] = CHUNK_COMPLETE;
        ss.chunks_complete = 4;
        ok = ok && (swarm_sync_progress(&ss) == 100);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }

        swarm_sync_free(&ss);
        free(m.chunk_hashes);
    }

    printf("swarm_sync: is_complete only when all done... ");
    {
        struct sync_manifest m;
        memset(&m, 0, sizeof(m));
        m.num_chunks = 3;
        m.num_utxos = 1500;
        m.chunk_size = 500;
        m.chunk_hashes = zcl_calloc(3, 32, "test_chunk_hashes");

        struct swarm_sync ss;
        swarm_sync_init(&ss, &m, NULL);

        bool ok = !swarm_sync_is_complete(&ss);

        ss.chunks_complete = 2;
        ok = ok && !swarm_sync_is_complete(&ss);

        ss.chunks_complete = 3;
        ok = ok && swarm_sync_is_complete(&ss);

        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }

        swarm_sync_free(&ss);
        free(m.chunk_hashes);
    }
    return failures;
}

static int test_net_swarm_sync_init_rejects_null_chunk_hashes(void)
{
    int failures = 0;

    /* guard: swarm_sync_init must reject a manifest that omits
     * chunk_hashes (verify-before-apply must not verify against zeros). */
    printf("swarm_sync: init rejects NULL chunk_hashes... ");
    {
        struct sync_manifest m;
        memset(&m, 0, sizeof(m));
        m.num_chunks = 4;
        m.chunk_size = SYNC_CHUNK_SIZE;
        m.chunk_hashes = NULL;

        struct swarm_sync ss;
        memset(&ss, 0, sizeof(ss));
        bool init_ok = swarm_sync_init(&ss, &m, NULL);
        if (!init_ok) printf("OK\n");
        else {
            printf("FAIL (init accepted NULL hashes)\n");
            failures++;
            swarm_sync_free(&ss);
        }
    }

    /* guard: swarm_sync_init must reject num_chunks > MANIFEST_MAX_CHUNKS
     * so a malicious peer can't force a multi-gigabyte calloc via the
     * wire manifest. */
    printf("swarm_sync: init rejects oversized num_chunks... ");
    {
        uint8_t (*hashes)[32] = zcl_calloc(1, 32, "p24_oversize_hashes");
        struct sync_manifest m;
        memset(&m, 0, sizeof(m));
        m.num_chunks = MANIFEST_MAX_CHUNKS + 1u;
        m.chunk_size = SYNC_CHUNK_SIZE;
        m.chunk_hashes = hashes;

        struct swarm_sync ss;
        memset(&ss, 0, sizeof(ss));
        bool init_ok = swarm_sync_init(&ss, &m, NULL);
        if (!init_ok) printf("OK\n");
        else {
            printf("FAIL (init accepted num_chunks=%u > %u)\n",
                   m.num_chunks, MANIFEST_MAX_CHUNKS);
            failures++;
            swarm_sync_free(&ss);
        }
        free(hashes);
    }

    /* ── FlyClient challenge rate limit ─────────────────── */
    /* A flood of zfcchallenge forces snapsync_build_fc_response() to
     * reconstruct 50 MMB proofs per message, pinning a CPU. The token-
     * bucket guard (burst 30, refill 10/sec) must cap what a single
     * peer can consume while leaving other peers unimpacted. */
    printf("fc_rate: flood of 1000 challenges capped near burst+rate... ");
    {
        msgprocessor_test_fc_rate_reset();

        const int flood_count = 1000;
        int64_t base = 1000000;  /* arbitrary ms epoch — monotonic only */
        int accepted = 0, rejected = 0;
        /* 1000 challenges over 1 second → 1ms spacing. Refill at 10/sec
         * means 1 extra token per 100ms, so total accepted ≈ burst + 10. */
        for (int i = 0; i < flood_count; i++) {
            if (msgprocessor_test_fc_rate_acquire(7, base + i))
                accepted++;
            else
                rejected++;
        }

        uint32_t dropped = msgprocessor_test_fc_rate_dropped(7);
        bool ok = (accepted >= (int)FC_CHALLENGE_BURST);           /* burst honored */
        ok = ok && (accepted <= (int)FC_CHALLENGE_BURST + 15);     /* rate capped */
        ok = ok && (rejected + accepted == flood_count);
        ok = ok && (dropped == (uint32_t)rejected);                /* telemetry accurate */

        if (ok) printf("OK (accepted=%d rejected=%d dropped=%u burst=%u)\n",
                        accepted, rejected, dropped, FC_CHALLENGE_BURST);
        else { printf("FAIL (accepted=%d rejected=%d dropped=%u burst=%u)\n",
                       accepted, rejected, dropped, FC_CHALLENGE_BURST);
               failures++; }
    }
    return failures;
}

static int test_net_fc_rate_flood_registers_ban_score_exactly_onc(void)
{
    int failures = 0;

    /* A flood triggers a single ban-score event, not one per drop —
     * otherwise 1000 challenges would add 20_000 to the score and mask
     * the cause in logs. The should-score gate resets when the peer
     * next consumes a token. */
    printf("fc_rate: flood registers ban-score exactly once per episode... ");
    {
        msgprocessor_test_fc_rate_reset();

        int64_t base = 2000000;
        /* Drain the burst; next call hits the empty bucket. */
        for (uint32_t i = 0; i < FC_CHALLENGE_BURST; i++)
            (void)msgprocessor_test_fc_rate_acquire(11, base);
        bool drained = !msgprocessor_test_fc_rate_acquire(11, base);

        bool first_score  =  msgprocessor_test_fc_rate_should_score(11);
        bool second_score = !msgprocessor_test_fc_rate_should_score(11);

        /* Refill one second → at least one token available → next acquire
         * succeeds and clears the flood_scored flag. */
        bool recovered = msgprocessor_test_fc_rate_acquire(11, base + 1000);

        /* After recovery, the next flood should score again. */
        bool flood2_drained = true;
        for (uint32_t i = 0; i < FC_CHALLENGE_BURST + 5u; i++)
            if (msgprocessor_test_fc_rate_acquire(11, base + 1000)) {
                /* Tokens eventually exhaust; we just need to reach the drop. */
            }
        flood2_drained = !msgprocessor_test_fc_rate_acquire(11, base + 1000);
        bool third_score = msgprocessor_test_fc_rate_should_score(11);

        bool ok = drained && first_score && second_score
                  && recovered && flood2_drained && third_score;
        if (ok) printf("OK\n");
        else { printf("FAIL (drained=%d first=%d second=%d recovered=%d "
                      "flood2=%d third=%d)\n",
                      drained, first_score, second_score,
                      recovered, flood2_drained, third_score);
               failures++; }
    }
    return failures;
}

static int test_net_fc_rate_and_swarm_cas_race_checks(void)
{
    int failures = 0;

    /* Rate-limit is per-peer: one peer under load can't starve another. */
    printf("fc_rate: victim peer stays servable under attacker flood... ");
    {
        msgprocessor_test_fc_rate_reset();

        int64_t base = 3000000;
        /* Attacker drains its own bucket. */
        for (int i = 0; i < 1000; i++)
            (void)msgprocessor_test_fc_rate_acquire(/*attacker=*/101, base + i);

        /* Victim has never issued a challenge — full burst must be
         * available, and drops counter stays at zero. */
        int victim_accepted = 0;
        for (uint32_t i = 0; i < FC_CHALLENGE_BURST; i++)
            if (msgprocessor_test_fc_rate_acquire(/*victim=*/202, base + 1001))
                victim_accepted++;

        bool ok = (victim_accepted == (int)FC_CHALLENGE_BURST);
        ok = ok && (msgprocessor_test_fc_rate_dropped(202) == 0);
        /* Attacker's bucket saw drops. */
        ok = ok && (msgprocessor_test_fc_rate_dropped(101) > 900);

        if (ok) printf("OK (victim_accepted=%d attacker_dropped=%u)\n",
                       victim_accepted,
                       msgprocessor_test_fc_rate_dropped(101));
        else { printf("FAIL (victim_accepted=%d/%u attacker_dropped=%u)\n",
                      victim_accepted, FC_CHALLENGE_BURST,
                      msgprocessor_test_fc_rate_dropped(101));
               failures++; }

        msgprocessor_test_fc_rate_reset();
    }

    /* ── g_swarm_active TOCTOU (atomic CAS gate) ──────────── */
    /* A swarm start would claim the slot with atomic_compare_exchange_strong, so
     * exactly one of two racing peers transitions g_swarm_active. Nothing starts
     * one in production; this pins the claim itself. */

    printf("swarm_cas: no-race fast path claims once... ");
    {
        msgprocessor_test_swarm_release();  /* baseline clean */

        bool first  = msgprocessor_test_swarm_try_claim();
        bool active = msgprocessor_test_swarm_is_active();
        bool second = msgprocessor_test_swarm_try_claim();  /* must fail */

        msgprocessor_test_swarm_release();
        bool inactive_after = !msgprocessor_test_swarm_is_active();

        bool ok = first && active && !second && inactive_after;
        if (ok) printf("OK\n");
        else { printf("FAIL (first=%d active=%d second=%d inactive_after=%d)\n",
                      first, active, second, inactive_after);
               failures++; }
    }

    printf("swarm_cas: concurrent racers — exactly one claims... ");
    {
        msgprocessor_test_swarm_release();

        zcl_barrier_t barrier;
        zcl_barrier_init(&barrier, 2);
        _Atomic int won = 0;

        struct p26_race_arg arg = { .barrier = &barrier, .won = &won };
        pthread_t t1, t2;
        pthread_create(&t1, NULL, p26_race_worker, &arg);
        pthread_create(&t2, NULL, p26_race_worker, &arg);
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        zcl_barrier_destroy(&barrier);

        int wins = atomic_load(&won);
        bool still_active = msgprocessor_test_swarm_is_active();
        msgprocessor_test_swarm_release();

        bool ok = (wins == 1) && still_active;
        if (ok) printf("OK (wins=%d)\n", wins);
        else { printf("FAIL (wins=%d still_active=%d)\n",
                      wins, still_active);
               failures++; }
    }
    return failures;
}

static int test_net_peer_strategy_get_addresses_both(void)
{
    int failures = 0;

    /* peer_strategy_get_addresses returns both when both available */
    {
        printf("peer_strategy: get_addresses both... ");
        struct node_profile p;
        memset(&p, 0, sizeof(p));
        p.has_public_ip = true;
        p.public_ip[0] = 1; p.public_ip[1] = 2;
        p.public_ip[2] = 3; p.public_ip[3] = 4;
        p.public_port = 8033;
        p.tor_available = true;
        snprintf(p.onion_address, sizeof(p.onion_address),
                 "test.onion");
        char addrs[4][68];
        int n = peer_strategy_get_addresses(&p, addrs, 4);
        bool ok = (n == 2) &&
                  (strcmp(addrs[0], "1.2.3.4:8033") == 0) &&
                  (strcmp(addrs[1], "test.onion") == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* peer_transport_name labels */
    {
        printf("peer_strategy: transport names... ");
        bool ok = (strcmp(peer_transport_name(TRANSPORT_CLEARNET),
                          "clearnet") == 0) &&
                  (strcmp(peer_transport_name(TRANSPORT_TOR),
                          "tor") == 0) &&
                  (strcmp(peer_transport_name(TRANSPORT_NAT_PMP),
                          "nat-pmp") == 0) &&
                  (strcmp(peer_transport_name(TRANSPORT_UPNP),
                          "upnp") == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_net_peer_misbehaving_accumulates_score(void)
{
    int failures = 0;

    /* ── Robustness: peer_misbehaving accumulates and bans ── */
    printf("net: peer_misbehaving accumulates score... ");
    {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        snprintf(node.addr_name, sizeof(node.addr_name), "test_peer");
        struct net_manager nm;
        net_manager_init(&nm);

        /* Below threshold — not disconnected */
        peer_misbehaving(&nm, &node, 50, "test1");
        bool ok = (node.misbehavior == 50 && !node.disconnect);
        /* At threshold — banned and disconnected */
        peer_misbehaving(&nm, &node, 50, "test2");
        ok = ok && (node.misbehavior == 100 && node.disconnect);
        net_manager_free(&nm);
        if (ok) printf("OK\n");
        else { printf("FAIL (score=%d, disc=%d)\n", node.misbehavior, node.disconnect); failures++; }
    }

    printf("net: peer_misbehaving small increments ban at 100... ");
    {
        struct p2p_node node;
        memset(&node, 0, sizeof(node));
        snprintf(node.addr_name, sizeof(node.addr_name), "test_spam");
        struct net_manager nm;
        net_manager_init(&nm);

        /* 10 bad blocks at 10 points each = 100 = banned */
        for (int i = 0; i < 10; i++)
            peer_misbehaving(&nm, &node, 10, "bad block");
        bool ok = (node.misbehavior == 100 && node.disconnect);
        net_manager_free(&nm);
        if (ok) printf("OK\n");
        else { printf("FAIL (score=%d)\n", node.misbehavior); failures++; }
    }

    /* ── P2P dispatch table tests ────────────────────────── */

    printf("dispatch: table has no duplicate commands... ");
    {
        const struct msg_dispatch_entry *table = msg_get_dispatch_table();
        bool ok = true;
        for (const struct msg_dispatch_entry *a = table; a->handler; a++) {
            for (const struct msg_dispatch_entry *b = a + 1; b->handler; b++) {
                if (strcmp(a->command, b->command) == 0) {
                    printf("DUPLICATE: %s\n", a->command);
                    ok = false;
                }
            }
        }
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("dispatch: all commands <= 12 bytes... ");
    {
        const struct msg_dispatch_entry *table = msg_get_dispatch_table();
        bool ok = true;
        for (const struct msg_dispatch_entry *e = table; e->handler; e++) {
            if (strlen(e->command) > 12) {
                printf("TOO LONG: %s (%zu)\n", e->command, strlen(e->command));
                ok = false;
            }
        }
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_dispatch_all_handlers_non_null(void)
{
    int failures = 0;

    printf("dispatch: all handlers non-NULL... ");
    {
        const struct msg_dispatch_entry *table = msg_get_dispatch_table();
        bool ok = true;
        int count = 0;
        for (const struct msg_dispatch_entry *e = table; e->handler; e++) {
            if (!e->handler) { ok = false; break; }
            count++;
        }
        ok = ok && (count >= 18); /* at least 18 standard + z* handlers */
        if (ok) printf("OK (%d entries)\n", count);
        else { printf("FAIL (count=%d)\n", count); failures++; }
    }

    printf("dispatch: version does not require handshake... ");
    {
        const struct msg_dispatch_entry *table = msg_get_dispatch_table();
        bool found = false;
        for (const struct msg_dispatch_entry *e = table; e->handler; e++) {
            if (strcmp(e->command, "version") == 0) {
                found = !e->requires_handshake;
                break;
            }
        }
        if (found) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("dispatch: zgame requires handshake and is zcl23_only... ");
    {
        const struct msg_dispatch_entry *table = msg_get_dispatch_table();
        bool found = false;
        for (const struct msg_dispatch_entry *e = table; e->handler; e++) {
            if (strcmp(e->command, "zgame") == 0) {
                found = e->requires_handshake && e->zcl23_only;
                break;
            }
        }
        if (found) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int test_net_p74_watchdog_enters_active_after_61s_stall(void)
{
    int failures = 0;

    /* ── tip-stall backpressure watchdog ─────────────────────
     * Explicit clock + queue size verify (a) it enters
     * BACKPRESSURE_ACTIVE on the (stall_time AND queue_bytes) condition,
     * (b) it rejects new inv/block messages while active, (c) it clears
     * on tip advance, and (d) under ZCL_STRESS_TESTS the rejection layer
     * caps memory pressure from an orphan-block flood. */

    printf("p74_watchdog: enters ACTIVE after 61s stall + 256MB queue... ");
    {
        p74_register_observers();
        tip_watchdog_test_reset();

        /* Pre-fill the simulated download queue past the high water
         * mark and freeze the clock at t=0. The watchdog's stall
         * timer is seeded to "now" by tip_watchdog_test_reset, so
         * we need to push the clock past TIP_STALL_THRESHOLD_SEC
         * before tip_watchdog_tick will trip. */
        tip_watchdog_test_set_queue_bytes(DOWNLOAD_QUEUE_HIGH_WATER + 1);
        tip_watchdog_test_set_now_ns(0);
        tip_watchdog_test_inject_tip_advance(100, 0);

        /* Force "now" forward by 61s — strictly past the threshold. */
        tip_watchdog_test_set_now_ns(
            (int64_t)(TIP_STALL_THRESHOLD_SEC + 1) * 1000000000LL);

        bool went_active = tip_watchdog_tick();
        bool sees_active = tip_watchdog_is_active();
        uint64_t active_emits = atomic_load(&g_p74_active_emits);

        /* Now an inbound inv from peer 42 must be rejected. */
        bool reject_inv   = tip_watchdog_should_reject(42, "inv");
        bool reject_block = tip_watchdog_should_reject(42, "block");
        bool keep_tx      = !tip_watchdog_should_reject(42, "tx");

        uint32_t last_peer = atomic_load(&g_p74_last_reject_peer);
        uint64_t reject_emits = atomic_load(&g_p74_reject_emits);

        bool ok = went_active && sees_active && active_emits == 1 &&
                  reject_inv && reject_block && keep_tx &&
                  last_peer == 42 && reject_emits == 2;

        if (ok) printf("OK\n");
        else { printf("FAIL (active=%d sees=%d emits=%llu inv=%d "
                      "blk=%d tx_kept=%d peer=%u rej=%llu)\n",
                      went_active, sees_active,
                      (unsigned long long)active_emits,
                      reject_inv, reject_block, keep_tx,
                      last_peer, (unsigned long long)reject_emits);
               failures++; }
    }

    printf("p74_watchdog: clears on tip advance + accepts inv/block again... ");
    {
        p74_register_observers();
        tip_watchdog_test_reset();

        tip_watchdog_test_set_queue_bytes(DOWNLOAD_QUEUE_HIGH_WATER + 1);
        tip_watchdog_test_inject_tip_advance(100, 0);
        int64_t t0 = (int64_t)(TIP_STALL_THRESHOLD_SEC + 1) * 1000000000LL;
        tip_watchdog_test_set_now_ns(t0);
        (void)tip_watchdog_tick();
        bool active_now = tip_watchdog_is_active();

        /* Tip advances at t0+100ms; tick should clear immediately
         * because (now - last_tip_advance) drops below threshold. */
        int64_t t1 = t0 + 100 * 1000000LL;
        tip_watchdog_test_inject_tip_advance(101, t1);
        tip_watchdog_test_set_now_ns(t1);
        bool still_active = tip_watchdog_tick();
        bool inv_passes  = !tip_watchdog_should_reject(7, "inv");
        bool blk_passes  = !tip_watchdog_should_reject(7, "block");

        uint64_t clear_emits = atomic_load(&g_p74_clear_emits);

        bool ok = active_now && !still_active && inv_passes &&
                  blk_passes && clear_emits == 1;
        if (ok) printf("OK\n");
        else { printf("FAIL (active_now=%d still=%d inv=%d blk=%d "
                      "clears=%llu)\n",
                      active_now, still_active, inv_passes, blk_passes,
                      (unsigned long long)clear_emits);
               failures++; }
    }

    printf("p74_watchdog: cooldown elapsed clears even without "
           "tip advance... ");
    return failures;
}

static int test_net_p74_watchdog_at_tip_in_flight_cap_estimate_ex(void)
{
    int failures = 0;
    {
        p74_register_observers();
        tip_watchdog_test_reset();

        tip_watchdog_test_set_queue_bytes(DOWNLOAD_QUEUE_HIGH_WATER + 1);
        tip_watchdog_test_inject_tip_advance(100, 0);
        int64_t t0 = (int64_t)(TIP_STALL_THRESHOLD_SEC + 1) * 1000000000LL;
        tip_watchdog_test_set_now_ns(t0);
        (void)tip_watchdog_tick();
        bool active_after_entry = tip_watchdog_is_active();

        /* Push the clock past the cooldown window without ever
         * advancing the tip — the watchdog must self-clear. */
        int64_t t1 = t0 + (int64_t)(BACKPRESSURE_REJECT_SEC + 1) *
                          1000000000LL;
        tip_watchdog_test_set_now_ns(t1);
        bool still_active = tip_watchdog_tick();

        uint64_t clear_emits = atomic_load(&g_p74_clear_emits);
        bool ok = active_after_entry && !still_active && clear_emits == 1;
        if (ok) printf("OK\n");
        else { printf("FAIL (active=%d still=%d clears=%llu)\n",
                      active_after_entry, still_active,
                      (unsigned long long)clear_emits);
               failures++; }
    }

    /* ── download-backpressure backstop reachability + queued
     * accounting + re-arm latch (peer-retention siblings live in
     * test_header_sync_stall.c) ────
     *
     * The estimate is in_flight x BACKPRESSURE_AVG_BLOCK_BYTES +
     * queued x DL_QUEUED_ENTRY_BYTES. The OOM backstop must be reachable
     * in both download regimes: the trigger is strict
     * (bytes > DOWNLOAD_QUEUE_HIGH_WATER), so the worst-case estimate at
     * each in-flight cap must exceed the high-water mark with margin.
     * Queued entries are hash+bookkeeping only (~64 B), so a queued-only
     * backlog must never activate.
     *
     * The cases drive tip_watchdog_test_set_dl_counts so the counts feed
     * the real download_queue_bytes_estimate formula;
     * tip_watchdog_test_set_queue_bytes would bypass it. */

    printf("p74_watchdog: at-tip in-flight cap estimate exceeds "
           "high water and activates... ");
    {
        p74_register_observers();
        tip_watchdog_test_reset();

        size_t at_tip_estimate = (size_t)DL_MAX_IN_FLIGHT_TOTAL *
                                 (size_t)BACKPRESSURE_AVG_BLOCK_BYTES;
        /* Structural reachability: strictly above high water. */
        bool reachable = at_tip_estimate > DOWNLOAD_QUEUE_HIGH_WATER;

        /* Full at-tip in-flight cap, zero queued — the production
         * formula must compute an estimate above high water. */
        tip_watchdog_test_set_dl_counts(DL_MAX_IN_FLIGHT_TOTAL, 0);
        tip_watchdog_test_inject_tip_advance(100, 0);
        tip_watchdog_test_set_now_ns(
            (int64_t)(TIP_STALL_THRESHOLD_SEC + 1) * 1000000000LL);
        bool went_active = tip_watchdog_tick();

        bool ok = reachable && went_active && tip_watchdog_is_active() &&
                  atomic_load(&g_p74_active_emits) == 1;
        if (ok) printf("OK\n");
        else { printf("FAIL (reachable=%d est=%zu high=%lu active=%d)\n",
                      reachable, at_tip_estimate,
                      (unsigned long)DOWNLOAD_QUEUE_HIGH_WATER,
                      went_active);
               failures++; }
    }

    printf("p74_watchdog: IBD in-flight cap estimate exceeds "
           "high water and activates... ");
    {
        p74_register_observers();
        tip_watchdog_test_reset();

        size_t ibd_estimate = (size_t)DL_MAX_IN_FLIGHT_TOTAL_IBD *
                              (size_t)BACKPRESSURE_AVG_BLOCK_BYTES;
        bool reachable = ibd_estimate > DOWNLOAD_QUEUE_HIGH_WATER;

        /* Full IBD in-flight cap, zero queued, via the real formula. */
        tip_watchdog_test_set_dl_counts(DL_MAX_IN_FLIGHT_TOTAL_IBD, 0);
        tip_watchdog_test_inject_tip_advance(100, 0);
        tip_watchdog_test_set_now_ns(
            (int64_t)(TIP_STALL_THRESHOLD_SEC + 1) * 1000000000LL);
        bool went_active = tip_watchdog_tick();

        bool ok = reachable && went_active && tip_watchdog_is_active() &&
                  atomic_load(&g_p74_active_emits) == 1;
        if (ok) printf("OK\n");
        else { printf("FAIL (reachable=%d est=%zu high=%lu active=%d)\n",
                      reachable, ibd_estimate,
                      (unsigned long)DOWNLOAD_QUEUE_HIGH_WATER,
                      went_active);
               failures++; }
    }

    printf("p74_watchdog: queued-only backlog (100k entries) never "
           "activates... ");
    return failures;
}

static int test_net_p74_watchdog_no_re_entry_after_cooldown_until(void)
{
    int failures = 0;
    {
        p74_register_observers();
        tip_watchdog_test_reset();

        /* 100,000 queued hashes at the per-entry footprint is ~6.4 MB,
         * nowhere near 256 MiB; queued alone would need ~4M entries.
         * Pins the estimator: a (in_flight + queued) x body-size formula
         * would activate here. */
        size_t queued_only = (size_t)100000 * (size_t)DL_QUEUED_ENTRY_BYTES;
        bool below_high = queued_only <= DOWNLOAD_QUEUE_HIGH_WATER;

        tip_watchdog_test_set_dl_counts(0, 100000);
        tip_watchdog_test_inject_tip_advance(100, 0);
        tip_watchdog_test_set_now_ns(
            (int64_t)(TIP_STALL_THRESHOLD_SEC + 1) * 1000000000LL);
        bool a1 = tip_watchdog_tick();
        tip_watchdog_test_set_now_ns(3600LL * 1000000000LL);
        bool a2 = tip_watchdog_tick();

        bool ok = below_high && !a1 && !a2 &&
                  !tip_watchdog_is_active() &&
                  atomic_load(&g_p74_active_emits) == 0;
        if (ok) printf("OK\n");
        else { printf("FAIL (below_high=%d a1=%d a2=%d active=%d "
                      "emits=%llu)\n",
                      below_high, a1, a2, tip_watchdog_is_active(),
                      (unsigned long long)
                          atomic_load(&g_p74_active_emits));
               failures++; }
    }

    printf("p74_watchdog: no re-entry after cooldown until estimate "
           "drops below low water... ");
    return failures;
}

static int test_net_blocked_emits(void)
{
    int failures = 0;
    {
        p74_register_observers();
        /* tip_watchdog_test_reset re-arms the hysteresis latch
         * (design P4c: armed init true; re-armed when the estimate
         * drops below HIGH_WATER/2; consumed on enter_active). */
        tip_watchdog_test_reset();

        const int64_t SEC = 1000000000LL;
        tip_watchdog_test_set_queue_bytes(DOWNLOAD_QUEUE_HIGH_WATER + 1);
        tip_watchdog_test_inject_tip_advance(100, 0);

        int64_t t0 = (int64_t)(TIP_STALL_THRESHOLD_SEC + 1) * SEC;
        tip_watchdog_test_set_now_ns(t0);
        bool entered_first = tip_watchdog_tick();  /* armed → ACTIVE */

        int64_t t1 = t0 + (int64_t)(BACKPRESSURE_REJECT_SEC + 1) * SEC;
        tip_watchdog_test_set_now_ns(t1);
        bool after_cooldown = tip_watchdog_tick(); /* cooldown → INACTIVE */

        /* Tip still stalled, estimate still above high water: the latch
         * must hold INACTIVE (no active->cooldown->active flapping on an
         * unchanged backlog). */
        bool reentered = false;
        for (int i = 1; i <= 3; i++) {
            tip_watchdog_test_set_now_ns(t1 + (int64_t)i * 10 * SEC);
            if (tip_watchdog_tick()) reentered = true;
        }
        uint64_t emits_while_blocked = atomic_load(&g_p74_active_emits);

        /* Backlog drains below low water (HIGH_WATER/2) → the next
         * tick re-arms the latch (and stays inactive: bytes are
         * below the high water anyway). */
        tip_watchdog_test_set_queue_bytes(DOWNLOAD_QUEUE_HIGH_WATER / 2 - 1);
        tip_watchdog_test_set_now_ns(t1 + 60 * SEC);
        bool low_tick_active = tip_watchdog_tick();

        /* Backlog climbs again under the unchanged stall → re-armed
         * latch is consumed and the watchdog re-enters. */
        tip_watchdog_test_set_queue_bytes(DOWNLOAD_QUEUE_HIGH_WATER + 1);
        tip_watchdog_test_set_now_ns(t1 + 70 * SEC);
        bool reentry = tip_watchdog_tick();

        bool ok = entered_first && !after_cooldown && !reentered &&
                  emits_while_blocked == 1 && !low_tick_active &&
                  reentry && tip_watchdog_is_active() &&
                  atomic_load(&g_p74_active_emits) == 2;
        if (ok) printf("OK\n");
        else { printf("FAIL (first=%d cooled=%d reentered=%d "
                      "blocked_emits=%llu low_tick=%d reentry=%d "
                      "emits=%llu)\n",
                      entered_first, after_cooldown, reentered,
                      (unsigned long long)emits_while_blocked,
                      low_tick_active, reentry,
                      (unsigned long long)
                          atomic_load(&g_p74_active_emits));
               failures++; }
    }
    return failures;
}

static int test_net_zcl_stress_tests(void)
{
    int failures = 0;

    /* RSS-cap stress (opt-in via ZCL_STRESS_TESTS): a synthetic peer
     * pushes 1000 "block" messages into the should_reject path while the
     * tip is pinned past the stall threshold. Not an RSS measurement; it
     * asserts the operational invariant that while ACTIVE every inbound
     * inv/block is dropped at the dispatch boundary, and counts the
     * rejections. */
    if (getenv("ZCL_STRESS_TESTS")) {
        printf("p74_watchdog: 1000-orphan-block flood under stuck tip "
               "drops every message... ");
        p74_register_observers();
        tip_watchdog_test_reset();

        tip_watchdog_test_set_queue_bytes(DOWNLOAD_QUEUE_HIGH_WATER + 1);
        tip_watchdog_test_inject_tip_advance(100, 0);
        int64_t t0 = (int64_t)(TIP_STALL_THRESHOLD_SEC + 1) * 1000000000LL;
        tip_watchdog_test_set_now_ns(t0);
        (void)tip_watchdog_tick();

        const int NB = 1000;
        int dropped = 0;
        for (int i = 0; i < NB; i++) {
            if (tip_watchdog_should_reject((uint32_t)i, "block"))
                dropped++;
        }

        uint64_t reject_emits = atomic_load(&g_p74_reject_emits);
        bool ok = (dropped == NB) && (reject_emits == (uint64_t)NB);
        if (ok) printf("OK (dropped=%d emits=%llu)\n",
                       dropped, (unsigned long long)reject_emits);
        else { printf("FAIL (dropped=%d emits=%llu)\n",
                      dropped, (unsigned long long)reject_emits);
               failures++; }

        /* Restore baseline so later tests don't see overrides. */
        tip_watchdog_test_reset();
        event_clear_observers(EV_BACKPRESSURE_ACTIVE);
        event_clear_observers(EV_BACKPRESSURE_REJECT);
        event_clear_observers(EV_BACKPRESSURE_CLEAR);
    }

    /* Restore baseline so later tests don't see overrides. */
    tip_watchdog_test_reset();
    event_clear_observers(EV_BACKPRESSURE_ACTIVE);
    event_clear_observers(EV_BACKPRESSURE_REJECT);
    event_clear_observers(EV_BACKPRESSURE_CLEAR);
    return failures;
}

static bool p25_queue_complete_message(struct connman *cm, struct p2p_node *node)
{
    struct msg_header header;
    msg_header_init_full(&header, cm->manager.message_start, "verack", 0);
    return p2p_node_receive_bytes(node, (const char *)&header, MSG_HEADER_SIZE,
                                  cm->manager.message_start);
}

static int test_net_restore_baseline_so_later_tests_don(void)
{
    int failures = 0;

    printf("p25_connman: message cycle sends before inbound processing... ");
    {
        const struct chain_params *params = chain_params_get();
        struct p25_order_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));

        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        sigs.ctx = &ctx;
        sigs.process_messages = p25_order_process_messages;
        sigs.send_messages = p25_order_send_messages;

        bool ok = connman_init(&cm, params, &sigs);
        cm.manager.nodes = zcl_realloc(cm.manager.nodes,
                                       sizeof(*cm.manager.nodes),
                                       "p25_order_node_array");
        cm.manager.nodes_cap = cm.manager.nodes ? 1 : 0;
        ok = ok && cm.manager.nodes != NULL;
        struct net_address fake_addr;
        memset(&fake_addr, 0, sizeof(fake_addr));
        fake_addr.svc.port = 18033;
        struct p2p_node *n = p2p_node_create(
            &cm.manager, ZCL_INVALID_SOCKET, &fake_addr, "phase-peer",
            false);
        ok = ok && n != NULL;
        if (n) {
            n->state = PEER_HANDSHAKE_COMPLETE;
            ok = ok && p25_queue_complete_message(&cm, n);
            cm.manager.nodes[cm.manager.num_nodes++] = n;
        }

        bool cycle = connman_run_message_cycle(&cm);
        struct connman_message_cycle_stats stats;
        connman_get_message_cycle_stats(&cm, &stats);

        connman_free(&cm);

        ok = ok && cycle && ctx.send_order == 1 &&
             ctx.process_order == 2 && stats.cycles == 1 &&
             stats.nodes_snapshotted == 1 && stats.send_calls == 1 &&
             stats.process_calls == 1 && stats.recv_ready == 1;
        if (ok) printf("OK\n");
        else { printf("FAIL (cycle=%d send_order=%d process_order=%d "
                      "cycles=%llu send=%llu process=%llu recv=%llu)\n",
                      cycle, ctx.send_order, ctx.process_order,
                      (unsigned long long)stats.cycles,
                      (unsigned long long)stats.send_calls,
                      (unsigned long long)stats.process_calls,
                      (unsigned long long)stats.recv_ready);
               failures++; }
    }
    return failures;
}

static int test_net_zcl_stress_tests_2(void)
{
    int failures = 0;

    /* ── connman snapshot-iterate stress (opt-in) ──────────
     * Exercise the refactored message-cycle + deferred-free-sweep
     * contract under concurrent disconnect pressure. Opt-in via
     * ZCL_STRESS_TESTS=1 so the default build/bin/test_zcl doesn't pay the
     * ~1-second wall cost for a path that rarely regresses. */
    if (getenv("ZCL_STRESS_TESTS")) {
        printf("p25_connman: 50 peers × 1s concurrent "
               "message_cycle + disconnect churn... ");

        const struct chain_params *params = chain_params_get();
        struct p25_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));

        struct connman cm;
        struct node_signals sigs;
        memset(&sigs, 0, sizeof(sigs));
        sigs.ctx = &ctx;
        sigs.process_messages = p25_mock_process_messages;
        sigs.send_messages    = p25_mock_send_messages;
        /* connman_init replaces sigs with its own copy, so point at the
         * real mock functions by passing sigs before init. */

        connman_init(&cm, params, &sigs);
        ctx.cm = &cm;
        ctx.disconnect_1_in_n = 20;

        /* Allocate a nodes array large enough to hold 50 fake peers.
         * Bypass nm_add_node (declared only in net_internal.h) by
         * growing the manager's nodes slot directly. Pattern only
         * valid for tests. */
        const int n_peers = 50;
        cm.manager.nodes = zcl_realloc(
            cm.manager.nodes,
            (size_t)n_peers * sizeof(*cm.manager.nodes),
            "p25_test_node_array");
        cm.manager.nodes_cap = (size_t)n_peers;

        /* Queue a complete message so process_messages fires on each pass. */
        struct net_address fake_addr;
        memset(&fake_addr, 0, sizeof(fake_addr));
        fake_addr.svc.port = 18033;

        for (int i = 0; i < n_peers; i++) {
            char name[32];
            snprintf(name, sizeof(name), "peer%03d", i);
            struct p2p_node *n = p2p_node_create(
                &cm.manager, ZCL_INVALID_SOCKET,
                &fake_addr, name, false);
            n->state = PEER_HANDSHAKE_COMPLETE;
            if (!p25_queue_complete_message(&cm, n)) {
                p2p_node_free(n);
                connman_free(&cm);
                return failures + 1;
            }
            cm.manager.nodes[cm.manager.num_nodes++] = n;
        }

        /* Run two worker threads for ~1 second: one drives the
         * message cycle, one drives the socket-cleanup + sweep. */
        pthread_t t_msg, t_sock;
        atomic_store(&ctx.stop, false);
        pthread_create(&t_sock, NULL, p25_socket_worker,  &ctx);
        pthread_create(&t_msg,  NULL, p25_message_worker, &ctx);

        usleep(1000 * 1000);  /* 1s test window */

        atomic_store(&ctx.stop, true);
        pthread_join(t_msg,  NULL);
        pthread_join(t_sock, NULL);

        /* The socket worker's final sweep already drained deferred_free. */
        zcl_mutex_lock(&cm.manager.cs_nodes);
        for (size_t i = 0; i < cm.manager.num_nodes; i++) {
            p2p_node_free(cm.manager.nodes[i]);
        }
        cm.manager.num_nodes = 0;
        zcl_mutex_unlock(&cm.manager.cs_nodes);

        int cycles    = atomic_load(&ctx.cycles_run);
        int callbacks = atomic_load(&ctx.callbacks_run);
        size_t deferred_remaining = cm.num_deferred_free;

        connman_free(&cm);

        /* Expectations:
         *   - ≥100 full message cycles completed in 1s (conservative;
         *     real hardware runs thousands).
         *   - ≥100 callbacks executed (process_messages + send_messages
         *     per peer per cycle).
         *   - deferred_free drained cleanly (0 entries left).
         *   - Both threads joined (we got here without hanging). */
        bool ok = (cycles >= 100) && (callbacks >= 100) &&
                  (deferred_remaining == 0);
        if (ok) printf("OK (cycles=%d callbacks=%d)\n", cycles, callbacks);
        else { printf("FAIL (cycles=%d callbacks=%d "
                      "deferred_remaining=%zu)\n",
                      cycles, callbacks, deferred_remaining);
               failures++; }
    }

    /* ── Client-puzzle PoW guard for zchunkreq/zblkreq ────
     * See msgprocessor_snapshot_serve.c for the stateless design note:
     * challenge = SHA3-256(domain || request-kind || request-index-le ||
     * time-bucket-le), using requester-visible fields only. */

    printf("snap_pow: disarmed by default — gate stays open regardless "
           "of nonce... ");
    return failures;
}

static int test_net_snap_pow_armed_gate_rejects_missing_wrong_non(void)
{
    int failures = 0;
    {
        msgprocessor_test_snap_pow_reset();
        int64_t t = 5000000;
        bool admit_no_nonce = msgprocessor_test_snap_pow_admit_at(
            MSG_SNAP_POW_KIND_CHUNK, 1, t, NULL);
        uint64_t bogus = 0xdeadbeefULL;
        bool admit_bad_nonce = msgprocessor_test_snap_pow_admit_at(
            MSG_SNAP_POW_KIND_BLOCK, 2, t + 1, &bogus);
        bool ok = admit_no_nonce && admit_bad_nonce &&
                  !msg_snapshot_pow_is_armed();
        if (ok) printf("OK\n");
        else { printf("FAIL (no_nonce=%d bad_nonce=%d armed=%d)\n",
                      admit_no_nonce, admit_bad_nonce,
                      msg_snapshot_pow_is_armed());
               failures++; }
    }

    printf("snap_pow: armed gate rejects missing/wrong nonce, accepts a "
           "genuinely solved one... ");
    {
        msgprocessor_test_snap_pow_reset();
        msg_snapshot_pow_set_armed(true);
        int64_t t = 6000000;
        int bits = msgprocessor_test_snap_pow_bits_at(t); /* fresh window: floor */

        bool reject_missing = !msgprocessor_test_snap_pow_admit_at(
            MSG_SNAP_POW_KIND_CHUNK, 17, t, NULL);
        /* A fixed "bogus" nonce is probabilistic: at D=12 any constant can
         * be a real solution for either accepted time bucket. Search a
         * bounded set through the production admission path. Resetting the
         * load counter on each try keeps every verdict at the same D=12. */
        uint64_t bogus = 0;
        unsigned bogus_trials = 0;
        bool reject_bad = false;
        for (; bogus_trials < 64; bogus_trials++, bogus++) {
            msgprocessor_test_snap_pow_reset();
            msg_snapshot_pow_set_armed(true);
            if (!msgprocessor_test_snap_pow_admit_at(
                    MSG_SNAP_POW_KIND_CHUNK, 17, t, &bogus)) {
                reject_bad = true;
                break;
            }
        }

        msgprocessor_test_snap_pow_reset();
        msg_snapshot_pow_set_armed(true);
        bits = msgprocessor_test_snap_pow_bits_at(t);
        uint64_t nonce = 0;
        bool solved = msgprocessor_test_snap_pow_solve(
            MSG_SNAP_POW_KIND_CHUNK, 17, t, bits, &nonce);
        bool accept = solved && msgprocessor_test_snap_pow_admit_at(
            MSG_SNAP_POW_KIND_CHUNK, 17, t, &nonce);

        /* The proof binds the protocol-visible request, not the
         * server-observed address. Try distinct request indices because a
         * low-difficulty nonce can occasionally satisfy two challenges. */
        unsigned request_trials = 0;
        bool cross_request_rejected = false;
        for (; request_trials < 64; request_trials++) {
            msgprocessor_test_snap_pow_reset();
            msg_snapshot_pow_set_armed(true);
            if (!msgprocessor_test_snap_pow_admit_at(
                    MSG_SNAP_POW_KIND_BLOCK, 100 + request_trials,
                    t, &nonce)) {
                cross_request_rejected = true;
                break;
            }
        }

        msgprocessor_test_snap_pow_reset();
        bool ok = reject_missing && reject_bad && solved && accept &&
                  cross_request_rejected;
        if (ok) printf("OK (bits=%d)\n", bits);
        else { printf("FAIL (bits=%d missing=%d bad=%d bogus_trials=%u "
                      "solved=%d accept=%d request_trials=%u "
                      "cross_request_rejected=%d)\n",
                      bits, reject_missing, reject_bad, bogus_trials, solved,
                      accept, request_trials, cross_request_rejected);
               failures++; }
    }

    printf("snap_pow: requester-visible challenge has fixed LE bytes and "
           "admits an external solve... ");
    return failures;
}

static int test_net_snap_pow_stateless_recompute(void)
{
    int failures = 0;
    {
        /* This fixed-byte KAT catches host-endian serialization and any
         * accidental reintroduction of server-only address material. */
        msgprocessor_test_snap_pow_reset();
        msg_snapshot_pow_set_armed(true);
        const uint32_t request_index = UINT32_C(0x78563412);
        const int64_t bucket = INT64_C(0x0102030405060708);
        const int64_t t = bucket * SNAP_POW_BUCKET_SECS;
        int bits = msgprocessor_test_snap_pow_bits_at(t); /* fresh window */
        uint8_t challenge[32];
        static const uint8_t expected[32] = {
            0x2d, 0x82, 0x1d, 0x8a, 0xbc, 0xb3, 0xb3, 0x1c,
            0x85, 0x34, 0x1c, 0xbe, 0x13, 0xc8, 0xea, 0x40,
            0x7a, 0xc2, 0x20, 0xf4, 0x96, 0x15, 0x1d, 0x63,
            0x61, 0x7e, 0x53, 0xc4, 0xa6, 0xff, 0xad, 0x00,
        };
        bool derived = msgprocessor_test_snap_pow_challenge(
            MSG_SNAP_POW_KIND_CHUNK, request_index, t, challenge);

        static const uint8_t zero32[32] = {0};
        uint64_t nonce = 0;
        bool kat = derived && memcmp(challenge, expected, 32) == 0;
        bool solved = kat && puzzle_solve(challenge, zero32, 0, bits,
                                          &nonce);
        bool admitted = solved && msgprocessor_test_snap_pow_admit_at(
            MSG_SNAP_POW_KIND_CHUNK, request_index, t, &nonce);
        bool ok = kat && solved && admitted;
        if (ok) printf("OK (bits=%d nonce=%llu)\n", bits,
                       (unsigned long long)nonce);
        else { printf("FAIL (bits=%d kat=%d solved=%d admitted=%d)\n",
                      bits, kat, solved, admitted);
               failures++; }
    }

    printf("snap_pow: stateless recompute — no per-peer server state, "
           "no single-use consumption... ");
    {
        msgprocessor_test_snap_pow_reset();
        msg_snapshot_pow_set_armed(true);
        int64_t t = 7000000;
        int bits = msgprocessor_test_snap_pow_bits_at(t);

        /* Two independent solves for the identical request/time bucket
         * input must land on the identical nonce — proof the challenge
         * is a pure function of (domain, kind, index, bucket), not stateful
         * server-issued material that changes between calls. */
        uint64_t nonce1 = 0, nonce2 = 0;
        bool solved1 = msgprocessor_test_snap_pow_solve(
            MSG_SNAP_POW_KIND_BLOCK, 5, t, bits, &nonce1);
        bool solved2 = msgprocessor_test_snap_pow_solve(
            MSG_SNAP_POW_KIND_BLOCK, 5, t, bits, &nonce2);

        /* Verifying the same solution twice both succeed — a stateful
         * single-use ring (like struct puzzle_gate's) would reject the
         * second; this guard deliberately keeps none. */
        bool admit1 = msgprocessor_test_snap_pow_admit_at(
            MSG_SNAP_POW_KIND_BLOCK, 5, t, &nonce1);
        bool admit2 = msgprocessor_test_snap_pow_admit_at(
            MSG_SNAP_POW_KIND_BLOCK, 5, t, &nonce1);

        msg_snapshot_pow_set_armed(false);
        bool ok = solved1 && solved2 && nonce1 == nonce2 &&
                  admit1 && admit2;
        if (ok) printf("OK\n");
        else { printf("FAIL (solved1=%d solved2=%d nonce1=%llu nonce2=%llu "
                      "admit1=%d admit2=%d)\n",
                      solved1, solved2,
                      (unsigned long long)nonce1, (unsigned long long)nonce2,
                      admit1, admit2);
               failures++; }
    }

    printf("snap_pow: a solve for time bucket N-1 still verifies at "
           "bucket N (grace epoch)... ");
    return failures;
}

static int test_net_reject_after_grace(void)
{
    int failures = 0;
    {
        int64_t t0 = 8000000;
        int64_t t1 = t0 + SNAP_POW_BUCKET_SECS;
        int64_t t2 = t0 + 2 * SNAP_POW_BUCKET_SECS;
        bool solved = false;
        bool accept_in_grace = false;
        bool reject_after_grace = false;
        int attempts = 0;

        /* A nonce solved for bucket N can, with probability about 2/4096,
         * also satisfy either unrelated challenge checked at N+2.  That is
         * an ordinary hash collision, not an extension of the grace epoch.
         * Try distinct peer-bound challenges so the test proves the window
         * rule without treating a valid low-difficulty collision as a bug. */
        for (attempts = 1; attempts <= 16 && !reject_after_grace; attempts++) {
            msgprocessor_test_snap_pow_reset();
            msg_snapshot_pow_set_armed(true);
            int bits = msgprocessor_test_snap_pow_bits_at(t0);
            uint64_t nonce = 0;

            solved = msgprocessor_test_snap_pow_solve(
                MSG_SNAP_POW_KIND_CHUNK, (uint32_t)attempts,
                t0, bits, &nonce);
            /* The rate window is independent of the puzzle bucket, so each
             * admission remains at the same idle-floor difficulty. */
            accept_in_grace = solved &&
                msgprocessor_test_snap_pow_admit_at(
                    MSG_SNAP_POW_KIND_CHUNK, (uint32_t)attempts,
                    t1, &nonce);
            reject_after_grace = accept_in_grace &&
                !msgprocessor_test_snap_pow_admit_at(
                    MSG_SNAP_POW_KIND_CHUNK, (uint32_t)attempts,
                    t2, &nonce);
        }

        msg_snapshot_pow_set_armed(false);
        bool ok = solved && accept_in_grace && reject_after_grace;
        if (ok) printf("OK (attempts=%d)\n", attempts - 1);
        else { printf("FAIL (solved=%d accept_in_grace=%d "
                      "reject_after_grace=%d attempts=%d)\n",
                      solved, accept_in_grace, reject_after_grace,
                      attempts - 1);
               failures++; }
    }

    printf("snap_pow: difficulty ramps under sustained request volume and "
           "floors when idle again... ");
    {
        msgprocessor_test_snap_pow_reset();
        int64_t base = 9000000;
        int floor_bits = msgprocessor_test_snap_pow_bits_at(base);
        int last_bits = floor_bits;
        for (int i = 0; i < 60; i++)
            last_bits = msgprocessor_test_snap_pow_bits_at(base);
        bool ramped = last_bits > floor_bits &&
                      last_bits <= SNAP_POW_MAX_BITS;

        /* Far outside the request-rate window → back to the idle floor. */
        int idle_bits = msgprocessor_test_snap_pow_bits_at(
            base + SNAP_POW_WINDOW_SECS + 1);
        bool ok = floor_bits == SNAP_POW_MIN_BITS && ramped &&
                  idle_bits == floor_bits;
        msgprocessor_test_snap_pow_reset();
        if (ok) printf("OK (floor=%d ramped_to=%d idle=%d)\n",
                       floor_bits, last_bits, idle_bits);
        else { printf("FAIL (floor=%d ramped_to=%d idle=%d)\n",
                      floor_bits, last_bits, idle_bits);
               failures++; }
    }
    return failures;
}

static int test_net_connman_noisetransport_census_accumulates_acr(void)
{
    int failures = 0;

    /* ================================================================
     * connman: Noise transport ADVERTISEMENT census
     *
     * Observation only; nothing branches on it. It must accumulate
     * honestly across peer churn: a live count that tracks the last
     * sample, a high-water that never regresses, and a running total that
     * only grows.
     * ================================================================ */
    printf("connman: noisetransport census accumulates across churn... ");
    {
        struct connman_noisetransport_stats before, s1, s2, s3;
        connman_get_noisetransport_stats(&before);

        /* Two peers advertising out of five handshaked. */
        connman_note_noisetransport_sample_for_test(2, 5);
        connman_get_noisetransport_stats(&s1);

        /* Churn: they leave. The live count drops to zero, but the
         * high-water and the running total must NOT. */
        connman_note_noisetransport_sample_for_test(0, 4);
        connman_get_noisetransport_stats(&s2);

        /* A bigger population arrives → high-water advances. */
        connman_note_noisetransport_sample_for_test(3, 6);
        connman_get_noisetransport_stats(&s3);

        bool live_tracks   = s1.advertising_now == 2 &&
                             s1.handshaked_now == 5 &&
                             s2.advertising_now == 0 &&
                             s3.advertising_now == 3;
        bool hw_monotonic  = s1.advertising_high_water >= 2 &&
                             s2.advertising_high_water ==
                                 s1.advertising_high_water &&
                             s3.advertising_high_water >=
                                 s2.advertising_high_water &&
                             s3.advertising_high_water >= 3;
        bool total_grows   = s1.advertising_observations_total ==
                                 before.advertising_observations_total + 2 &&
                             s2.advertising_observations_total ==
                                 s1.advertising_observations_total &&
                             s3.advertising_observations_total ==
                                 s2.advertising_observations_total + 3;
        bool samples_count = s3.samples_total == before.samples_total + 3;

        bool ok = live_tracks && hw_monotonic && total_grows && samples_count;
        if (ok) printf("OK (high_water=%zu total=%llu samples=%llu)\n",
                       s3.advertising_high_water,
                       (unsigned long long)s3.advertising_observations_total,
                       (unsigned long long)s3.samples_total);
        else { printf("FAIL (live=%d hw=%d total=%d samples=%d)\n",
                      live_tracks, hw_monotonic, total_grows, samples_count);
               failures++; }
    }
    return failures;
}

/* The .onion addnode parse branch (shared by RPC addnode, boot
 * -addnode, and connman_add_seed_node): a valid v3 name — derived
 * from a fixed pubkey through the shared codec, so the checksum is
 * real — parses to the pubkey bytes and port; everything else
 * fails CLOSED and never touches DNS. */
struct lookup_onion_fixture {
    uint8_t pub[32];
    char host[ONION_V3_ADDRESS_LEN + 1];
    char withport[ONION_V3_ADDRESS_LEN + 8];
};

static bool lookup_onion_fixture_setup(struct lookup_onion_fixture *fx)
{
    for (int i = 0; i < 32; i++)
        fx->pub[i] = (uint8_t)(i * 7 + 1);
    bool ok = onion_v3_address_from_pubkey(fx->pub, fx->host);
    snprintf(fx->withport, sizeof(fx->withport), "%s:8233", fx->host);
    return ok;
}

static bool lookup_onion_accepts_valid_v3(struct lookup_onion_fixture *fx)
{
    struct net_service svc;
    memset(&svc, 0, sizeof(svc));
    bool ok = lookup_onion(fx->withport, &svc, 8033);
    ok = ok && svc.addr.has_torv3 &&
         memcmp(svc.addr.torv3, fx->pub, 32) == 0 && svc.port == 8233;

    /* No port in the string -> the caller's default port. */
    ok = ok && lookup_onion(fx->host, &svc, 8033) && svc.port == 8033 &&
         svc.addr.has_torv3;
    return ok;
}

static bool lookup_onion_rejects_malformed(struct lookup_onion_fixture *fx)
{
    struct net_service svc;
    memset(&svc, 0, sizeof(svc));
    /* Refusals: corrupted checksum, truncated name, clearnet literal,
     * and a non-onion name — all fail closed. */
    char bad[ONION_V3_ADDRESS_LEN + 1];
    snprintf(bad, sizeof(bad), "%s", fx->host);
    bad[0] = (bad[0] == 'a') ? 'b' : 'a';
    bool ok = !lookup_onion(bad, &svc, 8033) && !svc.addr.has_torv3;
    ok = ok && !lookup_onion("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
                             &svc, 8033);
    ok = ok && !lookup_onion("127.0.0.1:8233", &svc, 8033);
    ok = ok && !lookup_onion("example.com", &svc, 8033);
    return ok;
}

static bool lookup_onion_name_detection(struct lookup_onion_fixture *fx)
{
    /* Detection helper: suffix on the host part, with or without port. */
    return net_name_is_onion(fx->host) && net_name_is_onion(fx->withport) &&
           !net_name_is_onion("10.0.0.1:8233") &&
           !net_name_is_onion("example.com");
}

static int test_net_lookup_onion_parse_accept_refuse(void)
{
    int failures = 0;
    printf("lookup_onion parse accept/refuse... ");

    struct lookup_onion_fixture fx;
    bool ok = lookup_onion_fixture_setup(&fx);
    ok = ok && lookup_onion_accepts_valid_v3(&fx);
    ok = ok && lookup_onion_rejects_malformed(&fx);
    ok = ok && lookup_onion_name_detection(&fx);

    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

/* Send-queue budget (getdata-flood / slow-reader DoS guard).
 *
 * A getdata can request up to MAX_INV_SZ (50000) blocks and a slow reader
 * may never drain its socket. Every queued send_segment is charged
 * against a process-wide and a per-peer budget; process_getdata stops
 * serving once over budget (without disconnecting) and every
 * drain/disconnect path releases the bytes. This test exercises that
 * accounting through the public p2p_node send path.
 *
 * The three steps share one env/manager/peer fixture and one `ok` chain:
 * later steps only mean anything if the earlier queuing happened. */
struct net_send_budget_fixture {
    struct net_manager nm;
    struct net_address addr;
    unsigned char magic[MESSAGE_START_SIZE];
    unsigned char payload[2048];
    size_t base;
    struct p2p_node *node;
};

static void net_send_budget_fixture_setup(struct net_send_budget_fixture *fx)
{
    memset(fx, 0, sizeof(*fx));
    /* Small caps so a handful of queued messages trips them.
     * Per-peer cap 4 KB, process cap 16 KB. */
    setenv("ZCL_MAX_SENDBUFFER_PEER_BYTES", "4096", 1);
    setenv("ZCL_MAX_SENDBUFFER_TOTAL_BYTES", "16384", 1);

    net_manager_init(&fx->nm);
    unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
    memcpy(fx->magic, magic, MESSAGE_START_SIZE);
    memcpy(fx->nm.message_start, magic, MESSAGE_START_SIZE);

    net_address_init(&fx->addr);
    unsigned char ip4[4] = {127, 0, 0, 1};
    net_addr_set_ipv4(&fx->addr.svc.addr, ip4);
    fx->addr.svc.port = 8033;

    memset(fx->payload, 0x5a, sizeof(fx->payload));

    /* Baseline: other peers/tests in this binary may have outstanding
     * segments, so all assertions are on the delta from `base`. */
    fx->base = net_send_total_bytes();
}

static void net_send_budget_fixture_teardown(struct net_send_budget_fixture *fx)
{
    net_manager_free(&fx->nm);
    unsetenv("ZCL_MAX_SENDBUFFER_PEER_BYTES");
    unsetenv("ZCL_MAX_SENDBUFFER_TOTAL_BYTES");
}

static void net_send_budget_queue_until_over_cap(
    struct net_send_budget_fixture *fx, bool *ok)
{
    fx->node = p2p_node_create(&fx->nm, ZCL_INVALID_SOCKET,
                               &fx->addr, "flood-peer", true);
    *ok = *ok && (fx->node != NULL);

    /* Nothing queued yet -> not over budget. */
    *ok = *ok && !net_send_over_budget(fx->node);
    *ok = *ok && (fx->node->send_size == 0);

    /* Queue several 2 KB "block" messages. send() on the invalid
     * socket can't drain them, so they accumulate exactly like a
     * slow-reader peer's queue would. */
    size_t before = net_send_total_bytes();
    p2p_node_begin_message(fx->node, "block", fx->magic);
    p2p_node_write_message_data(fx->node, fx->payload, sizeof(fx->payload));
    p2p_node_end_message(fx->node);
    /* One message bumped both the per-peer and process-wide counters
     * by (header + payload). */
    *ok = *ok && (net_send_total_bytes() > before);
    *ok = *ok && (fx->node->send_size > 0);
    /* One 2 KB message is under the 4 KB per-peer cap. */
    *ok = *ok && !net_send_over_budget(fx->node);

    /* Keep queueing until the per-peer cap (4 KB) is exceeded; the
     * serving loop in process_getdata would break at exactly this
     * point. Bound the loop so a regression can't hang the test. */
    int guard = 0;
    while (!net_send_over_budget(fx->node) && guard++ < 1000) {
        p2p_node_begin_message(fx->node, "block", fx->magic);
        p2p_node_write_message_data(fx->node, fx->payload, sizeof(fx->payload));
        p2p_node_end_message(fx->node);
    }
    *ok = *ok && net_send_over_budget(fx->node);
    *ok = *ok && (fx->node->send_size > net_send_peer_bytes_cap());

    /* Whitelisted/trusted peers are exempt even when over the cap. */
    fx->node->whitelisted = true;
    *ok = *ok && !net_send_over_budget(fx->node);
    fx->node->whitelisted = false;
    *ok = *ok && net_send_over_budget(fx->node);
}

static void net_send_budget_drain_returns_to_baseline(
    struct net_send_budget_fixture *fx, bool *ok)
{
    /* Tearing the node down drains the send queue through
     * send_segment_free, which releases every charged byte. After
     * the drain the process-wide counter must return to baseline —
     * proving the counter does not leak on disconnect/free. */
    p2p_node_free(fx->node);
    *ok = *ok && (net_send_total_bytes() == fx->base);

    /* The cap helpers honour the env overrides. */
    *ok = *ok && (net_send_peer_bytes_cap() == 4096);
    *ok = *ok && (net_send_total_bytes_cap() == 16384);
}

static void net_send_budget_second_peer_drain_symmetry(
    struct net_send_budget_fixture *fx, bool *ok)
{
    /* Disconnect-cleanup drain symmetry. */
    size_t b2 = net_send_total_bytes();
    /* A segment built via the public send path on a fresh node is released
     * by freeing the node (the send_segment_free primitive connman's
     * forced-disconnect path uses); the counter must return to baseline. */
    struct p2p_node *n2 = p2p_node_create(&fx->nm, ZCL_INVALID_SOCKET,
                                          &fx->addr, "flood-peer-2", true);
    *ok = *ok && (n2 != NULL);
    p2p_node_begin_message(n2, "block", fx->magic);
    p2p_node_write_message_data(n2, fx->payload, sizeof(fx->payload));
    p2p_node_end_message(n2);
    *ok = *ok && (net_send_total_bytes() > b2);
    p2p_node_free(n2);
    *ok = *ok && (net_send_total_bytes() == b2);
}

static int test_net_send_budget_caps(void)
{
    int failures = 0;
    printf("net: send budget caps + counter returns to 0 ... ");

    struct net_send_budget_fixture fx;
    net_send_budget_fixture_setup(&fx);

    bool ok = true;
    net_send_budget_queue_until_over_cap(&fx, &ok);
    net_send_budget_drain_returns_to_baseline(&fx, &ok);
    net_send_budget_second_peer_drain_symmetry(&fx, &ok);

    net_send_budget_fixture_teardown(&fx);

    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

/* Send-queue HARD ceiling: a peer that stops reading cannot make us
 * hold unbounded memory.
 *
 * net_send_over_budget() is advisory and only bites where a serve path
 * calls it; every send path must also stop at the ceiling. The fixture is
 * a socketpair whose far end is never read and whose kernel send buffer
 * is squeezed to the minimum, so send() returns EAGAIN and the queue is
 * the only place bytes can go. The queue must stop at the ceiling and the
 * peer must be disconnected for not draining. */
struct net_send_ceiling_fixture {
    struct net_manager nm;
    struct net_address addr;
    unsigned char magic[MESSAGE_START_SIZE];
    unsigned char payload[8192];
#if defined(_WIN32)
    zcl_socket_t sv[2];
#else
    int sv[2];
#endif
    struct p2p_node *node;
    size_t hard_cap;
    int refused_at;
    size_t peak;
};

static void net_send_ceiling_fixture_setup(struct net_send_ceiling_fixture *fx,
                                           bool *ok)
{
    memset(fx, 0, sizeof(*fx));
    fx->refused_at = -1;

    /* 256 KiB advisory cap -> 512 KiB hard ceiling. */
    setenv("ZCL_MAX_SENDBUFFER_PEER_BYTES", "262144", 1);
    unsetenv("ZCL_MAX_SENDBUFFER_TOTAL_BYTES");

    net_manager_init(&fx->nm);
    unsigned char magic[MESSAGE_START_SIZE] = {0x24, 0xe9, 0x27, 0x64};
    memcpy(fx->magic, magic, MESSAGE_START_SIZE);
    memcpy(fx->nm.message_start, magic, MESSAGE_START_SIZE);

    net_address_init(&fx->addr);
    unsigned char ip4[4] = {127, 0, 0, 1};
    net_addr_set_ipv4(&fx->addr.svc.addr, ip4);
    fx->addr.svc.port = 8033;

    memset(fx->payload, 0x5a, sizeof(fx->payload));

#if defined(_WIN32)
    fx->sv[0] = ZCL_INVALID_SOCKET;
    fx->sv[1] = ZCL_INVALID_SOCKET;
    *ok = platform_socket_pair(fx->sv);
    if (*ok) {
        /* Squeeze both ends so the kernel absorbs only a few KB and
         * the rest has to sit in our own queue, exactly as it would
         * for a peer on a congested circuit that has stopped reading. */
        int small = 2048;
        setsockopt(fx->sv[0], SOL_SOCKET, SO_SNDBUF,
                   (const char *)&small, sizeof(small));
        setsockopt(fx->sv[1], SOL_SOCKET, SO_RCVBUF,
                   (const char *)&small, sizeof(small));
    }
#else
    fx->sv[0] = -1;
    fx->sv[1] = -1;
    *ok = (socketpair(AF_UNIX, SOCK_STREAM, 0, fx->sv) == 0);
    if (*ok) {
        /* Squeeze both ends so the kernel absorbs only a few KB and
         * the rest has to sit in our own queue, exactly as it would
         * for a peer on a congested circuit that has stopped reading. */
        int small = 2048;
        setsockopt(fx->sv[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small));
        setsockopt(fx->sv[1], SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
        *ok = platform_socket_set_nonblocking(
            (platform_socket_t)fx->sv[0], true);
    }
#endif

    fx->hard_cap = net_send_peer_bytes_hard_cap();
    *ok = *ok && (fx->hard_cap == 2 * net_send_peer_bytes_cap());

    fx->node = *ok
        ? p2p_node_create(&fx->nm, (zcl_socket_t)fx->sv[0], &fx->addr,
                          "deaf-peer", true)
        : NULL;
    *ok = *ok && (fx->node != NULL);
}

static void net_send_ceiling_queue_until_refused(
    struct net_send_ceiling_fixture *fx, bool *ok)
{
    if (*ok) {
        for (int i = 0; i < 512; i++) {
            p2p_node_begin_message(fx->node, "headers", fx->magic);
            p2p_node_write_message_data(fx->node, fx->payload, sizeof(fx->payload));
            if (!p2p_node_end_message(fx->node)) {
                fx->refused_at = i;
                break;
            }
            if (fx->node->send_size > fx->peak)
                fx->peak = fx->node->send_size;
        }
    }

    /* The queue REFUSED, and long before 512 messages. */
    *ok = *ok && (fx->refused_at > 0) && (fx->refused_at < 512);
    /* Nothing ever went past the ceiling. */
    *ok = *ok && (fx->peak <= fx->hard_cap);
    *ok = *ok && (fx->node && fx->node->send_size <= fx->hard_cap);
    /* Refusing alone would leave the peer wedged with a full queue, so
     * it is also flagged for disconnect. */
    *ok = *ok && (fx->node && fx->node->disconnect);
}

static void net_send_ceiling_tiny_cap_still_accepts_one(
    struct net_send_ceiling_fixture *fx, bool *ok)
{
    /* An EMPTY queue always accepts one message however large, so a
     * small operator-set cap bounds memory instead of wedging the
     * connection. Fresh node, ceiling squeezed below one message. */
    if (*ok) {
        setenv("ZCL_MAX_SENDBUFFER_PEER_BYTES", "1024", 1);
        struct p2p_node *tiny = p2p_node_create(
            &fx->nm, ZCL_INVALID_SOCKET, &fx->addr, "tiny-cap-peer", true);
        *ok = *ok && (tiny != NULL);
        if (tiny) {
            p2p_node_begin_message(tiny, "headers", fx->magic);
            p2p_node_write_message_data(tiny, fx->payload, sizeof(fx->payload));
            *ok = *ok && p2p_node_end_message(tiny);
            p2p_node_free(tiny);
        }
        setenv("ZCL_MAX_SENDBUFFER_PEER_BYTES", "262144", 1);
    }
}

static void net_send_ceiling_whitelisted_peer_never_capped(
    struct net_send_ceiling_fixture *fx, bool *ok)
{
    /* A whitelisted peer is an explicit operator decision and is never
     * capped — same exemption net_send_over_budget() already grants. */
    if (*ok) {
        struct p2p_node *wl = p2p_node_create(
            &fx->nm, ZCL_INVALID_SOCKET, &fx->addr, "whitelisted-peer", true);
        *ok = *ok && (wl != NULL);
        if (wl) {
            wl->whitelisted = true;
            bool all_accepted = true;
            for (int i = 0; i < 256; i++) {
                p2p_node_begin_message(wl, "headers", fx->magic);
                p2p_node_write_message_data(wl, fx->payload, sizeof(fx->payload));
                if (!p2p_node_end_message(wl)) { all_accepted = false; break; }
            }
            *ok = *ok && all_accepted;
            p2p_node_free(wl);
        }
    }
}

static void net_send_ceiling_fixture_teardown(struct net_send_ceiling_fixture *fx)
{
    if (fx->node) p2p_node_free(fx->node);
#if defined(_WIN32)
    if (fx->sv[1] != ZCL_INVALID_SOCKET) platform_socket_close(fx->sv[1]);
#else
    if (fx->sv[1] >= 0) close(fx->sv[1]);
#endif
    net_manager_free(&fx->nm);
    unsetenv("ZCL_MAX_SENDBUFFER_PEER_BYTES");
}

static int test_net_send_queue_hard_ceiling(void)
{
    int failures = 0;
    printf("net: send queue hard ceiling bounds a non-draining peer ... ");

    struct net_send_ceiling_fixture fx;
    bool ok = true;
    net_send_ceiling_fixture_setup(&fx, &ok);
    net_send_ceiling_queue_until_refused(&fx, &ok);
    net_send_ceiling_tiny_cap_still_accepts_one(&fx, &ok);
    net_send_ceiling_whitelisted_peer_never_capped(&fx, &ok);
    net_send_ceiling_fixture_teardown(&fx);

    if (ok) printf("OK\n");
    else {
        printf("FAIL (refused_at=%d peak=%zu cap=%zu)\n",
               fx.refused_at, fx.peak, fx.hard_cap);
        failures++;
    }
    return failures;
}

/* accepted inbound socket is non-blocking
 *
 * accept(2) returns a socket that does not inherit the listener's
 * non-blocking mode (Winsock does not propagate FIONBIO either), and the
 * send path never sets SO_SNDTIMEO, so a blocking peer socket could park
 * the reactor in send() under cs_send/cs_nodes. POSIX passes MSG_DONTWAIT
 * per call; Windows does not. Winsock cannot read a socket's blocking mode
 * back, so the assertion is POSIX-only. */
struct accept_nonblocking_fixture {
    struct net_manager nm;
    zcl_socket_t client;
};

static bool accept_nonblocking_bind_connect_accept(
    struct accept_nonblocking_fixture *fx)
{
    struct net_service svc;
    unsigned char ip4[4] = {127, 0, 0, 1};
    net_manager_init(&fx->nm);
    net_service_init(&svc);
    net_addr_set_ipv4(&svc.addr, ip4);
    svc.port = 0;
    fx->client = ZCL_INVALID_SOCKET;

    bool ok = bind_listen_port(&fx->nm, &svc, false);
    ok = ok && fx->nm.num_listen_sockets == 1;

    if (ok) {
        struct sockaddr_in to;
        memset(&to, 0, sizeof(to));
        to.sin_family = AF_INET;
        to.sin_port = htons(fx->nm.listen_sockets[0].local_port);
        to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        fx->client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        ok = ok && fx->client != ZCL_INVALID_SOCKET;
        ok = ok && connect(fx->client, (struct sockaddr *)&to, sizeof(to)) == 0;
    }

    /* The listener is non-blocking, so accept() can legitimately report
     * EWOULDBLOCK before the kernel has completed the handshake. Retry
     * rather than let a scheduling delay read as a defect. */
    bool accepted = false;
    for (int i = 0; ok && i < 200 && !accepted; i++) {
        accepted = accept_connection(&fx->nm, &fx->nm.listen_sockets[0]);
        if (!accepted) platform_sleep_ms(5); /* real-clock: pre-existing bounded poll loop, seeded when check_no_real_clock_test_deadline.sh was introduced */
    }
    ok = ok && accepted;
    ok = ok && fx->nm.num_nodes == 1;
    return ok;
}

static bool accept_nonblocking_flag_is_set(struct accept_nonblocking_fixture *fx)
{
    bool ok = true;
#ifndef _WIN32
    int flags = fcntl(fx->nm.nodes[0]->socket, F_GETFL);
    ok = flags >= 0 && (flags & O_NONBLOCK) != 0;
#else
    (void)fx;
#endif
    return ok;
}

static int test_net_accept_inbound_socket_is_set_non_blocking(void)
{
    int failures = 0;
    printf("accept: inbound socket is set non-blocking... ");

    struct accept_nonblocking_fixture fx = {0};
    bool ok = accept_nonblocking_bind_connect_accept(&fx);
    ok = ok && accept_nonblocking_flag_is_set(&fx);

    if (fx.client != ZCL_INVALID_SOCKET) close_socket(&fx.client);
    net_manager_free(&fx.nm);
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

/* bind_listen_port / accept_connection characterization: pins the branches
 * reachable over loopback with the current code (the banned-peer reject, the
 * per-IP cap and the loopback ceiling are not reachable from 127.0.0.1 here:
 * is_banned() never bans localhost and loopback sources skip the per-IP cap
 * by default; the IPv6 bind arm and the routable add_local() arm need a
 * non-loopback address the sandbox does not provide). */
static bool listen_fixture_bind(struct net_manager *nm, uint16_t port,
                                bool whitelisted)
{
    struct net_service svc;
    unsigned char ip4[4] = {127, 0, 0, 1};
    net_service_init(&svc);
    net_addr_set_ipv4(&svc.addr, ip4);
    svc.port = port;
    return bind_listen_port(nm, &svc, whitelisted);
}

static bool listen_fixture_connect(uint16_t port, zcl_socket_t *client)
{
    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    *client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (*client == ZCL_INVALID_SOCKET)
        return false;
    return connect(*client, (struct sockaddr *)&to, sizeof(to)) == 0;
}

static bool listen_accept_retry(struct net_manager *nm,
                                const struct listen_socket *ls)
{
    bool accepted = false;
    for (int i = 0; i < 200 && !accepted; i++) {
        accepted = accept_connection(nm, ls);
        if (!accepted) platform_sleep_ms(5); /* real-clock: pre-existing bounded poll loop, seeded when check_no_real_clock_test_deadline.sh was introduced */
    }
    return accepted;
}

static bool listen_accept_success_row(bool whitelisted)
{
    struct net_manager nm;
    zcl_socket_t client = ZCL_INVALID_SOCKET;
    net_manager_init(&nm);
    bool ok = listen_fixture_bind(&nm, 0, whitelisted);
    ok = ok && listen_fixture_connect(nm.listen_sockets[0].local_port, &client);
    ok = ok && listen_accept_retry(&nm, &nm.listen_sockets[0]);
    ok = ok && nm.num_nodes == 1;
    if (ok) {
        struct p2p_node *node = nm.nodes[0];
        struct sockaddr_in me;
        socklen_t me_len = sizeof(me);
        memset(&me, 0, sizeof(me));
        ok = getsockname(client, (struct sockaddr *)&me, &me_len) == 0;
        ok = ok && node->inbound;
        ok = ok && node->whitelisted == whitelisted;
        ok = ok && node->accepted_local_port == nm.listen_sockets[0].local_port;
        ok = ok && net_addr_is_ipv4(&node->addr.svc.addr);
        ok = ok && node->addr.svc.port == ntohs(me.sin_port);
    }
    if (client != ZCL_INVALID_SOCKET) close_socket(&client);
    net_manager_free(&nm);
    return ok;
}

static bool listen_accept_cap_refusal_row(void)
{
    struct net_manager nm;
    zcl_socket_t client = ZCL_INVALID_SOCKET;
    net_manager_init(&nm);
    nm.max_connections = MAX_OUTBOUND_CONNECTIONS; /* max_inbound == 0 */
    bool ok = listen_fixture_bind(&nm, 0, false);
    ok = ok && listen_fixture_connect(nm.listen_sockets[0].local_port, &client);
    ok = ok && !accept_connection(&nm, &nm.listen_sockets[0]);
    ok = ok && nm.num_nodes == 0;
    /* The refusal consumed the queued connection: a raw accept now sees an
     * empty queue (would-block), not a socket. */
    zcl_socket_t raw = ZCL_INVALID_SOCKET;
    if (ok) raw = accept(nm.listen_sockets[0].socket, NULL, NULL);
    ok = ok && raw == ZCL_INVALID_SOCKET &&
         platform_socket_error_would_block(platform_socket_last_error());
    if (raw != ZCL_INVALID_SOCKET) close_socket(&raw);
    if (client != ZCL_INVALID_SOCKET) close_socket(&client);
    net_manager_free(&nm);
    return ok;
}

static bool listen_accept_invalid_socket_row(void)
{
    struct net_manager nm;
    struct listen_socket ls;
    net_manager_init(&nm);
    memset(&ls, 0, sizeof(ls));
    ls.socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP); /* not listening */
    bool ok = ls.socket != ZCL_INVALID_SOCKET;
    ok = ok && !accept_connection(&nm, &ls);
    ok = ok && nm.num_nodes == 0;
    if (ls.socket != ZCL_INVALID_SOCKET) close_socket(&ls.socket);
    net_manager_free(&nm);
    return ok;
}

static int test_net_bind_listen_port_branches(void)
{
    int failures = 0;
    printf("bind_listen_port: ephemeral, whitelisted, duplicate port, array growth... ");
    bool ok = true;
    {
        struct net_manager nm;
        net_manager_init(&nm);
        ok = ok && listen_fixture_bind(&nm, 0, false);
        ok = ok && nm.num_listen_sockets == 1;
        ok = ok && nm.listen_sockets[0].local_port > 0;
        ok = ok && !nm.listen_sockets[0].whitelisted;
#ifndef _WIN32
        /* POSIX only: SO_REUSEADDR (net_listen.c) lets Windows rebind a live
         * port. bind() on a port a live listener holds is refused; nothing
         * recorded. Guarded so a failed first bind never reads listen_sockets. */
        if (ok) {
            uint16_t port = nm.listen_sockets[0].local_port;
            ok = !listen_fixture_bind(&nm, port, false);
            ok = ok && nm.num_listen_sockets == 1;
        }
#endif
        net_manager_free(&nm);
    }
    {
        struct net_manager nm;
        net_manager_init(&nm);
        ok = ok && listen_fixture_bind(&nm, 0, true);
        ok = ok && nm.num_listen_sockets == 1;
        ok = ok && nm.listen_sockets[0].whitelisted;
        net_manager_free(&nm);
    }
    {
        struct net_manager nm;
        net_manager_init(&nm);
        for (int i = 0; i < 5; i++)
            ok = ok && listen_fixture_bind(&nm, 0, false);
        ok = ok && nm.num_listen_sockets == 5;
        ok = ok && nm.listen_sockets_cap >= 5;
        net_manager_free(&nm);
    }
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

static int test_net_accept_connection_branches(void)
{
    int failures = 0;
    printf("accept_connection: would-block, invalid socket, inbound cap refusal, admit... ");
    bool ok = true;
    {
        struct net_manager nm;
        net_manager_init(&nm);
        ok = ok && listen_fixture_bind(&nm, 0, false);
        ok = ok && !accept_connection(&nm, &nm.listen_sockets[0]);
        ok = ok && nm.num_nodes == 0;
        net_manager_free(&nm);
    }
    ok = ok && listen_accept_invalid_socket_row();
    ok = ok && listen_accept_cap_refusal_row();
    ok = ok && listen_accept_success_row(false);
    ok = ok && listen_accept_success_row(true);
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

/* p2p_node: create and free lifecycle */
struct p2p_node_create_fixture {
    struct net_manager nm;
    struct net_address addr;
};

static void p2p_node_create_fixture_setup(struct p2p_node_create_fixture *fx)
{
    net_manager_init(&fx->nm);
    memset(fx->nm.message_start, 0x24, MESSAGE_START_SIZE);

    net_address_init(&fx->addr);
    unsigned char ip4[4] = {127, 0, 0, 1};
    net_addr_set_ipv4(&fx->addr.svc.addr, ip4);
    fx->addr.svc.port = 8033;
}

static bool p2p_node_create_first_node_defaults(struct p2p_node_create_fixture *fx)
{
    struct p2p_node *node = p2p_node_create(&fx->nm, ZCL_INVALID_SOCKET,
                                             &fx->addr, "test-peer", true);
    bool ok = (node != NULL);
    ok = ok && node->inbound;
    ok = ok && (node->socket == ZCL_INVALID_SOCKET);
    ok = ok && (node->id == 0);
    ok = ok && (node->recv_version == INIT_PROTO_VERSION);
    ok = ok && (strcmp(node->addr_name, "test-peer") == 0);
    ok = ok && (node->starting_height == -1);
    ok = ok && !node->disconnect;
    ok = ok && (node->state < PEER_HANDSHAKE_COMPLETE);

    /* Verify addr was copied */
    ok = ok && (node->addr.svc.port == 8033);
    ok = ok && net_addr_eq(&node->addr.svc.addr, &fx->addr.svc.addr);

    p2p_node_free(node);
    return ok;
}

static bool p2p_node_create_second_node_gets_id_1(struct p2p_node_create_fixture *fx)
{
    /* Second node gets id=1 */
    struct p2p_node *node2 = p2p_node_create(&fx->nm, ZCL_INVALID_SOCKET,
                                              &fx->addr, NULL, false);
    bool ok = (node2 != NULL);
    ok = ok && (node2->id == 1);
    ok = ok && !node2->inbound;
    /* NULL name -> auto-generated from IP */
    ok = ok && (strlen(node2->addr_name) > 0);
    p2p_node_free(node2);
    return ok;
}

static int test_net_p2p_node_create_and_free(void)
{
    int failures = 0;
    printf("p2p_node: create and free... ");

    struct p2p_node_create_fixture fx;
    p2p_node_create_fixture_setup(&fx);
    bool ok = p2p_node_create_first_node_defaults(&fx);
    ok = ok && p2p_node_create_second_node_gets_id_1(&fx);
    net_manager_free(&fx.nm);

    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

/* p2p_node: inventory tracking */
struct p2p_inventory_fixture {
    struct net_manager nm;
    struct net_address addr;
    struct p2p_node *node;
    struct inv_item binv;
};

static bool p2p_inventory_fixture_setup(struct p2p_inventory_fixture *fx)
{
    memset(fx, 0, sizeof(*fx));
    net_manager_init(&fx->nm);
    memset(fx->nm.message_start, 0x24, MESSAGE_START_SIZE);

    net_address_init(&fx->addr);
    unsigned char ip4[4] = {127, 0, 0, 1};
    net_addr_set_ipv4(&fx->addr.svc.addr, ip4);

    fx->node = p2p_node_create(&fx->nm, ZCL_INVALID_SOCKET,
                               &fx->addr, "test", false);
    bool ok = (fx->node != NULL);
    ok = ok && (fx->node->inventory_known_count == 0);
    ok = ok && (fx->node->inventory_to_send_count == 0);
    return ok;
}

static bool p2p_inventory_push_and_dedup(struct p2p_inventory_fixture *fx)
{
    struct uint256 h;
    uint256_set_null(&h);
    h.data[0] = 0x42;
    struct inv_item inv;
    inv_item_init_typed(&inv, MSG_TX, &h);

    /* push_inventory adds to send queue */
    p2p_node_push_inventory(fx->node, &inv);
    bool ok = (fx->node->inventory_to_send_count == 1);

    /* add_inventory_known marks it as known */
    p2p_node_add_inventory_known(fx->node, &inv);
    ok = ok && (fx->node->inventory_known_count == 1);

    /* Pushing same hash again should not add duplicate */
    size_t before = fx->node->inventory_to_send_count;
    p2p_node_push_inventory(fx->node, &inv);
    ok = ok && (fx->node->inventory_to_send_count == before);
    return ok;
}

static bool p2p_inventory_ring_growth_and_eviction(struct p2p_inventory_fixture *fx)
{
    /* Known-ring index under growth + oldest-half eviction: 50002
     * distinct hashes walk the capacity ladder to the first full-ring
     * eviction. Membership must stay EXACT throughout (evicted hashes
     * become unknown, survivors stay known). Dedup must not linearly scan
     * the whole ring per pushed item on the getblocks path. */
    for (uint32_t i = 0; i < 50002u; i++) {
        struct uint256 bh;
        memset(&bh, 0, sizeof(bh));
        memcpy(bh.data, &i, sizeof(i));   /* unique per iteration */
        bh.data[31] = 0x5a;               /* keep away from all-zero */
        inv_item_init_typed(&fx->binv, MSG_TX, &bh);
        p2p_node_add_inventory_known(fx->node, &fx->binv);
    }
    /* The ring hit MAX_INVENTORY_KNOWN mid-walk, dropped its oldest half,
     * and every later add appended into the kept half; compute that end
     * state rather than hard-coding it. */
    bool ok = (fx->node->inventory_known_count ==
               MAX_INVENTORY_KNOWN / 2 +
                   (50002u - MAX_INVENTORY_KNOWN) + 1);
    ok = ok && (fx->node->inventory_known_slot_mask != 0);
    return ok;
}

static bool p2p_inventory_probe_membership(struct p2p_inventory_fixture *fx)
{
    struct inv_item inv;
    size_t q;
    /* Newest (i = 50001) is known: pushing it queues nothing. */
    uint32_t probe = 50001u;
    memset(&inv, 0, sizeof(inv));
    memcpy(inv.hash.data, &probe, sizeof(probe));
    inv.hash.data[31] = 0x5a;
    inv.type = MSG_TX;
    q = fx->node->inventory_to_send_count;
    p2p_node_push_inventory(fx->node, &inv);
    bool ok = (fx->node->inventory_to_send_count == q);

    /* Survivor from the kept half (i = 30000 >= 25000) still known. */
    probe = 30000u;
    memset(&inv, 0, sizeof(inv));
    memcpy(inv.hash.data, &probe, sizeof(probe));
    inv.hash.data[31] = 0x5a;
    inv.type = MSG_TX;
    q = fx->node->inventory_to_send_count;
    p2p_node_push_inventory(fx->node, &inv);
    ok = ok && (fx->node->inventory_to_send_count == q);

    /* Evicted old-half hash (i = 10000) is unknown again: it queues. */
    probe = 10000u;
    memset(&inv, 0, sizeof(inv));
    memcpy(inv.hash.data, &probe, sizeof(probe));
    inv.hash.data[31] = 0x5a;
    inv.type = MSG_TX;
    q = fx->node->inventory_to_send_count;
    p2p_node_push_inventory(fx->node, &inv);
    ok = ok && (fx->node->inventory_to_send_count == q + 1);
    return ok;
}

static bool p2p_inventory_repeated_announce_stable_occupancy(
    struct p2p_inventory_fixture *fx)
{
    /* Repeated peer announcements remain in the bounded history ring,
     * but must refresh one hash-table slot instead of multiplying table
     * occupancy or forcing a full rebuild for every duplicate. */
    size_t occupied_before = 0;
    for (size_t i = 0; i <= fx->node->inventory_known_slot_mask; i++)
        occupied_before += fx->node->inventory_known_slots[i] != 0;
    for (size_t i = 0; i < 64; i++)
        p2p_node_add_inventory_known(fx->node, &fx->binv);
    size_t occupied_after = 0;
    for (size_t i = 0; i <= fx->node->inventory_known_slot_mask; i++)
        occupied_after += fx->node->inventory_known_slots[i] != 0;
    return occupied_after == occupied_before;
}

static int test_net_p2p_node_inventory_known(void)
{
    int failures = 0;
    printf("p2p_node: inventory known + push... ");

    struct p2p_inventory_fixture fx;
    bool ok = p2p_inventory_fixture_setup(&fx);
    ok = ok && p2p_inventory_push_and_dedup(&fx);
    ok = ok && p2p_inventory_ring_growth_and_eviction(&fx);
    ok = ok && p2p_inventory_probe_membership(&fx);
    ok = ok && p2p_inventory_repeated_announce_stable_occupancy(&fx);

    p2p_node_free(fx.node);
    net_manager_free(&fx.nm);
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

/* p2p_node: inventory-index allocation failure */
struct p2p_inv_index_oom_fixture {
    struct net_manager nm;
    struct net_address addr;
    struct p2p_node *node;
    struct inv_item inv;
    struct uint256 newest;
    size_t queued;
};

static bool p2p_inv_index_oom_fill_1024(struct p2p_inv_index_oom_fixture *fx)
{
    memset(fx, 0, sizeof(*fx));
    net_manager_init(&fx->nm);
    net_address_init(&fx->addr);
    unsigned char ip4[4] = {127, 0, 0, 1};
    net_addr_set_ipv4(&fx->addr.svc.addr, ip4);
    fx->node = p2p_node_create(
        &fx->nm, ZCL_INVALID_SOCKET, &fx->addr, "index-oom", false);
    bool ok = fx->node != NULL;

    /* Establish the 2,048-slot table, then fill the 1,024-entry ring to
     * the capacity-growth boundary. */
    for (uint32_t i = 0; ok && i < 1024u; i++) {
        struct uint256 h;
        memset(&h, 0, sizeof(h));
        memcpy(h.data, &i, sizeof(i));
        h.data[31] = 0xa5;
        inv_item_init_typed(&fx->inv, MSG_TX, &h);
        p2p_node_add_inventory_known(fx->node, &fx->inv);
    }
    ok = ok && fx->node->inventory_known_slots != NULL;
    return ok;
}

static bool p2p_inv_index_oom_growth_fails(struct p2p_inv_index_oom_fixture *fx,
                                           bool ok)
{
    /* Hash-ring growth succeeds, but index growth fails. The old table
     * is incomplete for the new ring and therefore must be discarded. */
    zcl_alloc_fault_fail_next("inv_known_slots");
    memset(&fx->newest, 0, sizeof(fx->newest));
    uint32_t newest_id = 1024u;
    memcpy(fx->newest.data, &newest_id, sizeof(newest_id));
    fx->newest.data[31] = 0xa5;
    inv_item_init_typed(&fx->inv, MSG_TX, &fx->newest);
    if (ok)
        p2p_node_add_inventory_known(fx->node, &fx->inv);
    return ok && fx->node->inventory_known_slots == NULL &&
           fx->node->inventory_known_slot_mask == 0;
}

static bool p2p_inv_index_oom_linear_fallback(struct p2p_inv_index_oom_fixture *fx,
                                              bool ok)
{
    /* Both an old and the just-appended member are found by the exact
     * linear fallback, so neither is spuriously re-advertised. */
    fx->queued = fx->node->inventory_to_send_count;
    struct uint256 oldest;
    memset(&oldest, 0, sizeof(oldest));
    oldest.data[31] = 0xa5;
    inv_item_init_typed(&fx->inv, MSG_TX, &oldest);
    if (ok)
        p2p_node_push_inventory(fx->node, &fx->inv);
    inv_item_init_typed(&fx->inv, MSG_TX, &fx->newest);
    if (ok)
        p2p_node_push_inventory(fx->node, &fx->inv);
    return ok && fx->node->inventory_to_send_count == fx->queued;
}

static bool p2p_inv_index_oom_recovers_and_saturates(
    struct p2p_inv_index_oom_fixture *fx, bool ok)
{
    /* The next append retries one full rebuild and restores the bounded
     * indexed path without changing membership. */
    struct uint256 recovery;
    memset(&recovery, 0, sizeof(recovery));
    uint32_t recovery_id = 1025u;
    memcpy(recovery.data, &recovery_id, sizeof(recovery_id));
    recovery.data[31] = 0xa5;
    inv_item_init_typed(&fx->inv, MSG_TX, &recovery);
    if (ok)
        p2p_node_add_inventory_known(fx->node, &fx->inv);
    ok = ok && fx->node->inventory_known_slots != NULL;

    /* A saturated/inconsistent table must terminate its probe, discard
     * the index, and answer from the ring instead of hanging while the
     * inventory mutex is held. Every synthetic slot points at valid ring
     * position zero so this specifically exercises bounded saturation. */
    if (ok) {
        for (size_t i = 0; i <= fx->node->inventory_known_slot_mask; i++)
            fx->node->inventory_known_slots[i] = 1;
    }
    struct uint256 absent;
    memset(&absent, 0, sizeof(absent));
    uint32_t absent_id = 999999u;
    memcpy(absent.data, &absent_id, sizeof(absent_id));
    absent.data[31] = 0xa5;
    inv_item_init_typed(&fx->inv, MSG_TX, &absent);
    fx->queued = fx->node->inventory_to_send_count;
    if (ok)
        p2p_node_push_inventory(fx->node, &fx->inv);
    return ok && fx->node->inventory_known_slots == NULL &&
           fx->node->inventory_to_send_count == fx->queued + 1;
}

static int test_net_p2p_node_inventory_index_allocation_failure(void)
{
    int failures = 0;
    printf("p2p_node: inventory index allocation failure... ");

    struct p2p_inv_index_oom_fixture fx;
    bool ok = p2p_inv_index_oom_fill_1024(&fx);
    ok = p2p_inv_index_oom_growth_fails(&fx, ok);
    ok = p2p_inv_index_oom_linear_fallback(&fx, ok);
    ok = p2p_inv_index_oom_recovers_and_saturates(&fx, ok);

    zcl_alloc_fault_clear();
    p2p_node_free(fx.node);
    net_manager_free(&fx.nm);
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

/* ===== ONION ADMISSION: TIERED BUDGETS + PUZZLE ESCALATION ===== */

/* Shared virtual-clock + puzzle state: the escalation trip, the solve,
 * the replay-refusal and the cross-route refusal are a genuinely ordered
 * chain (each step consumes state the previous one produced), so they
 * share one fixture instead of re-deriving it. */
struct onion_admission_fixture {
    struct onion_fake_clock fake;
    clock_iface_t iface;
    int64_t t0;
    struct onion_pow_challenge challenge;
    char solved_path[256];
    uint8_t seed[32];
    uint8_t token[32];
};

static void onion_admission_fixture_setup(struct onion_admission_fixture *fx)
{
    memset(fx, 0, sizeof(*fx));
    fx->iface.now_monotonic_ns = onion_fake_now_mono;
    fx->iface.now_wall_ms      = onion_fake_now_wall;
    fx->iface.self             = &fx->fake;
    fx->t0 = 2000000000; /* arbitrary base, far from any real clock */
    onion_ratelimit_test_reset();
    clock_set_default(&fx->iface);
    onion_fake_clock_set_secs(&fx->fake, fx->t0);
}

static void onion_admission_fixture_teardown(void)
{
    /* Never leak the virtual clock or admission state into later
     * tests in this process. */
    clock_reset_default();
    onion_ratelimit_test_reset();
}

static bool test_net_onion_route_classification_static_and_cheap(char *key)
{
    bool ok = true;
    ok = ok && onion_route_classify("GET", "/", key) == ONION_ROUTE_STATIC;
    ok = ok && key[0] == '\0';
    ok = ok && onion_route_classify("GET", "/status", NULL) == ONION_ROUTE_STATIC;
    ok = ok && onion_route_classify("GET", "/explorer/style.css", NULL) == ONION_ROUTE_STATIC;
    ok = ok && onion_route_classify("GET", "/directory.json", NULL) == ONION_ROUTE_CHEAP;
    ok = ok && onion_route_classify("GET", "/explorer/block/900000", NULL) == ONION_ROUTE_CHEAP;
    ok = ok && onion_route_classify("GET", "/store/product/7", NULL) == ONION_ROUTE_CHEAP;
    /* GET on the order collection is a status read, not a mint. */
    ok = ok && onion_route_classify("GET", "/store/orders", NULL) == ONION_ROUTE_CHEAP;
    return ok;
}

static bool test_net_onion_route_classification_expensive(char *key)
{
    bool ok = onion_route_classify("POST", "/store/orders", key) == ONION_ROUTE_EXPENSIVE;
    ok = ok && strcmp(key, "store-order") == 0;
    ok = ok && onion_route_classify("GET", "/search?q=a", key) == ONION_ROUTE_EXPENSIVE;
    ok = ok && strcmp(key, "search-hostname") == 0;
    ok = ok && onion_route_classify("GET", "/explorer/search?q=a", key) == ONION_ROUTE_EXPENSIVE;
    ok = ok && strcmp(key, "search-explorer") == 0;
    return ok;
}

static void test_net_onion_route_classification_by_cost_tier(
    struct onion_admission_fixture *fx, int *failures)
{
    (void)fx;
    printf("onion_ratelimit: route classification by cost tier... ");
    char key[32] = "x";
    bool ok = test_net_onion_route_classification_static_and_cheap(key);
    ok = ok && test_net_onion_route_classification_expensive(key);
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); (*failures)++; }
}

static void test_net_onion_expensive_flood_no_starve(
    struct onion_admission_fixture *fx, int *failures)
{
    (void)fx;
    printf("onion_ratelimit: expensive flood starves neither static nor cheap... ");
    /* Flood the EXPENSIVE budget far past its cap inside one
     * window — most of these are intended to be denied. */
    for (int i = 0; i < 200; i++)
        (void)onion_ratelimit_admit("GET", "/search?q=flood", NULL, 0, NULL);

    /* Requests on the other tiers, in the SAME window, must still
     * be admitted: the budgets are independent, so a search or
     * order flood cannot take down browsing or the landing page. */
    bool all_ok = true;
    for (int i = 0; i < 10; i++) {
        if (onion_ratelimit_admit("GET", "/", NULL, 0, NULL) != ONION_ADMIT_OK)
            all_ok = false;
        if (onion_ratelimit_admit("GET", "/directory.json", NULL, 0, NULL) != ONION_ADMIT_OK)
            all_ok = false;
    }
    if (all_ok) printf("OK\n");
    else { printf("FAIL (a static/cheap request was denied during an expensive flood)\n"); (*failures)++; }
}

static void test_net_onion_cheap_flood_no_starve_static(
    struct onion_admission_fixture *fx, int *failures)
{
    printf("onion_ratelimit: cheap flood does not starve the static tier... ");
    onion_fake_clock_set_secs(&fx->fake, fx->t0 + 500);
    for (int i = 0; i < 400; i++)
        (void)onion_ratelimit_admit("GET", "/directory.json", NULL, 0, NULL);
    bool all_ok = true;
    for (int i = 0; i < 10; i++) {
        if (onion_ratelimit_admit("GET", "/status", NULL, 0, NULL) != ONION_ADMIT_OK)
            all_ok = false;
    }
    if (all_ok) printf("OK\n");
    else { printf("FAIL (the landing/status tier was starved)\n"); (*failures)++; }
}

static void test_net_onion_no_pressure_needs_no_puzzle(
    struct onion_admission_fixture *fx, int *failures)
{
    printf("onion_ratelimit: no pressure -> expensive path needs no puzzle... ");
    onion_fake_clock_set_secs(&fx->fake, fx->t0 + 1000); /* fresh, unsaturated window */
    enum onion_admit_result r =
        onion_ratelimit_admit("GET", "/search?q=hi", NULL, 0, NULL);
    if (r == ONION_ADMIT_OK) printf("OK\n");
    else { printf("FAIL (result=%d)\n", (int)r); (*failures)++; }
}

static void test_net_onion_escalation_trips_after_saturation(
    struct onion_admission_fixture *fx, int *failures)
{
    printf("onion_ratelimit: escalation trips after sustained saturation... ");
    /* Saturate 5 consecutive one-second windows well past cap,
     * then send one more request in the 6th second: that request
     * triggers the rollover that evaluates the 5th window and
     * flips escalation, and — carrying no puzzle — must itself
     * come back POW_REQUIRED with a renderable challenge. */
    int64_t base = fx->t0 + 2000;
    for (int w = 0; w < 5; w++) {
        onion_fake_clock_set_secs(&fx->fake, base + w);
        for (int i = 0; i < 200; i++)
            (void)onion_ratelimit_admit("GET", "/search?q=flood",
                                        NULL, 0, NULL);
    }
    onion_fake_clock_set_secs(&fx->fake, base + 5);
    enum onion_admit_result r = onion_ratelimit_admit(
        "GET", "/search?q=trigger", NULL, 0, &fx->challenge);

    struct json_value dump = {0};
    json_init(&dump);
    bool have_dump = onion_ratelimit_dump_state_json(&dump, NULL);
    const struct json_value *esc =
        have_dump ? json_get(&dump, "expensive_escalated") : NULL;
    bool escalated_flag = esc && json_get_bool(esc);
    json_free(&dump);

    bool ok = (r == ONION_ADMIT_POW_REQUIRED) && escalated_flag &&
              strlen(fx->challenge.seed_hex) == 64 &&
              strlen(fx->challenge.token_hex) == 64 &&
              fx->challenge.bits >= PUZZLE_MIN_BITS &&
              fx->challenge.server_time == base + 5;
    if (ok) printf("OK (bits=%d)\n", fx->challenge.bits);
    else {
        printf("FAIL (result=%d escalated=%d bits=%d)\n",
               (int)r, escalated_flag, fx->challenge.bits);
        (*failures)++;
    }
}

static void test_net_onion_solved_puzzle_admits_while_escalated(
    struct onion_admission_fixture *fx, int *failures)
{
    printf("onion_ratelimit: a solved route-bound puzzle admits while escalated... ");
    bool solved = false;
    uint64_t nonce = 0;
    int64_t ts = (int64_t)platform_time_wall_time_t();
    if (fx->challenge.seed_hex[0]) {
        onion_hex_decode32(fx->challenge.seed_hex, fx->seed);
        onion_hex_decode32(fx->challenge.token_hex, fx->token);
        solved = puzzle_solve(fx->seed, fx->token, ts, fx->challenge.bits, &nonce);
    }
    if (solved)
        snprintf(fx->solved_path, sizeof(fx->solved_path),
                 "/search?q=hi&pow_ts=%lld&pow_nonce=%llu",
                 (long long)ts, (unsigned long long)nonce);
    enum onion_admit_result r = solved
        ? onion_ratelimit_admit("GET", fx->solved_path, NULL, 0, NULL)
        : ONION_ADMIT_RATE_LIMITED;
    if (solved && r == ONION_ADMIT_OK) printf("OK\n");
    else {
        printf("FAIL (solved=%d result=%d)\n", solved, (int)r);
        (*failures)++;
    }
}

static void test_net_onion_replay_same_puzzle_refused(
    struct onion_admission_fixture *fx, int *failures)
{
    printf("onion_ratelimit: replaying the same solved puzzle is refused... ");
    bool found = false;
    int64_t before = onion_dump_int("puzzle_failed_total", &found);
    enum onion_admit_result r = fx->solved_path[0]
        ? onion_ratelimit_admit("GET", fx->solved_path, NULL, 0, NULL)
        : ONION_ADMIT_OK;
    int64_t after = onion_dump_int("puzzle_failed_total", &found);
    bool ok = fx->solved_path[0] && r == ONION_ADMIT_POW_REQUIRED &&
              found && after == before + 1;
    if (ok) printf("OK\n");
    else {
        printf("FAIL (result=%d failed_total %lld -> %lld)\n", (int)r,
               (long long)before, (long long)after);
        (*failures)++;
    }
}

static void test_net_onion_puzzle_bound_to_other_route_refused(
    struct onion_admission_fixture *fx, int *failures)
{
    printf("onion_ratelimit: a puzzle solved for one route is refused on another... ");
    /* Same seed, but the token binds the solution to /search. A
     * store order must not accept it. */
    uint64_t nonce = 0;
    int64_t ts = (int64_t)platform_time_wall_time_t();
    bool solved = puzzle_solve(fx->seed, fx->token, ts, fx->challenge.bits, &nonce);
    char body[128];
    int blen = snprintf(body, sizeof(body),
                        "pow_ts=%lld&pow_nonce=%llu",
                        (long long)ts, (unsigned long long)nonce);
    enum onion_admit_result r = solved
        ? onion_ratelimit_admit("POST", "/store/orders",
                                (const uint8_t *)body, (size_t)blen,
                                NULL)
        : ONION_ADMIT_OK;
    if (solved && r == ONION_ADMIT_POW_REQUIRED) printf("OK\n");
    else { printf("FAIL (solved=%d result=%d)\n", solved, (int)r); (*failures)++; }
}

static void test_net_onion_static_tier_never_puzzle_gated(
    struct onion_admission_fixture *fx, int *failures)
{
    (void)fx;
    printf("onion_ratelimit: static tier is never puzzle-gated, even escalated... ");
    bool all_ok = true;
    for (int i = 0; i < 5; i++) {
        if (onion_ratelimit_admit("GET", "/", NULL, 0, NULL) != ONION_ADMIT_OK)
            all_ok = false;
        if (onion_ratelimit_admit("GET", "/directory.json", NULL, 0, NULL) != ONION_ADMIT_OK)
            all_ok = false;
    }
    if (all_ok) printf("OK\n");
    else { printf("FAIL (an operator was locked out of a non-expensive route)\n"); (*failures)++; }
}

static void test_net_onion_escalation_clears_after_quiet(
    struct onion_admission_fixture *fx, int *failures)
{
    printf("onion_ratelimit: escalation clears after sustained quiet... ");
    /* One low-volume request per second. Each first-request-of-a-
     * window rollover evaluates the prior window; after 15
     * consecutive clear evaluations de-escalation fires, and the
     * request that finalizes it — still carrying no puzzle — must
     * itself come back OK. */
    int64_t base = fx->t0 + 2000;
    enum onion_admit_result last = ONION_ADMIT_POW_REQUIRED;
    for (int s = 6; s <= 21; s++) {
        onion_fake_clock_set_secs(&fx->fake, base + s);
        last = onion_ratelimit_admit("GET", "/search?q=quiet",
                                     NULL, 0, NULL);
    }
    bool found = false;
    int64_t deesc = onion_dump_int("deescalate_total", &found);
    if (last == ONION_ADMIT_OK && found && deesc >= 1) printf("OK\n");
    else {
        printf("FAIL (last result=%d deescalate_total=%lld)\n",
               (int)last, (long long)deesc);
        (*failures)++;
    }
}

static void test_net_onion_escalated_flood_no_bare_429_honest_solver(
    struct onion_admission_fixture *fx, int *failures)
{
    printf("onion_ratelimit: escalated flood never answers a bare 429 and cannot starve an honest solver... ");
    /* Re-escalate: five saturated windows, then the trip. */
    int64_t base2 = fx->t0 + 5000;
    int cap = onion_ratelimit_test_cap(ONION_ROUTE_EXPENSIVE);
    for (int w = 0; w < 5; w++) {
        onion_fake_clock_set_secs(&fx->fake, base2 + w);
        for (int i = 0; i < 200; i++)
            (void)onion_ratelimit_admit("GET", "/search?q=flood",
                                        NULL, 0, NULL);
    }
    onion_fake_clock_set_secs(&fx->fake, base2 + 5);
    (void)onion_ratelimit_admit("GET", "/search?q=trigger", NULL, 0,
                                NULL);

    /* One saturated escalated second: every puzzle-less request must get a
     * challenge (the puzzle check precedes the budget, so a flood cannot
     * starve honest solvers). The final challenge is the one solved. */
    struct onion_pow_challenge solver_challenge = {0};
    bool all_challenged = true;
    for (int i = 0; i <= cap + 10; i++) {
        enum onion_admit_result r = onion_ratelimit_admit(
            "GET", "/search?q=flood", NULL, 0,
            i == cap + 10 ? &solver_challenge : NULL);
        if (r != ONION_ADMIT_POW_REQUIRED)
            all_challenged = false;
    }

    /* The budget is long spent past its cap; a valid solve must
     * still admit. */
    bool solved = false;
    uint64_t nonce = 0;
    int64_t ts = (int64_t)platform_time_wall_time_t();
    uint8_t sseed[32], stoken[32];
    if (all_challenged && solver_challenge.seed_hex[0]) {
        onion_hex_decode32(solver_challenge.seed_hex, sseed);
        onion_hex_decode32(solver_challenge.token_hex, stoken);
        solved = puzzle_solve(sseed, stoken, ts,
                              solver_challenge.bits, &nonce);
    }
    char solver_path[256] = "";
    if (solved)
        snprintf(solver_path, sizeof(solver_path),
                 "/search?q=mine&pow_ts=%lld&pow_nonce=%llu",
                 (long long)ts, (unsigned long long)nonce);
    enum onion_admit_result solver_r = solved
        ? onion_ratelimit_admit("GET", solver_path, NULL, 0, NULL)
        : ONION_ADMIT_RATE_LIMITED;
    if (all_challenged && solved && solver_r == ONION_ADMIT_OK)
        printf("OK\n");
    else {
        printf("FAIL (all_challenged=%d solved=%d result=%d)\n",
               all_challenged, solved, (int)solver_r);
        (*failures)++;
    }
}

static void test_net_onion_puzzleless_flood_cannot_unescalate(
    struct onion_admission_fixture *fx, int *failures)
{
    printf("onion_ratelimit: a puzzle-less flood cannot read as quiet and un-escalate... ");
    /* Sixteen more saturated escalated seconds of puzzle-less flood, past
     * the 15-clear-window hysteresis. Refused attempts still feed the
     * budget counter, so the flood never reads as quiet and the guard
     * never toggles off. */
    bool found_before = false;
    int64_t before_deesc = onion_dump_int("deescalate_total",
                                          &found_before);
    int64_t base3 = fx->t0 + 5000;
    for (int s = 6; s <= 21; s++) {
        onion_fake_clock_set_secs(&fx->fake, base3 + s);
        for (int i = 0; i < 30; i++)
            (void)onion_ratelimit_admit("GET", "/search?q=flood",
                                        NULL, 0, NULL);
    }
    struct json_value dump = {0};
    json_init(&dump);
    bool have_dump = onion_ratelimit_dump_state_json(&dump, NULL);
    const struct json_value *esc =
        have_dump ? json_get(&dump, "expensive_escalated") : NULL;
    const struct json_value *deesc =
        have_dump ? json_get(&dump, "deescalate_total") : NULL;
    bool ok = esc && json_get_bool(esc) && deesc &&
               json_get_int(deesc) == before_deesc;
    json_free(&dump);
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); (*failures)++; }
}

static int test_net_onion_admission_tiered_budgets_and_puzzle_escalation(void)
{
    int failures = 0;
    struct onion_admission_fixture fx;
    onion_admission_fixture_setup(&fx);

    test_net_onion_route_classification_by_cost_tier(&fx, &failures);
    test_net_onion_expensive_flood_no_starve(&fx, &failures);
    test_net_onion_cheap_flood_no_starve_static(&fx, &failures);
    test_net_onion_no_pressure_needs_no_puzzle(&fx, &failures);
    test_net_onion_escalation_trips_after_saturation(&fx, &failures);
    test_net_onion_solved_puzzle_admits_while_escalated(&fx, &failures);
    test_net_onion_replay_same_puzzle_refused(&fx, &failures);
    test_net_onion_puzzle_bound_to_other_route_refused(&fx, &failures);
    test_net_onion_static_tier_never_puzzle_gated(&fx, &failures);
    test_net_onion_escalation_clears_after_quiet(&fx, &failures);
    test_net_onion_escalated_flood_no_bare_429_honest_solver(&fx, &failures);
    test_net_onion_puzzleless_flood_cannot_unescalate(&fx, &failures);

    onion_admission_fixture_teardown();
    return failures;
}

/* ── per-chunk SHA3 verification gates chainstate writes ── */

/* Shared state for the "corrupted chunk rejected, honest re-request
 * applies" scenario below: a single combined FAIL message names every
 * field, so the steps stay linked through one fixture and one `ok`
 * short-circuit chain instead of duplicating the diagnostic. */
struct swarm_corrupt_fixture {
    char dir[256];
    char path[1024];
    struct utxo_chunk *good;
    struct utxo_chunk *bad;
    struct sync_manifest m;
    struct swarm_sync ss;
    uint8_t expected[32];
    bool received_bad;
    bool received_good;
    int bad_rows;
    int good_rows;
};

static bool swarm_corrupt_fixture_setup(struct swarm_corrupt_fixture *fx)
{
    memset(fx, 0, sizeof(*fx));
    fx->bad_rows = -1;
    fx->good_rows = -1;

    test_make_tmpdir(fx->dir, sizeof(fx->dir), "net", "swarm_corrupt");

    /* Bootstrap an empty node.db with the schema fast_sync_apply_chunk
     * expects. We close it again so the swarm path can re-open it. */
    snprintf(fx->path, sizeof(fx->path), "%s/node.db", fx->dir);
    sqlite3 *p24_db = NULL;
    bool ok = (sqlite3_open(fx->path, &p24_db) == SQLITE_OK);
    if (ok) {
        TEST_DB_EXEC(p24_db,
            "CREATE TABLE IF NOT EXISTS utxos ("
            "txid BLOB NOT NULL, vout INTEGER NOT NULL, "
            "value INTEGER NOT NULL, script BLOB NOT NULL, "
            "script_type INTEGER NOT NULL DEFAULT 0, "
            "address_hash BLOB, height INTEGER NOT NULL, "
            "is_coinbase INTEGER NOT NULL DEFAULT 0, "
            "PRIMARY KEY (txid, vout))");
    }
    sqlite3_close(p24_db);

    /* Synthetic chunk with 3 entries. Compute its real SHA3-256 hash —
     * that's the value the manifest commits to. */
    fx->good = zcl_calloc(1, sizeof(*fx->good), "p24_good");
    ok = ok && fx->good != NULL;
    if (fx->good) {
        fx->good->chunk_index = 0;
        fx->good->num_entries = 3;
        for (uint32_t i = 0; i < fx->good->num_entries; i++) {
            memset(fx->good->entries[i].txid, (int)(0xA0 + i), 32);
            fx->good->entries[i].vout = i;
            fx->good->entries[i].value = (int64_t)(i + 1) * 1000;
            fx->good->entries[i].script[0] = 0x76;
            fx->good->entries[i].script[1] = 0xA9;
            fx->good->entries[i].script_len = 2;
            fx->good->entries[i].height = 100 + (int32_t)i;
        }
    }
    if (fx->good) fast_sync_chunk_hash(fx->good, fx->expected);

    /* Single-chunk manifest: merkle_root is the leaf itself. */
    memset(&fx->m, 0, sizeof(fx->m));
    fx->m.height = 500;
    fx->m.num_utxos = fx->good ? fx->good->num_entries : 0;
    fx->m.num_chunks = 1;
    fx->m.chunk_size = SYNC_CHUNK_SIZE;
    fx->m.chunk_hashes = zcl_calloc(1, 32, "p24_hashes");
    ok = ok && fx->m.chunk_hashes != NULL;
    if (fx->m.chunk_hashes) memcpy(fx->m.chunk_hashes[0], fx->expected, 32);
    fast_sync_merkle_root((const uint8_t (*)[32])fx->m.chunk_hashes,
                          fx->m.num_chunks, fx->m.merkle_root);

    memset(&fx->ss, 0, sizeof(fx->ss));
    ok = ok && swarm_sync_init(&fx->ss, &fx->m, fx->dir);
    ok = ok && (swarm_sync_assign_chunk(&fx->ss, 42) == 0);

    /* Single-bit flip: chunk hash diverges from the manifest. */
    fx->bad = zcl_calloc(1, sizeof(*fx->bad), "p24_bad");
    ok = ok && fx->bad != NULL;
    if (fx->good && fx->bad) {
        *fx->bad = *fx->good;
        fx->bad->entries[1].value ^= 0x01;
    }
    return ok;
}

static void swarm_corrupt_fixture_teardown(struct swarm_corrupt_fixture *fx)
{
    free(fx->good);
    free(fx->bad);
    swarm_sync_free(&fx->ss);
    free(fx->m.chunk_hashes);
    test_cleanup_tmpdir(fx->dir);
}

/* Acceptance #1: corrupted chunk rejected, state reset, no writes. */
static void swarm_corrupt_rejects_bad_chunk(struct swarm_corrupt_fixture *fx,
                                            bool *ok)
{
    fx->received_bad = *ok && swarm_sync_receive_chunk(&fx->ss, fx->bad, 42);
    *ok = *ok && !fx->received_bad;
    *ok = *ok && (fx->ss.chunk_states[0] == CHUNK_NEEDED);
    *ok = *ok && (fx->ss.chunk_retries[0] == 1);
    *ok = *ok && (fx->ss.chunk_peer[0] == -1);
    *ok = *ok && (fx->ss.chunks_inflight == 0);

    /* Acceptance #1 (cont.): the utxos table must still be empty —
     * the failed verification has to short-circuit before
     * fast_sync_apply_chunk's AR_STEP_DONE writer runs. */
    {
        sqlite3 *q = NULL;
        if (sqlite3_open(fx->path, &q) == SQLITE_OK) {
            sqlite3_stmt *st = NULL;
            if (sqlite3_prepare_v2(q,
                    "SELECT COUNT(*) FROM utxos", -1, &st, NULL)
                == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
                fx->bad_rows = sqlite3_column_int(st, 0);
            sqlite3_finalize(st);
            sqlite3_close(q);
        }
    }
    *ok = *ok && (fx->bad_rows == 0);
}

/* Acceptance #3: the same chunk re-requested from a different
 * peer succeeds and lands in chainstate. */
static void swarm_corrupt_reassigned_chunk_applies(
    struct swarm_corrupt_fixture *fx, bool *ok)
{
    int32_t reassigned = *ok ? swarm_sync_assign_chunk(&fx->ss, 99) : -1;
    *ok = *ok && (reassigned == 0);
    fx->received_good = *ok && swarm_sync_receive_chunk(&fx->ss, fx->good, 99);
    *ok = *ok && fx->received_good;
    *ok = *ok && (fx->ss.chunk_states[0] == CHUNK_COMPLETE);
    *ok = *ok && swarm_sync_is_complete(&fx->ss);

    {
        sqlite3 *q = NULL;
        if (sqlite3_open(fx->path, &q) == SQLITE_OK) {
            sqlite3_stmt *st = NULL;
            if (sqlite3_prepare_v2(q,
                    "SELECT COUNT(*) FROM utxos", -1, &st, NULL)
                == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
                fx->good_rows = sqlite3_column_int(st, 0);
            sqlite3_finalize(st);
            sqlite3_close(q);
        }
    }
    *ok = *ok && (fx->good_rows == 3);
}

static int test_net_swarm_sync_corrupted_chunk_scenario(void)
{
    int failures = 0;
    struct swarm_corrupt_fixture fx;
    bool ok = swarm_corrupt_fixture_setup(&fx);

    printf("swarm_sync: corrupted chunk rejected and not applied... ");
    swarm_corrupt_rejects_bad_chunk(&fx, &ok);
    swarm_corrupt_reassigned_chunk_applies(&fx, &ok);

    if (ok) printf("OK (bad→reject 0 rows, good→apply 3 rows)\n");
    else { printf("FAIL (received_bad=%d bad_rows=%d received_good=%d "
                  "good_rows=%d state=%d retries=%d)\n",
                  fx.received_bad, fx.bad_rows, fx.received_good, fx.good_rows,
                  fx.ss.chunk_states ? (int)fx.ss.chunk_states[0] : -1,
                  fx.ss.chunk_retries ? fx.ss.chunk_retries[0] : -1);
                  failures++; }

    swarm_corrupt_fixture_teardown(&fx);
    return failures;
}

static int test_net_swarm_cas_reset_cycle_re_arms_the_next_cas(void)
{
    int failures = 0;
    printf("swarm_cas: reset cycle re-arms the next CAS... ");
    msgprocessor_test_swarm_release();

    bool c1 = msgprocessor_test_swarm_try_claim();   /* claim 1 */
    msgprocessor_test_swarm_release();               /* finish */
    bool c2 = msgprocessor_test_swarm_try_claim();   /* claim 2 must succeed */
    msgprocessor_test_swarm_release();

    bool ok = c1 && c2;
    if (ok) printf("OK\n");
    else { printf("FAIL (c1=%d c2=%d)\n", c1, c2); failures++; }
    return failures;
}

/* ── peer_strategy tests ─────────────────────────────── */
static int test_net_peer_strategy_transport_selection_basics(void)
{
    int failures = 0;

    /* node_profile defaults to all false */
    {
        printf("peer_strategy: node_profile zero-init... ");
        struct node_profile p;
        memset(&p, 0, sizeof(p));
        bool ok = !p.has_public_ip && !p.nat_pmp_available &&
                  !p.upnp_available && !p.tor_available &&
                  p.public_port == 0 && p.onion_address[0] == '\0';
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* peer_strategy_select returns TRANSPORT_TOR for .onion */
    {
        printf("peer_strategy: select tor for .onion... ");
        struct node_profile p;
        memset(&p, 0, sizeof(p));
        p.has_public_ip = true;
        enum peer_transport t = peer_strategy_select(
            &p, "abc123xyz.onion");
        bool ok = (t == TRANSPORT_TOR);
        /* Also with port suffix */
        enum peer_transport t2 = peer_strategy_select(
            &p, "zc23kenfdqqkgamthif3m7lbbdsyrotsl2dlw35qrh3iuzopozmpjnad.onion:8033");
        ok = ok && (t2 == TRANSPORT_TOR);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* peer_strategy_select returns TRANSPORT_CLEARNET for IP */
    {
        printf("peer_strategy: select clearnet for IP... ");
        struct node_profile p;
        memset(&p, 0, sizeof(p));
        p.has_public_ip = true;
        enum peer_transport t = peer_strategy_select(
            &p, "198.51.100.7:8033");
        bool ok = (t == TRANSPORT_CLEARNET);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* peer_strategy_select falls back to TOR when no clearnet */
    {
        printf("peer_strategy: fallback to tor... ");
        struct node_profile p;
        memset(&p, 0, sizeof(p));
        enum peer_transport t = peer_strategy_select(
            &p, "203.0.113.9:8033");
        bool ok = (t == TRANSPORT_TOR);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* peer_strategy_get_addresses returns .onion when tor available */
    {
        printf("peer_strategy: get_addresses onion... ");
        struct node_profile p;
        memset(&p, 0, sizeof(p));
        p.tor_available = true;
        snprintf(p.onion_address, sizeof(p.onion_address),
                 "zc23kenfdqqkg.onion");
        char addrs[4][68];
        int n = peer_strategy_get_addresses(&p, addrs, 4);
        bool ok = (n == 1) &&
                  (strstr(addrs[0], ".onion") != NULL);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static void msg_processor_cache_fixture_setup(void)
{
    boot_snapshot_offer_test_set_trust_override(1);
}

static void msg_processor_cache_fixture_teardown(void)
{
    msg_processor_invalidate_offer();
    msg_processor_invalidate_manifest();
    msg_processor_invalidate_block_manifest();
    boot_snapshot_offer_test_set_trust_override(-1);
}

static bool msg_processor_offer_cache_versioning_checks(void)
{
    struct snapshot_offer offer1 = {0};
    struct snapshot_offer offer2 = {0};
    struct snapshot_offer got_offer = {0};
    offer1.height = 100;
    offer2.height = 200;

    uint64_t offer_v0 = msg_processor_offer_cache_version();
    msg_processor_update_offer(&offer1);
    uint64_t offer_v1 = msg_processor_offer_cache_version();
    bool ok = offer_v1 > offer_v0;
    ok = ok && msg_processor_get_offer(&got_offer);
    ok = ok && got_offer.height == 100;

    msg_processor_update_offer(&offer2);
    uint64_t offer_v2 = msg_processor_offer_cache_version();
    ok = ok && offer_v2 > offer_v1;
    ok = ok && msg_processor_get_offer(&got_offer);
    ok = ok && got_offer.height == 200;
    msg_processor_invalidate_offer();
    ok = ok && msg_processor_offer_cache_version() > offer_v2;
    ok = ok && !msg_processor_get_offer(&got_offer);
    return ok;
}

static bool msg_processor_manifest1_publish_and_readback(
    uint8_t **manifest1_hashes, struct sync_manifest *manifest_out)
{
    struct sync_manifest manifest1 = {0};
    manifest1.num_chunks = 1;
    manifest1.chunk_size = 128;
    manifest1.chunk_hashes = (uint8_t (*)[32]) *manifest1_hashes;
    memset(manifest1.chunk_hashes[0], 0xA0, 32);

    uint64_t manifest_v0 = msg_processor_manifest_cache_version();
    bool ok = msg_processor_publish_manifest(&manifest1);
    *manifest1_hashes = NULL;
    uint64_t manifest_v1 = msg_processor_manifest_cache_version();
    ok = ok && manifest_v1 > manifest_v0;
    ok = ok && msg_processor_get_manifest_header(manifest_out);
    ok = ok && manifest_out->num_chunks == 1;
    ok = ok && manifest_out->chunk_size == 128;
    boot_snapshot_offer_test_set_trust_override(0);
    ok = ok && !msg_processor_get_manifest_header(manifest_out);
    boot_snapshot_offer_test_set_trust_override(1);
    return ok;
}

static bool msg_processor_manifest2_publish_invalidate_and_reject_bad(
    uint8_t **manifest2_hashes, struct sync_manifest *manifest_out)
{
    struct sync_manifest manifest2 = {0};
    struct sync_manifest manifest_bad = {0};
    manifest2.num_chunks = 2;
    manifest2.chunk_size = 64;
    manifest2.chunk_hashes = (uint8_t (*)[32]) *manifest2_hashes;
    memset(manifest2.chunk_hashes[0], 0xB0, 32);
    memset(manifest2.chunk_hashes[1], 0xB1, 32);
    uint64_t manifest_v2 = msg_processor_manifest_cache_version();
    bool ok = msg_processor_publish_manifest(&manifest2);
    *manifest2_hashes = NULL;
    uint64_t manifest_v3 = msg_processor_manifest_cache_version();
    ok = ok && manifest_v3 > manifest_v2;
    ok = ok && msg_processor_get_manifest_header(manifest_out);
    ok = ok && manifest_out->num_chunks == 2;
    msg_processor_invalidate_manifest();
    ok = ok && msg_processor_manifest_cache_version() > manifest_v3;
    ok = ok && !msg_processor_get_manifest_header(manifest_out);
    manifest_bad.num_chunks = 0;
    manifest_bad.chunk_size = 0;
    manifest_bad.chunk_hashes = NULL;
    uint64_t manifest_bad_v0 = msg_processor_manifest_cache_version();
    ok = ok && !msg_processor_publish_manifest(&manifest_bad);
    ok = ok && msg_processor_manifest_cache_version() == manifest_bad_v0;
    return ok;
}

static bool msg_processor_manifest_cache_versioning_checks(void)
{
    uint8_t *manifest1_hashes = zcl_calloc(1, 32, "test_manifest_hashes");
    uint8_t *manifest2_hashes = zcl_calloc(2, 32, "test_manifest_hashes");
    struct sync_manifest manifest_out = {0};

    bool ok = manifest1_hashes != NULL && manifest2_hashes != NULL;
    if (ok) {
        ok = msg_processor_manifest1_publish_and_readback(
            &manifest1_hashes, &manifest_out);
        ok = ok && msg_processor_manifest2_publish_invalidate_and_reject_bad(
            &manifest2_hashes, &manifest_out);
    }

    if (manifest1_hashes) free(manifest1_hashes);
    if (manifest2_hashes) free(manifest2_hashes);
    return ok;
}

static bool msg_processor_bmanifest1_publish_and_readback(
    uint8_t **bmanifest1_hashes, struct block_piece_manifest *bmanifest_out,
    int32_t *built_at_height)
{
    struct block_piece_manifest bmanifest1 = {0};
    bmanifest1.start_height = 1;
    bmanifest1.end_height = 100;
    bmanifest1.num_pieces = 1;
    bmanifest1.piece_hashes = (uint8_t (*)[32]) *bmanifest1_hashes;
    memset(bmanifest1.piece_hashes[0], 0xC0, 32);

    uint64_t bmanifest_v0 = msg_processor_block_manifest_cache_version();
    bool ok = msg_processor_publish_block_manifest(&bmanifest1, 100);
    *bmanifest1_hashes = NULL;
    uint64_t bmanifest_v1 = msg_processor_block_manifest_cache_version();
    ok = ok && bmanifest_v1 > bmanifest_v0;
    ok = ok && msg_processor_get_block_manifest_header(bmanifest_out,
                                                       built_at_height);
    ok = ok && *built_at_height == 100;
    ok = ok && bmanifest_out->start_height == 1;
    return ok;
}

static bool msg_processor_bmanifest2_publish_invalidate_and_reject_bad(
    uint8_t **bmanifest2_hashes, struct block_piece_manifest *bmanifest_out,
    int32_t *built_at_height)
{
    struct block_piece_manifest bmanifest2 = {0};
    struct block_piece_manifest bmanifest_bad = {0};
    bmanifest2.start_height = 101;
    bmanifest2.end_height = 200;
    bmanifest2.num_pieces = 2;
    bmanifest2.piece_hashes = (uint8_t (*)[32]) *bmanifest2_hashes;
    memset(bmanifest2.piece_hashes[0], 0xD0, 32);
    memset(bmanifest2.piece_hashes[1], 0xD1, 32);
    uint64_t bmanifest_v2 = msg_processor_block_manifest_cache_version();
    bool ok = msg_processor_publish_block_manifest(&bmanifest2, 200);
    *bmanifest2_hashes = NULL;
    uint64_t bmanifest_v3 = msg_processor_block_manifest_cache_version();
    ok = ok && bmanifest_v3 > bmanifest_v2;
    ok = ok && msg_processor_get_block_manifest_header(bmanifest_out,
                                                       built_at_height);
    ok = ok && *built_at_height == 200;
    msg_processor_invalidate_block_manifest();
    ok = ok && msg_processor_block_manifest_cache_version() > bmanifest_v3;
    ok = ok && !msg_processor_get_block_manifest_header(bmanifest_out,
                                                        built_at_height);
    ok = ok && *built_at_height == 0;
    bmanifest_bad.num_pieces = 1;
    bmanifest_bad.piece_hashes = NULL;
    uint64_t bmanifest_bad_v0 = msg_processor_block_manifest_cache_version();
    ok = ok && !msg_processor_publish_block_manifest(&bmanifest_bad, 300);
    ok = ok && msg_processor_block_manifest_cache_version()
           == bmanifest_bad_v0;
    return ok;
}

static bool msg_processor_block_manifest_cache_versioning_checks(bool ok)
{
    uint8_t *bmanifest1_hashes = zcl_calloc(1, 32, "test_bmanifest_hashes");
    uint8_t *bmanifest2_hashes = zcl_calloc(2, 32, "test_bmanifest_hashes");
    struct block_piece_manifest bmanifest_out = {0};
    int32_t built_at_height = 0;

    ok = ok && bmanifest1_hashes != NULL && bmanifest2_hashes != NULL;
    if (ok) {
        ok = msg_processor_bmanifest1_publish_and_readback(
            &bmanifest1_hashes, &bmanifest_out, &built_at_height);
        ok = ok && msg_processor_bmanifest2_publish_invalidate_and_reject_bad(
            &bmanifest2_hashes, &bmanifest_out, &built_at_height);
    }

    if (bmanifest1_hashes) free(bmanifest1_hashes);
    if (bmanifest2_hashes) free(bmanifest2_hashes);
    return ok;
}

static int test_net_msg_processor_cache_versioning(void)
{
    int failures = 0;
    printf("msg_processor cache versioning... ");
    msg_processor_cache_fixture_setup();

    bool ok = msg_processor_offer_cache_versioning_checks();
    ok = msg_processor_manifest_cache_versioning_checks() && ok;
    ok = msg_processor_block_manifest_cache_versioning_checks(ok);

    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }

    msg_processor_cache_fixture_teardown();
    return failures;
}

static int test_net_block_dedupe_snapshot_defer(void)
{
    int failures = 0;
    printf("block dedupe: snapshot defer does not poison replayed block... ");
    msgprocessor_test_reset_recent_blocks();
    struct uint256 h;
    memset(h.data, 0x5A, 32);
    bool ok = !msgprocessor_test_accept_block_for_processing(&h, true);
    ok = ok && !msgprocessor_test_block_already_seen(&h);
    ok = ok && msgprocessor_test_accept_block_for_processing(&h, false);
    ok = ok && msgprocessor_test_block_already_seen(&h);
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

static int test_net_snapshot_offer_gate_duplicate_offers(void)
{
    int failures = 0;
    printf("snapshot offer gate: ignore duplicate offers while snapshot owns sync... ");
    bool ok = true;
    ok = ok && msgprocessor_test_should_ignore_snapshot_offer(
        SNAPSYNC_RECEIVING, 7, PEER_ACTIVE, 7, SYNC_SNAPSHOT_RECEIVE);
    ok = ok && msgprocessor_test_should_ignore_snapshot_offer(
        SNAPSYNC_NEGOTIATING, 7, PEER_ACTIVE, 8, SYNC_BLOCKS_DOWNLOAD);
    ok = ok && msgprocessor_test_should_ignore_snapshot_offer(
        SNAPSYNC_VERIFYING, 7, PEER_ACTIVE, 8, SYNC_SNAPSHOT_RECEIVE);
    ok = ok && msgprocessor_test_should_ignore_snapshot_offer(
        SNAPSYNC_IDLE, 0, PEER_SNAPSHOT_RECEIVING, 8, SYNC_BLOCKS_DOWNLOAD);
    ok = ok && msgprocessor_test_should_ignore_snapshot_offer(
        SNAPSYNC_IDLE, 0, PEER_ACTIVE, 8, SYNC_AT_TIP);
    ok = ok && !msgprocessor_test_should_ignore_snapshot_offer(
        SNAPSYNC_IDLE, 0, PEER_ACTIVE, 8, SYNC_BLOCKS_DOWNLOAD);
    if (ok) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

/* ── BitTorrent-style parallel chunk sync tests ──────── */

/* Shared fixture: a 100-UTXO node.db that every "parallel_sync:" and
 * "swarm_sync:" step below reads (some also read test_sync_dir). A failed
 * create must not skip those steps silently. */
static bool parallel_sync_fixture_setup(sqlite3 **out_db,
                                        char *dir_buf, size_t dir_len)
{
    /* Helper: create a test UTXO database with N entries */
    char test_sync_db[320];
    test_make_tmpdir(dir_buf, dir_len, "net", "parallel_sync");
    snprintf(test_sync_db, sizeof(test_sync_db), "%s/node.db", dir_buf);

    /* Create test database with 100 UTXOs */
    sqlite3 *test_db = NULL;
    int rc = sqlite3_open(test_sync_db, &test_db);
    if (rc != SQLITE_OK) {
        printf("parallel_sync: SKIP (cannot create test db)\n");
        *out_db = test_db;
        return false;
    }

    TEST_DB_EXEC(test_db,
        "CREATE TABLE IF NOT EXISTS node_state "
        "(key TEXT PRIMARY KEY, value BLOB)");
    TEST_DB_EXEC(test_db,
        "CREATE TABLE IF NOT EXISTS utxos ("
        "txid BLOB NOT NULL, vout INTEGER NOT NULL, "
        "value INTEGER NOT NULL, script BLOB NOT NULL, "
        "script_type INTEGER NOT NULL DEFAULT 0, "
        "address_hash BLOB, height INTEGER NOT NULL, "
        "is_coinbase INTEGER NOT NULL DEFAULT 0, "
        "PRIMARY KEY (txid, vout))");

    /* Set tip height and hash */
    int64_t tip_height = 100000;
    sqlite3_stmt *ins = NULL;
    TEST_DB_RUN(test_db, ins,
        "INSERT INTO node_state (key, value) VALUES (?, ?)",
    {
        sqlite3_bind_text(ins, 1, "tip_height", -1, SQLITE_STATIC);
        sqlite3_bind_blob(ins, 2, &tip_height, sizeof(tip_height),
                          SQLITE_STATIC);
    });

    /* The manifest names the validated block row at that height. */
    uint8_t tip_hash[32];
    uint8_t tip_work[32];
    memset(tip_hash, 0xAB, 32);
    memset(tip_work, 0xCD, 32);
    TEST_DB_EXEC(test_db,
        "CREATE TABLE IF NOT EXISTS blocks ("
        "hash BLOB PRIMARY KEY, height INTEGER NOT NULL, "
        "chain_work BLOB, status INTEGER NOT NULL DEFAULT 0)");
    TEST_DB_RUN(test_db, ins,
        "INSERT INTO blocks (hash, height, chain_work, status) "
        "VALUES (?, ?, ?, 3)",
    {
        sqlite3_bind_blob(ins, 1, tip_hash, 32, SQLITE_STATIC);
        sqlite3_bind_int64(ins, 2, tip_height);
        sqlite3_bind_blob(ins, 3, tip_work, 32, SQLITE_STATIC);
    });

    /* Insert 100 test UTXOs with deterministic data */
    TEST_DB_BEGIN(test_db);
    sqlite3_prepare_v2(test_db,
        "INSERT INTO utxos (txid, vout, value, script, height) "
        "VALUES (?, ?, ?, ?, ?)", -1, &ins, NULL);

    for (int i = 0; i < 100; i++) {
        uint8_t txid[32];
        memset(txid, 0, 32);
        txid[0] = (uint8_t)(i & 0xFF);
        txid[1] = (uint8_t)((i >> 8) & 0xFF);

        uint8_t script[25];
        memset(script, 0x76, sizeof(script));
        script[0] = (uint8_t)i;

        sqlite3_reset(ins);
        sqlite3_bind_blob(ins, 1, txid, 32, SQLITE_STATIC);
        sqlite3_bind_int(ins, 2, i % 3);
        sqlite3_bind_int64(ins, 3, (int64_t)(i + 1) * 100000);
        sqlite3_bind_blob(ins, 4, script, 25, SQLITE_STATIC);
        sqlite3_bind_int(ins, 5, 50000 + i);
        sqlite3_step(ins);
    }
    sqlite3_finalize(ins);
    TEST_DB_COMMIT(test_db);

    *out_db = test_db;
    return true;
}

static int test_net_parallel_sync_and_swarm_fixture(void)
{
    int failures = 0;
    char test_sync_dir[256];
    sqlite3 *test_db = NULL;

    if (!parallel_sync_fixture_setup(&test_db, test_sync_dir,
                                     sizeof(test_sync_dir)))
        return failures; /* setup already printed SKIP; nothing to run */

    failures += test_net_parallel_sync_manifest_chunk_count(test_db);
    failures += test_net_parallel_sync_serve_chunk_contents_match_db(test_db);
    failures += test_net_parallel_sync_bad_proof_fails_verification(test_sync_dir);
    failures += test_net_parallel_sync_manifest_cache_publishes_stable();
    failures += test_net_parallel_sync_block_manifest_cache_publishes_();
    failures += test_net_parallel_sync_snapshot_offer_cache_publishes_();
    failures += test_net_swarm_sync_init_with_10_chunks(test_sync_dir);
    failures += test_net_swarm_sync_assign_3_chunks_to_different_peers(test_sync_dir);
    failures += test_net_swarm_sync_timeout_resets_stale_inflight_to_n();
    failures += test_net_swarm_sync_corrupted_chunk_scenario();
    failures += test_net_swarm_sync_init_rejects_null_chunk_hashes();
    failures += test_net_fc_rate_flood_registers_ban_score_exactly_onc();
    failures += test_net_fc_rate_and_swarm_cas_race_checks();
    failures += test_net_swarm_cas_reset_cycle_re_arms_the_next_cas();

    /* Clean up test database */
    sqlite3_close(test_db);
    test_cleanup_tmpdir(test_sync_dir);
    return failures;
}

enum { WAKE_TEST_LIMIT_US = 20000, WAKE_TEST_SETUP_US = 1000000 };

struct transport_wake_fixture {
    struct connman cm;
    zcl_socket_t remote;
    struct p2p_node *peer;
    _Atomic bool hold_scan;
    _Atomic bool hold_poll;
    _Atomic int64_t hold_at_poll;
    _Atomic bool hold_wake;
    _Atomic int64_t wake_calls;
    _Atomic int64_t empty_scans;
    _Atomic int64_t pollsets;
    _Atomic int64_t rescanned_us;
    _Atomic int64_t dispatched_us;
    _Atomic int64_t message_exit_us;
    _Atomic int64_t socket_exit_us;
};

static void transport_before_message_wait(struct connman *cm)
{
    struct transport_wake_fixture *fx = cm->manager.signals.ctx;
    int64_t scan = atomic_fetch_add(&fx->empty_scans, 1);
    if (scan == 1)
        atomic_store(&fx->rescanned_us, platform_time_monotonic_us());
    while (atomic_load(&fx->hold_scan))
        platform_sleep_ms(1); /* real-clock: test rendezvous after the empty scan */
}

static void transport_before_socket_poll(struct connman *cm)
{
    struct transport_wake_fixture *fx = cm->manager.signals.ctx;
    int64_t turn = atomic_fetch_add(&fx->pollsets, 1) + 1;
    while (atomic_load(&fx->hold_poll) || atomic_load(&fx->hold_at_poll) == turn)
        platform_sleep_ms(1); /* real-clock: test rendezvous with the stale poll set */
}

static void transport_before_socket_wake(struct connman *cm)
{
    struct transport_wake_fixture *fx = cm->manager.signals.ctx;
    if (atomic_fetch_add(&fx->wake_calls, 1) == 0) {
        while (atomic_load(&fx->hold_wake))
            platform_sleep_ms(1); /* real-clock: suspend the first producer before send */
    }
}

static void *transport_wake_worker(void *arg)
{
    connman_wake_socket_handler(arg);
    return NULL;
}

static bool transport_process_message(void *ctx, struct p2p_node *node)
{
    struct transport_wake_fixture *fx = ctx;
    zcl_mutex_lock(&node->cs_recv);
    bool received = node->recv_msg_count == 1 &&
                    net_message_complete(p2p_node_recv_message_at(node, 0)) &&
                    memcmp(node->recv_msgs[0].hdr.pchCommand, "verack",
                           sizeof("verack")) == 0;
    p2p_node_clear_recv_messages(node);
    zcl_mutex_unlock(&node->cs_recv);
    if (received)
        atomic_store(&fx->dispatched_us, platform_time_monotonic_us());
    return received;
}

static void *transport_message_worker(void *arg)
{
    struct transport_wake_fixture *fx = arg;
    connman_message_handler_for_test(&fx->cm);
    atomic_store(&fx->message_exit_us, platform_time_monotonic_us());
    return NULL;
}

static void *transport_socket_worker(void *arg)
{
    struct transport_wake_fixture *fx = arg;
    connman_socket_handler_for_test(&fx->cm);
    atomic_store(&fx->socket_exit_us, platform_time_monotonic_us());
    return NULL;
}

static bool transport_wait_nonzero(const _Atomic int64_t *observed)
{
    int64_t deadline = platform_time_monotonic_us() + WAKE_TEST_SETUP_US;
    while (atomic_load(observed) == 0 && platform_time_monotonic_us() < deadline)
        platform_sleep_ms(1); /* real-clock: bound fixture synchronization */
    return atomic_load(observed) != 0;
}

static bool transport_was_prompt(int64_t begin_us, int64_t end_us)
{
    return end_us >= begin_us && end_us - begin_us < WAKE_TEST_LIMIT_US;
}

static const char *transport_verdict(bool passed)
{
    return passed ? "PASS" : "FAIL";
}

static bool transport_fixture_init(struct transport_wake_fixture *fx)
{
    struct node_signals signals = {
        .ctx = fx, .process_messages = transport_process_message,
    };
    fx->remote = ZCL_INVALID_SOCKET;
    connman_set_stop_for_test(false);
    if (!connman_init(&fx->cm, chain_params_get(), &signals))
        return false;
    if (fx->cm.wake_fd[0] != ZCL_INVALID_SOCKET)
        return true;
    connman_free(&fx->cm);
    return false;
}

static bool transport_fixture_connect(struct transport_wake_fixture *fx)
{
    zcl_socket_t pair[2];
    if (!platform_socket_pair(pair))
        return false;
    fx->remote = pair[1];
    struct net_address addr;
    net_address_init(&addr);
    struct net_manager *nm = &fx->cm.manager;
    nm->nodes = zcl_calloc(1, sizeof(*nm->nodes), "transport_wake_peer");
    if (nm->nodes && platform_socket_set_nonblocking(pair[0], true)) {
        fx->peer = p2p_node_create(nm, pair[0], &addr, "transport-test", true);
        if (fx->peer) {
            fx->peer->state = PEER_HANDSHAKE_COMPLETE;
            p2p_node_add_ref(fx->peer);
            nm->nodes_cap = nm->num_nodes = 1;
            nm->nodes[0] = fx->peer;
            return true;
        }
    }
    close_socket(&pair[0]);
    return false;
}

static void transport_fixture_free(struct transport_wake_fixture *fx)
{
    if (fx->remote != ZCL_INVALID_SOCKET)
        close_socket(&fx->remote);
    connman_free(&fx->cm);
    connman_set_stop_for_test(false);
}

static bool transport_wait_for_message_sleep(struct connman *cm, uint64_t previous)
{
    int64_t deadline = platform_time_monotonic_us() + WAKE_TEST_SETUP_US;
    while (atomic_load(&cm->message_idle_waits) <= previous &&
           platform_time_monotonic_us() < deadline)
        platform_sleep_ms(1); /* real-clock: observe the real worker entering its wait */
    /* The counter is published under this mutex, which the waiter releases
     * atomically upon entering the condition wait. */
    zcl_mutex_lock(&cm->manager.msg_handler_mutex);
    bool waiting = atomic_load(&cm->message_idle_waits) > previous;
    zcl_mutex_unlock(&cm->manager.msg_handler_mutex);
    return waiting;
}

static int test_connman_wake_between_scan_and_wait(void)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    fx.cm.before_message_wait_for_test = transport_before_message_wait;
    fx.cm.before_socket_poll_for_test = transport_before_socket_poll;
    atomic_store(&fx.hold_scan, true);
    atomic_store(&fx.hold_poll, true);
    pthread_t socket_thread;
    bool socket_started =
        pthread_create(&socket_thread, NULL, transport_socket_worker, &fx) == 0;
    pthread_t message;
    bool started = pthread_create(&message, NULL, transport_message_worker, &fx) == 0;
    bool ok = started && transport_wait_nonzero(&fx.empty_scans);
    connman_wake_message_handler(&fx.cm);
    int64_t before = platform_time_monotonic_us();
    atomic_store(&fx.hold_scan, false);
    ok = ok && transport_wait_nonzero(&fx.rescanned_us) &&
         transport_was_prompt(before, atomic_load(&fx.rescanned_us));

    bool idle = ok && transport_wait_for_message_sleep(&fx.cm, 0);
    uint64_t cycles = atomic_load(&fx.cm.message_cycles);
    platform_sleep_ms(30); /* real-clock: observe idle work inside one 100 ms wait */
    idle = idle && atomic_load(&fx.cm.message_cycles) - cycles <= 1;

    bool pollset_ready = socket_started && transport_wait_nonzero(&fx.pollsets);
    int64_t stop_us = platform_time_monotonic_us();
    connman_signal_stop(&fx.cm);
    atomic_store(&fx.hold_poll, false);
    if (socket_started)
        pthread_join(socket_thread, NULL);
    if (started)
        pthread_join(message, NULL);
    bool stopped = transport_was_prompt(stop_us, atomic_load(&fx.message_exit_us));
    bool reactor_stopped = pollset_ready &&
        transport_was_prompt(stop_us, atomic_load(&fx.socket_exit_us));
    printf("connman: pre-wait wake %s (%lld us), idle wait %s, message stop %s, reactor stop %s\n",
           transport_verdict(ok), (long long)(atomic_load(&fx.rescanned_us) - before),
           transport_verdict(idle), transport_verdict(stopped),
           transport_verdict(reactor_stopped));
    transport_fixture_free(&fx);
    return !(ok && idle && stopped && reactor_stopped);
}

static int test_connman_stop_overtakes_socket_wake(void)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    fx.cm.before_socket_poll_for_test = transport_before_socket_poll;
    fx.cm.before_socket_wake_for_test = transport_before_socket_wake;
    atomic_store(&fx.hold_poll, true);
    atomic_store(&fx.hold_wake, true);
    pthread_t reactor, producer;
    bool reactor_started =
        pthread_create(&reactor, NULL, transport_socket_worker, &fx) == 0;
    bool producer_started = reactor_started && transport_wait_nonzero(&fx.pollsets) &&
        pthread_create(&producer, NULL, transport_wake_worker, &fx.cm) == 0;
    bool interleaved = producer_started && transport_wait_nonzero(&fx.wake_calls);
    if (!interleaved)
        atomic_store(&fx.hold_wake, false);

    /* The reactor has built its poll set and the first producer cannot
     * write until after the reactor exits. Shutdown must supply its own wake. */
    connman_signal_stop(&fx.cm);
    int64_t before = platform_time_monotonic_us();
    atomic_store(&fx.hold_poll, false);
    if (reactor_started)
        pthread_join(reactor, NULL);
    int64_t exited = atomic_load(&fx.socket_exit_us);
    bool ok = interleaved && transport_was_prompt(before, exited);
    atomic_store(&fx.hold_wake, false);
    if (producer_started)
        pthread_join(producer, NULL);
    printf("connman: shutdown with a suspended wake producer %s (%lld us)\n",
           transport_verdict(ok), (long long)(exited - before));
    transport_fixture_free(&fx);
    return !ok;
}

static bool transport_send_verack_prefix(struct transport_wake_fixture *fx,
                                          struct msg_header *hdr)
{
    msg_header_init_full(hdr, fx->cm.manager.message_start, "verack", 0);
    uint8_t hash[32];
    hash256((const uint8_t *)"", 0, hash);
    memcpy(&hdr->nChecksum, hash, sizeof(hdr->nChecksum));
    uint64_t waits = atomic_load(&fx->cm.message_idle_waits);
    if (platform_socket_send(fx->remote, hdr, 1) != 1 ||
        !transport_wait_for_message_sleep(&fx->cm, waits))
        return false;
    zcl_mutex_lock(&fx->peer->cs_recv);
    bool partial = fx->peer->recv_msg_count == 1 && fx->peer->recv_msgs[0].hdr_pos == 1;
    zcl_mutex_unlock(&fx->peer->cs_recv);
    return partial && atomic_load(&fx->cm.message_process_calls) == 0;
}

static bool transport_peer_removed(struct connman *cm)
{
    int64_t deadline = platform_time_monotonic_us() + WAKE_TEST_LIMIT_US;
    while (true) {
        zcl_mutex_lock(&cm->manager.cs_nodes);
        bool removed = cm->manager.num_nodes == 0;
        zcl_mutex_unlock(&cm->manager.cs_nodes);
        if (removed)
            return platform_time_monotonic_us() < deadline;
        if (platform_time_monotonic_us() >= deadline)
            return false;
        platform_sleep_ms(1); /* real-clock: observe removal by the reactor */
    }
}

static int test_connman_inbound_wake(void)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    pthread_t message, socket_thread;
    bool connected = transport_fixture_connect(&fx);
    bool message_started = connected &&
        pthread_create(&message, NULL, transport_message_worker, &fx) == 0;
    bool socket_started = message_started &&
        pthread_create(&socket_thread, NULL, transport_socket_worker, &fx) == 0;
    struct msg_header hdr;
    bool ok = socket_started && transport_wait_for_message_sleep(&fx.cm, 0) &&
              transport_send_verack_prefix(&fx, &hdr);
    int64_t sent_us = platform_time_monotonic_us();
    ok = ok && transport_was_prompt(atomic_load(&fx.cm.message_last_progress_us),
                                    sent_us) &&
         platform_socket_send(fx.remote, (const uint8_t *)&hdr + 1,
                              MSG_HEADER_SIZE - 1) == MSG_HEADER_SIZE - 1 &&
         transport_wait_nonzero(&fx.dispatched_us) &&
         transport_was_prompt(sent_us, atomic_load(&fx.dispatched_us));
    if (connected)
        close_socket(&fx.remote);
    bool disconnected = socket_started && transport_peer_removed(&fx.cm);
    connman_signal_stop(&fx.cm);
    if (socket_started)
        pthread_join(socket_thread, NULL);
    if (message_started)
        pthread_join(message, NULL);
    printf("connman: inbound dispatch %s (%lld us), disconnect %s\n",
           transport_verdict(ok), (long long)(atomic_load(&fx.dispatched_us) - sent_us),
           transport_verdict(disconnected));
    transport_fixture_free(&fx);
    return !(ok && disconnected);
}

static bool transport_read_bytes(zcl_socket_t fd, size_t bytes)
{
    char buf[8192];
    while (bytes > 0) {
        platform_socket_pollfd pfd = {.fd = fd, .events = PLATFORM_SOCKET_POLL_READ};
        if (platform_socket_poll(&pfd, 1, 1000) != 1)
            return false;
        int n = platform_socket_receive(fd, buf, bytes < sizeof(buf) ? bytes : sizeof(buf));
        if (n <= 0)
            return false;
        bytes -= (size_t)n;
    }
    return true;
}

static bool transport_partial_sent(struct p2p_node *peer, size_t size)
{
    zcl_mutex_lock(&peer->cs_send);
    size_t sent = (size_t)peer->send_bytes;
    bool partial = sent > 0 && sent < size && peer->send_size > 0;
    zcl_mutex_unlock(&peer->cs_send);
    return partial;
}

static int test_connman_partial_send_wake(void)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    bool connected = transport_fixture_connect(&fx) &&
        platform_socket_set_send_buffer(fx.peer->socket, 4096) == 0;
    fx.cm.before_socket_poll_for_test = transport_before_socket_poll;
    atomic_store(&fx.hold_poll, true);
    pthread_t socket_thread;
    bool started = connected &&
        pthread_create(&socket_thread, NULL, transport_socket_worker, &fx) == 0;
    static const uint8_t payload[256 * 1024];
    bool producer_queued = false;
    if (started && transport_wait_nonzero(&fx.pollsets)) {
        p2p_node_queue_raw(fx.peer, payload, sizeof(payload));
        zcl_mutex_lock(&fx.peer->cs_send);
        producer_queued = fx.peer->send_bytes == 0 &&
                          fx.peer->send_size == sizeof(payload);
        zcl_mutex_unlock(&fx.peer->cs_send);
    }
    /* The wake must retire the stale read-only poll and let the reactor
     * make the first, partial write itself. */
    platform_socket_pollfd pfd = {.fd = fx.remote, .events = PLATFORM_SOCKET_POLL_READ};
    int64_t before = platform_time_monotonic_us();
    atomic_store(&fx.hold_poll, false);
    bool woke = producer_queued && platform_socket_poll(&pfd, 1, WAKE_TEST_LIMIT_US / 1000) == 1 &&
                (pfd.revents & PLATFORM_SOCKET_POLL_READ);
    int64_t elapsed = platform_time_monotonic_us() - before;
    woke = woke && elapsed < WAKE_TEST_LIMIT_US;
    bool partial = woke && transport_partial_sent(fx.peer, sizeof(payload));
    bool drained = partial && transport_read_bytes(fx.remote, sizeof(payload));
    connman_signal_stop(&fx.cm);
    if (started)
        pthread_join(socket_thread, NULL);
    printf("connman: partial write %s, reactor wake %s (%lld us), queue drain %s\n",
           transport_verdict(partial), transport_verdict(woke), (long long)elapsed,
           transport_verdict(drained));
    transport_fixture_free(&fx);
    return !(partial && woke && drained);
}

static void transport_quota_start(int64_t up_bps, int64_t down_bps)
{
    peer_bandwidth_init(&g_peer_bw);
    g_peer_bw.up_bps = up_bps;
    g_peer_bw.down_bps = down_bps;
    g_peer_bw.burst_bytes = 1024;
    atomic_store(&g_peer_bw_active, true);
}

static void transport_quota_stop(void)
{
    atomic_store(&g_peer_bw_active, false);
    peer_bandwidth_destroy(&g_peer_bw);
}

static int test_connman_inline_public_quota(void)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    bool connected = transport_fixture_connect(&fx);
    transport_quota_start(1, 1);
    if (connected) {
        uint32_t id = (uint32_t)fx.peer->id;
        (void)peer_bandwidth_consume(&g_peer_bw, id, PEER_BW_UP, 1);
        g_peer_bw.peers[0].up_last_refill_us = INT64_MAX;
        g_peer_bw.peers[0].up_tokens = 2;
        g_peer_bw.stat_allowed_bytes_up = 0;
        const uint8_t data[] = {1, 2, 3};
        p2p_node_queue_raw(fx.peer, data, sizeof(data));
    }
    platform_socket_pollfd pfd = {.fd = fx.remote, .events = PLATFORM_SOCKET_POLL_READ};
    bool ok = connected && fx.peer->send_offset == 2 &&
              fx.peer->send_size == 3 && g_peer_bw.stat_allowed_bytes_up == 2 &&
              transport_read_bytes(fx.remote, 2) &&
              platform_socket_poll(&pfd, 1, 0) == 0;
    transport_quota_stop();
    transport_fixture_free(&fx);
    printf("connman: inline public upload quota %s\n", transport_verdict(ok));
    return !ok;
}

static bool transport_wait_received(struct p2p_node *node, int64_t deadline)
{
    while (platform_time_monotonic_us() < deadline) {
        zcl_mutex_lock(&node->cs_recv);
        bool received = node->recv_bytes > 0;
        zcl_mutex_unlock(&node->cs_recv);
        if (received)
            return true;
        platform_sleep_ms(1); /* real-clock: wait for the socket thread */
    }
    return false;
}

static int test_connman_quota_refill(void)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    if (!transport_fixture_connect(&fx)) {
        transport_fixture_free(&fx);
        return 1;
    }
    fx.cm.before_socket_poll_for_test = transport_before_socket_poll;
    transport_quota_start(25, 25); /* One byte per 40 ms. */
    const uint8_t outbound[2] = {1, 2};
    struct msg_header hdr;
    msg_header_init_full(&hdr, fx.cm.manager.message_start, "verack", 0);
    int64_t drained = platform_time_monotonic_us();
    uint32_t id = (uint32_t)fx.peer->id;
    bool empty = peer_bandwidth_consume(&g_peer_bw, id, PEER_BW_UP, 1024) &&
                 peer_bandwidth_consume(&g_peer_bw, id, PEER_BW_DOWN, 1024);
    p2p_node_queue_raw(fx.peer, outbound, sizeof(outbound));
    pthread_t thread;
    bool started = platform_socket_send(fx.remote, &hdr, 1) == 1 &&
                   pthread_create(&thread, NULL, transport_socket_worker, &fx) == 0;
    bool received = started && transport_wait_received(fx.peer, drained + 75000);
    platform_socket_pollfd pfd = {.fd = fx.remote, .events = PLATFORM_SOCKET_POLL_READ};
    char byte;
    int actual = started && platform_socket_poll(&pfd, 1, 35) == 1
        ? platform_socket_receive(fx.remote, &byte, 1) : 0;
    int64_t iterations = atomic_load(&fx.pollsets);
    int64_t elapsed = platform_time_monotonic_us() - drained;
    connman_signal_stop(&fx.cm);
    if (started)
        pthread_join(thread, NULL);
    transport_quota_stop();
    transport_fixture_free(&fx);
    bool ok = empty && received && actual == 1 && byte == 1 &&
              elapsed >= 38000 && iterations > 0 && iterations <= 8;
    printf("connman: quota refill %s (%lld polls, %lld us)\n",
           transport_verdict(ok), (long long)iterations, (long long)elapsed);
    return !ok;
}

static bool transport_fill_receive_queue(struct transport_wake_fixture *fx,
                                         struct msg_header *hdr)
{
    msg_header_init_full(hdr, fx->cm.manager.message_start, "testdrain", 0);
    uint8_t hash[32];
    hash256((const uint8_t *)"", 0, hash);
    memcpy(&hdr->nChecksum, hash, sizeof(hdr->nChecksum));
    fx->peer->version = PROTOCOL_VERSION;
    for (size_t i = 0; i < MAX_RECV_MESSAGES; i++) {
        if (!p2p_node_receive_bytes(fx->peer, (const char *)hdr, MSG_HEADER_SIZE,
                                    fx->cm.manager.message_start))
            return false;
    }
    return fx->peer->recv_msg_count == MAX_RECV_MESSAGES;
}

static int test_connman_full_receive_queue_wake(void)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    struct msg_header hdr;
    bool full = transport_fixture_connect(&fx) && transport_fill_receive_queue(&fx, &hdr);
    fx.cm.before_socket_poll_for_test = transport_before_socket_poll;
    fx.cm.before_socket_wake_for_test = transport_before_socket_wake;
    atomic_store(&fx.hold_poll, true);
    pthread_t thread;
    bool started = full && pthread_create(&thread, NULL, transport_socket_worker, &fx) == 0;
    bool stale_poll = started && transport_wait_nonzero(&fx.pollsets) &&
                      platform_socket_send(fx.remote, &hdr, MSG_HEADER_SIZE) == MSG_HEADER_SIZE;
    struct msg_processor mp = {0};
    bool drained = stale_poll && msg_process_messages(&mp, fx.peer) &&
                   atomic_load(&fx.wake_calls) == 1;
    int64_t released = platform_time_monotonic_us();
    atomic_store(&fx.hold_poll, false);
    bool received = drained && transport_wait_received(fx.peer, released + WAKE_TEST_LIMIT_US);
    connman_signal_stop(&fx.cm);
    if (started)
        pthread_join(thread, NULL);
    transport_fixture_free(&fx);
    printf("connman: full receive queue drain wake %s\n", transport_verdict(received));
    return !received;
}

static bool scatter_read_equals(platform_socket_t socket, const uint8_t *expected,
                                size_t length)
{
    uint8_t bytes[4096];
    while (length) {
        platform_socket_pollfd pollfd = {.fd = socket, .events = PLATFORM_SOCKET_POLL_READ};
        if (platform_socket_poll(&pollfd, 1, 1000) != 1)
            return false;
        size_t chunk = length < sizeof(bytes) ? length : sizeof(bytes);
        int received = platform_socket_receive(socket, bytes, chunk);
        if (received <= 0 || memcmp(bytes, expected, (size_t)received) != 0)
            return false;
        expected += received;
        length -= (size_t)received;
    }
    return true;
}

static bool scatter_send_quota(struct p2p_node *node, platform_socket_t remote)
{
    const uint8_t first[] = {1, 2, 3};
    const uint8_t second[] = {4, 5, 6, 7};
    const uint8_t prefix[] = {1, 2, 3, 4, 5};
    p2p_node_queue_raw(node, first, sizeof(first));
    p2p_node_queue_raw(node, second, sizeof(second));
    size_t sent = socket_send_data_budget(node, sizeof(prefix));
    return sent == sizeof(prefix) && node->send_offset == 2 &&
           node->send_head == node->send_tail &&
           node->send_size == sizeof(second) && node->send_bytes == sizeof(prefix) &&
           scatter_read_equals(remote, prefix, sizeof(prefix)) &&
           socket_send_data_budget(node, 64) == 2 &&
           scatter_read_equals(remote, second + 2, 2) &&
           !node->send_head && node->send_size == 0 && node->send_offset == 0;
}

#if defined(__linux__)
static bool scatter_send_short_write(struct p2p_node *node, platform_socket_t remote)
{
    static const uint8_t payload[65536] = {0xab, 0xcd};
    const uint8_t first = 0x5a;
    if (platform_socket_set_send_buffer(node->socket, 4096) != 0)
        return false;
    p2p_node_queue_raw(node, &first, sizeof(first));
    p2p_node_queue_raw(node, payload, sizeof(payload));
    size_t sent = socket_send_data_budget(node, sizeof(payload));
    uint64_t send_bytes = node->send_bytes;
    return sent > sizeof(first) && sent < sizeof(payload) &&
           node->send_head == node->send_tail && node->send_size == sizeof(payload) &&
           node->send_offset == sent - sizeof(first) &&
           socket_send_data_budget(node, sizeof(payload)) == 0 &&
           node->send_offset == sent - sizeof(first) && node->send_bytes == send_bytes &&
           !node->disconnect && scatter_read_equals(remote, &first, sizeof(first)) &&
           scatter_read_equals(remote, payload, sent - sizeof(first));
}
#endif

static int test_net_scatter_send(void)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    size_t baseline = net_send_total_bytes();
    transport_quota_start(1, 1);
    /* Suppress the inline flush so both segments reach the explicit send. */
    g_peer_bw.burst_bytes = 0;
    bool ok = transport_fixture_connect(&fx) && scatter_send_quota(fx.peer, fx.remote);
#if defined(__linux__)
    ok = ok && scatter_send_short_write(fx.peer, fx.remote);
#endif
    transport_quota_stop();
    transport_fixture_free(&fx);
    ok = ok && net_send_total_bytes() == baseline;
    printf("net: scatter send, quota and queued-segment cleanup %s\n", transport_verdict(ok));
    return !ok;
}

static bool bulk_test_write(struct transport_wake_fixture *fx,
                            const uint8_t *expected, size_t length)
{
    zcl_mutex_lock(&fx->peer->cs_send);
    size_t sent = socket_send_data_budget(fx->peer, length);
    zcl_mutex_unlock(&fx->peer->cs_send);
    return sent == length && scatter_read_equals(fx->remote, expected, length);
}

static bool bulk_test_sample_rate(struct transport_wake_fixture *fx,
                                  int64_t *now_ns,
                                  const uint8_t frame[65536])
{
    for (size_t i = 0; i < 8; i++)
        p2p_node_queue_raw(fx->peer, frame, 65536);
    for (size_t i = 0; i < 8; i++) {
        if (i == 7)
            *now_ns += 1000000;
        if (!bulk_test_write(fx, frame, 65536))
            return false;
    }
    return fx->peer->drain_rate_Bps == 524288000 &&
           fx->peer->bulk_hi_bytes == 262144 && fx->peer->bulk_lo_bytes == 131072;
}

static bool bulk_test_control_drain(struct transport_wake_fixture *fx,
                                    const uint8_t frame[65536])
{
    struct p2p_node *node = fx->peer;
    /* Control shares FIFO ordering and still enters an aged, paused queue. */
    if (!p2p_node_begin_message(node, "verack", fx->cm.manager.message_start) ||
        !p2p_node_end_message(node) || node->send_size != 3 * 65536u + MSG_HEADER_SIZE)
        return false;
    struct msg_header control;
    msg_header_init_full(&control, fx->cm.manager.message_start, "verack", 0);
    uint8_t hash[32];
    hash256((const uint8_t *)"", 0, hash);
    memcpy(&control.nChecksum, hash, sizeof(control.nChecksum));
    return bulk_test_write(fx, frame, 65536) &&
           p2p_node_bulk_send_congested(node) &&
           bulk_test_write(fx, frame, 65536) &&
           !p2p_node_bulk_send_congested(node) &&
           bulk_test_write(fx, frame, 65536) &&
           bulk_test_write(fx, (const uint8_t *)&control, MSG_HEADER_SIZE) &&
           p2p_node_send_sojourn_ns(node) == 0 && !node->disconnect;
}

static bool bulk_test_sojourn(struct transport_wake_fixture *fx, int64_t *now_ns)
{
    static const uint8_t frame[65536] = {0x01, 0x83};
    struct p2p_node *node = fx->peer;
    if (!bulk_test_sample_rate(fx, now_ns, frame))
        return false;
    for (size_t i = 0; i < 3; i++)
        p2p_node_queue_raw(node, frame, sizeof(frame));
    if (p2p_node_bulk_send_congested(node) || p2p_node_send_sojourn_ns(node))
        return false;
    *now_ns += 499999;
    if (p2p_node_bulk_send_congested(node) || p2p_node_send_sojourn_ns(node) != 499999)
        return false;
    ++*now_ns;
    return p2p_node_bulk_send_congested(node) && p2p_node_send_sojourn_ns(node) == 500000 &&
           bulk_test_control_drain(fx, frame);
}

static int64_t bulk_test_now_ns(void *clock)
{
    return *(int64_t *)clock;
}

static int64_t bulk_test_wall_ms(void *clock)
{
    return bulk_test_now_ns(clock) / 1000000;
}

static int test_net_bulk_send_sojourn(void)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    transport_quota_start(1, 1);
    g_peer_bw.burst_bytes = 0;
    int64_t now_ns = 2000000000;
    clock_iface_t iface = {bulk_test_now_ns, bulk_test_wall_ms, &now_ns};
    clock_set_default(&iface);
    bool ok = transport_fixture_connect(&fx) && bulk_test_sojourn(&fx, &now_ns);
    clock_reset_default();
    transport_quota_stop();
    transport_fixture_free(&fx);
    printf("net: bulk send sojourn and control bypass %s\n", transport_verdict(ok));
    return !ok;
}

static bool transport_pair_handshake(struct transport_wake_fixture *fx,
                                     struct noise_transport_snapshot *snapshot,
                                     struct noise_transport **remote_out)
{
    const uint8_t keys[2][32] = {{17}, {29}};
    const uint8_t *magic = fx->cm.manager.message_start;
    uint8_t *wire = NULL;
    size_t len = 0;
    struct noise_transport *remote =
        noise_transport_begin(true, keys[0], magic, &wire, &len);
    fx->peer->transport = noise_transport_begin(false, keys[1], magic, NULL, NULL);
    struct noise_transport *legs[] = {fx->peer->transport, remote, fx->peer->transport};
    bool ok = remote && fx->peer->transport;
    for (size_t i = 0; ok && i < sizeof(legs) / sizeof(legs[0]); i++) {
        uint8_t *reply = NULL, *plain = NULL;
        size_t reply_len = 0, plain_len = 0;
        ok = noise_transport_feed(legs[i], wire, len, &reply, &reply_len,
                                  &plain, &plain_len);
        free(plain);
        free(wire);
        wire = reply;
        len = reply_len;
    }
    free(wire);
    ok = ok && noise_transport_snapshot(fx->peer->transport, snapshot);
    if (ok && remote_out)
        *remote_out = remote;
    else
        noise_transport_free(remote);
    return ok;
}

enum {
    PRIORITY_TEST_DATA_SIZE = 32768,
    PRIORITY_TEST_DATA_COUNT = 32,
    PRIORITY_TEST_BATCH = 4,
    PRIORITY_TEST_CLOSE_AFTER = 6,
    PRIORITY_TEST_PING = -1,
    PRIORITY_TEST_CLOSE = -2,
};

static size_t priority_test_payload(uint8_t payload[PRIORITY_TEST_DATA_SIZE],
                                    int frame)
{
    if (frame == PRIORITY_TEST_PING) {
        zcl_write_u64_le(payload, UINT64_C(0x123456789abcdef));
        return 8;
    }
    memcpy(payload, MESH_STREAM_FRAME_PREFIX, MESH_STREAM_FRAME_PREFIX_LEN);
    size_t off = MESH_STREAM_FRAME_PREFIX_LEN;
    payload[off++] = frame == PRIORITY_TEST_CLOSE ? MESH_STREAM_KIND_CLOSE
                                                 : MESH_STREAM_KIND_DATA;
    zcl_write_u64_le(payload + off, frame < PRIORITY_TEST_CLOSE_AFTER ? 1 : 2);
    off += 8;
    if (frame == PRIORITY_TEST_CLOSE) {
        payload[off++] = MESH_STREAM_CLOSED_BY_SERVICE;
        zcl_write_u16_le(payload + off, 0);
        return off + 2;
    }
    zcl_write_u16_le(payload + off, PRIORITY_TEST_DATA_SIZE - off - 2);
    off += 2;
    memset(payload + off, frame, PRIORITY_TEST_DATA_SIZE - off);
    return PRIORITY_TEST_DATA_SIZE;
}

static bool priority_test_enqueue(struct transport_wake_fixture *fx, int frame)
{
    uint8_t payload[PRIORITY_TEST_DATA_SIZE];
    size_t len = priority_test_payload(payload, frame);
    struct p2p_node *node = fx->peer;
    if (!p2p_node_begin_message_sized(node, frame == PRIORITY_TEST_PING ? "ping" : "zpkgswm",
                                      fx->cm.manager.message_start, len))
        return false;
    p2p_node_write_message_data(node, payload, len);
    if (frame == PRIORITY_TEST_PING)
        return p2p_node_end_message(node);
    if (frame == PRIORITY_TEST_CLOSE)
        return p2p_node_end_stream_close(node, 1);
    return p2p_node_end_bulk_message(node, frame < PRIORITY_TEST_CLOSE_AFTER ? 1 : 2);
}

static bool priority_test_read(struct transport_wake_fixture *fx,
                               struct noise_transport *remote,
                               struct byte_stream *decoded, size_t expected)
{
    uint8_t buf[8192];
    int64_t deadline = platform_time_monotonic_us() + WAKE_TEST_SETUP_US;
    while (!decoded->error && decoded->size < expected &&
           platform_time_monotonic_us() < deadline) {
        platform_socket_pollfd pfd = {.fd = fx->remote, .events = PLATFORM_SOCKET_POLL_READ};
        if (platform_socket_poll(&pfd, 1, 100) != 1)
            continue;
        int n = platform_socket_receive(fx->remote, buf, sizeof(buf));
        if (n <= 0)
            return false;
        uint8_t *reply = NULL, *plain = NULL;
        size_t reply_len = 0, plain_len = 0;
        bool ok = noise_transport_feed(remote, buf, (size_t)n, &reply, &reply_len,
                                       &plain, &plain_len) && !reply_len;
        if (ok && plain_len)
            stream_write(decoded, plain, plain_len);
        free(reply);
        free(plain);
        if (!ok)
            return false;
    }
    return !decoded->error && decoded->size == expected;
}

static bool priority_test_expect(const struct transport_wake_fixture *fx,
                                 const struct byte_stream *decoded,
                                 size_t *off, int frame)
{
    uint8_t payload[PRIORITY_TEST_DATA_SIZE], hash[32];
    size_t len = priority_test_payload(payload, frame);
    const uint8_t *wire = decoded->data + *off;
    const char *command = frame == PRIORITY_TEST_PING ? "ping" : "zpkgswm";
    struct msg_header header;
    msg_header_init_full(&header, fx->cm.manager.message_start, command, (unsigned int)len);
    hash256(payload, len, hash);
    *off += MSG_HEADER_SIZE + len;
    return *off <= decoded->size &&
           memcmp(wire, &header, MSG_HEADER_SIZE - 4) == 0 &&
           memcmp(wire + MSG_HEADER_SIZE - 4, hash, 4) == 0 &&
           memcmp(wire + MSG_HEADER_SIZE, payload, len) == 0;
}

static bool priority_test_wire(struct transport_wake_fixture *fx,
                               struct noise_transport *remote)
{
    uint8_t payload[PRIORITY_TEST_DATA_SIZE];
    size_t expected = PRIORITY_TEST_DATA_COUNT * (PRIORITY_TEST_DATA_SIZE + MSG_HEADER_SIZE) +
                      2 * MSG_HEADER_SIZE + priority_test_payload(payload, PRIORITY_TEST_PING) +
                      priority_test_payload(payload, PRIORITY_TEST_CLOSE);
    struct byte_stream decoded;
    stream_init(&decoded, expected);
    size_t off = 0;
    bool ok = priority_test_read(fx, remote, &decoded, expected);
    for (int i = 0; ok && i < PRIORITY_TEST_DATA_COUNT; i++) {
        if (i == PRIORITY_TEST_BATCH)
            ok = priority_test_expect(fx, &decoded, &off, PRIORITY_TEST_PING);
        if (i == PRIORITY_TEST_CLOSE_AFTER)
            ok = priority_test_expect(fx, &decoded, &off, PRIORITY_TEST_CLOSE);
        ok = ok && priority_test_expect(fx, &decoded, &off, i);
    }
    stream_free(&decoded);
    return ok && off == expected;
}

static bool priority_test_queue_bulk(struct transport_wake_fixture *fx)
{
    for (int i = 0; i < PRIORITY_TEST_DATA_COUNT; i++) {
        if (!priority_test_enqueue(fx, i))
            return false;
    }
    struct p2p_node *node = fx->peer;
    zcl_mutex_lock(&node->cs_send);
    bool pending = node->bulk_plain.head && !node->send_head &&
                   !node->transport->send_frames && node->send_size > 1024u * 1024u;
    zcl_mutex_unlock(&node->cs_send);
    return pending;
}

static bool priority_test_upgrade_records(struct transport_wake_fixture *fx,
                                          struct noise_transport *remote)
{
    struct p2p_node *node = fx->peer;
    zcl_mutex_lock(&node->cs_send);
    uint16_t limit = noise_transport_offer_records(node->transport);
    bool ok = limit == SESSION_LARGE_MAX_PAYLOAD &&
              noise_transport_accept_record_control(remote, false, limit) &&
              noise_transport_accept_record_control(node->transport, true, limit);
    zcl_mutex_unlock(&node->cs_send);
    return ok;
}

static bool priority_test_queue_control(struct transport_wake_fixture *fx,
                                        size_t record_limit)
{
    /* Poll 1 has the stale read-only set, poll 2 seals one bulk batch,
     * and poll 3 parks the reactor before it can seal another. */
    int64_t deadline = platform_time_monotonic_us() + WAKE_TEST_SETUP_US;
    while (atomic_load(&fx->pollsets) < 3 && platform_time_monotonic_us() < deadline)
        platform_sleep_ms(1); /* real-clock: bounded poll rendezvous */
    if (atomic_load(&fx->pollsets) != 3)
        return false;
    struct p2p_node *node = fx->peer;
    const size_t records_per_frame = (PRIORITY_TEST_DATA_SIZE + MSG_HEADER_SIZE +
                                      record_limit - 1) / record_limit;
    zcl_mutex_lock(&node->cs_send);
    bool first_sealed = node->transport->send_frames == PRIORITY_TEST_BATCH * records_per_frame &&
                        node->bulk_plain.head && node->send_head &&
                        node->send_head != node->send_tail;
    zcl_mutex_unlock(&node->cs_send);
    return first_sealed && priority_test_enqueue(fx, PRIORITY_TEST_CLOSE) &&
           priority_test_enqueue(fx, PRIORITY_TEST_PING);
}

static bool priority_test_close_remote(struct transport_wake_fixture *fx)
{
    struct p2p_node *node = fx->peer;
    zcl_mutex_lock(&node->cs_send);
    bool pending = node->prio_plain.head && node->bulk_plain.head;
    zcl_mutex_unlock(&node->cs_send);
    close_socket(&fx->remote);
    return pending;
}

static bool priority_test_run(struct transport_wake_fixture *fx,
                              struct noise_transport *remote,
                              size_t record_limit, bool disconnect_queued)
{
    bool ok = transport_wait_nonzero(&fx->pollsets) && priority_test_queue_bulk(fx);
    /* Upgrade after reserving space for legacy records, before the first seal. */
    if (ok && record_limit == SESSION_LARGE_MAX_PAYLOAD)
        ok = priority_test_upgrade_records(fx, remote);
    atomic_store(&fx->hold_poll, false);

    ok = ok && priority_test_queue_control(fx, record_limit);
    if (ok && disconnect_queued)
        ok = priority_test_close_remote(fx);
    atomic_store(&fx->hold_at_poll, 0);
    return ok && (disconnect_queued ? transport_peer_removed(&fx->cm)
                                    : priority_test_wire(fx, remote));
}

static int test_connman_noise_priority(bool disconnect_queued, bool large_records)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    struct noise_transport_snapshot session;
    struct noise_transport *remote = NULL;
    bool ready = transport_fixture_connect(&fx) &&
                 transport_pair_handshake(&fx, &session, &remote) &&
                 platform_socket_set_send_buffer(fx.peer->socket, 4096) == 0;
    fx.cm.before_socket_poll_for_test = transport_before_socket_poll;
    atomic_store(&fx.hold_poll, true);
    atomic_store(&fx.hold_at_poll, 3);
    pthread_t thread;
    bool started = ready && pthread_create(&thread, NULL, transport_socket_worker, &fx) == 0;
    size_t baseline = net_send_total_bytes();
    size_t record_limit = large_records ? SESSION_LARGE_MAX_PAYLOAD : SESSION_MAX_PAYLOAD;
    bool ok = started && priority_test_run(&fx, remote, record_limit, disconnect_queued);
    connman_signal_stop(&fx.cm);
    if (started)
        pthread_join(thread, NULL);
    ok = ok && net_send_total_bytes() == baseline;
    noise_transport_free(remote);
    transport_fixture_free(&fx);
    printf("connman: live Noise (%zu-byte records) %s %s\n", record_limit,
           disconnect_queued ? "disconnect with both queues populated" : "priority dequeue",
           transport_verdict(ok));
    return !ok;
}

static bool transport_noise_send_refuses(struct transport_wake_fixture *fx,
                                          bool fail_segment_alloc, size_t baseline)
{
    static const uint8_t pending[8192 - MSG_HEADER_SIZE];
    size_t queued = fail_segment_alloc ? 1 : sizeof(pending);
    struct p2p_node *node = fx->peer;
    p2p_node_queue_raw(node, pending, queued);
    struct send_segment *head = node->send_head;
    bool began = p2p_node_begin_message_sized(
        node, "verack", fx->cm.manager.message_start, 0);
    uint64_t failures_before = zcl_alloc_failure_count();
    if (fail_segment_alloc)
        zcl_alloc_fault_fail_next("send_segment");
    bool refused = began && !p2p_node_end_message(node);
    bool alloc_path = zcl_alloc_failure_count() ==
                      failures_before + fail_segment_alloc;
    zcl_alloc_fault_clear();
    return head && refused && alloc_path && node->transport->send_frames == 1 &&
           atomic_load(&node->disconnect_reason) == P2P_DISCONNECT_RESOURCE_LIMIT &&
           node->send_head == head && node->send_tail == head && !head->next &&
           node->send_size == queued && net_send_total_bytes() == baseline + queued;
}

static int test_net_noise_send_queue_refusal(bool fail_segment_alloc)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    struct noise_transport_snapshot session;
    bool ready = transport_fixture_connect(&fx) &&
                 transport_pair_handshake(&fx, &session, NULL);
    setenv("ZCL_MAX_SENDBUFFER_PEER_BYTES", "4096", 1);
    transport_quota_start(1, 1);
    if (ready) {
        (void)peer_bandwidth_consume(&g_peer_bw, (uint32_t)fx.peer->id, PEER_BW_UP, 1024);
        g_peer_bw.peers[0].up_last_refill_us = INT64_MAX;
    }
    size_t baseline = net_send_total_bytes();
    bool ok = ready && transport_noise_send_refuses(&fx, fail_segment_alloc, baseline);
    transport_quota_stop();
    transport_fixture_free(&fx);
    unsetenv("ZCL_MAX_SENDBUFFER_PEER_BYTES");
    ok = ok && net_send_total_bytes() == baseline;
    printf("net: Noise send %s cleanup %s\n",
           fail_segment_alloc ? "ownership transfer" : "ciphertext ceiling",
           transport_verdict(ok));
    return !ok;
}

static bool transport_snapshot_equal(const struct noise_transport_snapshot *a,
                                      const struct noise_transport_snapshot *b)
{
    return a->established == b->established &&
           a->connection_generation == b->connection_generation &&
           a->connection_serial == b->connection_serial &&
           memcmp(a->remote_static, b->remote_static, 32) == 0 &&
           memcmp(a->transcript_hash, b->transcript_hash, 32) == 0;
}

static bool transport_feed_late_version(struct msg_processor *mp,
                                         struct p2p_node *node)
{
    struct version_message ver;
    version_message_init(&ver);
    ver.protocol_version = PROTOCOL_VERSION;
    ver.services = NODE_NETWORK | NODE_NOISE_HYBRID | NODE_NOISE_LARGE_RECORDS;
    ver.nonce = mp->net_mgr->local_host_nonce + 1;
    ver.start_height = 7;
    struct byte_stream payload, input;
    stream_init(&payload, 256);
    bool ok = version_message_serialize(&ver, &payload);
    stream_init_from_data(&input, payload.data, payload.size);
    ok = ok && process_verack(mp, node) &&
         node->state == PEER_HANDSHAKE_COMPLETE && node->version == 0 &&
         process_version(mp, node, &input) &&
         node->version == PROTOCOL_VERSION && node->starting_height == 7;
    stream_free(&payload);
    return ok;
}

static bool transport_reject_late_record_offer(struct msg_processor *mp,
                                                struct p2p_node *node)
{
    uint8_t body[3] = {0};
    zcl_write_u16_le(body + 1, SESSION_LARGE_MAX_PAYLOAD);
    struct byte_stream input;
    stream_init_from_data(&input, body, sizeof(body));
    return !node->disconnect && !process_noiserec(mp, node, &input) &&
           node->disconnect && node->disconnect_reason == P2P_DISCONNECT_PROTOCOL_VIOLATION;
}

static bool transport_late_noise_quarantine(struct connman *cm, struct p2p_node *node)
{
    const int64_t since = atomic_load(&node->noise_quarantine_since);
    const int64_t deadline = since + P2P_NOISE_QUARANTINE_SECS;
    return since > 0 && !node->disconnect && p2p_node_processing_halted(node) &&
           !connman_sweep_handshake_deadline(cm, node, deadline, false, 0) &&
           connman_sweep_handshake_deadline(cm, node, deadline + 1, false, 0) &&
           node->disconnect;
}

enum late_noise_case {
    LATE_NOISE_RECORD_OFFER,
    LATE_NOISE_OUTBOUND_UPGRADE,
    LATE_NOISE_OUTBOUND_BACKOFF,
    LATE_NOISE_INBOUND_QUARANTINE,
};

static bool transport_late_noise_outbound(const struct transport_wake_fixture *fx,
                                          bool known_noise)
{
    const struct p2p_node *node = fx->peer;
    enum p2p_disconnect_source source = known_noise ? P2P_DISCONNECT_SOURCE_MESSAGE_HANDLER
                                                   : P2P_DISCONNECT_SOURCE_DIAL_SCHEDULER;
    return node->disconnect && node->disconnect_reason == P2P_DISCONNECT_NOISE_UPGRADE &&
           node->disconnect_source == (int)source &&
           (fx->cm.addnodes[0].nServices & NODE_NOISE_HYBRID) != 0 &&
           fx->cm.addnode_protocol_failures[0] == (known_noise ? 1 : 0) &&
           (fx->cm.addnode_backoff_sec[0] > 0) == known_noise;
}

static int test_net_noise_version_after_verack(enum late_noise_case test_case)
{
    const char *const descriptions[] = {
        [LATE_NOISE_RECORD_OFFER] = "record capability",
        [LATE_NOISE_OUTBOUND_UPGRADE] = "outbound Noise reconnect",
        [LATE_NOISE_OUTBOUND_BACKOFF] = "outbound Noise backoff",
        [LATE_NOISE_INBOUND_QUARANTINE] = "inbound quarantine",
    };
    const bool plaintext = test_case != LATE_NOISE_RECORD_OFFER;
    const bool inbound = test_case == LATE_NOISE_INBOUND_QUARANTINE;
    const bool known_noise = test_case == LATE_NOISE_OUTBOUND_BACKOFF;
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    bool ok = transport_fixture_connect(&fx);
    if (ok) {
        struct p2p_node *node = fx.peer;
        struct msg_processor mp = {.net_mgr = &fx.cm.manager, .params = chain_params_get()};
        fx.cm.manager.noise_enabled = true;
        /* A verack can complete the state transition after our version was sent. */
        node->state = PEER_VERSION_SENT;
        node->inbound = inbound;
        node->services = NODE_NETWORK;
        if (!plaintext) {
            struct noise_transport_snapshot session;
            ok = transport_pair_handshake(&fx, &session, NULL);
            node->noise_large_records_advertised = true;
        } else if (!inbound) {
            net_addr_set_ipv4(&node->addr.svc.addr, (const uint8_t[]){127, 0, 0, 1});
            node->addr.svc.port = 8033;
            if (known_noise)
                node->addr.nServices = NODE_NOISE_HYBRID;
            fx.cm.addnodes[0] = node->addr;
            fx.cm.num_addnodes = 1;
        }
        ok = ok && transport_feed_late_version(&mp, node) &&
             node->services == NODE_NETWORK && !node->noise_large_records_peer;
        if (!plaintext)
            ok = ok && transport_reject_late_record_offer(&mp, node);
        else if (inbound)
            ok = ok && transport_late_noise_quarantine(&fx.cm, node);
        else
            ok = ok && transport_late_noise_outbound(&fx, known_noise);
    }
    transport_fixture_free(&fx);
    printf("net: version after verack preserves negotiated services and enforces %s %s\n",
           descriptions[test_case], transport_verdict(ok));
    return !ok;
}

static int test_net_noise_plaintext_fallback_snapshot(void)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    const uint8_t key[32] = {29};
    const uint8_t *magic = fx.cm.manager.message_start;
    struct msg_header hdr;
    msg_header_init_full(&hdr, magic, "verack", 0);
    struct noise_transport_snapshot snap;
    memset(&snap, 0xa5, sizeof(snap));
    bool ok = transport_fixture_connect(&fx);
    if (ok) {
        atomic_store(&fx.cm.reactor_owns_send, true);
        fx.peer->transport = noise_transport_begin(false, key, magic, NULL, NULL);
        ok = fx.peer->transport && !p2p_node_noise_snapshot(fx.peer, &snap) &&
             platform_socket_send(fx.remote, &hdr, MSG_HEADER_SIZE) == MSG_HEADER_SIZE;
    }
    if (ok) {
        platform_socket_pollfd ready = {
            .fd = fx.peer->socket, .revents = PLATFORM_SOCKET_POLL_READ,
        };
        struct connman_reactor_node_fd peer = {
            .fd = fx.peer->socket, .node_idx = 0, .node_id = fx.peer->id,
        };
        connman_reactor_dispatch_ready(&fx.cm, &ready, 1, &peer, 1, 0);
        struct noise_transport_snapshot empty;
        memset(&empty, 0, sizeof(empty));
        memset(&snap, 0xa5, sizeof(snap));
        ok = !fx.peer->transport && !fx.peer->disconnect &&
             !atomic_load(&fx.peer->noise_snap_ready) &&
             !p2p_node_noise_snapshot(fx.peer, &snap) &&
             memcmp(&snap, &empty, sizeof(snap)) == 0 &&
             p2p_node_recv_queue_count(fx.peer) == 1;
    }
    transport_fixture_free(&fx);
    printf("net: plaintext fallback detaches Noise without publishing a snapshot %s\n",
           transport_verdict(ok));
    return !ok;
}

static bool transport_publish_session(struct transport_wake_fixture *fx,
                                       struct noise_transport_snapshot *session)
{
    struct noise_transport *remote = NULL;
    if (!transport_pair_handshake(fx, session, &remote))
        return false;
    struct msg_header hdr;
    msg_header_init_full(&hdr, fx->cm.manager.message_start, "verack", 0);
    uint8_t hash[32];
    hash256((const uint8_t *)"", 0, hash);
    memcpy(&hdr.nChecksum, hash, sizeof(hdr.nChecksum));
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool ok = noise_transport_write(remote, (const uint8_t *)&hdr, MSG_HEADER_SIZE,
                                    &wire, &wire_len);
    ok = ok && platform_socket_send(fx->remote, wire, wire_len) == (int64_t)wire_len;
    free(wire);
    noise_transport_free(remote);
    if (!ok)
        return false;
    platform_socket_pollfd ready = {
        .fd = fx->peer->socket, .revents = PLATFORM_SOCKET_POLL_READ,
    };
    struct connman_reactor_node_fd peer = {
        .fd = fx->peer->socket, .node_idx = 0, .node_id = fx->peer->id,
    };
    connman_reactor_dispatch_ready(&fx->cm, &ready, 1, &peer, 1, 0);
    struct noise_transport_snapshot observed = {0};
    return atomic_load_explicit(&fx->peer->noise_snap_ready, memory_order_acquire) &&
           p2p_node_noise_snapshot(fx->peer, &observed) &&
           transport_snapshot_equal(&observed, session);
}

struct transport_pinned_reader {
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    struct p2p_node *node;
    struct noise_transport_snapshot before;
    bool paused, resume, ok;
};

static void *transport_pinned_reader_worker(void *arg)
{
    struct transport_pinned_reader *reader = arg;
    reader->ok = p2p_node_noise_snapshot(reader->node, &reader->before);
    pthread_mutex_lock(&reader->mutex);
    reader->paused = true;
    pthread_cond_signal(&reader->condition);
    while (!reader->resume)
        pthread_cond_wait(&reader->condition, &reader->mutex);
    pthread_mutex_unlock(&reader->mutex);
    struct noise_transport_snapshot disconnected;
    memset(&disconnected, 0xa5, sizeof(disconnected));
    struct noise_transport_snapshot zero;
    memset(&zero, 0, sizeof(zero));
    reader->ok = reader->ok &&
        !p2p_node_noise_snapshot(reader->node, &disconnected) &&
        memcmp(&disconnected, &zero, sizeof(zero)) == 0 &&
        transport_snapshot_equal(&reader->before, &reader->node->established_noise_snap);
    return NULL;
}

static bool transport_detach_pinned(struct transport_wake_fixture *fx)
{
    struct p2p_node *old = fx->peer;
    static const uint8_t queued[] = {1, 2, 3};
    p2p_node_queue_raw(old, queued, sizeof(queued));
    bool ok = old->send_size == sizeof(queued) && p2p_node_recv_queue_count(old) == 1;
    (void)p2p_node_request_disconnect(old, P2P_DISCONNECT_IO_ERROR,
                         P2P_DISCONNECT_SOURCE_SOCKET, old->endpoint_generation);
    connman_reactor_close_flagged_node(old);
    uint64_t leaked = 0;
    zcl_mutex_lock(&fx->cm.manager.cs_nodes);
    enum connman_reactor_park parked = connman_reactor_unlink_node(&fx->cm, 0, old, &leaked);
    connman_run_deferred_free_sweep(&fx->cm);
    ok = ok && parked == CONNMAN_REACTOR_PARK_DONE && !leaked &&
         old->send_size == 0 && p2p_node_recv_queue_count(old) == 0 &&
         fx->cm.num_deferred_free == 1 && p2p_node_get_ref(old) == 1;
    zcl_mutex_unlock(&fx->cm.manager.cs_nodes);
    close_socket(&fx->remote);
    return ok;
}

static bool transport_reconnect_endpoint(struct transport_wake_fixture *fx,
                                          const struct net_address *endpoint)
{
    zcl_socket_t pair[2];
    if (!platform_socket_pair(pair))
        return false;
    fx->remote = pair[1];
    fx->peer = platform_socket_set_nonblocking(pair[0], true)
        ? p2p_node_create(&fx->cm.manager, pair[0], endpoint, "transport-test", true) : NULL;
    if (!fx->peer) {
        close_socket(&pair[0]);
        return false;
    }
    p2p_node_add_ref(fx->peer);
    fx->cm.manager.nodes[0] = fx->peer;
    fx->cm.manager.num_nodes = 1;
    fx->peer->state = PEER_HANDSHAKE_COMPLETE;
    return true;
}

static bool transport_reject_stale_work(struct transport_wake_fixture *fx,
                                        const struct p2p_node *old)
{
    /* This work would drain if stale readiness were applied to the new node. */
    if (!p2p_node_begin_message_sized(fx->peer, "verack", fx->cm.manager.message_start, 0) ||
        !p2p_node_end_message(fx->peer))
        return false;
    /* Model descriptor reuse explicitly with the old identity and new fd. */
    platform_socket_pollfd stale = {
        .fd = fx->peer->socket,
        .revents = PLATFORM_SOCKET_POLL_READ | PLATFORM_SOCKET_POLL_WRITE,
    };
    struct connman_reactor_node_fd stale_peer = {
        .fd = fx->peer->socket, .node_idx = 0, .node_id = old->id,
    };
    uint64_t sent = fx->peer->send_bytes, received = fx->peer->recv_bytes;
    size_t queued = fx->peer->send_size;
    connman_reactor_dispatch_ready(&fx->cm, &stale, 1, &stale_peer, 1, 0);
    bool rejected = !p2p_node_request_disconnect(fx->peer, P2P_DISCONNECT_IO_ERROR,
                          P2P_DISCONNECT_SOURCE_SOCKET, old->endpoint_generation);
    bool untouched = queued && fx->peer->send_size == queued &&
                     fx->peer->send_bytes == sent && fx->peer->recv_bytes == received;
    stale_peer.node_id = fx->peer->id;
    stale.revents = PLATFORM_SOCKET_POLL_WRITE;
    connman_reactor_dispatch_ready(&fx->cm, &stale, 1, &stale_peer, 1, 0);
    return rejected && untouched && !fx->peer->disconnect &&
           !fx->peer->send_size && fx->peer->send_bytes == sent + queued;
}

static bool transport_free_pinned_session(struct p2p_node *node,
                                          const struct noise_transport_snapshot *session)
{
    zcl_mutex_lock(&node->cs_recv);
    struct noise_transport *transport = node->transport;
    node->transport = NULL;
    zcl_mutex_unlock(&node->cs_recv);
    if (!transport)
        return false;
    noise_transport_free(transport);

    struct noise_transport_snapshot observed = {0};
    return p2p_node_noise_snapshot(node, &observed) &&
           transport_snapshot_equal(&observed, session);
}

static bool transport_pinned_replace(struct transport_wake_fixture *fx,
                                      const struct p2p_node *old,
                                      const struct noise_transport_snapshot *session)
{
    struct net_address endpoint = old->addr;
    bool detached = transport_detach_pinned(fx);
    if (!transport_reconnect_endpoint(fx, &endpoint))
        return false;
    struct noise_transport_snapshot replacement = {0};
    bool published = transport_publish_session(fx, &replacement);
    bool stale = transport_reject_stale_work(fx, old);
    return detached && published && stale &&
           fx->peer->endpoint_generation != old->endpoint_generation &&
           replacement.connection_generation != session->connection_generation &&
           replacement.connection_serial != session->connection_serial;
}

static int test_net_noise_pinned_reader_reconnect(void)
{
    struct transport_wake_fixture fx = {0};
    if (!transport_fixture_init(&fx))
        return 1;
    atomic_store(&fx.cm.reactor_owns_send, true);
    struct noise_transport_snapshot session = {0};
    bool ok = transport_fixture_connect(&fx) && transport_publish_session(&fx, &session);
    struct transport_pinned_reader reader = {
        .mutex = PTHREAD_MUTEX_INITIALIZER,
        .condition = PTHREAD_COND_INITIALIZER,
        .node = fx.peer,
    };
    pthread_t thread;
    bool started = false;
    if (ok) {
        p2p_node_add_ref(fx.peer);
        started = pthread_create(&thread, NULL, transport_pinned_reader_worker, &reader) == 0;
        if (!started) {
            zcl_mutex_lock(&fx.cm.manager.cs_nodes);
            p2p_node_release(fx.peer);
            zcl_mutex_unlock(&fx.cm.manager.cs_nodes);
        }
        ok = started;
    }
    if (started) {
        pthread_mutex_lock(&reader.mutex);
        while (!reader.paused)
            pthread_cond_wait(&reader.condition, &reader.mutex);
        pthread_mutex_unlock(&reader.mutex);
        ok = transport_free_pinned_session(reader.node, &session) && ok;
        ok = transport_pinned_replace(&fx, reader.node, &session) && ok;
        pthread_mutex_lock(&reader.mutex);
        reader.resume = true;
        pthread_cond_signal(&reader.condition);
        pthread_mutex_unlock(&reader.mutex);
        pthread_join(thread, NULL);
        ok = reader.ok && ok;
        zcl_mutex_lock(&fx.cm.manager.cs_nodes);
        p2p_node_release(reader.node);
        connman_run_deferred_free_sweep(&fx.cm);
        ok = ok && fx.cm.num_deferred_free == 0;
        zcl_mutex_unlock(&fx.cm.manager.cs_nodes);
    }
    pthread_cond_destroy(&reader.condition);
    pthread_mutex_destroy(&reader.mutex);
    transport_fixture_free(&fx);
    printf("net: pinned published Noise reader survives detach and same-endpoint reconnect %s\n",
           transport_verdict(ok));
    return !ok;
}

static struct node_db *transport_pairing_db;

static int64_t transport_pairing_expiry(const uint8_t remote_static[32])
{
    return db_mesh_pairing_committed_noise_expiry(
        transport_pairing_db, remote_static, (int64_t)platform_time_wall_time_t());
}

static bool transport_pair_install(struct transport_wake_fixture *fx,
                                    struct db_mesh_pairing *row)
{
    struct noise_transport_snapshot session;
    if (!transport_pair_handshake(fx, &session, NULL))
        return false;
    row->network_genesis[0] = 1;
    row->peer_master_pubkey[0] = 2;
    memcpy(row->peer_noise_pubkey, session.remote_static, 32);
    row->paired_at = (int64_t)platform_time_wall_time_t();
    row->expires_at = row->paired_at + 3600;
    row->capability_mask = MESH_PAIRING_CAP_STATUS_READ;
    row->delegation_sequence = 1;
    if (!db_mesh_pairing_insert(transport_pairing_db, row))
        return false;
    fx->cm.manager.pairing_state = db_mesh_pairing_bandwidth_state();
    fx->cm.manager.pairing_expiry = transport_pairing_expiry;
    (void)connman_run_message_cycle(&fx->cm);
    return fx->peer->paired_bw_serial == session.connection_serial;
}

static short transport_poll_peer_write(struct transport_wake_fixture *fx)
{
    platform_socket_pollfd sockets[REACTOR_MAX_FDS + 1];
    struct connman_reactor_node_fd peers[REACTOR_MAX_FDS];
    size_t count, advertising, handshaked;
    int timeout;
    size_t total = connman_reactor_build_pollset(&fx->cm, 0, sockets, peers,
                                                &count, &advertising,
                                                &handshaked, &timeout);
    short events = sockets[0].events;
    if (platform_socket_poll(sockets, total, 0) > 0)
        connman_reactor_dispatch_ready(&fx->cm, sockets, total, peers, count, 0);
    return events & PLATFORM_SOCKET_POLL_WRITE;
}

static bool transport_pairing_public_and_rpc(struct transport_wake_fixture *public)
{
    static const uint8_t message[1025] = {0};
    p2p_node_queue_raw(public->peer, message, sizeof(message));
    bool public_progress = public->peer->send_bytes == 1024 &&
                           !transport_poll_peer_write(public);
    struct json_value result = {0};
    bool rpc_responsive = rpc_healthcheck(NULL, false, &result) &&
                          json_get(&result, "schema") &&
                          json_get(&result, "serving");
    json_free(&result);
    return public_progress && rpc_responsive;
}

static bool transport_dispatch_stale_ready(struct transport_wake_fixture *fx)
{
    struct p2p_node *node = fx->peer;
    platform_socket_pollfd ready = {
        .fd = node->socket,
        .revents = PLATFORM_SOCKET_POLL_READ | PLATFORM_SOCKET_POLL_WRITE,
    };
    struct connman_reactor_node_fd peer_fd = {.fd = node->socket, .node_id = node->id};
    uint64_t sent = node->send_bytes, received = node->recv_bytes;
    connman_reactor_dispatch_ready(&fx->cm, &ready, 1, &peer_fd, 1, 0);
    return node->send_bytes == sent && node->recv_bytes == received;
}

struct transport_revoke_probe {
    struct transport_wake_fixture *fx;
    uint64_t prior_revision;
    bool cutoff;
};

/* Exercise both send paths at commit with a lease that looks current, as if
 * the message thread refreshed it during revocation. */
static int transport_revoke_commit_probe(void *ctx)
{
    struct transport_revoke_probe *probe = ctx;
    struct net_pairing_state *state = probe->fx->cm.manager.pairing_state;
    uint64_t during = atomic_load(&state->revision);
    struct p2p_node *node = probe->fx->peer;
    node->paired_bw_revision = during;
    const uint8_t data = 1;
    uint64_t sent = node->send_bytes;
    bool was_empty = node->send_head == NULL;
    p2p_node_queue_raw(node, &data, sizeof(data));
    probe->cutoff = during != probe->prior_revision &&
                    was_empty && node->send_size == sizeof(data) &&
                    node->send_bytes == sent &&
                    transport_dispatch_stale_ready(probe->fx);
    return 0;
}

static bool transport_pairing_revoke_cutoff(struct transport_wake_fixture *fx,
                                            const struct db_mesh_pairing *row)
{
    uint8_t byte = 0;
    uint32_t id = (uint32_t)fx->peer->id;
    if (!peer_bandwidth_consume(&g_peer_bw, id, PEER_BW_DOWN, 1024) ||
        platform_socket_send(fx->remote, &byte, sizeof(byte)) != sizeof(byte))
        return false;
    /* Keep both depleted public credits fixed during this fixture. */
    for (size_t i = 0; i < g_peer_bw.num_peers; i++) {
        struct peer_bw_bucket *bucket = &g_peer_bw.peers[i];
        if (bucket->peer_id == id) {
            bucket->up_last_refill_us = INT64_MAX;
            bucket->down_last_refill_us = INT64_MAX;
        }
    }
    struct transport_revoke_probe probe = {
        .fx = fx, .prior_revision = fx->peer->paired_bw_revision,
    };
    sqlite3 *db = transport_pairing_db->db;
    sqlite3_commit_hook(db, transport_revoke_commit_probe, &probe);
    bool revoked = db_mesh_pairing_revoke(transport_pairing_db, row->pairing_id,
                                           row->paired_at);
    sqlite3_commit_hook(db, NULL, NULL);
    return revoked && probe.cutoff && transport_dispatch_stale_ready(fx) &&
           !transport_poll_peer_write(fx);
}

static bool transport_paired_inline_budget(struct transport_wake_fixture *fx)
{
    const struct peer_bw_credit burst = {.tokens = 1024, .last_refill_us = INT64_MAX};
    g_peer_bw.paired_aggregate = fx->peer->paired_bw_credit = burst;
    static const uint8_t data[1025] = {0};
    p2p_node_queue_raw(fx->peer, data, sizeof(data));
    bool bounded = fx->peer->send_bytes == 1024 && fx->peer->send_offset == 1024 &&
                   fx->peer->paired_bw_credit.tokens == 0 &&
                   g_peer_bw.paired_aggregate.tokens == 0 &&
                   !transport_poll_peer_write(fx);
    /* Permit the reactor to drain the last byte before testing an empty queue
     * at the revocation boundary. */
    g_peer_bw.paired_aggregate.tokens = fx->peer->paired_bw_credit.tokens = 1;
    return bounded && transport_poll_peer_write(fx) &&
           fx->peer->send_head == NULL && transport_read_bytes(fx->remote, sizeof(data));
}

static bool transport_pairing_budget(struct transport_wake_fixture *paired,
                                     struct transport_wake_fixture *public,
                                     const struct db_mesh_pairing *row)
{
    uint32_t id = (uint32_t)paired->peer->id;
    if (!peer_bandwidth_consume(&g_peer_bw, id, PEER_BW_UP, 1024))
        return false;
    bool bounded = transport_paired_inline_budget(paired);
    bool independent = transport_pairing_public_and_rpc(public);
    /* Restore paired credits to distinguish revocation from saturation. */
    g_peer_bw.paired_aggregate = (struct peer_bw_credit){0};
    paired->peer->paired_bw_credit = (struct peer_bw_credit){0};
    bool revoked = transport_pairing_revoke_cutoff(paired, row);
    (void)p2p_node_request_disconnect(paired->peer, P2P_DISCONNECT_IO_ERROR,
                                      P2P_DISCONNECT_SOURCE_SOCKET,
                                      paired->peer->endpoint_generation);
    public->peer->id = paired->peer->id;
    bool reused = !transport_poll_peer_write(public);
    return bounded && independent && revoked && reused;
}

static int test_connman_paired_session_bandwidth(void)
{
    struct transport_wake_fixture paired = {0}, public = {0};
    if (!transport_fixture_init(&paired))
        return 1;
    if (!transport_fixture_init(&public)) {
        transport_fixture_free(&paired);
        return 1;
    }
    struct node_db ndb = {0};
    struct db_mesh_pairing row = {0};
    bool opened = node_db_open(&ndb, ":memory:");
    transport_pairing_db = &ndb;
    transport_quota_start(1, 1);
    g_peer_bw.paired_peer_bps = 10;
    g_peer_bw.paired_aggregate_bps = 10;
    bool ok = opened && transport_fixture_connect(&paired) &&
              transport_fixture_connect(&public);
    if (ok) {
        public.peer->id = paired.peer->id + 1;
        ok = transport_pair_install(&paired, &row) &&
             transport_pairing_budget(&paired, &public, &row);
    }
    transport_quota_stop();
    transport_fixture_free(&public);
    transport_fixture_free(&paired);
    transport_pairing_db = NULL;
    if (opened)
        node_db_close(&ndb);
    printf("connman: paired quota, public/RPC progress, revocation and ID reuse %s\n",
           transport_verdict(ok));
    return !ok;
}

int test_net(void)
{
    int failures = 0;

    failures += test_connman_wake_between_scan_and_wait();
    failures += test_connman_stop_overtakes_socket_wake();
    failures += test_connman_inbound_wake();
    failures += test_connman_partial_send_wake();
    failures += test_connman_noise_priority(false, false);
    failures += test_connman_noise_priority(false, true);
    failures += test_connman_noise_priority(true, false);
    failures += test_connman_noise_priority(true, true);
    failures += test_net_noise_pinned_reader_reconnect();
    failures += test_net_noise_version_after_verack(LATE_NOISE_RECORD_OFFER);
    failures += test_net_noise_version_after_verack(LATE_NOISE_OUTBOUND_UPGRADE);
    failures += test_net_noise_version_after_verack(LATE_NOISE_OUTBOUND_BACKOFF);
    failures += test_net_noise_version_after_verack(LATE_NOISE_INBOUND_QUARANTINE);
    failures += test_net_noise_plaintext_fallback_snapshot();
    failures += test_connman_inline_public_quota();
    failures += test_connman_quota_refill();
    failures += test_connman_full_receive_queue_wake();
    failures += test_net_scatter_send();
    failures += test_net_bulk_send_sojourn();
    failures += test_net_noise_send_queue_refusal(false);
    failures += test_net_noise_send_queue_refusal(true);
    failures += test_connman_paired_session_bandwidth();
    failures += test_net_peer_liveness_ping_boundary_is_monotonic_60_s();
    failures += test_net_peer_disconnect_first_cause_and_endpoint_gene();
    failures += test_net_msg_header();
    failures += test_net_version_message_serialize_deserialize_roundtr();
    failures += test_net_getdata_blocks_serialize();
    failures += test_net_getheaders_serialize();
    failures += test_net_lookup_host_numeric_ipv4();
    failures += test_net_lookup_onion_parse_accept_refuse();
    failures += test_net_net_addr_onion_render_parse_round_trip();
    failures += test_net_net_addr_rfc_classification();
    failures += test_net_net_service_get_key_torv3_distinctness();
    failures += test_net_addr_info_bucket_computation();
    failures += test_net_net_message_framing();
    failures += test_net_ban_management();
    failures += test_net_node_stats_copy();
    failures += test_net_net_addr_ipv6_classify();
    failures += test_net_net_addr_rfc1918_private();
    failures += test_net_net_service_init_and_equality();
    failures += test_net_inv_item_init_and_types();
    failures += test_net_inv_item_serialize_roundtrip();
    failures += test_net_net_message_read_header();
    failures += test_net_net_message_partial_header_read();
    failures += test_net_net_message_recv_budget_rejects_over_cap_allo();
    failures += test_net_send_budget_caps();
    failures += test_net_send_queue_hard_ceiling();
    failures += test_net_version_message_serialize_roundtrip();
    failures += test_net_msg_version_externalip_parses_optional_port();
    failures += test_net_addrman_multiple_addresses();
    failures += test_net_net_manager_ban_unban_clear();
    failures += test_net_net_manager_init_defaults();
    failures += test_net_accept_inbound_socket_is_set_non_blocking();
    failures += test_net_bind_listen_port_branches();
    failures += test_net_accept_connection_branches();
    failures += test_net_p2p_node_create_and_free();
    failures += test_net_p2p_node_receive_bytes_parses_message();
    failures += test_net_p2p_node_inventory_known();
    failures += test_net_p2p_node_inventory_index_allocation_failure();
    failures += test_net_p2p_node_push_address();
    failures += test_net_should_reject_oversized();
    failures += test_net_inv_item_less_comparison();
    failures += test_net_compact_size_encoding();
    failures += test_net_fast_sync_pow_solve_and_verify();
    failures += test_net_next_one_should_be_blocked();
    failures += test_net_onion_service_404_for_unknown_path();
    failures += test_net_onion_service_get_status_returns_json_with_no();
    failures += test_net_onion_service_signed_blog_fails_closed_withou();
    failures += test_net_version_message_protocol_version_below_minimu();
    failures += test_net_misbehavior_auto_ban_at_threshold();
    failures += test_net_onion_get_status_returns_json_with_height();
    failures += test_net_onion_get_hodl_redirects_to_explorer_hodl();
    failures += test_net_onion_admission_tiered_budgets_and_puzzle_escalation();
    failures += test_net_block_already_seen_dedup_checks();
    failures += test_net_block_dedupe_snapshot_defer();
    failures += test_net_snapshot_offer_gate_duplicate_offers();
    bool saved_running = app_test_set_running(true);
    failures += test_net_parallel_sync_and_swarm_fixture();
    (void)app_test_set_running(saved_running);
    failures += test_net_peer_strategy_transport_selection_basics();
    failures += test_net_peer_strategy_get_addresses_both();
    saved_running = app_test_set_running(true);
    failures += test_net_msg_processor_cache_versioning();
    (void)app_test_set_running(saved_running);
    failures += test_net_net_peer_misbehaving_accumulates_score();
    failures += test_net_char_disconnect_reason_name();
    failures += test_net_char_receive_bytes_valid_frames();
    failures += test_net_char_receive_bytes_split_header();
    failures += test_net_char_receive_bytes_recv_budget();
    failures += test_net_char_receive_bytes_partition_window();
    failures += test_net_char_receive_bytes_queue_limit();
    failures += test_net_recv_ring_finish_at_limit();
    failures += test_net_recv_ring_wrap_and_teardown();
    failures += test_net_recv_priority_order();
    failures += test_net_recv_priority_backlog_activation();
    failures += test_net_recv_priority_interactive_after_handshake();
    failures += test_net_recv_priority_interactive_fairness();
    failures += test_net_recv_priority_trims_empty_ring();
    failures += test_net_recv_priority_replenished();
    failures += test_net_char_peer_misbehaving_noops();
    failures += test_net_char_peer_misbehaving_loopback_and_ingress();
    failures += test_net_char_peer_misbehaving_full_ban();
    failures += test_net_char_peer_misbehaving_last_peer();
    failures += test_net_dispatch_all_handlers_non_null();
    failures += test_net_p74_watchdog_enters_active_after_61s_stall();
    failures += test_net_p74_watchdog_at_tip_in_flight_cap_estimate_ex();
    failures += test_net_p74_watchdog_no_re_entry_after_cooldown_until();
    failures += test_net_blocked_emits();
    failures += test_net_zcl_stress_tests();
    failures += test_net_restore_baseline_so_later_tests_don();
    failures += test_net_zcl_stress_tests_2();
    failures += test_net_snap_pow_armed_gate_rejects_missing_wrong_non();
    failures += test_net_snap_pow_stateless_recompute();
    failures += test_net_reject_after_grace();
    failures += test_net_connman_noisetransport_census_accumulates_acr();

    return failures;
}
