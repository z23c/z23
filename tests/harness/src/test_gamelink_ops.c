/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * gamelink over the datagram seam: two sessions on the deterministic network
 * exchange sealed datagrams with no socket and no wall clock. */

#include "test/test_core.h"

#include "config/fly_game_link.h"
#include "test/directlink_simnet.h"
#include "gamelink/gamelink_recovery.h"
#include "net/netbase.h"
#include "platform/rng.h"
#include "../../../engine/modules/gamelink/src/gamelink_internal.h"

#include <string.h>

struct glo_sink {
    uint32_t count;
    uint8_t last[16];
    size_t last_len;
};

static void glo_collect(void *user, uint64_t seq, const uint8_t *payload,
                        size_t len)
{
    struct glo_sink *sink = user;
    (void)seq;
    sink->count++;
    sink->last_len = len < sizeof sink->last ? len : sizeof sink->last;
    memcpy(sink->last, payload, sink->last_len);
}

static const uint8_t k_material[32] = {1, 2, 3, 4, 5, 6, 7, 8};

static int glo_case_exchange(void)
{
    int failures = 0;
    TEST_CASE("gamelink ops: hello crosses the simulated network sealed") {
        struct ns net;
        ns_init(&net, 7, 0);
        int na = ns_add_public(&net, ns_ip4(45, 10, 100, 1, 5000), 10);
        int nb = ns_add_public(&net, ns_ip4(45, 10, 100, 2, 5000), 10);
        struct simnet_end ea = {.net = &net, .node = na};
        struct simnet_end eb = {.net = &net, .node = nb};
        struct gamelink_ops oa = simnet_ops(&ea);
        struct gamelink_ops ob = simnet_ops(&eb);
        clock_iface_t clock = simnet_clock(&net);
        const uint8_t addr_a[4] = {45, 10, 100, 1};
        const uint8_t addr_b[4] = {45, 10, 100, 2};
        struct gamelink a, b;
        ASSERT_EQ(gamelink_open_ops(&a, k_material, sizeof k_material, true,
                                    addr_b, 5000, &oa, &clock),
                  GAMELINK_OK);
        ASSERT_EQ(gamelink_open_ops(&b, k_material, sizeof k_material, false,
                                    addr_a, 5000, &ob, &clock),
                  GAMELINK_OK);
        ASSERT_EQ(gamelink_send(&a, (const uint8_t *)"hello", 5, NULL),
                  GAMELINK_OK);
        ns_advance(&net, 20);
        struct glo_sink sink;
        memset(&sink, 0, sizeof sink);
        ASSERT_EQ((int)gamelink_poll(&b, glo_collect, &sink), 1);
        ASSERT_EQ((int)sink.last_len, 5);
        ASSERT(memcmp(sink.last, "hello", 5) == 0);
        ASSERT_EQ(ea.sent, (uint32_t)1);
        ASSERT_EQ(eb.received, (uint32_t)1);
        /* The datagram on the wire is header + payload + tag, not plaintext. */
        ASSERT_EQ((int)b.stats.recv_bytes,
                  (int)(GAMELINK_HEADER_BYTES + 5 + GAMELINK_TAG_BYTES));
        /* Ping and pong measure an exact round trip on the simulated clock. */
        ASSERT_EQ(gamelink_ping(&a), GAMELINK_OK);
        ns_advance(&net, 40);
        (void)gamelink_poll(&b, NULL, NULL);
        ns_advance(&net, 60);
        (void)gamelink_poll(&a, NULL, NULL);
        ASSERT_EQ(a.stats.pongs_recv, (uint64_t)1);
        ASSERT_EQ((int)a.rtt_us, 40000);
        gamelink_close(&a);
        ASSERT_EQ(gamelink_send(&a, (const uint8_t *)"x", 1, NULL),
                  GAMELINK_CLOSED);
        ASSERT_EQ((int)gamelink_poll(&a, NULL, NULL), 0);
    } TEST_END;
    return failures;
}

static int glo_case_wrong_key_and_peer(void)
{
    int failures = 0;
    TEST_CASE("gamelink ops: a wrong key is dropped and a peer is learned") {
        struct ns net;
        ns_init(&net, 7, 0);
        int na = ns_add_public(&net, ns_ip4(45, 10, 100, 1, 5000), 5);
        int nb = ns_add_public(&net, ns_ip4(45, 10, 100, 2, 5000), 5);
        struct simnet_end ea = {.net = &net, .node = na};
        struct simnet_end eb = {.net = &net, .node = nb};
        struct gamelink_ops oa = simnet_ops(&ea);
        struct gamelink_ops ob = simnet_ops(&eb);
        clock_iface_t clock = simnet_clock(&net);
        const uint8_t addr_b[4] = {45, 10, 100, 2};
        uint8_t other[32] = {9};
        struct gamelink a, b;
        ASSERT_EQ(gamelink_open_ops(&a, other, sizeof other, true, addr_b, 5000,
                                    &oa, &clock),
                  GAMELINK_OK);
        ASSERT_EQ(gamelink_open_ops(&b, k_material, sizeof k_material, false,
                                    NULL, 0, &ob, &clock),
                  GAMELINK_OK);
        ASSERT_EQ(gamelink_send(&a, (const uint8_t *)"hello", 5, NULL),
                  GAMELINK_OK);
        ns_advance(&net, 20);
        ASSERT_EQ((int)gamelink_poll(&b, NULL, NULL), 0);
        ASSERT_EQ(b.stats.dropped_malformed + b.stats.dropped_auth,
                  (uint64_t)1);
        ASSERT_EQ((int)b.peer_port, 0); /* nothing authenticated: no peer */
        ASSERT_EQ(gamelink_open_ops(&a, NULL, 0, true, addr_b, 5000, &oa, &clock),
                  GAMELINK_ARGUMENT);
        struct gamelink_ops bare = {0};
        ASSERT_EQ(gamelink_open_ops(&a, k_material, sizeof k_material, true,
                                    addr_b, 5000, &bare, &clock),
                  GAMELINK_ARGUMENT);
    } TEST_END;
    return failures;
}

/* A seam that also hands every datagram back to the sender. */
struct glo_mirror {
    struct simnet_end end;
    uint8_t self[4];
    uint16_t self_port;
};

static int glo_mirror_send(void *ctx, const uint8_t addr[4], uint16_t port,
                           const void *data, size_t len)
{
    struct glo_mirror *m = ctx;
    (void)simnet_send(&m->end, m->self, m->self_port, data, len);
    return simnet_send(&m->end, addr, port, data, len);
}

static int glo_mirror_recv(void *ctx, void *data, size_t cap, uint8_t addr[4],
                           uint16_t *port)
{
    struct glo_mirror *m = ctx;
    return simnet_recv(&m->end, data, cap, addr, port);
}

static int glo_case_reflection(void)
{
    int failures = 0;
    TEST_CASE("gamelink ops: a datagram reflected to its sender is dropped") {
        struct ns net;
        ns_init(&net, 7, 0);
        int na = ns_add_public(&net, ns_ip4(45, 10, 100, 1, 5000), 5);
        (void)ns_add_public(&net, ns_ip4(45, 10, 100, 2, 5000), 5);
        struct glo_mirror m = {.end = {.net = &net, .node = na},
                               .self = {45, 10, 100, 1}, .self_port = 5000};
        struct gamelink_ops ops = {.send = glo_mirror_send, .recv = glo_mirror_recv, .ctx = &m};
        clock_iface_t clock = simnet_clock(&net);
        const uint8_t peer[4] = {45, 10, 100, 2};
        struct gamelink a;
        ASSERT_EQ(gamelink_open_ops(&a, k_material, sizeof k_material, true, peer, 5000, &ops, &clock), GAMELINK_OK);
        ASSERT_EQ(gamelink_send(&a, (const uint8_t *)"hello", 5, NULL), GAMELINK_OK);
        ns_advance(&net, 20);
        struct glo_sink sink;
        memset(&sink, 0, sizeof sink);
        ASSERT_EQ((int)gamelink_poll(&a, glo_collect, &sink), 0);
        ASSERT_EQ(a.stats.dropped_auth, (uint64_t)1);
        ASSERT_EQ(a.stats.recv, (uint64_t)0);
    } TEST_END;
    return failures;
}

struct glo_ticks {
    int64_t ns;
};

static int64_t glo_ticks_now(void *self)
{
    return ((struct glo_ticks *)self)->ns;
}

static int glo_case_sub_byte_refill(void)
{
    int failures = 0;
    TEST_CASE("gamelink ops: a fast caller still accrues the byte cap") {
        struct ns net;
        ns_init(&net, 7, 0);
        int na = ns_add_public(&net, ns_ip4(45, 10, 100, 1, 5000), 5);
        struct simnet_end ea = {.net = &net, .node = na};
        struct gamelink_ops oa = simnet_ops(&ea);
        struct glo_ticks ticks = {0};
        clock_iface_t clock = {.now_monotonic_ns = glo_ticks_now, .now_wall_ms = simnet_wall_ms, .self = &ticks};
        const uint8_t peer[4] = {45, 10, 100, 2};
        struct gamelink a;
        ASSERT_EQ(gamelink_open_ops(&a, k_material, sizeof k_material, true, peer, 5000, &oa, &clock), GAMELINK_OK);
        a.rate_bytes_per_s = 1000;
        a.burst_bytes = 100;
        a.bucket_bytes = 0;
        int sent_at = -1;
        for (int i = 1; i <= 2000 && sent_at < 0; i++) {
            ticks.ns += 100000; /* 0.1 byte of credit per call */
            if (gamelink_send(&a, (const uint8_t *)"hello", 5, NULL) == GAMELINK_OK)
                sent_at = i;
        }
        ASSERT(sent_at >= 545 && sent_at <= 560); /* 55 bytes at 1000 B/s */
    } TEST_END;
    return failures;
}

static int glo_case_pong_budget(void)
{
    int failures = 0;
    TEST_CASE("gamelink ops: pings cannot spend the byte cap or exceed the pong budget") {
        struct ns net;
        ns_init(&net, 7, 0);
        int na = ns_add_public(&net, ns_ip4(45, 10, 100, 1, 5000), 1);
        int nb = ns_add_public(&net, ns_ip4(45, 10, 100, 2, 5000), 1);
        struct simnet_end ea = {.net = &net, .node = na};
        struct simnet_end eb = {.net = &net, .node = nb};
        struct gamelink_ops oa = simnet_ops(&ea);
        struct gamelink_ops ob = simnet_ops(&eb);
        clock_iface_t clock = simnet_clock(&net);
        const uint8_t addr_a[4] = {45, 10, 100, 1};
        const uint8_t addr_b[4] = {45, 10, 100, 2};
        struct gamelink a, b;
        ASSERT_EQ(gamelink_open_ops(&a, k_material, sizeof k_material, true, addr_b, 5000, &oa, &clock), GAMELINK_OK);
        ASSERT_EQ(gamelink_open_ops(&b, k_material, sizeof k_material, false, addr_a, 5000, &ob, &clock), GAMELINK_OK);
        for (int i = 0; i < 100; i++) {
            ASSERT_EQ(gamelink_ping(&a), GAMELINK_OK);
            ns_advance(&net, net.now_ms + 1);
            (void)gamelink_poll(&b, NULL, NULL);
        }
        ASSERT_EQ(b.stats.sent, (uint64_t)GAMELINK_PONG_PER_S);
        ASSERT_EQ(b.stats.pongs_suppressed, b.stats.recv - GAMELINK_PONG_PER_S);
        ASSERT_EQ(b.bucket_bytes, (int64_t)b.burst_bytes);
    } TEST_END;
    return failures;
}

struct glo_frame {
    uint8_t data[GAMELINK_DPLPMTUD_MAX];
    size_t len;
};

struct glo_v2_end {
    struct glo_frame tx;
    struct glo_frame rx;
    uint8_t source[4];
    uint8_t destination[4];
    uint16_t source_port;
    uint16_t destination_port;
    bool fail_send;
    bool too_large;
    size_t sends;
    size_t receives;
    struct gamelink_packet_event sent;
    struct gamelink_packet_event received;
};

static int glo_v2_send(void *ctx, const uint8_t addr[4], uint16_t port,
                        const void *data, size_t len)
{
    struct glo_v2_end *end = ctx;
    if (len > sizeof end->tx.data)
        return -1;
    memcpy(end->tx.data, data, len);
    end->tx.len = len;
    memcpy(end->destination, addr, 4);
    end->destination_port = port;
    if (end->too_large)
        return GAMELINK_NET_EMSGSIZE;
    return end->fail_send ? -1 : (int)len;
}

static int glo_v2_recv(void *ctx, void *data, size_t cap, uint8_t addr[4],
                        uint16_t *port)
{
    struct glo_v2_end *end = ctx;
    size_t len = end->rx.len;
    end->rx.len = 0;
    if (!len || len > cap)
        return 0;
    memcpy(data, end->rx.data, len);
    memcpy(addr, end->source, 4);
    *port = end->source_port;
    return (int)len;
}

static void glo_v2_sent(void *ctx, const struct gamelink_packet_event *event)
{
    struct glo_v2_end *end = ctx;
    end->sent = *event;
    end->sends++;
}

static void glo_v2_received(void *ctx, const struct gamelink_packet_event *event)
{
    struct glo_v2_end *end = ctx;
    end->received = *event;
    end->receives++;
}

static enum gamelink_status glo_v2_open_limit(struct gamelink *link,
                                         struct glo_v2_end *end, bool initiator,
                                         const uint8_t material[32], uint64_t epoch,
                                         uint16_t window, const clock_iface_t *clock, uint16_t ceiling)
{
    const uint8_t old_peer[4] = {127, 0, 0, 1};
    const struct gamelink_ops ops = {.send = glo_v2_send, .recv = glo_v2_recv, .ctx = end};
    const struct gamelink_config config = {
        .profile = GAMELINK_PROFILE_SHAKE256_V2,
        .key_epoch = epoch,
        .replay_window = window,
        .udp_ceiling = ceiling,
        .on_sent = glo_v2_sent,
        .on_received = glo_v2_received,
        .user = end,
    };
    return gamelink_open_ops_config(link, material, sizeof k_material, initiator,
                                    old_peer, 5000, &ops, clock, &config);
}

static enum gamelink_status glo_v2_open(struct gamelink *link,
    struct glo_v2_end *end, bool initiator, const uint8_t material[32],
    uint64_t epoch, uint16_t window, const clock_iface_t *clock)
{
    return glo_v2_open_limit(link, end, initiator, material, epoch, window, clock, 300);
}

static int glo_case_v2_epoch_guard(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2 ops: each role can open only strictly increasing epochs") {
        const uint8_t fresh_material[32] = {77};
        const uint8_t cleared_key[32] = {0};
        struct glo_v2_end ea = {0}, eb = {0};
        struct gamelink a, b, duplicate;
        ASSERT_EQ(glo_v2_open(&a, &ea, true, k_material, 0, 0, NULL),
                  GAMELINK_ARGUMENT);
        ASSERT_EQ(glo_v2_open(&a, &ea, true, k_material, 1, 0, NULL), GAMELINK_OK);
        ASSERT_EQ(glo_v2_open(&b, &eb, false, k_material, 1, 0, NULL), GAMELINK_OK);
        ASSERT_EQ(glo_v2_open(&duplicate, &ea, true, k_material, 1, 0, NULL),
                  GAMELINK_EPOCH_REUSED);
        ASSERT_EQ(gamelink_send(&a, NULL, 0, NULL), GAMELINK_OK);
        const struct glo_frame old = ea.tx;
        eb.rx = old;
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)1);
        gamelink_close(&a);
        gamelink_close(&b);

        ASSERT_EQ(glo_v2_open(&a, &ea, true, k_material, 1, 0, NULL),
                  GAMELINK_EPOCH_REUSED);
        ASSERT(!a.open);
        ASSERT(memcmp(a.tx_key, cleared_key, sizeof cleared_key) == 0);
        ASSERT(memcmp(a.rx_key, cleared_key, sizeof cleared_key) == 0);
        ASSERT_EQ(glo_v2_open(&a, &ea, true, k_material, 2, 0, NULL), GAMELINK_OK);
        ASSERT_EQ(glo_v2_open(&b, &eb, false, k_material, 2, 0, NULL), GAMELINK_OK);
        eb.rx = old;
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)0);
        ASSERT(!b.recv_any);
        ASSERT_EQ(b.stats.dropped_malformed, (uint64_t)1);
        uint64_t packet = UINT64_MAX;
        ASSERT_EQ(gamelink_send(&a, NULL, 0, &packet), GAMELINK_OK);
        ASSERT_EQ(packet, (uint64_t)0);
        eb.rx = ea.tx;
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)1);
        gamelink_close(&a);
        gamelink_close(&b);

        ASSERT_EQ(glo_v2_open(&a, &ea, true, fresh_material, 2, 0, NULL), GAMELINK_OK);
        gamelink_close(&a);
        /* Epoch 1 was never opened for this material, but would roll it back. */
        ASSERT_EQ(glo_v2_open(&a, &ea, true, fresh_material, 1, 0, NULL),
                  GAMELINK_EPOCH_REUSED);
        ASSERT_EQ(glo_v2_open(&b, &eb, false, fresh_material, 1, 0, NULL), GAMELINK_OK);
        gamelink_close(&b);
    } TEST_END;
    return failures;
}

static int glo_case_v2_loss_replay_ack(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2 ops: gaps, 256-bit replay, and committed ACK ranges") {
        struct glo_v2_end ea = {.source_port = 5000}, eb = {.source_port = 5000};
        struct glo_ticks ticks = {.ns = 41};
        const clock_iface_t clock = {.now_monotonic_ns = glo_ticks_now, .self = &ticks};
        struct gamelink a, b;
        ASSERT_EQ(glo_v2_open(&a, &ea, true, k_material, 9, 0, &clock), GAMELINK_OK);
        ASSERT_EQ(glo_v2_open(&b, &eb, false, k_material, 9, 0, &clock), GAMELINK_OK);
        ASSERT_EQ(gamelink_max_payload(&b), (size_t)204);
        struct glo_frame stale, edge, late, old_duplicate;
        const uint8_t payload[] = {51, 52};
        struct glo_sink sink = {0};
        for (uint64_t i = 0; i <= 257; i++) {
            uint64_t sent = UINT64_MAX;
            ASSERT_EQ(gamelink_send(&a, payload, sizeof payload, &sent), GAMELINK_OK);
            ASSERT_EQ(sent, i);
            if (i == 1)
                stale = ea.tx;
            if (i == 2)
                old_duplicate = ea.tx;
            if (i == 3)
                edge = ea.tx;
            if (i == 65)
                late = ea.tx;
            if (i == 0 || i == 2 || i == 194 || i == 257) {
                eb.rx = ea.tx;
                ASSERT_EQ(gamelink_poll(&b, glo_collect, &sink), (size_t)1);
                ASSERT_EQ(eb.received.packet_number, i);
                ASSERT_EQ(eb.received.ack_count, (uint8_t)0);
                if (i == 194) {
                    eb.rx = late; /* 129 packets behind the current frontier */
                    ASSERT_EQ(gamelink_poll(&b, glo_collect, &sink), (size_t)1);
                    ASSERT_EQ(eb.received.packet_number, (uint64_t)65);
                }
            }
        }
        ASSERT_EQ(ea.sends, (size_t)258);
        ASSERT_EQ(ea.sent.packet_number, (uint64_t)257);
        ASSERT_EQ(ea.sent.monotonic_ns, (int64_t)41);
        ASSERT_EQ(ea.sent.wire_bytes, ea.tx.len);
        ASSERT_EQ(eb.received.wire_bytes, ea.tx.len);
        eb.rx = old_duplicate; /* age 255, still marked after several shifts */
        ASSERT_EQ(gamelink_poll(&b, glo_collect, &sink), (size_t)0);
        eb.rx = stale; /* age 256, never seen */
        ASSERT_EQ(gamelink_poll(&b, glo_collect, &sink), (size_t)0);
        eb.rx = edge;
        ASSERT_EQ(gamelink_poll(&b, glo_collect, &sink), (size_t)1);
        ASSERT_EQ(eb.received.packet_number, (uint64_t)3);
        ASSERT_EQ(sink.count, (uint32_t)6);
        ASSERT(memcmp(sink.last, payload, sizeof payload) == 0);
        ASSERT_EQ(eb.receives, (size_t)6);
        ASSERT_EQ(b.stats.dropped_old, (uint64_t)2);
        ASSERT_EQ(gamelink_max_payload(&b), (size_t)140);
        ASSERT_EQ(gamelink_send(&b, payload, sizeof payload, NULL), GAMELINK_OK);
        ticks.ns = 58;
        ea.rx = eb.tx;
        ASSERT_EQ(gamelink_poll(&a, NULL, NULL), (size_t)1);
        ASSERT_EQ(ea.received.monotonic_ns, (int64_t)58);
        ASSERT_EQ(ea.received.ack_count, (uint8_t)4);
        const struct gamelink_ack_range expected[] = {{257, 257}, {194, 194}, {65, 65}, {2, 3}};
        for (size_t i = 0; i < sizeof expected / sizeof expected[0]; i++) {
            ASSERT_EQ(ea.received.ack_ranges[i].first, expected[i].first);
            ASSERT_EQ(ea.received.ack_ranges[i].last, expected[i].last);
        }
        ASSERT_EQ(ea.received.wire_bytes, (size_t)162);
        gamelink_close(&a);
        gamelink_close(&b);
    } TEST_END;
    return failures;
}

static int glo_case_v2_rebind(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2 ops: authenticate before rebinding, never roll back on reordering") {
        struct glo_v2_end ea = {0}, eb = {.source = {127, 0, 0, 1}, .source_port = 5000};
        struct gamelink a, b;
        ASSERT_EQ(glo_v2_open(&a, &ea, true, k_material, 10, 0, NULL), GAMELINK_OK);
        ASSERT_EQ(glo_v2_open(&b, &eb, false, k_material, 10, 3, NULL), GAMELINK_OK);
        ASSERT_EQ(gamelink_send(&a, NULL, 0, NULL), GAMELINK_OK);
        struct glo_frame stale = ea.tx;
        ASSERT_EQ(gamelink_send(&a, NULL, 0, NULL), GAMELINK_OK);
        struct glo_frame old = ea.tx;
        ASSERT_EQ(gamelink_send(&a, NULL, 0, NULL), GAMELINK_OK);
        eb.rx = ea.tx;
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)1);

        const uint8_t moved[4] = {127, 0, 0, 2};
        memcpy(eb.source, moved, sizeof moved);
        eb.source_port = 6000;
        ASSERT_EQ(gamelink_send(&a, NULL, 0, NULL), GAMELINK_OK);
        eb.rx = ea.tx;
        eb.rx.data[eb.rx.len - 1] ^= 1;
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)0);
        ASSERT_EQ(b.peer_port, (uint16_t)5000);
        ASSERT_EQ(b.recv_highest, (uint64_t)2);
        ASSERT_EQ(b.stats.dropped_auth, (uint64_t)1);
        ASSERT_EQ(eb.receives, (size_t)1);
        eb.rx = ea.tx;
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)1);
        ASSERT_EQ(b.peer_port, (uint16_t)6000);
        ASSERT(memcmp(b.peer_addr, moved, sizeof moved) == 0);

        eb.source[3] = 1;
        eb.source_port = 5000;
        eb.rx = stale; /* custom window of three excludes age three */
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)0);
        eb.rx = ea.tx; /* replay the fresh packet from the previous path */
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)0);
        eb.rx = old; /* unseen and still in-window */
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)1);
        ASSERT_EQ(b.peer_port, (uint16_t)6000);
        ASSERT_EQ(gamelink_send(&b, NULL, 0, NULL), GAMELINK_OK);
        ASSERT_EQ(eb.destination_port, (uint16_t)6000);
        ASSERT(memcmp(eb.destination, moved, sizeof moved) == 0);
        gamelink_close(&a);
        gamelink_close(&b);
    } TEST_END;
    return failures;
}

static int glo_case_v2_refusals(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2 ops: fail closed on downgrade, wrong epoch and unsent ACKs") {
        struct glo_v2_end ea = {0}, eb = {0};
        struct gamelink a, b, legacy;
        ASSERT_EQ(glo_v2_open(&a, &ea, true, k_material, 11, 0, NULL), GAMELINK_OK);
        ASSERT_EQ(glo_v2_open(&b, &eb, false, k_material, 11, 0, NULL), GAMELINK_OK);
        const struct gamelink_ops ops = {.send = glo_v2_send, .recv = glo_v2_recv, .ctx = &ea};
        const uint8_t peer[4] = {127, 0, 0, 1};
        ASSERT_EQ(gamelink_open_ops(&legacy, k_material, sizeof k_material, true,
                                    peer, 5000, &ops, NULL), GAMELINK_OK);
        uint8_t payload[80] = {1};
        ASSERT_EQ(gamelink_send(&legacy, payload, sizeof payload, NULL), GAMELINK_OK);
        eb.rx = ea.tx;
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)0);
        ASSERT(!b.recv_any);

        struct gamelink_v2_header header = {
            .session_id = b.session_id, .seq = 1000, .key_epoch = 10,
        };
        ASSERT(gamelink_wire_v2_seal(a.tx_key, true, &header, NULL, 0,
                                     eb.rx.data, sizeof eb.rx.data, &eb.rx.len));
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)0);
        ASSERT(!b.recv_any);
        ASSERT_EQ(eb.receives, (size_t)0);
        ASSERT_EQ(b.stats.dropped_malformed, (uint64_t)2);
        ASSERT_EQ(gamelink_send(&a, payload, sizeof payload, NULL), GAMELINK_OK);
        eb.rx = ea.tx;
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)1);

        ea.fail_send = true;
        uint64_t packet = 500;
        ASSERT_EQ(gamelink_send(&a, payload, sizeof payload, &packet), GAMELINK_SEND_FAILED);
        ASSERT_EQ(packet, (uint64_t)500);
        ASSERT_EQ(ea.sends, (size_t)1);
        ASSERT_EQ(a.send_seq, (uint64_t)2);
        ASSERT_EQ(a.sent_frontier, (uint64_t)1);
        eb.rx = ea.tx; /* the seam saw the bytes before reporting failure */
        ASSERT_EQ(gamelink_poll(&b, NULL, NULL), (size_t)1);
        ASSERT_EQ(gamelink_send(&b, NULL, 0, NULL), GAMELINK_OK);
        ea.rx = eb.tx; /* authenticated ACK for packet 1, beyond the successful frontier */
        ASSERT_EQ(gamelink_poll(&a, NULL, NULL), (size_t)0);
        ASSERT_EQ(a.stats.dropped_malformed, (uint64_t)1);
        ASSERT(!a.recv_any);
        ASSERT_EQ(ea.receives, (size_t)0);
        ea.fail_send = false;
        ASSERT_EQ(gamelink_send(&a, payload, sizeof payload, &packet), GAMELINK_OK);
        ASSERT_EQ(packet, (uint64_t)2);
        ea.rx = eb.tx;
        ASSERT_EQ(gamelink_poll(&a, NULL, NULL), (size_t)1);
        ASSERT_EQ(ea.received.ack_ranges[0].last, (uint64_t)1);
        a.send_seq = UINT64_MAX;
        ASSERT_EQ(gamelink_send(&a, NULL, 0, NULL), GAMELINK_NONCE_EXHAUSTED);
        gamelink_close(&legacy);
        gamelink_close(&a);
        gamelink_close(&b);
    } TEST_END;
    return failures;
}

struct glo_path {
    struct gamelink a, b;
    struct gamelink_pmtu pa, pb;
    struct glo_v2_end ea, eb;
    struct ns net;
    clock_iface_t clock;
};

static bool glo_path_open(struct glo_path *f, uint64_t epoch)
{
    const uint8_t key[32] = {91, 9};
    ns_init(&f->net, 7, 0);
    f->clock = simnet_clock(&f->net);
    f->ea.source[0] = f->eb.source[0] = 127;
    f->ea.source[3] = f->eb.source[3] = 1;
    f->ea.source_port = f->eb.source_port = 5000;
    return glo_v2_open(&f->a, &f->ea, true, key, epoch, 0, &f->clock) == GAMELINK_OK &&
           glo_v2_open(&f->b, &f->eb, false, key, epoch, 0, &f->clock) == GAMELINK_OK &&
           gamelink_dplpmtud_enable(&f->a, &f->pa, 1472) &&
           gamelink_dplpmtud_enable(&f->b, &f->pb, 1472);
}

static bool glo_path_data(struct glo_path *f, size_t limit)
{
    uint8_t data[GAMELINK_DPLPMTUD_MAX] = {1};
    size_t len = gamelink_max_payload(&f->a);
    if (gamelink_send(&f->a, data, len + 1, NULL) != GAMELINK_TOO_LARGE ||
        gamelink_send(&f->a, data, len, NULL) != GAMELINK_OK || f->ea.tx.len != limit)
        return false;
    f->eb.rx = f->ea.tx;
    if (gamelink_poll(&f->b, NULL, NULL) != 1 ||
        gamelink_send(&f->b, NULL, 0, NULL) != GAMELINK_OK)
        return false;
    f->ea.rx = f->eb.tx;
    return gamelink_poll(&f->a, NULL, NULL) == 1;
}

static unsigned glo_path_search(struct glo_path *f, size_t limit)
{
    unsigned probes = 0;
    while (probes < 32) {
        if (gamelink_dplpmtud_tick(&f->a) != GAMELINK_OK)
            return 0;
        if (f->pa.state == GAMELINK_PMTU_SEARCH_COMPLETE && !f->pa.pending)
            return probes;
        if (!f->pa.pending || f->ea.tx.len != f->pa.target)
            return 0;
        probes++;
        if (f->ea.tx.len > limit) {
            if (!glo_path_data(f, f->pa.limit))
                return 0;
            f->net.now_ms += 1000;
            continue;
        }
        f->eb.rx = f->ea.tx;
        if (gamelink_poll(&f->b, NULL, NULL) || f->eb.tx.len > 160)
            return 0;
        f->net.now_ms += 20;
        f->ea.rx = f->eb.tx;
        if (gamelink_poll(&f->a, NULL, NULL) || f->pa.pending)
            return 0;
        if (f->pa.state == GAMELINK_PMTU_SEARCH_COMPLETE)
            return probes;
    }
    return 0;
}

static int glo_case_path_full(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2: full path, efficiency and immediate EMSGSIZE fallback") {
        struct glo_path f = {0};
        ASSERT(glo_path_open(&f, 1));
        ASSERT_EQ(f.pa.state, GAMELINK_PMTU_BASE);
        ASSERT_EQ(glo_path_search(&f, 1472), 5u);
        ASSERT_EQ(f.pa.limit, 1472u);
        ASSERT(glo_path_data(&f, 1472));
        size_t full = gamelink_max_payload(&f.a);
        f.ea.too_large = true;
        ASSERT_EQ(gamelink_send(&f.a, f.eb.rx.data, full, NULL), GAMELINK_SEND_FAILED);
        ASSERT_EQ(f.pa.limit, 1200u);
        f.ea.too_large = false;
        ASSERT(glo_path_data(&f, 1200));
        size_t base = gamelink_max_payload(&f.a);
        ASSERT_EQ((1048576u + base - 1) / base, (size_t)964);
        ASSERT_EQ((1048576u + full - 1) / full, (size_t)772);
        gamelink_close(&f.a);
        gamelink_close(&f.b);
    } TEST_END;
    return failures;
}

static int glo_case_path_shrink(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2: bottleneck, periodic raise and silent path shrink") {
        struct glo_path f = {0};
        ASSERT(glo_path_open(&f, 2));
        ASSERT_EQ(glo_path_search(&f, 1340), 22u);
        ASSERT_EQ(f.pa.limit, 1340u);
        ASSERT(glo_path_data(&f, 1340));
        f.net.now_ms += 600000;
        ASSERT_EQ(glo_path_search(&f, 1472), 3u);
        ASSERT_EQ(f.pa.limit, 1472u);
        uint8_t data[GAMELINK_DPLPMTUD_MAX] = {0};
        for (unsigned i = 0; i < 3; ++i)
            ASSERT_EQ(gamelink_send(&f.a, data, gamelink_max_payload(&f.a), NULL), GAMELINK_OK);
        f.net.now_ms += 99;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
        ASSERT_EQ(f.pa.limit, 1472u);
        f.net.now_ms++;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
        ASSERT_EQ(f.pa.limit, 1200u);
        ASSERT(glo_path_data(&f, 1200));
        gamelink_close(&f.a);
        gamelink_close(&f.b);
    } TEST_END;
    return failures;
}

static int glo_case_path_auth(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2: forged, stale and replayed probe ACKs cannot advance search") {
        struct glo_path f = {0};
        ASSERT(glo_path_open(&f, 3));
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
        f.eb.rx = f.ea.tx;
        f.eb.rx.data[500] ^= 1;
        ASSERT_EQ(gamelink_poll(&f.b, NULL, NULL), (size_t)0);
        ASSERT_EQ(f.eb.sends, (size_t)0);
        f.eb.rx = f.ea.tx;
        ASSERT_EQ(gamelink_poll(&f.b, NULL, NULL), (size_t)0);
        f.ea.rx = f.eb.tx;
        f.ea.rx.data[f.ea.rx.len - 1] ^= 1;
        ASSERT_EQ(gamelink_poll(&f.a, NULL, NULL), (size_t)0);
        uint8_t wrong[32] = {23};
        struct gamelink_v2_header h;
        ASSERT(gamelink_wire_v2_parse_header(f.eb.tx.data, f.eb.tx.len, &h));
        ASSERT(gamelink_wire_v2_seal(wrong, false, &h, NULL, 0, f.ea.rx.data,
                                      sizeof f.ea.rx.data, &f.ea.rx.len));
        ASSERT_EQ(gamelink_poll(&f.a, NULL, NULL), (size_t)0);
        ASSERT_EQ(f.a.stats.dropped_auth, (uint64_t)2);
        ASSERT(f.pa.pending);
        f.net.now_ms += 1000;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
        for (unsigned i = 0; i < 2; ++i) {
            f.ea.rx = f.eb.tx;
            ASSERT_EQ(gamelink_poll(&f.a, NULL, NULL), (size_t)0);
        }
        ASSERT_EQ(f.a.stats.dropped_old, (uint64_t)1);
        ASSERT(f.pa.pending);
        ASSERT_EQ(f.pa.attempts, 2u);
        f.net.now_ms += 1000;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
        ASSERT_EQ(f.pa.attempts, 3u);
        f.net.now_ms += 1000;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
        ASSERT_EQ(f.pa.state, GAMELINK_PMTU_ERROR);
        ASSERT(glo_path_data(&f, 548));
        gamelink_close(&f.a);
        gamelink_close(&f.b);
    } TEST_END;
    return failures;
}

static int glo_case_path_budget(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2: discovery charges wire bytes, burns exposed nonces and obeys onion") {
        struct glo_path f = {0};
        ASSERT(glo_path_open(&f, 4));
        f.a.bucket_bytes = 1199;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_RATE);
        ASSERT_EQ(f.a.send_seq, (uint64_t)0);
        f.a.bucket_bytes = 1200;
        f.ea.fail_send = true;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_SEND_FAILED);
        ASSERT_EQ(f.a.bucket_bytes, (int64_t)0);
        ASSERT_EQ(f.a.send_seq, (uint64_t)1);
        ASSERT(!f.pa.pending);
        f.a.send_seq = UINT64_MAX;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_NONCE_EXHAUSTED);
        netbase_set_onlynet_onion(true);
        enum gamelink_status status = gamelink_dplpmtud_tick(&f.b);
        netbase_set_onlynet_onion(false);
        ASSERT_EQ(status, GAMELINK_POLICY_REFUSED);
        ASSERT_EQ(f.eb.tx.len, (size_t)0);
        ASSERT(!f.b.open);
        gamelink_close(&f.a);
    } TEST_END;
    return failures;
}

static size_t glo_batch_recv(void *ctx, struct gamelink_rx_datagram *d, size_t count)
{
    if (!count)
        return 0;
    *d = (struct gamelink_rx_datagram){0};
    d->len = (size_t)glo_v2_recv(ctx, d->data, sizeof d->data, d->addr, &d->port);
    return d->len ? 1 : 0;
}

static int glo_case_receive_limit(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2: scalar and batch reject a valid frame above default ceiling") {
        struct glo_path f = {0};
        const uint8_t key[32] = {93};
        static const struct gamelink_batch_ops batch = {.recv = glo_batch_recv};
        ASSERT_EQ(glo_v2_open(&f.a, &f.ea, true, key, 1, 0, NULL), GAMELINK_OK);
        ASSERT_EQ(glo_v2_open_limit(&f.b, &f.eb, false, key, 1, 0, NULL, 0), GAMELINK_OK);
        ASSERT_EQ(f.b.config.udp_ceiling, 1232u);
        ASSERT(gamelink_dplpmtud_enable(&f.a, &f.pa, 1472));
        f.pa.limit = 1233;
        f.eb.source[0] = 127;
        f.eb.source[3] = 1;
        f.eb.source_port = 5000;
        ASSERT_EQ(gamelink_send(&f.a, f.eb.rx.data, gamelink_max_payload(&f.a), NULL),
                  GAMELINK_OK);
        ASSERT_EQ(f.ea.tx.len, (size_t)1233);
        f.eb.rx = f.ea.tx;
        ASSERT_EQ(gamelink_poll(&f.b, NULL, NULL), (size_t)0);
        f.b.ops.batch = &batch;
        f.eb.rx = f.ea.tx;
        ASSERT_EQ(gamelink_poll(&f.b, NULL, NULL), (size_t)0);
        ASSERT_EQ(f.b.stats.dropped_malformed, (uint64_t)2);
        ASSERT(gamelink_dplpmtud_enable(&f.b, &f.pb, 1233));
        f.eb.rx = f.ea.tx;
        ASSERT_EQ(gamelink_poll(&f.b, NULL, NULL), (size_t)1);
        gamelink_close(&f.a);
        gamelink_close(&f.b);
    } TEST_END;
    return failures;
}

static int glo_case_base_error(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2: base EMSGSIZE holds ERROR until base ACK") {
        struct glo_path f = {0};
        ASSERT(glo_path_open(&f, 5));
        f.ea.too_large = true;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_SEND_FAILED);
        ASSERT_EQ(f.pa.state, GAMELINK_PMTU_ERROR);
        ASSERT_EQ(f.pa.limit, 548u);
        f.ea.too_large = false;
        f.net.now_ms += 10000;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
        ASSERT_EQ(f.ea.tx.len, (size_t)1200);
        ASSERT_EQ(f.pa.limit, 548u);
        f.eb.rx = f.ea.tx;
        ASSERT_EQ(gamelink_poll(&f.b, NULL, NULL), (size_t)0);
        f.ea.rx = f.eb.tx;
        ASSERT_EQ(gamelink_poll(&f.a, NULL, NULL), (size_t)0);
        ASSERT_EQ(f.pa.limit, 1200u);
        ASSERT_EQ(f.pa.state, GAMELINK_PMTU_SEARCHING);
        gamelink_close(&f.a);
        gamelink_close(&f.b);
    } TEST_END;
    return failures;
}

static int glo_case_probe_error(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2: rejected search probe preserves confirmed base") {
        struct glo_path f = {0};
        ASSERT(glo_path_open(&f, 7));
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
        f.eb.rx = f.ea.tx;
        ASSERT_EQ(gamelink_poll(&f.b, NULL, NULL), (size_t)0);
        f.ea.rx = f.eb.tx;
        ASSERT_EQ(gamelink_poll(&f.a, NULL, NULL), (size_t)0);
        ASSERT_EQ(f.pa.limit, 1200u);
        f.ea.too_large = true;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_SEND_FAILED);
        ASSERT(f.ea.tx.len > 1200u);
        ASSERT_EQ(f.pa.upper, f.ea.tx.len - 1u);
        ASSERT_EQ(f.pa.limit, 1200u);
        ASSERT_EQ(f.pa.state, GAMELINK_PMTU_SEARCHING);
        ASSERT_EQ(gamelink_send(&f.a, f.eb.rx.data, gamelink_max_payload(&f.a), NULL),
                  GAMELINK_SEND_FAILED);
        ASSERT_EQ(f.ea.tx.len, (size_t)1200);
        ASSERT_EQ(f.pa.limit, 548u);
        ASSERT_EQ(f.pa.state, GAMELINK_PMTU_ERROR);
        gamelink_close(&f.a);
        gamelink_close(&f.b);
    } TEST_END;
    return failures;
}

enum glo_burst { GLO_CONTIGUOUS, GLO_TRACKED, GLO_CONFIRM, GLO_TIMEOUT };

static int glo_case_burst_ack(enum glo_burst mode)
{
    static const char *const names[] = {
        "gamelink v2: first ACK clears 300 consecutive large sends",
        "gamelink v2: tracked large ACK cancels overflow confirmation",
        "gamelink v2: sparse overflow confirmation ACK preserves limit",
        "gamelink v2: sparse overflow confirmation timeout restores base",
    };
    bool gaps = mode != GLO_CONTIGUOUS;
    int failures = 0;
    TEST_CASE(names[mode]) {
        struct glo_path f = {0};
        ASSERT(glo_path_open(&f, 8 + mode));
        ASSERT_EQ(glo_path_search(&f, 1472), 5u);
        uint8_t data[GAMELINK_DPLPMTUD_MAX] = {0};
        for (unsigned i = 0; i < 300; ++i) {
            ASSERT_EQ(gamelink_send(&f.a, data, gamelink_max_payload(&f.a), NULL), GAMELINK_OK);
            if (!i)
                f.eb.rx = f.ea.tx;
            if (gaps)
                ASSERT_EQ(gamelink_send(&f.a, NULL, 0, NULL), GAMELINK_OK);
        }
        ASSERT_EQ(f.a.discovery.large_count, 300u);
        ASSERT_EQ(f.a.discovery.large_overflow, gaps);
        ASSERT_EQ(f.a.discovery.range_count, gaps ? GAMELINK_V2_REPLAY_WINDOW : 1u);
        if (gaps) {
            size_t sends = f.ea.sends;
            f.net.now_ms += 100;
            ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
            ASSERT_EQ(f.ea.tx.len, (size_t)1472);
            ASSERT_EQ(f.a.discovery.confirm_seq, f.a.send_seq - 1);
            f.net.now_ms += 999;
            ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
            ASSERT_EQ(f.ea.sends, sends + 1);
            ASSERT_EQ(f.pa.limit, 1472u);
        }
        if (mode == GLO_TIMEOUT) {
            f.net.now_ms++;
            ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
            ASSERT_EQ(f.pa.limit, 1200u);
        } else if (mode == GLO_CONFIRM) {
            f.eb.rx = f.ea.tx;
            ASSERT_EQ(gamelink_poll(&f.b, NULL, NULL), (size_t)0);
            f.ea.rx = f.eb.tx;
            ASSERT_EQ(gamelink_poll(&f.a, NULL, NULL), (size_t)0);
        } else {
            ASSERT_EQ(gamelink_poll(&f.b, NULL, NULL), (size_t)1);
            ASSERT_EQ(gamelink_send(&f.b, NULL, 0, NULL), GAMELINK_OK);
            f.ea.rx = f.eb.tx;
            ASSERT_EQ(gamelink_poll(&f.a, NULL, NULL), (size_t)1);
        }
        ASSERT_EQ(f.a.discovery.confirm_seq, 0u);
        ASSERT_EQ(f.a.discovery.confirm_due_us, 0u);
        ASSERT_EQ(f.a.discovery.large_count, 0u);
        ASSERT_EQ(f.a.discovery.range_count, 0u);
        ASSERT(!f.a.discovery.large_overflow);
        f.net.now_ms += 1000;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
        ASSERT_EQ(f.pa.limit, mode == GLO_TIMEOUT ? 1200u : 1472u);
        gamelink_close(&f.a);
        gamelink_close(&f.b);
    } TEST_END;
    return failures;
}

static int glo_case_fourth_ack(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2: fourth large ACK cancels three losses") {
        struct glo_path f = {0};
        ASSERT(glo_path_open(&f, 6));
        ASSERT_EQ(glo_path_search(&f, 1472), 5u);
        for (unsigned i = 0; i < 3; ++i)
            ASSERT_EQ(gamelink_send(&f.a, f.eb.rx.data, gamelink_max_payload(&f.a), NULL),
                      GAMELINK_OK);
        ASSERT_EQ(f.a.discovery.large_count, 3u);
        ASSERT(glo_path_data(&f, 1472));
        ASSERT_EQ(f.a.discovery.large_count, 0u);
        f.net.now_ms += 1000;
        ASSERT_EQ(gamelink_dplpmtud_tick(&f.a), GAMELINK_OK);
        ASSERT_EQ(f.pa.limit, 1472u);
        gamelink_close(&f.a);
        gamelink_close(&f.b);
    } TEST_END;
    return failures;
}

struct glo_fly_owner {
    struct fly_game_link_handoff handoff;
    size_t udp_limit;
    size_t shrink_to;
    uint16_t path_port;
    bool paired;
};

static bool glo_fly_handoff(void *ctx, struct fly_game_link_handoff *out)
{
    const struct glo_fly_owner *owner = ctx;
    if (!owner->paired)
        return false;
    *out = owner->handoff;
    return true;
}

static size_t glo_fly_udp_limit(void *ctx, const uint8_t addr[4], uint16_t port)
{
    struct glo_fly_owner *owner = ctx;
    size_t limit = owner->udp_limit;
    (void)addr;
    owner->path_port = port;
    if (owner->shrink_to) {
        owner->udp_limit = owner->shrink_to;
        owner->shrink_to = 0;
    }
    return limit;
}

static struct fly_game_link_owner glo_fly_owner(
    struct glo_fly_owner *pair, struct glo_v2_end *net, const clock_iface_t *clock)
{
    return (struct fly_game_link_owner){
        .handoff = glo_fly_handoff,
        .udp_payload_limit = glo_fly_udp_limit,
        .ctx = pair,
        .net = {.send = glo_v2_send, .recv = glo_v2_recv, .ctx = net},
        .clock = clock,
    };
}

struct glo_fly_sink {
    struct znetplay_input_bundle last;
    unsigned count;
};

static void glo_fly_collect(void *ctx, const struct znetplay_input_bundle *input)
{
    struct glo_fly_sink *sink = ctx;
    sink->last = *input;
    sink->count++;
}

static int glo_case_fly_input(void)
{
    int failures = 0;
    struct fly_game_link host = {0}, joiner = {0};
    TEST_CASE("Flyover GameLink: paired inputs, path shrink and fresh epoch") {
        struct ns net;
        ns_init(&net, 7, 0);
        clock_iface_t clock = simnet_clock(&net);
        struct glo_v2_end wire_host = {.source = {127, 0, 0, 2}, .source_port = 5002};
        struct glo_v2_end wire_joiner = {.source = {127, 0, 0, 1}, .source_port = 5001};
        struct glo_fly_owner ph = {
            .handoff = {.key_epoch = 1, .role = FLY_GAME_LINK_HOST,
                        .peer_addr = {127, 0, 0, 2}, .peer_port = 5002},
            .udp_limit = 1200,
        };
        struct glo_fly_owner pj = {
            .handoff = {.key_epoch = 1, .role = FLY_GAME_LINK_JOINER,
                        .peer_addr = {127, 0, 0, 1}, .peer_port = 5001},
            .udp_limit = 1200, .paired = true,
        };
        ASSERT(rng_fill(ph.handoff.material, sizeof ph.handoff.material));
        memcpy(pj.handoff.material, ph.handoff.material, sizeof pj.handoff.material);
        const struct fly_game_link_owner oh = glo_fly_owner(&ph, &wire_host, &clock);
        const struct fly_game_link_owner oj = glo_fly_owner(&pj, &wire_joiner, &clock);
        struct znetplay_input_bundle input = {
            .count = 1, .inputs = {{.tick = 42, .input = UINT64_C(0x0101000000008001)}},
        };
        struct glo_fly_sink sink = {0};

        ASSERT_EQ(fly_game_link_open(&host, NULL), FLY_GAME_LINK_PAIRING_UNAVAILABLE);
        ASSERT_EQ(fly_game_link_open(&host, &oh), FLY_GAME_LINK_PAIRING_UNAVAILABLE);
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_CLOSED);
        ASSERT_EQ(wire_host.tx.len, (size_t)0);
        ph.paired = true;
        ASSERT_EQ(fly_game_link_open(&host, &oh), FLY_GAME_LINK_OK);
        ASSERT_EQ(fly_game_link_open(&host, &oh), FLY_GAME_LINK_IN_USE);
        ASSERT_EQ(fly_game_link_open(&joiner, &oj), FLY_GAME_LINK_OK);
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_OK);
        struct glo_frame old = wire_host.tx;
        ASSERT_EQ(wire_host.destination_port, 5002u);
        ASSERT(memcmp(wire_host.destination, ph.handoff.peer_addr, 4) == 0);
        ph.udp_limit = old.len - 1;
        uint64_t next_nonce = host.link.send_seq;
        wire_host.tx.len = 0;
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_TOO_LARGE);
        ASSERT_EQ(host.link.send_seq, next_nonce);
        ASSERT_EQ(wire_host.tx.len, (size_t)0);
        ph.udp_limit = old.len;
        ph.shrink_to = old.len - 1;
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_TOO_LARGE);
        ASSERT_EQ(wire_host.tx.len, (size_t)0);
        ph.udp_limit = old.len;
        wire_host.too_large = true;
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_TOO_LARGE);
        wire_host.too_large = false;
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_OK);
        ASSERT_EQ(wire_host.tx.len, ph.udp_limit);
        wire_joiner.rx = wire_host.tx;
        ns_advance(&net, 17);
        ASSERT_EQ(fly_game_link_poll(&joiner, glo_fly_collect, &sink), FLY_GAME_LINK_OK);
        ASSERT_EQ(sink.count, 1u);
        ASSERT_EQ(sink.last.inputs[0].tick, 42u);
        ASSERT_EQ(sink.last.inputs[0].input, input.inputs[0].input);
        input.inputs[0].input = 2;
        ASSERT_EQ(fly_game_link_send_input(&joiner, &input), FLY_GAME_LINK_OK);
        ASSERT_EQ(wire_joiner.destination_port, 5001u);
        wire_host.rx = wire_joiner.tx;
        wire_host.source_port = 5003;
        ASSERT_EQ(fly_game_link_poll(&host, glo_fly_collect, &sink), FLY_GAME_LINK_OK);
        ASSERT_EQ(sink.count, 2u);
        ASSERT_EQ(sink.last.inputs[0].input, UINT64_C(2));
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_TOO_LARGE);
        ASSERT_EQ(ph.path_port, 5003u);
        ASSERT_EQ(wire_host.tx.len, ph.udp_limit);

        fly_game_link_close(&host);
        fly_game_link_close(&joiner);
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_CLOSED);
        ASSERT_EQ(fly_game_link_poll(&host, glo_fly_collect, &sink), FLY_GAME_LINK_CLOSED);
        ASSERT_EQ(fly_game_link_open(&host, &oh), FLY_GAME_LINK_EPOCH_REUSED);
        ++ph.handoff.key_epoch;
        ++pj.handoff.key_epoch;
        ASSERT_EQ(fly_game_link_open(&host, &oh), FLY_GAME_LINK_OK);
        ASSERT_EQ(fly_game_link_open(&joiner, &oj), FLY_GAME_LINK_OK);
        wire_joiner.rx = old;
        ASSERT_EQ(fly_game_link_poll(&joiner, glo_fly_collect, &sink), FLY_GAME_LINK_OK);
        ASSERT_EQ(sink.count, 2u);
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_OK);
        wire_joiner.rx = wire_host.tx;
        ASSERT_EQ(fly_game_link_poll(&joiner, glo_fly_collect, &sink), FLY_GAME_LINK_OK);
        ASSERT_EQ(sink.count, 3u);
        ASSERT_EQ(sink.last.inputs[0].input, UINT64_C(2));
    } TEST_END;
    fly_game_link_close(&host);
    fly_game_link_close(&joiner);
    return failures;
}

int test_gamelink_ops(void)
{
    int failures = 0;
    failures += glo_case_reflection();
    failures += glo_case_sub_byte_refill();
    failures += glo_case_pong_budget();
    failures += glo_case_exchange();
    failures += glo_case_fly_input();
    failures += glo_case_wrong_key_and_peer();
    failures += glo_case_v2_epoch_guard();
    failures += glo_case_v2_loss_replay_ack();
    failures += glo_case_v2_rebind();
    failures += glo_case_v2_refusals();
    failures += glo_case_path_full();
    failures += glo_case_path_shrink();
    failures += glo_case_path_auth();
    failures += glo_case_path_budget();
    failures += glo_case_receive_limit();
    failures += glo_case_base_error();
    failures += glo_case_fourth_ack();
    failures += glo_case_probe_error();
    failures += glo_case_burst_ack(GLO_CONTIGUOUS);
    failures += glo_case_burst_ack(GLO_TRACKED);
    failures += glo_case_burst_ack(GLO_CONFIRM);
    failures += glo_case_burst_ack(GLO_TIMEOUT);
    return failures;
}
