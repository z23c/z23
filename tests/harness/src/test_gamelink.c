/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * gamelink: two real UDP sessions on loopback, an injected clock, and every
 * way a datagram does not become a delivery.
 *
 * Only time is simulated: both endpoints bind real sockets on 127.0.0.1 with
 * kernel-assigned ports. The clock is injected so the round-trip assertion is
 * an exact microsecond count.
 *
 * Reorder, replay, tamper and loss cases run through a UDP relay the test
 * owns, which chooses what to hand on, in what order, and with which byte
 * flipped.
 */

#include "test/test_core.h"

#include "config/boot_mesh_buffer_budget.h"
#include "gamelink/directlink_channel.h"
#include "gamelink/gamelink.h"
#include "platform/socket_compat.h"
#include "net/netbase.h"
#include "services/mesh_buffer_budget.h"
#include "../../../engine/modules/gamelink/src/gamelink_internal.h"

#include <string.h>

/* ── an injected clock ───────────────────────────────────────────────── */

struct gl_clock {
    int64_t ns;
};

static struct gl_clock g_ticks = {.ns = 0};

static int64_t gl_clock_monotonic(void *self)
{
    return ((struct gl_clock *)self)->ns;
}

static int64_t gl_clock_wall(void *self)
{
    (void)self;
    return 0;
}

static const clock_iface_t g_clock = {.now_monotonic_ns = gl_clock_monotonic,
                                      .now_wall_ms = gl_clock_wall,
                                      .self = &g_ticks};

/* ── delivery capture ────────────────────────────────────────────────── */

#define GL_CAPTURE_MAX 2048u

struct gl_sink {
    size_t count;
    uint64_t seq[GL_CAPTURE_MAX];
    size_t len[GL_CAPTURE_MAX];
    uint8_t first_byte[GL_CAPTURE_MAX];
};

static struct gl_sink g_sink;

static void gl_sink_reset(void)
{
    memset(&g_sink, 0, sizeof g_sink);
}

static void gl_on_datagram(void *user, uint64_t seq, const uint8_t *payload,
                           size_t len)
{
    struct gl_sink *sink = (struct gl_sink *)user;
    if (sink->count >= GL_CAPTURE_MAX)
        return;
    sink->seq[sink->count] = seq;
    sink->len[sink->count] = len;
    sink->first_byte[sink->count] = len > 0 ? payload[0] : 0;
    sink->count++;
}

/* ── a relay the test controls ───────────────────────────────────────── */

#define GL_RELAY_HOLD 16u

struct gl_relay {
    intptr_t socket;
    uint16_t port;
    size_t held;
    size_t held_len[GL_RELAY_HOLD];
    uint8_t held_bytes[GL_RELAY_HOLD][GAMELINK_MAX_DATAGRAM];
};

static struct gl_relay g_relay;

static int gl_relay_recv(intptr_t sock, void *data, size_t size)
{
    int amount = size > INT32_MAX ? INT32_MAX : (int)size;
#if defined(_WIN32)
    return recvfrom((platform_socket_t)sock, (char *)data, amount, 0, NULL,
                    NULL);
#else
    return (int)recvfrom((platform_socket_t)sock, data, (size_t)amount, 0,
                         NULL, NULL);
#endif
}

static int gl_relay_send(intptr_t sock, const void *data, size_t size,
                         const struct sockaddr *to, size_t to_size)
{
#if defined(_WIN32)
    if (size > INT32_MAX || to_size > INT32_MAX)
        return -1;
    return sendto((platform_socket_t)sock, (const char *)data, (int)size, 0,
                  to, (int)to_size);
#else
    return (int)sendto((platform_socket_t)sock, data, size, 0, to,
                       (socklen_t)to_size);
#endif
}

static bool gl_loopback_sockaddr(struct sockaddr_in *out, uint16_t port)
{
    memset(out, 0, sizeof *out);
    out->sin_family = AF_INET;
    out->sin_port = htons(port);
    return platform_socket_parse_address(AF_INET, "127.0.0.1",
                                         &out->sin_addr) == 1;
}

static bool gl_relay_open(void)
{
    memset(&g_relay, 0, sizeof g_relay);
    platform_socket_t sock =
        platform_socket_open(AF_INET, SOCK_DGRAM, 0, true, true);
    if (sock == PLATFORM_SOCKET_INVALID)
        return false;
    g_relay.socket = (intptr_t)sock;
    struct sockaddr_in local;
    if (!gl_loopback_sockaddr(&local, 0))
        return false;
    if (platform_socket_bind(sock, (const struct sockaddr *)&local,
                             sizeof local) != 0)
        return false;
    struct sockaddr_in bound;
    size_t bound_size = sizeof bound;
    memset(&bound, 0, sizeof bound);
    if (platform_socket_local_address(sock, (struct sockaddr *)&bound,
                                      &bound_size) != 0)
        return false;
    g_relay.port = ntohs(bound.sin_port);
    return true;
}

static void gl_relay_close(void)
{
    if (g_relay.socket >= 0)
        (void)platform_socket_close((platform_socket_t)g_relay.socket);
    g_relay.socket = -1;
}

/* Drain everything waiting, keeping each datagram in arrival order. */
static size_t gl_relay_capture(size_t expected)
{
    size_t taken = 0;
    while (taken < expected && g_relay.held < GL_RELAY_HOLD) {
        if (platform_socket_wait_readable(
                (platform_socket_t)g_relay.socket, 1000) <= 0)
            break;
        int amount = gl_relay_recv(g_relay.socket,
                                   g_relay.held_bytes[g_relay.held],
                                   GAMELINK_MAX_DATAGRAM);
        if (amount <= 0)
            break;
        g_relay.held_len[g_relay.held] = (size_t)amount;
        g_relay.held++;
        taken++;
    }
    return taken;
}

/* Hand held datagram `index` to `port`, flipping one byte when `flip_offset`
 * lands inside it. SIZE_MAX means "verbatim". */
static bool gl_relay_forward(size_t index, uint16_t port, size_t flip_offset)
{
    if (index >= g_relay.held)
        return false;
    uint8_t copy[GAMELINK_MAX_DATAGRAM];
    size_t len = g_relay.held_len[index];
    memcpy(copy, g_relay.held_bytes[index], len);
    if (flip_offset < len)
        copy[flip_offset] = (uint8_t)(copy[flip_offset] ^ 0x40u);
    struct sockaddr_in to;
    if (!gl_loopback_sockaddr(&to, port))
        return false;
    int written = gl_relay_send(g_relay.socket, copy, len,
                                (const struct sockaddr *)&to, sizeof to);
    return written == (int)len;
}

/* ── session setup ───────────────────────────────────────────────────── */

static uint8_t g_material[GAMELINK_MATERIAL_BYTES];
static uint8_t g_other_material[GAMELINK_MATERIAL_BYTES];

static void gl_fill_material(uint8_t *out, uint8_t salt)
{
    for (size_t i = 0; i < GAMELINK_MATERIAL_BYTES; i++)
        out[i] = (uint8_t)(i * 7u + salt);
}

/* Open a responder bound to an ephemeral port with no peer yet, then an
 * initiator aimed at `peer_port`. Returns false if either refused. */
static bool gl_open_pair(struct gamelink *initiator, struct gamelink *responder,
                         uint16_t peer_port_override)
{
    if (gamelink_open(responder, g_material, sizeof g_material, false,
                      "127.0.0.1:0", NULL, &g_clock) != GAMELINK_OK)
        return false;
    char endpoint[64];
    uint16_t port = peer_port_override ? peer_port_override
                                       : responder->local_port;
    if ((size_t)snprintf(endpoint, sizeof endpoint, "127.0.0.1:%u",
                         (unsigned)port) >= sizeof endpoint)
        return false;
    return gamelink_open(initiator, g_material, sizeof g_material, true,
                         "127.0.0.1:0", endpoint, &g_clock) == GAMELINK_OK;
}

static int gl_send_fill(struct gamelink *link, uint8_t value, size_t len)
{
    uint8_t body[64];
    memset(body, value, sizeof body);
    return (int)gamelink_send(link, body, len > sizeof body ? sizeof body : len,
                              NULL);
}

/* ── the cases ───────────────────────────────────────────────────────── */

/* Send completion is not receive readiness. Wait on the real descriptor;
 * protocol time remains injected, and every expected packet must be counted. */
static uint64_t gl_seen(const struct gamelink *link)
{
    struct gamelink_stats stats;
    gamelink_stats(link, &stats);
    return stats.recv + stats.dropped_old + stats.dropped_auth +
           stats.dropped_malformed;
}

static bool gl_drain_until(struct gamelink *link, uint64_t expected)
{
    while (gl_seen(link) < expected) {
        uint64_t before = gl_seen(link);
        if (platform_socket_wait_readable((platform_socket_t)link->socket,
                                          1000) <= 0)
            return false;
        (void)gamelink_poll(link, gl_on_datagram, &g_sink);
        if (gl_seen(link) == before)
            return false;
    }
    return gl_seen(link) == expected;
}

static bool gl_receive(struct gamelink *link, uint64_t count)
{
    return gl_drain_until(link, gl_seen(link) + count);
}

static int gl_case_derivation(void)
{
    int failures = 0;
    TEST_CASE("gamelink: both ends derive the same directional subkeys") {
        uint8_t a_tx[32], a_rx[32], b_tx[32], b_rx[32];
        uint64_t a_id = 0, b_id = 0;
        ASSERT(gamelink_derive_keys(g_material, sizeof g_material, true, a_tx,
                                    a_rx, &a_id));
        ASSERT(gamelink_derive_keys(g_material, sizeof g_material, false, b_tx,
                                    b_rx, &b_id));
        /* The initiator seals with the key the responder opens with, and the
         * two directions are different keys. */
        ASSERT(memcmp(a_tx, b_rx, 32) == 0);
        ASSERT(memcmp(a_rx, b_tx, 32) == 0);
        ASSERT(memcmp(a_tx, a_rx, 32) != 0);
        ASSERT_EQ(a_id, b_id);
        /* Different session material derives a different everything. */
        uint8_t c_tx[32], c_rx[32];
        uint64_t c_id = 0;
        ASSERT(gamelink_derive_keys(g_other_material, sizeof g_other_material,
                                    true, c_tx, c_rx, &c_id));
        ASSERT(memcmp(a_tx, c_tx, 32) != 0);
        ASSERT(a_id != c_id);
        /* Short material is refused rather than stretched. */
        ASSERT(!gamelink_derive_keys(g_material, 31u, true, c_tx, c_rx, &c_id));
    } TEST_END;
    return failures;
}

static int gl_case_thousand_in_order(void)
{
    int failures = 0;
    struct gamelink a = {.socket = -1}, b = {.socket = -1};
    TEST_CASE("gamelink: a thousand datagrams in order all arrive, in order") {
        ASSERT(gl_open_pair(&a, &b, 0));
        gl_sink_reset();
        for (size_t round = 0; round < 10; round++) {
            for (size_t i = 0; i < 100; i++)
                ASSERT_EQ(gl_send_fill(&a, (uint8_t)i, 64u), (int)GAMELINK_OK);
            ASSERT(gl_receive(&b, 100));
        }
        ASSERT_EQ(g_sink.count, (size_t)1000);
        for (size_t i = 0; i < g_sink.count; i++) {
            ASSERT_EQ(g_sink.seq[i], (uint64_t)i);
            ASSERT_EQ(g_sink.len[i], (size_t)64);
        }
        struct gamelink_stats stats;
        gamelink_stats(&b, &stats);
        ASSERT_EQ(stats.recv, (uint64_t)1000);
        ASSERT_EQ(stats.dropped_old, (uint64_t)0);
        ASSERT_EQ(stats.dropped_auth, (uint64_t)0);
        ASSERT_EQ(stats.dropped_malformed, (uint64_t)0);
        ASSERT_EQ(stats.loss_ppm, (uint64_t)0);
        gamelink_stats(&a, &stats);
        ASSERT_EQ(stats.sent, (uint64_t)1000);
    } TEST_END;
    gamelink_close(&a);
    gamelink_close(&b);
    return failures;
}

static int gl_case_reorder_and_replay(void)
{
    int failures = 0;
    struct gamelink a = {.socket = -1}, b = {.socket = -1};
    TEST_CASE("gamelink: reordered arrives, duplicate and stale are dropped") {
        ASSERT(gl_relay_open());
        ASSERT(gl_open_pair(&a, &b, g_relay.port));
        for (uint8_t i = 0; i < 5; i++)
            ASSERT_EQ(gl_send_fill(&a, i, 8u), (int)GAMELINK_OK);
        ASSERT_EQ(gl_relay_capture(5), (size_t)5);
        gl_sink_reset();
        /* 0, 1, 2 in order, then 4; 3 is late but inside the reorder window
         * and is DELIVERED. */
        size_t order[] = {0, 1, 2, 4, 3};
        for (size_t i = 0; i < 5; i++) {
            ASSERT(gl_relay_forward(order[i], b.local_port, SIZE_MAX));
            ASSERT(gl_receive(&b, 1));
        }
        ASSERT_EQ(g_sink.count, (size_t)5);
        ASSERT_EQ(g_sink.seq[3], (uint64_t)4);
        ASSERT_EQ(g_sink.seq[4], (uint64_t)3);
        struct gamelink_stats stats;
        gamelink_stats(&b, &stats);
        ASSERT_EQ(stats.dropped_old, (uint64_t)0);
        /* Duplicates the window holds are never delivered twice. */
        for (size_t i = 0; i < 5; i++) {
            ASSERT(gl_relay_forward(i, b.local_port, SIZE_MAX));
            ASSERT(gl_receive(&b, 1));
        }
        ASSERT_EQ(g_sink.count, (size_t)5);
        gamelink_stats(&b, &stats);
        ASSERT_EQ(stats.dropped_old, (uint64_t)5);
        ASSERT_EQ(stats.recv, (uint64_t)5);
        /* Replay of a datagram older than the window is refused, never delivered. */
        a.send_seq = 5000;
        ASSERT_EQ(gl_send_fill(&a, 0x5A, 8u), (int)GAMELINK_OK);
        ASSERT_EQ(gl_relay_capture(1), (size_t)1);
        ASSERT(gl_relay_forward(5, b.local_port, SIZE_MAX));
        ASSERT(gl_receive(&b, 1));
        ASSERT_EQ(g_sink.count, (size_t)6);
        ASSERT(gl_relay_forward(0, b.local_port, SIZE_MAX));
        ASSERT(gl_receive(&b, 1));
        ASSERT_EQ(g_sink.count, (size_t)6);
        gamelink_stats(&b, &stats);
        ASSERT_EQ(stats.dropped_old, (uint64_t)6);
    } TEST_END;
    gamelink_close(&a);
    gamelink_close(&b);
    gl_relay_close();
    return failures;
}

static int gl_case_tamper(void)
{
    int failures = 0;
    struct gamelink a = {.socket = -1}, b = {.socket = -1};
    TEST_CASE("gamelink: one flipped byte is dropped and the session lives") {
        ASSERT(gl_relay_open());
        ASSERT(gl_open_pair(&a, &b, g_relay.port));
        ASSERT_EQ(gl_send_fill(&a, 0x3C, 16u), (int)GAMELINK_OK);
        ASSERT_EQ(gl_relay_capture(1), (size_t)1);
        gl_sink_reset();
        struct gamelink_stats stats;
        /* A byte of ciphertext. */
        ASSERT(gl_relay_forward(0, b.local_port, GAMELINK_HEADER_BYTES + 2u));
        ASSERT(gl_receive(&b, 1));
        gamelink_stats(&b, &stats);
        ASSERT_EQ(g_sink.count, (size_t)0);
        ASSERT_EQ(stats.dropped_auth, (uint64_t)1);
        /* A byte of the header, which the AEAD covers as additional data. */
        ASSERT(gl_relay_forward(0, b.local_port, 20u));
        ASSERT(gl_receive(&b, 1));
        gamelink_stats(&b, &stats);
        ASSERT_EQ(g_sink.count, (size_t)0);
        ASSERT_EQ(stats.dropped_auth, (uint64_t)2);
        /* The magic, which never even reaches the cipher. */
        ASSERT(gl_relay_forward(0, b.local_port, 0u));
        ASSERT(gl_receive(&b, 1));
        gamelink_stats(&b, &stats);
        ASSERT_EQ(stats.dropped_malformed, (uint64_t)1);
        /* The untouched original still arrives; the session stays up. */
        ASSERT(gl_relay_forward(0, b.local_port, SIZE_MAX));
        ASSERT(gl_receive(&b, 1));
        ASSERT_EQ(g_sink.count, (size_t)1);
        ASSERT_EQ(g_sink.len[0], (size_t)16);
        ASSERT_EQ(g_sink.first_byte[0], (uint8_t)0x3C);
    } TEST_END;
    gamelink_close(&a);
    gamelink_close(&b);
    gl_relay_close();
    return failures;
}

static int gl_case_nonce_wrap(void)
{
    int failures = 0;
    struct gamelink a = {.socket = -1}, b = {.socket = -1};
    TEST_CASE("gamelink: the last nonce is refused, never wrapped") {
        ASSERT(gl_open_pair(&a, &b, 0));
        a.send_seq = UINT64_MAX - 1u;
        ASSERT_EQ(gl_send_fill(&a, 0, 8u), (int)GAMELINK_OK);
        ASSERT_EQ(a.send_seq, UINT64_MAX);
        ASSERT_EQ(gl_send_fill(&a, 0, 8u), (int)GAMELINK_NONCE_EXHAUSTED);
        /* Stays refused; a session at the end of its nonce space is replaced. */
        ASSERT_EQ(gl_send_fill(&a, 0, 8u), (int)GAMELINK_NONCE_EXHAUSTED);
        ASSERT_EQ(a.send_seq, UINT64_MAX);
        ASSERT_STR_EQ(gamelink_status_label(GAMELINK_NONCE_EXHAUSTED),
                      "nonce_exhausted");
    } TEST_END;
    gamelink_close(&a);
    gamelink_close(&b);
    return failures;
}

static int gl_case_round_trip(void)
{
    int failures = 0;
    struct gamelink a = {.socket = -1}, b = {.socket = -1};
    TEST_CASE("gamelink: round trip is the injected delta, jitter is EWMA") {
        g_ticks.ns = 0;
        ASSERT(gl_open_pair(&a, &b, 0));
        /* Ping at t=0, answered and read at t=5 ms. */
        ASSERT_EQ(gamelink_ping(&a), GAMELINK_OK);
        g_ticks.ns = 5000000;
        ASSERT_EQ(platform_socket_wait_readable((platform_socket_t)b.socket, 1000), 1);
        ASSERT_EQ(gamelink_probe_serve(&b), (size_t)0);
        gl_sink_reset();
        ASSERT(gl_receive(&a, 1));
        struct gamelink_stats stats;
        gamelink_stats(&a, &stats);
        ASSERT_EQ(stats.rtt_us, (uint64_t)5000);
        ASSERT_EQ(stats.jitter_us, (uint64_t)0);
        ASSERT_EQ(stats.pongs_recv, (uint64_t)1);
        /* A control frame is never handed to the application. */
        ASSERT_EQ(g_sink.count, (size_t)0);
        /* Second round trip, 7 ms. RFC 3550's shape moves jitter by a
         * sixteenth of the change: |7000 - 5000| / 16 = 125. */
        ASSERT_EQ(gamelink_ping(&a), GAMELINK_OK);
        g_ticks.ns = 12000000;
        ASSERT_EQ(platform_socket_wait_readable((platform_socket_t)b.socket, 1000), 1);
        ASSERT_EQ(gamelink_probe_serve(&b), (size_t)0);
        ASSERT(gl_receive(&a, 1));
        gamelink_stats(&a, &stats);
        ASSERT_EQ(stats.rtt_us, (uint64_t)7000);
        ASSERT_EQ(stats.jitter_us, (uint64_t)125);
        /* And the probe loop reports what it actually saw, not what it sent. */
        uint64_t a_seen = gl_seen(&a), b_seen = gl_seen(&b);
        uint64_t pongs_before = stats.pongs_recv;
        size_t observed = gamelink_probe_run(&a, &b, 4, 0);
        gamelink_stats(&a, &stats);
        ASSERT_EQ((uint64_t)observed, stats.pongs_recv - pongs_before);
        ASSERT(gl_drain_until(&b, b_seen + 4));
        ASSERT(gl_drain_until(&a, a_seen + 4));
        gamelink_stats(&a, &stats);
        ASSERT_EQ(stats.pongs_recv - pongs_before, (uint64_t)4);
        gamelink_stats(&a, &stats);
        ASSERT_EQ(stats.pongs_recv, (uint64_t)6);
    } TEST_END;
    gamelink_close(&a);
    gamelink_close(&b);
    return failures;
}

static int gl_case_loss(void)
{
    int failures = 0;
    struct gamelink a = {.socket = -1}, b = {.socket = -1};
    TEST_CASE("gamelink: a gap in the sequence becomes a loss estimate") {
        ASSERT(gl_relay_open());
        ASSERT(gl_open_pair(&a, &b, g_relay.port));
        for (uint8_t i = 0; i < 4; i++)
            ASSERT_EQ(gl_send_fill(&a, i, 8u), (int)GAMELINK_OK);
        ASSERT_EQ(gl_relay_capture(4), (size_t)4);
        gl_sink_reset();
        /* Everything but sequence 2 reaches the far end. */
        size_t keep[] = {0, 1, 3};
        for (size_t i = 0; i < 3; i++) {
            ASSERT(gl_relay_forward(keep[i], b.local_port, SIZE_MAX));
            ASSERT(gl_receive(&b, 1));
        }
        ASSERT_EQ(g_sink.count, (size_t)3);
        struct gamelink_stats stats;
        gamelink_stats(&b, &stats);
        /* Four sequence numbers were spent and three arrived: one in four. */
        ASSERT_EQ(stats.loss_ppm, (uint64_t)250000);
        ASSERT_EQ(stats.recv, (uint64_t)3);
    } TEST_END;
    gamelink_close(&a);
    gamelink_close(&b);
    gl_relay_close();
    return failures;
}

static int gl_case_wrong_key(void)
{
    int failures = 0;
    struct gamelink b = {.socket = -1}, wrong = {.socket = -1};
    TEST_CASE("gamelink: a peer with the wrong key delivers nothing") {
        ASSERT_EQ(gamelink_open(&b, g_material, sizeof g_material, false,
                                "127.0.0.1:0", NULL, &g_clock), GAMELINK_OK);
        char endpoint[64];
        ASSERT((size_t)snprintf(endpoint, sizeof endpoint, "127.0.0.1:%u",
                                (unsigned)b.local_port) < sizeof endpoint);
        ASSERT_EQ(gamelink_open(&wrong, g_other_material,
                                sizeof g_other_material, true, "127.0.0.1:0",
                                endpoint, &g_clock), GAMELINK_OK);
        gl_sink_reset();
        for (size_t i = 0; i < 8; i++)
            ASSERT_EQ(gl_send_fill(&wrong, 0x77, 32u), (int)GAMELINK_OK);
        ASSERT(gl_receive(&b, 8));
        struct gamelink_stats stats;
        gamelink_stats(&b, &stats);
        ASSERT_EQ(g_sink.count, (size_t)0);
        ASSERT_EQ(stats.recv, (uint64_t)0);
        /* Different material derives a different session id, so these never
         * reach the cipher. */
        ASSERT_EQ(stats.dropped_malformed, (uint64_t)8);
        ASSERT_EQ((int)b.peer_port, 0);
    } TEST_END;
    gamelink_close(&b);
    gamelink_close(&wrong);
    return failures;
}

static int gl_case_caps(void)
{
    int failures = 0;
    struct gamelink a = {.socket = -1}, b = {.socket = -1};
    static uint8_t payload[GAMELINK_MAX_PAYLOAD + 1];
    TEST_CASE("gamelink: an oversize payload is refused at the sender") {
        memset(payload, 0xA5, sizeof payload);
        ASSERT(gl_open_pair(&a, &b, 0));
        ASSERT_EQ(gamelink_send(&a, payload, GAMELINK_MAX_PAYLOAD + 1u, NULL),
                  GAMELINK_TOO_LARGE);
        /* A refused send does not spend a sequence number. */
        ASSERT_EQ(a.send_seq, (uint64_t)0);
        ASSERT_EQ(gamelink_send(&a, payload, GAMELINK_MAX_PAYLOAD, NULL),
                  GAMELINK_OK);
        ASSERT_EQ(a.send_seq, (uint64_t)1);
        gl_sink_reset();
        ASSERT(gl_receive(&b, 1));
        ASSERT_EQ(g_sink.count, (size_t)1);
        ASSERT_EQ(g_sink.len[0], (size_t)GAMELINK_MAX_PAYLOAD);
        /* And the byte cap is a number, not a convention. */
        a.bucket_bytes = 4;
        ASSERT_EQ(gamelink_send(&a, payload, 64u, NULL), GAMELINK_RATE);
        ASSERT_EQ(a.send_seq, (uint64_t)1);
    } TEST_END;
    gamelink_close(&a);
    gamelink_close(&b);
    return failures;
}

struct gl_egress_spy {
    uint64_t sends;
    uint8_t queued[GAMELINK_MAX_DATAGRAM];
    size_t queued_len;
    uint8_t from_ip[4];
    uint16_t from_port;
};

static int gl_spy_send(void *ctx, const uint8_t addr[4], uint16_t port,
                       const void *data, size_t len)
{
    struct gl_egress_spy *spy = (struct gl_egress_spy *)ctx;
    (void)addr;
    (void)port;
    spy->sends++;
    if (len <= sizeof spy->queued) {
        memcpy(spy->queued, data, len);
        spy->queued_len = len;
    }
    return (int)len;
}

static int gl_spy_recv(void *ctx, void *data, size_t cap, uint8_t addr[4],
                       uint16_t *port)
{
    struct gl_egress_spy *spy = (struct gl_egress_spy *)ctx;
    if (spy->queued_len == 0 || spy->queued_len > cap)
        return 0;
    size_t len = spy->queued_len;
    memcpy(data, spy->queued, len);
    memcpy(addr, spy->from_ip, 4);
    *port = spy->from_port;
    spy->queued_len = 0;
    return (int)len;
}

static int gl_case_onion_only_no_egress(void)
{
    int failures = 0;
    struct gamelink a = {.socket = -1}, b = {.socket = -1};
    struct gamelink ops_a = {.socket = -1}, ops_b = {.socket = -1};
    TEST_CASE("gamelink: onlynet=onion refuses bind/open and halts open sessions with 0 egress") {
        struct gl_egress_spy spy = {.from_ip = {127, 0, 0, 1}, .from_port = 9999};
        struct gamelink_ops ops = {.send = gl_spy_send, .recv = gl_spy_recv, .ctx = &spy};
        uint8_t peer_ip[4] = {127, 0, 0, 1};
        uint8_t payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};

        netbase_set_onlynet_onion(true);
        ASSERT_EQ(gamelink_open(&a, g_material, sizeof g_material, true,
                                "127.0.0.1:0", "127.0.0.1:9999", &g_clock),
                  GAMELINK_POLICY_REFUSED);
        ASSERT(!a.open);
        ASSERT(a.socket < 0);
        ASSERT_EQ(gamelink_open_ops(&ops_a, g_material, sizeof g_material, true,
                                    peer_ip, 9999, &ops, &g_clock),
                  GAMELINK_POLICY_REFUSED);
        ASSERT_EQ(spy.sends, (uint64_t)0);
        ASSERT_STR_EQ(gamelink_status_label(GAMELINK_POLICY_REFUSED),
                      "policy_refused");

        /* Open a live pair while direct is permitted, queue a PING, then flip
         * -onlynet=onion mid-session: send, ping and poll all emit 0 egress. */
        netbase_set_onlynet_onion(false);
        ASSERT(gl_open_pair(&a, &b, 0));
        ASSERT_EQ(gamelink_send(&a, payload, sizeof payload, NULL), GAMELINK_OK);
        gl_sink_reset();
        ASSERT(gl_receive(&b, 1));
        ASSERT_EQ(g_sink.count, (size_t)1);

        ASSERT_EQ(gamelink_open_ops(&ops_a, g_material, sizeof g_material, true,
                                    peer_ip, 9999, &ops, &g_clock),
                  GAMELINK_OK);
        ASSERT_EQ(gamelink_open_ops(&ops_b, g_material, sizeof g_material, false,
                                    peer_ip, 9998, &ops, &g_clock),
                  GAMELINK_OK);
        ASSERT_EQ(gamelink_ping(&ops_a), GAMELINK_OK);
        ASSERT_EQ(spy.sends, (uint64_t)1);
        ASSERT(spy.queued_len > 0);

        netbase_set_onlynet_onion(true);
        ASSERT_EQ(gamelink_send(&a, payload, sizeof payload, NULL),
                  GAMELINK_POLICY_REFUSED);
        ASSERT(!a.open);
        ASSERT(a.socket < 0);
        ASSERT_EQ(gamelink_ping(&b), GAMELINK_POLICY_REFUSED);
        ASSERT(!b.open);
        ASSERT(b.socket < 0);
        /* ops_b has a queued authenticated PING waiting; poll must halt and
         * emit 0 PONG egress datagrams. */
        ASSERT_EQ(gamelink_poll(&ops_b, NULL, NULL), (size_t)0);
        ASSERT(!ops_b.open);
        ASSERT_EQ(gamelink_send(&ops_a, payload, sizeof payload, NULL),
                  GAMELINK_POLICY_REFUSED);
        ASSERT(!ops_a.open);
        ASSERT_EQ(spy.sends, (uint64_t)1);

        /* Restoring non-onion mode allows normal loopback operation again. */
        netbase_set_onlynet_onion(false);
        ASSERT(gl_open_pair(&a, &b, 0));
        ASSERT_EQ(gamelink_send(&a, payload, sizeof payload, NULL), GAMELINK_OK);
        gl_sink_reset();
        ASSERT(gl_receive(&b, 1));
        ASSERT_EQ(g_sink.count, (size_t)1);
    } TEST_END;
    netbase_set_onlynet_onion(false);
    gamelink_close(&a);
    gamelink_close(&b);
    gamelink_close(&ops_a);
    gamelink_close(&ops_b);
    return failures;
}

static int gl_case_v2_wire(void)
{
    int failures = 0;
    TEST_CASE("gamelink v2: canonical wire layout and transactional authentication") {
        const uint8_t key[32] = {17};
        const uint8_t wrong_key[32] = {19};
        const uint8_t plain[] = {1, 2, 3};
        struct gamelink_v2_header header = {
            .session_id = UINT64_C(0x1122334455667788),
            .seq = UINT64_C(0x0102030405060708),
            .key_epoch = UINT64_C(0x8877665544332211),
            .ack_count = 2,
            .ack_ranges = {{8, 10}, {0, 3}},
        };
        const uint8_t prefix[] = {
            'Z', 'G', 'L', 2, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            1, 2, 3, 4, 5, 6, 7, 8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
            0x80, 2, 0, sizeof plain,
        };
        uint8_t wire[GAMELINK_V2_UDP_CEILING], copy[sizeof wire];
        size_t wire_len = 0;
        ASSERT(gamelink_wire_v2_seal(key, true, &header, plain, sizeof plain,
                                     wire, sizeof wire, &wire_len));
        ASSERT_EQ(wire_len, sizeof prefix + 32 + sizeof plain + SHAKE_WRAP_TAG_SIZE);
        ASSERT(memcmp(wire, prefix, sizeof prefix) == 0);
        struct gamelink_v2_header parsed;
        size_t header_len = gamelink_wire_v2_parse_header(wire, wire_len, &parsed);
        ASSERT_EQ(header_len, sizeof prefix + 32);
        ASSERT_EQ(parsed.session_id, header.session_id);
        ASSERT_EQ(parsed.seq, header.seq);
        ASSERT_EQ(parsed.key_epoch, header.key_epoch);
        ASSERT_EQ(parsed.ack_count, (uint8_t)2);
        ASSERT_EQ(parsed.ack_ranges[0].first, (uint64_t)8);
        ASSERT_EQ(parsed.ack_ranges[0].last, (uint64_t)10);
        ASSERT_EQ(parsed.ack_ranges[1].first, (uint64_t)0);
        ASSERT_EQ(parsed.ack_ranges[1].last, (uint64_t)3);

        uint8_t output[8];
        const uint8_t sentinel[sizeof output] = {7, 7, 7, 7, 7, 7, 7, 7};
        memcpy(output, sentinel, sizeof output);
        size_t output_len = 85;
        const size_t flipped[] = {11, 19, 27, 28, 47, header_len, wire_len - 1};
        for (size_t i = 0; i < sizeof flipped / sizeof flipped[0]; i++) {
            memcpy(copy, wire, wire_len);
            copy[flipped[i]] ^= 1;
            ASSERT_EQ(gamelink_wire_v2_parse_header(copy, wire_len, &parsed), header_len);
            ASSERT_EQ(gamelink_wire_v2_open(key, true, copy, wire_len, header_len,
                                            output, sizeof output, &output_len),
                      GAMELINK_WIRE_AUTH);
            ASSERT_EQ(output_len, (size_t)85);
            ASSERT(memcmp(output, sentinel, sizeof output) == 0);
        }
        ASSERT_EQ(gamelink_wire_v2_open(key, false, wire, wire_len, header_len,
                                        output, sizeof output, &output_len),
                  GAMELINK_WIRE_AUTH);
        ASSERT_EQ(gamelink_wire_v2_open(wrong_key, true, wire, wire_len, header_len,
                                        output, sizeof output, &output_len),
                  GAMELINK_WIRE_AUTH);
        ASSERT_EQ(output_len, (size_t)85);
        ASSERT(memcmp(output, sentinel, sizeof output) == 0);
        ASSERT_EQ(gamelink_wire_v2_open(key, true, wire, wire_len, header_len,
                                        output, sizeof output, &output_len),
                  GAMELINK_WIRE_OK);
        ASSERT_EQ(output_len, sizeof plain);
        ASSERT(memcmp(output, plain, sizeof plain) == 0);
        ASSERT(memcmp(output + sizeof plain, sentinel + sizeof plain,
                      sizeof output - sizeof plain) == 0);

        /* Inconsistent presence, overbound count, length, reversed interval,
         * overlapping intervals, adjacent intervals, and unordered intervals. */
        const struct { size_t offset; uint8_t value; } invalid[] = {
            {28, 0}, {29, 5}, {31, 4}, {39, 11}, {63, 8}, {63, 7},
        };
        for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
            memcpy(copy, wire, wire_len);
            copy[invalid[i].offset] = invalid[i].value;
            ASSERT_EQ(gamelink_wire_v2_parse_header(copy, wire_len, &parsed), (size_t)0);
        }
        memcpy(copy, wire, wire_len);
        memcpy(copy + 32, wire + 48, 16);
        memcpy(copy + 48, wire + 32, 16);
        ASSERT_EQ(gamelink_wire_v2_parse_header(copy, wire_len, &parsed), (size_t)0);
        ASSERT_EQ(gamelink_wire_v2_parse_header(wire, wire_len - 1, &parsed), (size_t)0);
        header.ack_ranges[1].last = 8;
        ASSERT(!gamelink_wire_v2_seal(key, true, &header, plain, sizeof plain,
                                      wire, sizeof wire, &wire_len));
        header.ack_count = 0;
        header.seq++;
        ASSERT(gamelink_wire_v2_seal(key, true, &header, NULL, 0,
                                     wire, sizeof wire, &wire_len));
        ASSERT_EQ(wire[28], (uint8_t)0);
        ASSERT_EQ(wire[29], (uint8_t)0);
        header_len = gamelink_wire_v2_parse_header(wire, wire_len, &parsed);
        ASSERT_EQ(header_len, (size_t)GAMELINK_V2_HEADER_BYTES);
        ASSERT_EQ(parsed.ack_count, (uint8_t)0);
        ASSERT_EQ(gamelink_wire_v2_open(key, true, wire, wire_len, header_len,
                                        NULL, 0, &output_len), GAMELINK_WIRE_OK);
        ASSERT_EQ(output_len, (size_t)0);
        wire[28] = 0x80;
        ASSERT_EQ(gamelink_wire_v2_parse_header(wire, wire_len, &parsed), (size_t)0);
    } TEST_END;
    return failures;
}

static int gl_case_v2_socket(void)
{
    int failures = 0;
    struct gamelink a = {.socket = -1}, b = {.socket = -1};
    TEST_CASE("gamelink v2: socket profile sends at the UDP ceiling") {
        struct gamelink_config config = {
            .profile = GAMELINK_PROFILE_SHAKE256_V2,
        };
        ASSERT_EQ(gamelink_open_config(&b, g_material, sizeof g_material, false,
                                        "127.0.0.1:0", NULL, &g_clock, &config),
                  GAMELINK_ARGUMENT);
        ASSERT(!b.open);
        config.key_epoch = 73;
        ASSERT_EQ(gamelink_open_config(&b, g_material, sizeof g_material, false,
                                        "127.0.0.1:0", NULL, &g_clock, &config),
                  GAMELINK_OK);
        char peer[32];
        snprintf(peer, sizeof peer, "127.0.0.1:%u", (unsigned)b.local_port);
        ASSERT_EQ(gamelink_open_config(&a, g_material, sizeof g_material, true,
                                        "127.0.0.1:0", peer, &g_clock, &config),
                  GAMELINK_OK);
        uint8_t payload[GAMELINK_MAX_PAYLOAD] = {13};
        size_t max = gamelink_max_payload(&a);
        ASSERT_EQ(max, (size_t)(GAMELINK_V2_UDP_CEILING - GAMELINK_V2_HEADER_BYTES -
                               SHAKE_WRAP_TAG_SIZE));
        ASSERT_EQ(gamelink_send(&a, payload, max + 1, NULL), GAMELINK_TOO_LARGE);
        ASSERT_EQ(gamelink_send(&a, payload, max, NULL), GAMELINK_OK);
        gl_sink_reset();
        ASSERT(gl_receive(&b, 1));
        ASSERT_EQ(g_sink.len[0], max);
        ASSERT_EQ(g_sink.first_byte[0], (uint8_t)13);
        ASSERT_EQ(b.stats.recv_bytes, (uint64_t)GAMELINK_V2_UDP_CEILING);
        ASSERT_EQ(b.peer_port, a.local_port);
        ASSERT_EQ(gamelink_max_payload(&b), max - GAMELINK_V2_ACK_RANGE_BYTES);

        uint8_t burst_data[16][512] = {0};
        struct gamelink_payload burst[16];
        for (size_t i = 0; i < 16u; ++i) {
            burst_data[i][0] = (uint8_t)i;
            burst[i] = (struct gamelink_payload){burst_data[i], sizeof burst_data[i]};
        }
        ASSERT_EQ(gamelink_send_batch(&a, burst, 16), 16u);
        gl_sink_reset();
        ASSERT_EQ(gamelink_poll(&b, gl_on_datagram, &g_sink), 16u);
        for (size_t i = 0; i < 16u; ++i) {
            ASSERT_EQ(g_sink.seq[i], i + 1u);
            ASSERT_EQ(g_sink.first_byte[i], (uint8_t)i);
            ASSERT_EQ(g_sink.len[i], sizeof burst_data[i]);
        }
        ASSERT_EQ(a.stats.sent, 17u);
        ASSERT_EQ(a.stats.sent_bytes, b.stats.recv_bytes);
        ASSERT_EQ(b.stats.dropped_auth, 0u);
        gamelink_close(&b);
        ASSERT_EQ(gamelink_open_config(&b, g_material, sizeof g_material, false,
                                        "127.0.0.1:0", NULL, &g_clock, &config),
                  GAMELINK_EPOCH_REUSED);
        ASSERT(!b.open);
        ASSERT_EQ(b.socket, (intptr_t)-1);
    } TEST_END;
    gamelink_close(&a);
    gamelink_close(&b);
    return failures;
}

static int gl_case_v2_epoch_guard_turnover(void)
{
    int failures = 0;
    struct gamelink link = {.socket = -1};
    TEST_CASE("gamelink v2: retain epoch high-water marks across 320 sessions") {
        const unsigned session_count = 320u;
        struct gamelink_config config = {
            .profile = GAMELINK_PROFILE_SHAKE256_V2,
            .key_epoch = 2,
        };
        uint8_t material[32] = {0};
        for (unsigned i = 0; i < session_count; ++i) {
            material[0] = (uint8_t)i;
            material[1] = (uint8_t)(i >> 8);
            ASSERT_EQ(gamelink_open_config(&link, material, sizeof material, false,
                                            "127.0.0.1:0", NULL, &g_clock, &config),
                      GAMELINK_OK);
            gamelink_close(&link);
        }

        for (unsigned i = 0; i < session_count; ++i) {
            material[0] = (uint8_t)i;
            material[1] = (uint8_t)(i >> 8);
            config.key_epoch = 2;
            ASSERT_EQ(gamelink_open_config(&link, material, sizeof material, false,
                                            "127.0.0.1:0", NULL, &g_clock, &config),
                      GAMELINK_EPOCH_REUSED);
            config.key_epoch = 1;
            ASSERT_EQ(gamelink_open_config(&link, material, sizeof material, false,
                                            "127.0.0.1:0", NULL, &g_clock, &config),
                      GAMELINK_EPOCH_REUSED);
            config.key_epoch = 3;
            ASSERT_EQ(gamelink_open_config(&link, material, sizeof material, false,
                                            "127.0.0.1:0", NULL, &g_clock, &config),
                      GAMELINK_OK);
            gamelink_close(&link);
        }
    } TEST_END;
    gamelink_close(&link);
    return failures;
}

static int gl_case_udp_short_batch(void)
{
    int failures = 0;
    g_relay.socket = -1;
    TEST_CASE("gamelink UDP: report EMSGSIZE after a successful batch prefix") {
        ASSERT(gl_relay_open());
        struct gamelink_ops net = gamelink_udp_ops(&g_relay.socket);
        static const uint8_t oversized[65536];
        const uint8_t first = 17, last = 23, loopback[] = {127, 0, 0, 1};
        const struct gamelink_payload datagrams[] = {
            {&first, 1}, {oversized, sizeof oversized}, {&last, 1},
        };
        struct gamelink_batch_result result = net.batch->send(
            net.ctx, loopback, g_relay.port, datagrams, 3);
        ASSERT_EQ(result.count, 1u);
        ASSERT(result.too_large);
#if defined(__APPLE__)
        /* Darwin can return EMSGSIZE before loopback queues the prefix.
         * Check readiness before the single nonblocking batch receive. */
        ASSERT_EQ(platform_socket_wait_readable((platform_socket_t)g_relay.socket, 1000), 1);
#endif
        struct gamelink_rx_datagram received[3];
        ASSERT_EQ(net.batch->recv(net.ctx, received, 3), 1u);
        ASSERT_EQ(received[0].len, 1u);
        ASSERT_EQ(received[0].data[0], first);
    } TEST_END;
    gl_relay_close();
    return failures;
}

struct gl_budget_datagram {
    uint8_t bytes[GAMELINK_MAX_DATAGRAM];
    size_t len;
};

struct gl_budget_endpoint {
    struct gl_budget_endpoint *peer;
    struct directlink_addr addr;
    struct gl_budget_datagram queue[8];
    unsigned head, count;
    size_t batch_cap, attempted;
};

static int gl_budget_send(void *ctx, const uint8_t addr[4], uint16_t port,
    const void *bytes, size_t len)
{
    struct gl_budget_endpoint *to = ((struct gl_budget_endpoint *)ctx)->peer;
    if (port != to->addr.port || memcmp(addr, to->addr.ip, 4) ||
        to->count == 8 || len > sizeof to->queue[0].bytes)
        return -1;
    struct gl_budget_datagram *d = &to->queue[(to->head + to->count++) % 8u];
    memcpy(d->bytes, bytes, len);
    d->len = len;
    return (int)len;
}

static int gl_budget_recv(void *ctx, void *bytes, size_t cap, uint8_t addr[4], uint16_t *port)
{
    struct gl_budget_endpoint *from = ctx;
    const struct gl_budget_datagram *d = &from->queue[from->head];
    if (!from->count || d->len > cap)
        return 0;
    memcpy(bytes, d->bytes, d->len);
    memcpy(addr, from->peer->addr.ip, 4);
    *port = from->peer->addr.port;
    from->head = (from->head + 1u) % 8u;
    from->count--;
    return (int)d->len;
}

static struct gamelink_batch_result gl_budget_batch_send(void *ctx, const uint8_t addr[4],
    uint16_t port, const struct gamelink_payload *datagrams, size_t count)
{
    struct gl_budget_endpoint *end = ctx;
    end->attempted = count;
    struct gamelink_batch_result result = {0};
    while (result.count < count && result.count < end->batch_cap) {
        const struct gamelink_payload *d = &datagrams[result.count];
        if (gl_budget_send(ctx, addr, port, d->data, d->len) != (int)d->len)
            break;
        result.count++;
    }
    return result;
}

static const struct gamelink_batch_ops gl_budget_batch = {.send = gl_budget_batch_send};

static enum directlink_channel_status gl_open_budgeted(struct directlink_channel *ch,
    struct gl_budget_endpoint *end, const struct directlink_addr *peer,
    bool initiator, uint64_t peer_id, uint64_t epoch)
{
    uint8_t secret[32] = {0xb7};
    struct directlink_channel_config cfg = {
        .recovery = {.enabled = true, .key_epoch = epoch},
        .secrets = {.scope = DIRECTLINK_SCOPE_INTER_FLEET, .handshake = secret,
                    .handshake_len = sizeof secret, .attempt = {0xbd}},
        .initiator = initiator, .net = {.send = gl_budget_send, .recv = gl_budget_recv, .ctx = end},
        .clock = &g_clock, .keepalive_ms = 1000,
    };
    boot_mesh_buffer_budget_bind_gamelink(&cfg.recovery, peer_id);
    return directlink_channel_open_at(ch, &cfg, peer);
}

static void gl_budget_step(struct directlink_channel ch[2], unsigned count)
{
    for (unsigned i = 0; i < count; i++) {
        (void)directlink_channel_poll(&ch[0], NULL, NULL);
        (void)directlink_channel_poll(&ch[1], NULL, NULL);
        g_ticks.ns += INT64_C(10000000);
    }
}

static int gl_case_budget_epoch(void)
{
    int failures = 0;
    struct directlink_channel ch[2] = {0}, next = {0};
    struct boot_mesh_buffer_budget_ref *old = NULL, *fresh = NULL;
    struct mesh_buffer_lease other[4] = {0};
    struct mesh_buffer_budget *budget = NULL;
    TEST_CASE("gamelink: byte-exact contention, ACK recovery and node budget epochs") {
        const uint64_t peer = 279;
        const uint8_t msg[100] = {0x32};
        g_ticks.ns = 0;
        struct gl_budget_endpoint end[2] = {
            {.addr = {.family = DIRECTLINK_V4, .ip = {45, 41, 83, 14}, .port = 5000}},
            {.addr = {.family = DIRECTLINK_V4, .ip = {45, 41, 83, 15}, .port = 5000}},
        };
        end[0].peer = &end[1];
        end[1].peer = &end[0];
        ASSERT(boot_mesh_buffer_budget_stop());
        ASSERT_EQ(gl_open_budgeted(&next, &end[0], &end[1].addr, true, peer, 1),
                  DIRECTLINK_CHANNEL_BUDGET);
        boot_mesh_buffer_budget_start();
        old = boot_mesh_buffer_budget_acquire();
        ASSERT(old);
        budget = boot_mesh_buffer_budget_ptr(old);
        const struct directlink_addr invalid = {0};
        ASSERT_EQ(gl_open_budgeted(&next, &end[0], &invalid, true, peer, 1),
                  DIRECTLINK_CHANNEL_ADDRESS);
        struct mesh_buffer_budget_stats stats;
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.active_leases, 0u);

        for (size_t i = 0; i < 2; i++)
            ASSERT_EQ(gl_open_budgeted(&ch[i], &end[i], &end[1 - i].addr,
                i == 0, peer + i, 1), DIRECTLINK_CHANNEL_OK);
        gl_budget_step(ch, 45);
        ASSERT_EQ(ch[0].state, DIRECTLINK_CHANNEL_OPEN);
        ASSERT_EQ(ch[1].state, DIRECTLINK_CHANNEL_OPEN);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 0u);
        const size_t interactive_base = stats.interactive_reserved_bytes;
        ASSERT(interactive_base > 0);

        /* Enqueue fits. The extra wire bytes hit the shared peer allowance. */
        for (size_t i = 0; i < 4; i++) {
            const size_t charge = MESH_BUFFER_BUDGET_PAIRED_STREAM_MAX -
                (i == 0 ? sizeof msg : 0);
            size_t granted;
            ASSERT(mesh_buffer_budget_reserve(budget, &other[i], peer,
                MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED, charge, charge, &granted).ok);
            ASSERT_EQ(granted, charge);
        }
        ASSERT_EQ(directlink_channel_send(&ch[0], msg, sizeof msg), DIRECTLINK_CHANNEL_OK);
        ASSERT_EQ(directlink_channel_send(&ch[0], msg, 1), DIRECTLINK_CHANNEL_QUEUE_FULL);
        uint64_t sent = ch[0].link.stats.sent;
        gl_budget_step(ch, 4);
        ASSERT_EQ(ch[0].link.stats.sent, sent);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, MESH_BUFFER_BUDGET_PAIRED_PEER_MAX);
        ASSERT_EQ(stats.interactive_reserved_bytes, interactive_base);
        ASSERT(stats.refusals > 0);

        /* Reliable control and its ACK can progress under bulk contention. */
        ASSERT_EQ(directlink_channel_enqueue(&ch[0], msg, sizeof msg,
            DIRECTLINK_RELIABLE_CONTROL, 0, false), DIRECTLINK_CHANNEL_OK);
        gl_budget_step(ch, 12);
        ASSERT_EQ(ch[1].stats.delivered, 1u);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.interactive_reserved_bytes, interactive_base);

        for (size_t i = 0; i < 4; i++)
            ASSERT(mesh_buffer_budget_release_all(budget, &other[i]).ok);
        const uint64_t wire_before = ch[0].link.stats.sent_bytes;
        gl_budget_step(ch, 1);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT(stats.bulk_reserved_bytes > sizeof msg);
        ASSERT_EQ(stats.bulk_reserved_bytes, ch[0].link.stats.sent_bytes - wire_before);
        gl_budget_step(ch, 12);
        ASSERT_EQ(ch[1].stats.delivered, 2u);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 0u);

        ASSERT_EQ(directlink_channel_send(&ch[0], msg, sizeof msg), DIRECTLINK_CHANNEL_OK);
        ASSERT(!boot_mesh_buffer_budget_stop());
        ASSERT_EQ(directlink_channel_send(&ch[0], msg, sizeof msg), DIRECTLINK_CHANNEL_QUEUE_FULL);
        ASSERT_EQ(gl_open_budgeted(&next, &end[0], &end[1].addr, true, peer, 2),
                  DIRECTLINK_CHANNEL_BUDGET);
        boot_mesh_buffer_budget_start();
        fresh = boot_mesh_buffer_budget_acquire();
        ASSERT(fresh && fresh != old);
        struct mesh_buffer_budget *replacement = boot_mesh_buffer_budget_ptr(fresh);
        ASSERT_EQ(gl_open_budgeted(&next, &end[0], &end[1].addr, true, peer, 2),
                  DIRECTLINK_CHANNEL_OK);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, sizeof msg);
        directlink_channel_close(&ch[0]);
        directlink_channel_close(&ch[1]);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 0u);
        ASSERT_EQ(stats.interactive_reserved_bytes, 0u);
        ASSERT_EQ(stats.active_leases, 0u);

        ASSERT(mesh_buffer_budget_stats(replacement, &stats).ok);
        ASSERT(stats.interactive_reserved_bytes > 0);
        g_ticks.ns += INT64_C(1000000) * (DIRECTLINK_CHANNEL_DEFAULT_CONFIRM_TIMEOUT_MS + 10);
        (void)directlink_channel_poll(&next, NULL, NULL);
        ASSERT_EQ(next.state, DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT(mesh_buffer_budget_stats(replacement, &stats).ok);
        ASSERT_EQ(stats.interactive_reserved_bytes, 0u);
        ASSERT_EQ(stats.active_leases, 0u);
    } TEST_END;
    if (budget)
        for (size_t i = 0; i < 4; i++)
            (void)mesh_buffer_budget_release_all(budget, &other[i]);
    directlink_channel_close(&ch[0]);
    directlink_channel_close(&ch[1]);
    directlink_channel_close(&next);
    (void)boot_mesh_buffer_budget_stop();
    boot_mesh_buffer_budget_release(&old);
    boot_mesh_buffer_budget_release(&fresh);
    return failures;
}

static int gl_case_partial_batch(void)
{
    int failures = 0;
    struct directlink_channel ch[2] = {0};
    struct boot_mesh_buffer_budget_ref *ref = NULL;
    TEST_CASE("gamelink: a short batch and EAGAIN commit only the successful prefix") {
        struct gl_budget_endpoint end[2] = {
            {.addr = {.family = DIRECTLINK_V4, .ip = {45, 41, 83, 14}, .port = 5000}},
            {.addr = {.family = DIRECTLINK_V4, .ip = {45, 41, 83, 15}, .port = 5000}},
        };
        end[0].peer = &end[1];
        end[1].peer = &end[0];
        g_ticks.ns = 0;
        boot_mesh_buffer_budget_start();
        ref = boot_mesh_buffer_budget_acquire();
        ASSERT(ref);
        struct mesh_buffer_budget *budget = boot_mesh_buffer_budget_ptr(ref);
        for (size_t i = 0; i < 2; ++i)
            ASSERT_EQ(gl_open_budgeted(&ch[i], &end[i], &end[1 - i].addr,
                i == 0, 281u + i, 3), DIRECTLINK_CHANNEL_OK);
        gl_budget_step(ch, 45);
        ASSERT_EQ(ch[0].state, DIRECTLINK_CHANNEL_OPEN);
        ASSERT_EQ(ch[1].state, DIRECTLINK_CHANNEL_OPEN);
        ch[0].net.batch = &gl_budget_batch;

        uint8_t data[128] = {0x4a};
        for (size_t i = 0; i < 3; ++i)
            ASSERT_EQ(directlink_channel_send(&ch[0], data, sizeof data), DIRECTLINK_CHANNEL_OK);
        uint64_t next_pn = ch[0].link.send_seq;
        uint64_t before_sent = ch[0].link.stats.sent;
        uint64_t before_wire = ch[0].link.stats.sent_bytes;
        end[0].batch_cap = 1;
        (void)directlink_channel_poll(&ch[0], NULL, NULL);
        ASSERT_EQ(end[0].attempted, 3u);
        ASSERT_EQ(end[1].count, 1u);
        uint64_t committed_wire = ch[0].link.stats.sent_bytes - before_wire;
        ASSERT_EQ(committed_wire, end[1].queue[end[1].head].len);
        ASSERT_EQ(ch[0].link.sent_frontier, next_pn + 1u);
        ASSERT_EQ(ch[0].link.send_seq, next_pn + 3u);
        struct mesh_buffer_budget_stats stats;
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 2u * sizeof data + committed_wire);

        int64_t byte_credit = ch[0].link.bucket_bytes;
        end[0].batch_cap = 0;
        (void)directlink_channel_poll(&ch[0], NULL, NULL);
        ASSERT_EQ(end[0].attempted, 2u);
        ASSERT_EQ(ch[0].link.bucket_bytes, byte_credit);
        ASSERT_EQ(ch[0].link.stats.sent, before_sent + 1u);
        ASSERT_EQ(ch[0].link.sent_frontier, next_pn + 1u);
        ASSERT_EQ(ch[0].link.send_seq, next_pn + 5u);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 2u * sizeof data + committed_wire);

        end[0].batch_cap = GAMELINK_IO_BATCH;
        (void)directlink_channel_poll(&ch[0], NULL, NULL);
        ASSERT_EQ(end[1].count, 3u);
        ASSERT_EQ(ch[0].link.sent_frontier, next_pn + 7u);
        ASSERT_EQ(ch[0].link.stats.sent, before_sent + 3u);
        ASSERT_EQ(directlink_channel_poll(&ch[1], NULL, NULL), 3u);
        ASSERT_EQ(ch[1].link.recv_highest, next_pn + 6u);
        ASSERT_EQ(ch[1].link.stats.dropped_auth, 0u);
        gl_budget_step(ch, 12);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 0u);
        directlink_channel_close(&ch[0]);
        directlink_channel_close(&ch[1]);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.interactive_reserved_bytes, 0u);
        ASSERT_EQ(stats.active_leases, 0u);
    } TEST_END;
    directlink_channel_close(&ch[0]);
    directlink_channel_close(&ch[1]);
    boot_mesh_buffer_budget_release(&ref);
    if (!boot_mesh_buffer_budget_stop())
        ++failures;
    return failures;
}

static int gl_case_recovery_clock(void)
{
    int failures = 0;
    TEST_CASE("recovery: elapsed time, RTT rounding and saturated PTO") {
        struct gamelink_recovery r;
        gamelink_recovery_init(&r, 1, 1200, 8, 0);
        gamelink_rtt_sample(&r.rtt, UINT64_MAX - 16, 0);
        gamelink_rtt_sample(&r.rtt, UINT64_MAX, UINT64_MAX - 1);
        ASSERT_EQ(r.rtt.min_rtt, UINT64_MAX - 16);
        ASSERT_EQ(r.rtt.smoothed_rtt, UINT64_MAX - 15);
        ASSERT_EQ(r.rtt.rttvar, 3 * ((UINT64_MAX - 16) / 2 / 4) + 4);
        ASSERT_EQ(gamelink_recovery_pto(&r), UINT64_MAX);
        gamelink_recovery_init(&r, 1, 1200, 0, 0);
        gamelink_recovery_sent(&r, 0, UINT64_MAX - 100, 64, true, false, 1);
        ASSERT(!gamelink_recovery_pto_due(&r, UINT64_MAX));
        for (unsigned i = 0; i < 100; ++i)
            gamelink_recovery_pto_sent(&r);
        ASSERT_EQ(r.pto_count, 63u);
        ASSERT_EQ(gamelink_recovery_pto(&r), UINT64_MAX);
        gamelink_recovery_sent(&r, 1, UINT64_MAX - 50, 64, true, false, 2);
        struct gamelink_ack_range ack = {1, 1};
        gamelink_recovery_ack(&r, &ack, 1, UINT64_MAX, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.in_flight, 64u);
        ASSERT_EQ(r.pto_count, 0u);
        ASSERT_EQ(r.rtt.latest_rtt, 50u);
    } TEST_END;
    return failures;
}

static int gl_case_recovery_regression(void)
{
    int failures = 0;
    TEST_CASE("recovery: a backwards send clock cannot imply persistent congestion") {
        struct gamelink_recovery r;
        gamelink_recovery_init(&r, 1, 1200, 0, 0);
        gamelink_rtt_sample(&r.rtt, 100, 0);
        gamelink_recovery_sent(&r, 0, 200, 64, true, false, 1);
        gamelink_recovery_sent(&r, 1, 100, 64, true, false, 2);
        gamelink_recovery_sent(&r, 2, 300, 64, true, false, 3);
        struct gamelink_ack_range ack = {2, 2};
        gamelink_recovery_ack(&r, &ack, 1, 400, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.loss_time_us, 1100u);
        gamelink_recovery_detect(&r, 1099, NULL, NULL);
        ASSERT_EQ(r.in_flight, 128u);
        gamelink_recovery_detect(&r, 1200, NULL, NULL);
        ASSERT_EQ(r.in_flight, 0u);
        ASSERT_EQ(r.cwnd, 6032u);
    } TEST_END;
    return failures;
}

static int gl_case_recovery_ranges(void)
{
    int failures = 0;
    TEST_CASE("recovery: reject invalid commits and ACKs before mutating flight") {
        struct gamelink_recovery r;
        gamelink_recovery_init(&r, 1, 1200, 0, 0);
        uint64_t last = UINT64_MAX - 1;
        gamelink_recovery_sent(&r, last - 3, 0, 64, true, false, 1);
        gamelink_recovery_sent(&r, last, 1, 64, true, false, 2);
        gamelink_recovery_sent(&r, last, 2, 64, true, false, 3);
        gamelink_recovery_sent(&r, UINT64_MAX, 3, 64, true, false, 4);
        ASSERT_EQ(r.largest_sent, last);
        ASSERT_EQ(r.in_flight, 128u);
        struct gamelink_ack_range ranges[] = {{last, last}, {last, last}};
        gamelink_recovery_ack(&r, ranges, 2, 10, 0, NULL, NULL, NULL);
        ASSERT(!r.acked_any);
        gamelink_recovery_ack(&r, ranges, 1, 10, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.in_flight, 0u);
        ASSERT_EQ(gamelink_recovery_find(&r, last - 3)->state, GAMELINK_SENT_LOST);
        uint64_t cwnd = r.cwnd;
        gamelink_recovery_pto_sent(&r);
        gamelink_recovery_ack(&r, ranges, 1, 20, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.pto_count, 1u);
        ASSERT_EQ(r.rtt.latest_rtt, 9u);
        ranges[0] = (struct gamelink_ack_range){last - 3, last - 3};
        gamelink_recovery_ack(&r, ranges, 1, 30, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.largest_acked, last);
        ASSERT_EQ(r.cwnd, cwnd);
        ASSERT_EQ(r.in_flight, 0u);
    } TEST_END;
    return failures;
}

static int gl_case_pmtu_search(void)
{
    int failures = 0;
    TEST_CASE("PMTU: retry ceiling, stale size errors and reduced-path fallback") {
        struct gamelink_pmtu p;
        gamelink_pmtu_init(&p, 7, 1232);
        gamelink_pmtu_emsgsize(&p, 1200, 0);
        uint64_t now = p.due_us;
        ASSERT_EQ(gamelink_pmtu_next(&p, now), 548u);
        gamelink_pmtu_sent(&p, now);
        ASSERT(gamelink_pmtu_confirm(&p, 7, p.probe_id, 548, ++now));
        for (unsigned i = 0; i < 3; ++i) {
            ASSERT_EQ(gamelink_pmtu_next(&p, now), 1232u);
            gamelink_pmtu_sent(&p, now);
            now = p.due_us;
            ASSERT_EQ(gamelink_pmtu_next(&p, now - 1), 0u);
        }
        ASSERT_EQ(gamelink_pmtu_next(&p, now), 890u);
        gamelink_pmtu_sent(&p, now);
        gamelink_pmtu_emsgsize(&p, 1232, now);
        ASSERT_EQ(p.upper, 1231u);
        const uint64_t id = p.probe_id, due = p.due_us;
        gamelink_pmtu_emsgsize(&p, 1200, now);
        ASSERT_EQ(p.upper, 1199u);
        ASSERT_EQ(p.attempts, 1u);
        ASSERT_EQ(p.due_us, due);
        ASSERT(gamelink_pmtu_confirm(&p, 7, id, 890, ++now));
        ASSERT_EQ(p.limit, 890u);
        ASSERT_EQ(p.upper, 1199u);
        gamelink_pmtu_blackhole(&p, now);
        ASSERT_EQ(p.limit, 548u);
        ASSERT_EQ(gamelink_pmtu_next(&p, now), 548u);
    } TEST_END;
    return failures;
}

static int gl_case_pmtu_clock(void)
{
    int failures = 0;
    TEST_CASE("PMTU: exact ceiling, black hole and truncated clock intervals") {
        struct gamelink_pmtu p;
        gamelink_pmtu_init(&p, 1, 1201);
        for (uint16_t size = 1200; size <= 1201; ++size) {
            ASSERT_EQ(gamelink_pmtu_next(&p, size), size);
            gamelink_pmtu_sent(&p, size);
            ASSERT(!gamelink_pmtu_confirm(&p, 1, p.probe_id, size, size - 1));
            ASSERT(gamelink_pmtu_confirm(&p, 1, p.probe_id, size, size + 1));
        }
        ASSERT_EQ(p.state, GAMELINK_PMTU_SEARCH_COMPLETE);
        gamelink_pmtu_blackhole(&p, 1300);
        ASSERT_EQ(p.limit, 1200u);
        ASSERT_EQ(gamelink_pmtu_next(&p, 1300), 1200u);
        gamelink_pmtu_sent(&p, UINT64_MAX - 1);
        ASSERT(!p.pending);
        ASSERT_EQ(gamelink_pmtu_next(&p, UINT64_MAX), 0u);
    } TEST_END;
    return failures;
}

static bool gl_reserve_bytes(void *ctx, bool interactive, size_t len)
{
    size_t *held = ctx;
    if (interactive || len > GAMELINK_DELIVERY_SLOTS - *held)
        return false;
    *held += len;
    return true;
}

static void gl_release_bytes(void *ctx, bool interactive, size_t len)
{
    if (!interactive)
        *(size_t *)ctx -= len;
}

static int gl_case_delivery_drain(void)
{
    int failures = 0;
    size_t held = 0;
    struct gamelink_delivery_queue q = {
        .budget = {.ctx = &held, .ops = {.reserve = gl_reserve_bytes, .release = gl_release_bytes}}};
    TEST_CASE("delivery: bounded reservations and expiry before priority selection") {
        uint8_t byte = 1;
        uint64_t expired = 0;
        ASSERT(!gamelink_delivery_push(&q, &byte, 1, DIRECTLINK_UNTIL_DEADLINE, 0, true));
        ASSERT(!gamelink_delivery_push(&q, &byte, 1, DIRECTLINK_ONE_SHOT, -1, true));
        ASSERT_EQ(held, 0u);
        for (unsigned i = 0; i < GAMELINK_DELIVERY_SLOTS; i++)
            ASSERT(gamelink_delivery_push(&q, &byte, 1, DIRECTLINK_UNTIL_DEADLINE,
                                          i < 3 ? 20 - i : 10, i != 2));
        ASSERT(!gamelink_delivery_push(&q, NULL, 0, DIRECTLINK_ONE_SHOT, 0, false));
        q.frames[3].waiting = true;
        ASSERT(gamelink_delivery_next(&q, 10, 1, false, true, 0, &expired) == &q.frames[1]);
        ASSERT_EQ(expired, GAMELINK_DELIVERY_SLOTS - 3);
        ASSERT_EQ(held, 3u);
        ASSERT(!gamelink_delivery_next(&q, 20, 1, true, false, GAMELINK_DELIVERY_BULK, &expired));
        ASSERT_EQ(expired, GAMELINK_DELIVERY_SLOTS);
        ASSERT_EQ(held, 0u);
    } TEST_END;
    for (size_t i = 0; i < GAMELINK_DELIVERY_SLOTS; i++)
        gamelink_delivery_clear(&q, &q.frames[i]);
    return failures;
}

static int gl_case_delivery_window(void)
{
    int failures = 0;
    TEST_CASE("delivery: reset and shifts across the 256-bit receive window") {
        struct gamelink_delivery_window w = {.bits = {0, UINT64_MAX}};
        ASSERT(!gamelink_delivery_accept(&w, 0, 0, 0));
        ASSERT(gamelink_delivery_accept(&w, 100, 0, 0));
        ASSERT(gamelink_delivery_accept(&w, 36, 0, 0));
        ASSERT(gamelink_delivery_accept(&w, 164, 0, 0));
        ASSERT(gamelink_delivery_accept(&w, 291, 0, 0));
        ASSERT(!gamelink_delivery_accept(&w, 36, 0, 0));
        ASSERT(!gamelink_delivery_accept(&w, 100, 0, 0));
        ASSERT(gamelink_delivery_accept(&w, 37, 0, 0));
        ASSERT(!gamelink_delivery_accept(&w, UINT64_MAX, 2, 2));
        ASSERT_EQ(w.highest, 291u);
        ASSERT(gamelink_delivery_accept(&w, UINT64_MAX, 2, 3));
        ASSERT_EQ(w.bits[3], 0u);
        ASSERT(!gamelink_delivery_accept(&w, 291, 2, 3));
    } TEST_END;
    return failures;
}

static int gl_case_delivery_shifts(void)
{
    int failures = 0;
    TEST_CASE("delivery: preserve and evict bits across word and window boundaries") {
        static const unsigned shifts[] = {63, 65, 255, 256};
        static const unsigned offsets[] = {0, 1, 63, 64, 127, 128, 190, 191, 192, 193, 255};
        for (size_t i = 0; i < sizeof shifts / sizeof shifts[0]; ++i) {
            struct gamelink_delivery_window w = {0};
            uint64_t expected[4] = {1}; /* The new highest ID. */
            for (size_t j = 0; j < sizeof offsets / sizeof offsets[0]; ++j) {
                ASSERT(gamelink_delivery_accept(&w, 512u - offsets[j], 0, 0));
                unsigned back = offsets[j] + shifts[i];
                if (back < 256)
                    expected[back / 64] |= UINT64_C(1) << (back % 64);
            }
            ASSERT(gamelink_delivery_accept(&w, 512u + shifts[i], 0, 0));
            for (size_t word = 0; word < 4; ++word)
                ASSERT_EQ(w.bits[word], expected[word]);
        }
    } TEST_END;
    return failures;
}

/* Fixed inputs and work count. Host timing is diagnostic only. */
static int gl_case_packet_cost(void)
{
    int failures = 0;
    TEST_CASE("gamelink: ordered 64-byte recovery and delivery baseline") {
        const unsigned count = 100000;
        struct gamelink_recovery r;
        struct gamelink_delivery_queue q = {0};
        struct gamelink_delivery_window w = {0};
        uint8_t data[64] = {0};
        uint64_t expired = 0;
        gamelink_recovery_init(&r, 1, 1200, 0, 0);
        int64_t start = clock_now_monotonic_ns();
        for (unsigned i = 0; i < count; ++i) {
            uint64_t now = i * UINT64_C(2000);
            struct gamelink_ack_range ack = {i, i};
            gamelink_recovery_sent(&r, i, now, 64, true, false, i + 1);
            gamelink_recovery_ack(&r, &ack, 1, now + 1000, 0, NULL, NULL, NULL);
        }
        int64_t middle = clock_now_monotonic_ns();
        for (unsigned i = 0; i < count; ++i) {
            ASSERT(gamelink_delivery_push(&q, data, sizeof data, DIRECTLINK_UNTIL_DEADLINE,
                                          i + 1000, false));
            struct gamelink_delivery_frame *f =
                gamelink_delivery_next(&q, i, sizeof data, false, true, 0, &expired);
            ASSERT(f);
            ASSERT(gamelink_delivery_accept(&w, f->id, i, f->deadline_us));
            gamelink_delivery_clear(&q, f);
        }
        int64_t end = clock_now_monotonic_ns();
        ASSERT_EQ(r.largest_acked, count - 1);
        ASSERT_EQ(r.in_flight, 0u);
        ASSERT_EQ(w.highest, count);
        ASSERT_EQ(expired, 0u);
        printf("recovery %.2f ns/packet, delivery %.2f ns/packet ",
               (double)(middle - start) / count, (double)(end - middle) / count);
    } TEST_END;
    return failures;
}

int test_gamelink(void)
{
    gl_fill_material(g_material, 0x11);
    gl_fill_material(g_other_material, 0x99);
    g_relay.socket = -1;
    int failures = 0;
    failures += gl_case_derivation();
    failures += gl_case_thousand_in_order();
    failures += gl_case_reorder_and_replay();
    failures += gl_case_tamper();
    failures += gl_case_nonce_wrap();
    failures += gl_case_round_trip();
    failures += gl_case_loss();
    failures += gl_case_wrong_key();
    failures += gl_case_caps();
    failures += gl_case_onion_only_no_egress();
    failures += gl_case_v2_wire();
    failures += gl_case_v2_socket();
    failures += gl_case_v2_epoch_guard_turnover();
    failures += gl_case_budget_epoch();
    failures += gl_case_partial_batch();
    failures += gl_case_udp_short_batch();
    failures += gl_case_recovery_clock();
    failures += gl_case_recovery_regression();
    failures += gl_case_recovery_ranges();
    failures += gl_case_pmtu_search();
    failures += gl_case_pmtu_clock();
    failures += gl_case_delivery_drain();
    failures += gl_case_delivery_window();
    failures += gl_case_delivery_shifts();
    failures += gl_case_packet_cost();
    return failures;
}
