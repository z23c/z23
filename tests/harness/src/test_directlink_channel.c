/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * directlink channel: key derivation known answers (values computed
 * independently with OpenSSL HKDF over SHA3-256, recipe below), the pairing-secret rules,
 * and channels opened across the NAT models of the deterministic network,
 * with forged, replayed, reordered, lost and post-close datagrams. */

#include "test/test_core.h"

#include "base/serialize_le.h"
#include "gamelink/directlink_channel.h"
#include "config/boot_mesh_buffer_budget.h"
#include "services/mesh_buffer_budget.h"
#include "../../../engine/modules/gamelink/src/directlink_channel_internal.h"
#include "net/netbase.h"
#include "test/directlink_simnet.h"

#include <string.h>

/* Re-deriving the known answers with `openssl kdf` (all inputs are byte fills):
 *   PS = HKDF(salt "z23/directlink/v1/psk", ikm psk, info attempt)
 *   material = HKDF(salt "z23/directlink/v1/channel", ikm handshake || PS,
 *                   info scope || attempt || initiator_id || responder_id)
 *   probe    = the same with salt "z23/directlink/v1/probe"
 * HKDF is extract-then-expand over HMAC-SHA3-256, 32 output bytes; scope is
 * one byte (intra_fleet 0, inter_fleet 1); handshake 32 x 0x11, psk 32 x 0x22
 * (0x23 for the second vector), initiator_id 32 x 0x33, responder_id 32 x
 * 0x44, attempt 16 x 0x55. */

#define STEP_MS 10
#define RUN_LIMIT_MS 8000

enum tap_mode { TAP_PASS = 0, TAP_FORGE_FROM_THIRD, TAP_REPLAY, TAP_HOLD };

#define HELD_MAX 8u

#define RECOVERY_PIPE_SLOTS 32u

struct recovery_datagram {
    int64_t arrival_ms;
    size_t len;
    uint8_t bytes[GAMELINK_V2_UDP_CEILING];
};

struct recovery_pipe {
    struct recovery_datagram queue[RECOVERY_PIPE_SLOTS];
    unsigned head, count;
    struct recovery_pipe *peer;
    struct directlink_addr remote;
};

struct batch_limit {
    size_t cap, attempted;
};

struct tap {
    struct simnet_end end;
    enum tap_mode mode;
    int third;
    uint8_t held[HELD_MAX][NS_PKT];
    size_t held_len[HELD_MAX];
    uint8_t held_ip[HELD_MAX][4];
    uint16_t held_port[HELD_MAX];
    size_t held_n;
    unsigned drop_application;
    uint16_t min_wire, max_wire;
    struct recovery_pipe *pipe;
    struct batch_limit *batch_limit;
};

static bool pipe_send(struct recovery_pipe *peer, int64_t arrival_ms,
                      const void *data, size_t len)
{
    if (peer->count == RECOVERY_PIPE_SLOTS || len > GAMELINK_V2_UDP_CEILING)
        return false;
    struct recovery_datagram *d = &peer->queue[(peer->head + peer->count++) % RECOVERY_PIPE_SLOTS];
    d->arrival_ms = arrival_ms;
    d->len = len;
    memcpy(d->bytes, data, len);
    return true;
}

static bool pipe_acks_packet(const struct recovery_pipe *pipe, uint64_t pn)
{
    for (unsigned i = 0; i < pipe->count; i++) {
        const struct recovery_datagram *d = &pipe->queue[(pipe->head + i) % RECOVERY_PIPE_SLOTS];
        struct gamelink_v2_header header;
        if (!gamelink_wire_v2_parse_header(d->bytes, d->len, &header))
            continue;
        for (unsigned j = 0; j < header.ack_count; j++)
            if (header.ack_ranges[j].first <= pn && pn <= header.ack_ranges[j].last)
                return true;
    }
    return false;
}

static int tap_send(void *ctx, const uint8_t addr[4], uint16_t port,
                    const void *data, size_t len)
{
    struct tap *t = ctx;
    if (t->max_wire && len > t->max_wire)
        return DIRECTLINK_CHANNEL_NET_EMSGSIZE;
    if (len < t->min_wire)
        return -1;
    if (t->drop_application && len > 150u && len < 400u) {
        t->drop_application--;
        memcpy(t->held[0], data, len);
        t->held_len[0] = len;
        return (int)len;
    }
    if (t->pipe)
        return pipe_send(t->pipe->peer, t->end.net->now_ms + 20, data, len) ? (int)len : -1;
    if (t->mode == TAP_HOLD && t->held_n < HELD_MAX && len <= NS_PKT) {
        memcpy(t->held[t->held_n], data, len);
        memcpy(t->held_ip[t->held_n], addr, 4);
        t->held_port[t->held_n] = port;
        t->held_len[t->held_n++] = len;
        return (int)len;
    }
    int rc = simnet_send(&t->end, addr, port, data, len);
    if (t->mode == TAP_REPLAY)
        (void)simnet_send(&t->end, addr, port, data, len);
    if (t->mode == TAP_FORGE_FROM_THIRD) {
        struct directlink_addr to = ns_ip4(addr[0], addr[1], addr[2], addr[3], port);
        (void)ns_send(t->end.net, t->third, &to, data, len);
    }
    return rc;
}

static int tap_recv(void *ctx, void *data, size_t cap, uint8_t addr[4],
                    uint16_t *port)
{
    struct tap *t = ctx;
    if (t->pipe) {
        struct recovery_pipe *pipe = t->pipe;
        struct recovery_datagram *d = &pipe->queue[pipe->head];
        if (!pipe->count || t->end.net->now_ms < d->arrival_ms || d->len > cap)
            return 0;
        memcpy(data, d->bytes, d->len);
        memcpy(addr, pipe->remote.ip, 4);
        *port = pipe->remote.port;
        pipe->head = (pipe->head + 1u) % RECOVERY_PIPE_SLOTS;
        pipe->count--;
        return (int)d->len;
    }
    return simnet_recv(&t->end, data, cap, addr, port);
}

static struct gamelink_batch_result tap_send_batch(void *ctx, const uint8_t addr[4],
    uint16_t port, const struct gamelink_payload *datagrams, size_t count)
{
    struct tap *t = ctx;
    if (t->batch_limit) {
        t->batch_limit->attempted = count;
        if (count > t->batch_limit->cap)
            count = t->batch_limit->cap;
    }
    struct gamelink_batch_result result = {0};
    for (; result.count < count; ++result.count) {
        const struct gamelink_payload *d = &datagrams[result.count];
        int n = tap_send(ctx, addr, port, d->data, d->len);
        if (n != (int)d->len) {
            result.too_large = n == DIRECTLINK_CHANNEL_NET_EMSGSIZE;
            break;
        }
    }
    return result;
}

static size_t tap_recv_batch(void *ctx, struct gamelink_rx_datagram *datagrams,
                              size_t count)
{
    size_t received = 0;
    for (; received < count; ++received) {
        struct gamelink_rx_datagram *d = &datagrams[received];
        int n = tap_recv(ctx, d->data, sizeof d->data, d->addr, &d->port);
        if (n <= 0)
            break;
        d->len = (size_t)n;
        d->malformed = false;
    }
    return received;
}

static const struct gamelink_batch_ops tap_batch_ops = {
    .send = tap_send_batch, .recv = tap_recv_batch,
};

static void tap_flush_reversed(struct tap *t)
{
    for (size_t i = t->held_n; i > 0; i--)
        (void)simnet_send(&t->end, t->held_ip[i - 1], t->held_port[i - 1],
                          t->held[i - 1], t->held_len[i - 1]);
    t->held_n = 0;
    t->mode = TAP_PASS;
}

struct sink {
    uint32_t count;
    uint8_t last[32];
    size_t last_len;
    uint8_t order[HELD_MAX];
};

static void sink_collect(void *user, const uint8_t *payload, size_t len)
{
    struct sink *s = user;
    if (s->count < HELD_MAX && len > 0)
        s->order[s->count] = payload[len - 1];
    s->count++;
    s->last_len = len < sizeof s->last ? len : sizeof s->last;
    memcpy(s->last, payload, s->last_len);
}

struct world {
    struct ns net;
    clock_iface_t clock;
    struct tap tap[2];
    uint8_t hs[2][32];
    struct directlink_channel ch[2];
    struct sink sink[2];
    int64_t keepalive_ms;
    struct directlink_addr host[2];
    struct directlink_addr reflex[2];
};

static const uint8_t k_hs[32] = {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11};

static void fill_secrets(struct directlink_channel_secrets *s,
                         enum directlink_scope scope, uint8_t psk_fill,
                         uint8_t hs[32])
{
    memset(s, 0, sizeof *s);
    memcpy(hs, k_hs, sizeof k_hs);
    s->scope = scope;
    s->handshake = hs;
    s->handshake_len = sizeof k_hs;
    memset(s->psk, psk_fill, sizeof s->psk);
    memset(s->initiator_id, 0x33, 32);
    memset(s->responder_id, 0x44, 32);
    memset(s->attempt, 0x55, sizeof s->attempt);
}

static void world_init(struct world *w, uint64_t seed, enum ns_nat_kind ka,
                       enum ns_nat_kind kb)
{
    memset(w, 0, sizeof *w);
    ns_init(&w->net, seed, 0);
    w->clock = simnet_clock(&w->net);
    enum ns_nat_kind kinds[2] = {ka, kb};
    for (int i = 0; i < 2; i++) {
        uint8_t id = (uint8_t)(10 + 10 * i);
        uint8_t ext[4] = {45, 20, 113, id};
        if (kinds[i] == NS_NAT_NONE) {
            w->host[i] = ns_ip4(45, 10, 100, id, 5000);
            w->reflex[i] = w->host[i];
            w->tap[i].end.node = ns_add_public(&w->net, w->host[i], 20);
        } else {
            w->host[i] = ns_ip4(10, 0, id, 2, 5000);
            /* A symmetric mapping is a fresh port per destination, so the port a
             * discovery observer saw is not the one the peer will be seen on. */
            w->reflex[i] = ns_ip4(45, 20, 113, id,
                                  kinds[i] == NS_NAT_SYMMETRIC
                                      ? NS_FIRST_EXT_PORT + 500
                                      : NS_FIRST_EXT_PORT);
            w->tap[i].end.node =
                ns_add_natted(&w->net, w->host[i], 20, kinds[i], ext, 30000);
        }
        w->tap[i].end.net = &w->net;
    }
    w->tap[0].third = w->tap[1].third =
        ns_add_public(&w->net, ns_ip4(45, 66, 6, 6, 5000), 20);
}

static struct directlink_channel_config make_cfg(struct world *w, int who,
                                                 enum directlink_scope scope,
                                                 uint8_t psk_fill)
{
    struct directlink_channel_config cfg;
    memset(&cfg, 0, sizeof cfg);
    fill_secrets(&cfg.secrets, scope, psk_fill, w->hs[who]);
    cfg.initiator = who == 0;
    cfg.remote[0] = w->reflex[1 - who];
    cfg.remote_count = 1;
    cfg.net = (struct gamelink_ops){.send = tap_send, .recv = tap_recv, .ctx = &w->tap[who]};
    cfg.clock = &w->clock;
    cfg.keepalive_ms = w->keepalive_ms;
    return cfg;
}

static void step(struct world *w)
{
    for (int i = 0; i < 2; i++)
        (void)directlink_channel_poll(&w->ch[i], sink_collect, &w->sink[i]);
    ns_advance(&w->net, w->net.now_ms + STEP_MS);
}

static bool settled(const struct world *w)
{
    for (int i = 0; i < 2; i++) {
        enum directlink_channel_state s = directlink_channel_state(&w->ch[i]);
        if (s == DIRECTLINK_CHANNEL_PUNCHING || s == DIRECTLINK_CHANNEL_CONFIRMING)
            return false;
    }
    return true;
}

static void run_until_settled(struct world *w)
{
    int64_t end = w->net.now_ms + RUN_LIMIT_MS;
    while (!settled(w) && w->net.now_ms < end)
        step(w);
    for (int i = 0; i < 8; i++)
        step(w); /* let the last confirmation land */
}

static void run_for(struct world *w, int64_t ms)
{
    int64_t end = w->net.now_ms + ms;
    while (w->net.now_ms < end)
        step(w);
}

static bool both_open(const struct world *w)
{
    return directlink_channel_state(&w->ch[0]) == DIRECTLINK_CHANNEL_OPEN &&
           directlink_channel_state(&w->ch[1]) == DIRECTLINK_CHANNEL_OPEN;
}

static enum directlink_channel_status open_both(struct world *w,
                                                enum directlink_scope scope,
                                                uint8_t psk_a, uint8_t psk_b,
                                                bool punch)
{
    enum directlink_channel_status st = DIRECTLINK_CHANNEL_OK;
    uint8_t psk[2] = {psk_a, psk_b};
    for (int i = 0; i < 2 && st == DIRECTLINK_CHANNEL_OK; i++) {
        struct directlink_channel_config cfg = make_cfg(w, i, scope, psk[i]);
        st = punch ? directlink_channel_open(&w->ch[i], &cfg)
                   : directlink_channel_open_at(&w->ch[i], &cfg, &w->host[1 - i]);
    }
    return st;
}

/* ── derivation ──────────────────────────────────────────────────────── */

static bool hex_eq(const uint8_t *bytes, const char *hex)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++)
        if (hex[2 * i] != digits[bytes[i] >> 4] ||
            hex[2 * i + 1] != digits[bytes[i] & 15u])
            return false;
    return true;
}

static int dlc_case_derive(void)
{
    int failures = 0;
    TEST_CASE("channel: key derivation known answers and pairing secret rules") {
        struct directlink_channel_secrets s;
        struct directlink_channel_keys k, k2;
        uint8_t hs[32];
        fill_secrets(&s, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22, hs);
        ASSERT_EQ(directlink_channel_derive(&s, &k), DIRECTLINK_CHANNEL_OK);
        ASSERT(hex_eq(k.material, "323b18a50003517640b0d0f3dcc35983a5679cb51ef41abae1516dfc7b958fc5"));
        ASSERT(hex_eq(k.probe_key, "a0667592c01ebc4283e0822667386b952f4562509b926db4518aaea9a2483333"));
        /* (a) a different pairing secret gives different keys. */
        fill_secrets(&s, DIRECTLINK_SCOPE_INTRA_FLEET, 0x23, hs);
        ASSERT_EQ(directlink_channel_derive(&s, &k2), DIRECTLINK_CHANNEL_OK);
        ASSERT(hex_eq(k2.material, "deeb3a15ee47e275fb458ed96e6c96032e49d5525b2c6867a54e63053cff4ae0"));
        ASSERT(memcmp(k.probe_key, k2.probe_key, 32) != 0);
        /* Every bound input changes the keys. */
        fill_secrets(&s, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22, hs);
        s.attempt[0] ^= 1;
        ASSERT_EQ(directlink_channel_derive(&s, &k2), DIRECTLINK_CHANNEL_OK);
        ASSERT(memcmp(k.material, k2.material, 32) != 0);
        ASSERT(memcmp(k.probe_key, k2.probe_key, 32) != 0);
        fill_secrets(&s, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22, hs);
        s.initiator_id[0] ^= 1;
        ASSERT_EQ(directlink_channel_derive(&s, &k2), DIRECTLINK_CHANNEL_OK);
        ASSERT(memcmp(k.material, k2.material, 32) != 0);
        fill_secrets(&s, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22, hs);
        uint8_t other[32];
        memcpy(other, k_hs, 32);
        other[31] ^= 1;
        s.handshake = other;
        ASSERT_EQ(directlink_channel_derive(&s, &k2), DIRECTLINK_CHANNEL_OK);
        ASSERT(memcmp(k.material, k2.material, 32) != 0);
        /* (c) intra_fleet without a pairing secret is refused by name. */
        fill_secrets(&s, DIRECTLINK_SCOPE_INTRA_FLEET, 0, hs);
        ASSERT_EQ(directlink_channel_derive(&s, &k2), DIRECTLINK_CHANNEL_NO_PSK);
        ASSERT_STR_EQ(directlink_channel_status_label(DIRECTLINK_CHANNEL_NO_PSK),
                      "pairing_secret_required");
        /* inter_fleet may run without one, and gets different keys. */
        fill_secrets(&s, DIRECTLINK_SCOPE_INTER_FLEET, 0, hs);
        ASSERT_EQ(directlink_channel_derive(&s, &k2), DIRECTLINK_CHANNEL_OK);
        ASSERT(memcmp(k.material, k2.material, 32) != 0);
        /* The scope is part of the key context. */
        fill_secrets(&s, DIRECTLINK_SCOPE_INTER_FLEET, 0x22, hs);
        ASSERT_EQ(directlink_channel_derive(&s, &k2), DIRECTLINK_CHANNEL_OK);
        ASSERT(hex_eq(k2.material, "31184690a66eaa8c2a51696e777f35fcbdc23d7043ad5dd213dcd0729b922abf"));
        /* An all-zero handshake secret is a consumed one. */
        fill_secrets(&s, DIRECTLINK_SCOPE_INTER_FLEET, 0x22, hs);
        memset(hs, 0, sizeof hs);
        ASSERT_EQ(directlink_channel_derive(&s, &k2), DIRECTLINK_CHANNEL_SECRET_USED);
        /* Handshake secret bounds. */
        fill_secrets(&s, DIRECTLINK_SCOPE_INTER_FLEET, 0, hs);
        s.handshake_len = 31;
        ASSERT_EQ(directlink_channel_derive(&s, &k2), DIRECTLINK_CHANNEL_ARGUMENT);
        s.handshake_len = DIRECTLINK_CHANNEL_HANDSHAKE_MAX + 1u;
        ASSERT_EQ(directlink_channel_derive(&s, &k2), DIRECTLINK_CHANNEL_ARGUMENT);
        ASSERT_EQ(directlink_channel_derive(NULL, &k2), DIRECTLINK_CHANNEL_ARGUMENT);
    } TEST_END;
    return failures;
}

/* ── opening across NAT models ───────────────────────────────────────── */

static void exchange_hello(struct world *w, bool *ok)
{
    *ok = directlink_channel_send(&w->ch[0], (const uint8_t *)"hello", 5) ==
              DIRECTLINK_CHANNEL_OK &&
          directlink_channel_send(&w->ch[1], (const uint8_t *)"world", 5) ==
              DIRECTLINK_CHANNEL_OK;
    run_for(w, 200);
}

static bool open_and_hello(uint64_t seed, enum ns_nat_kind ka,
                           enum ns_nat_kind kb, enum directlink_scope scope)
{
    static struct world w;
    world_init(&w, seed, ka, kb);
    if (open_both(&w, scope, 0x22, 0x22, true) != DIRECTLINK_CHANNEL_OK)
        return false;
    run_until_settled(&w);
    bool sent = false;
    if (!both_open(&w))
        return false;
    uint64_t before = w.ch[0].link.stats.sent_bytes;
    exchange_hello(&w, &sent);
    return sent && w.sink[1].count == 1 && w.sink[0].count == 1 &&
           memcmp(w.sink[1].last, "hello", 5) == 0 &&
           memcmp(w.sink[0].last, "world", 5) == 0 &&
           w.ch[0].link.stats.sent_bytes - before ==
               5u + DIRECTLINK_CHANNEL_OVERHEAD;
}

static int dlc_case_nat_models(void)
{
    int failures = 0;
    TEST_CASE("channel: hello crosses every connectable NAT pairing sealed") {
        ASSERT(open_and_hello(1, NS_NAT_FULL_CONE, NS_NAT_FULL_CONE,
                              DIRECTLINK_SCOPE_INTRA_FLEET));
        ASSERT(open_and_hello(2, NS_NAT_PORT_RESTRICTED, NS_NAT_PORT_RESTRICTED,
                              DIRECTLINK_SCOPE_INTRA_FLEET));
        ASSERT(open_and_hello(3, NS_NAT_NONE, NS_NAT_PORT_RESTRICTED,
                              DIRECTLINK_SCOPE_INTER_FLEET));
        ASSERT(open_and_hello(4, NS_NAT_SYMMETRIC, NS_NAT_FULL_CONE,
                              DIRECTLINK_SCOPE_INTRA_FLEET));
    } TEST_END;
    return failures;
}

static int dlc_case_nat_models_2(void)
{
    int failures = 0;
    TEST_CASE("channel: 20% loss still opens and carries data") {
        for (uint64_t seed = 1; seed <= 6; seed++) {
            static struct world w;
            world_init(&w, seed, NS_NAT_PORT_RESTRICTED, NS_NAT_FULL_CONE);
            w.net.loss_ppm = 200000;
            ASSERT_EQ(open_both(&w, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22, 0x22, true),
                      DIRECTLINK_CHANNEL_OK);
            run_until_settled(&w);
            ASSERT(both_open(&w));
        }
    } TEST_END;
    return failures;
}

static int dlc_case_nat_models_3(void)
{
    int failures = 0;
    TEST_CASE("channel: two symmetric NATs fall back and refuse data") {
        static struct world w;
        world_init(&w, 5, NS_NAT_SYMMETRIC, NS_NAT_SYMMETRIC);
        ASSERT_EQ(open_both(&w, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22, 0x22, true),
                  DIRECTLINK_CHANNEL_OK);
        run_until_settled(&w);
        ASSERT_EQ(directlink_channel_state(&w.ch[0]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT_EQ(directlink_channel_state(&w.ch[1]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT_EQ(directlink_channel_send(&w.ch[0], (const uint8_t *)"x", 1),
                  DIRECTLINK_CHANNEL_NOT_OPEN);
    } TEST_END;
    return failures;
}

/* ── pairing secret on the wire ──────────────────────────────────────── */

static int dlc_case_psk(void)
{
    int failures = 0;
    TEST_CASE("channel: a wrong pairing secret never opens a path") {
        static struct world w;
        world_init(&w, 8, NS_NAT_FULL_CONE, NS_NAT_FULL_CONE);
        ASSERT_EQ(open_both(&w, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22, 0x23, true),
                  DIRECTLINK_CHANNEL_OK);
        run_until_settled(&w);
        ASSERT_EQ(directlink_channel_state(&w.ch[0]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT_EQ(directlink_channel_state(&w.ch[1]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT(w.ch[0].punch.stats.dropped_mac > 0);
    } TEST_END;
    return failures;
}

static int dlc_case_psk_2(void)
{
    int failures = 0;
    TEST_CASE("channel: a wrong pairing secret fails the address confirmation") {
        static struct world w;
        world_init(&w, 9, NS_NAT_NONE, NS_NAT_NONE);
        ASSERT_EQ(open_both(&w, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22, 0x23, false),
                  DIRECTLINK_CHANNEL_OK);
        run_until_settled(&w);
        ASSERT_EQ(directlink_channel_state(&w.ch[0]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT_EQ(directlink_channel_state(&w.ch[1]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT_EQ(w.sink[0].count + w.sink[1].count, (uint32_t)0);
    } TEST_END;
    return failures;
}

static int dlc_case_psk_3(void)
{
    int failures = 0;
    TEST_CASE("channel: intra_fleet without a pairing secret does not open") {
        static struct world w;
        world_init(&w, 10, NS_NAT_NONE, NS_NAT_NONE);
        ASSERT_EQ(open_both(&w, DIRECTLINK_SCOPE_INTRA_FLEET, 0, 0, true),
                  DIRECTLINK_CHANNEL_NO_PSK);
        ASSERT_EQ(directlink_channel_state(&w.ch[0]), DIRECTLINK_CHANNEL_CLOSED);
        ASSERT_EQ(open_both(&w, DIRECTLINK_SCOPE_INTER_FLEET, 0, 0, true),
                  DIRECTLINK_CHANNEL_OK);
    } TEST_END;
    return failures;
}

/* ── hostile and lossy datagram paths ────────────────────────────────── */

static void open_known(struct world *w, uint64_t seed)
{
    world_init(w, seed, NS_NAT_NONE, NS_NAT_NONE);
    (void)open_both(w, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22, 0x22, false);
    run_until_settled(w);
}

static int dlc_case_hostile(void)
{
    int failures = 0;
    TEST_CASE("channel: a datagram from another address is dropped") {
        static struct world w;
        open_known(&w, 11);
        ASSERT(both_open(&w));
        w.tap[0].mode = TAP_FORGE_FROM_THIRD;
        ASSERT_EQ(directlink_channel_send(&w.ch[0], (const uint8_t *)"hello", 5),
                  DIRECTLINK_CHANNEL_OK);
        run_for(&w, 100);
        ASSERT_EQ(w.sink[1].count, (uint32_t)1);
        ASSERT_EQ(w.ch[1].stats.dropped_source, (uint32_t)1);
    } TEST_END;
    return failures;
}

static int dlc_case_hostile_2(void)
{
    int failures = 0;
    TEST_CASE("channel: a replayed datagram is delivered once") {
        static struct world w;
        open_known(&w, 12);
        w.tap[0].mode = TAP_REPLAY;
        ASSERT_EQ(directlink_channel_send(&w.ch[0], (const uint8_t *)"hello", 5),
                  DIRECTLINK_CHANNEL_OK);
        run_for(&w, 100);
        ASSERT_EQ(w.sink[1].count, (uint32_t)1);
        ASSERT_EQ(w.ch[1].link.stats.dropped_old, (uint64_t)1);
    } TEST_END;
    return failures;
}

static int dlc_case_hostile_3(void)
{
    int failures = 0;
    TEST_CASE("channel: reordered datagrams are all delivered") {
        static struct world w;
        open_known(&w, 13);
        w.tap[0].mode = TAP_HOLD;
        for (uint8_t i = 0; i < 4; i++)
            ASSERT_EQ(directlink_channel_send(&w.ch[0], &i, 1), DIRECTLINK_CHANNEL_OK);
        tap_flush_reversed(&w.tap[0]);
        run_for(&w, 100);
        ASSERT_EQ(w.sink[1].count, (uint32_t)4);
        ASSERT_EQ((int)w.sink[1].order[0], 3);
        ASSERT_EQ((int)w.sink[1].order[3], 0);
    } TEST_END;
    return failures;
}

static int dlc_case_hostile_4(void)
{
    int failures = 0;
    TEST_CASE("channel: after close nothing is sent or delivered") {
        static struct world w;
        open_known(&w, 14);
        directlink_channel_close(&w.ch[1]);
        ASSERT_EQ(directlink_channel_send(&w.ch[0], (const uint8_t *)"hello", 5),
                  DIRECTLINK_CHANNEL_OK);
        run_for(&w, 100);
        ASSERT_EQ(w.sink[1].count, (uint32_t)0);
        ASSERT_EQ(directlink_channel_send(&w.ch[1], (const uint8_t *)"x", 1),
                  DIRECTLINK_CHANNEL_NOT_OPEN);
        directlink_channel_close(&w.ch[1]);
    } TEST_END;
    return failures;
}

static int dlc_case_limits(void)
{
    int failures = 0;
    TEST_CASE("channel: payload cap, rekey limit and no data before confirmation") {
        static struct world w;
        open_known(&w, 15);
        uint8_t big[DIRECTLINK_CHANNEL_MAX_PAYLOAD + 1] = {0};
        ASSERT_EQ(directlink_channel_send(&w.ch[0], big, sizeof big),
                  DIRECTLINK_CHANNEL_TOO_LARGE);
        w.ch[0].link.send_seq = DIRECTLINK_CHANNEL_REKEY_DATAGRAMS - 1u;
        ASSERT_EQ(directlink_channel_send(&w.ch[0], big, 1), DIRECTLINK_CHANNEL_OK);
        ASSERT_EQ(directlink_channel_send(&w.ch[0], big, 1), DIRECTLINK_CHANNEL_REKEY);
        static struct world v;
        world_init(&v, 16, NS_NAT_NONE, NS_NAT_NONE);
        (void)open_both(&v, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22, 0x22, false);
        ASSERT_EQ(directlink_channel_state(&v.ch[0]), DIRECTLINK_CHANNEL_CONFIRMING);
        ASSERT_EQ(directlink_channel_send(&v.ch[0], big, 1), DIRECTLINK_CHANNEL_NOT_OPEN);
    } TEST_END;
    return failures;
}

/* ── single use, address policy, liveness ────────────────────────────── */

static bool all_zero_bytes(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++)
        acc |= p[i];
    return acc == 0;
}

static int dlc_case_single_use(void)
{
    int failures = 0;
    TEST_CASE("channel: open consumes the secrets; reopening with them is refused") {
        static struct world w;
        world_init(&w, 20, NS_NAT_NONE, NS_NAT_NONE);
        struct directlink_channel_config cfg =
            make_cfg(&w, 0, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22);
        ASSERT_EQ(directlink_channel_open_at(&w.ch[0], &cfg, &w.host[1]),
                  DIRECTLINK_CHANNEL_OK);
        ASSERT(all_zero_bytes(w.hs[0], 32));
        ASSERT(all_zero_bytes(cfg.secrets.psk, 32));
        ASSERT(all_zero_bytes(w.ch[0].material, 32)); /* destroyed once the session has its keys */
        directlink_channel_close(&w.ch[0]);
        ASSERT_EQ(directlink_channel_open_at(&w.ch[0], &cfg, &w.host[1]),
                  DIRECTLINK_CHANNEL_SECRET_USED);
        ASSERT_EQ(directlink_channel_state(&w.ch[0]), DIRECTLINK_CHANNEL_CLOSED);
        ASSERT_STR_EQ(directlink_channel_status_label(DIRECTLINK_CHANNEL_SECRET_USED),
                      "secret_consumed");
        ASSERT_EQ(directlink_channel_open(&w.ch[0], &cfg), DIRECTLINK_CHANNEL_SECRET_USED);
    } TEST_END;
    return failures;
}

static int dlc_case_wipe_on_failure(void)
{
    int failures = 0;
    TEST_CASE("channel: secrets are wiped on a failed open too") {
        static struct world w;
        world_init(&w, 21, NS_NAT_NONE, NS_NAT_NONE);
        struct directlink_channel_config cfg =
            make_cfg(&w, 0, DIRECTLINK_SCOPE_INTER_FLEET, 0x22);
        struct directlink_addr loop = ns_ip4(127, 0, 0, 1, 5000);
        ASSERT_EQ(directlink_channel_open_at(&w.ch[0], &cfg, &loop),
                  DIRECTLINK_CHANNEL_ADDRESS);
        ASSERT(all_zero_bytes(w.hs[0], 32));
        ASSERT(all_zero_bytes(cfg.secrets.psk, 32));
        ASSERT_EQ(directlink_channel_state(&w.ch[0]), DIRECTLINK_CHANNEL_CLOSED);
        struct directlink_channel_config bad =
            make_cfg(&w, 0, DIRECTLINK_SCOPE_INTRA_FLEET, 0);
        ASSERT_EQ(directlink_channel_open(&w.ch[0], &bad), DIRECTLINK_CHANNEL_NO_PSK);
        ASSERT(all_zero_bytes(w.hs[0], 32));
        struct directlink_channel zeroed;
        memset(&zeroed, 0, sizeof zeroed);
        directlink_channel_close(&zeroed);
        ASSERT_EQ(directlink_channel_state(&zeroed), DIRECTLINK_CHANNEL_CLOSED);
    } TEST_END;
    return failures;
}

static enum directlink_channel_status try_at(struct world *w,
                                             enum directlink_scope scope,
                                             bool loopback,
                                             struct directlink_addr at)
{
    struct directlink_channel_config cfg = make_cfg(w, 0, scope, 0x22);
    cfg.allow_loopback = loopback;
    enum directlink_channel_status st = directlink_channel_open_at(&w->ch[0], &cfg, &at);
    directlink_channel_close(&w->ch[0]);
    return st;
}

static int dlc_case_address_policy(void)
{
    int failures = 0;
    TEST_CASE("channel: open_at applies the punch layer's address classes") {
        static struct world w;
        world_init(&w, 22, NS_NAT_NONE, NS_NAT_NONE);
        const enum directlink_scope intra = DIRECTLINK_SCOPE_INTRA_FLEET;
        const enum directlink_scope inter = DIRECTLINK_SCOPE_INTER_FLEET;
        ASSERT_EQ(try_at(&w, inter, false, ns_ip4(45, 10, 100, 9, 5000)), DIRECTLINK_CHANNEL_OK);
        ASSERT_EQ(try_at(&w, inter, false, ns_ip4(127, 0, 0, 1, 5000)), DIRECTLINK_CHANNEL_ADDRESS);
        ASSERT_EQ(try_at(&w, intra, false, ns_ip4(127, 0, 0, 1, 5000)), DIRECTLINK_CHANNEL_ADDRESS);
        ASSERT_EQ(try_at(&w, intra, true, ns_ip4(127, 0, 0, 1, 5000)), DIRECTLINK_CHANNEL_OK);
        ASSERT_EQ(try_at(&w, intra, false, ns_ip4(10, 0, 0, 5, 5000)), DIRECTLINK_CHANNEL_OK);
        ASSERT_EQ(try_at(&w, inter, false, ns_ip4(10, 0, 0, 5, 5000)), DIRECTLINK_CHANNEL_ADDRESS);
        ASSERT_EQ(try_at(&w, intra, true, ns_ip4(0, 0, 0, 0, 5000)), DIRECTLINK_CHANNEL_ADDRESS);
        ASSERT_EQ(try_at(&w, intra, true, ns_ip4(224, 0, 0, 1, 5000)), DIRECTLINK_CHANNEL_ADDRESS);
        ASSERT(try_at(&w, intra, true, ns_ip4(45, 10, 100, 9, 0)) != DIRECTLINK_CHANNEL_OK);
    } TEST_END;
    return failures;
}

static int dlc_case_liveness(void)
{
    int failures = 0;
    TEST_CASE("channel: an idle OPEN channel stays up on keepalives") {
        static struct world w;
        world_init(&w, 23, NS_NAT_NONE, NS_NAT_NONE);
        w.keepalive_ms = 200;
        (void)open_both(&w, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22, 0x22, false);
        run_until_settled(&w);
        ASSERT(both_open(&w));
        run_for(&w, 3000);
        ASSERT(both_open(&w));
        ASSERT(w.ch[0].link.stats.pings_sent >= 10);
    } TEST_END;
    return failures;
}

static int dlc_case_rebinding(void)
{
    int failures = 0;
    TEST_CASE("channel: a NAT rebinding mid-session ends in fallback") {
        static struct world w;
        world_init(&w, 24, NS_NAT_FULL_CONE, NS_NAT_FULL_CONE);
        w.keepalive_ms = 200;
        ASSERT_EQ(open_both(&w, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22, 0x22, true),
                  DIRECTLINK_CHANNEL_OK);
        run_until_settled(&w);
        ASSERT(both_open(&w));
        /* The NAT forgets B's mapping: B is next seen on a fresh port. */
        struct ns_node *b = &w.net.node[w.tap[1].end.node];
        for (int i = 0; i < NS_MAPS; i++)
            b->map[i].used = false;
        ASSERT_EQ(directlink_channel_send(&w.ch[1], (const uint8_t *)"x", 1), DIRECTLINK_CHANNEL_OK);
        run_for(&w, 1500);
        ASSERT_EQ(directlink_channel_state(&w.ch[0]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT_EQ(directlink_channel_state(&w.ch[1]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT(w.ch[0].stats.dropped_source > 0); /* the new source is not accepted */
        ASSERT_EQ(w.ch[0].stats.path_lost, (uint32_t)1);
        ASSERT_EQ(directlink_channel_send(&w.ch[0], (const uint8_t *)"x", 1), DIRECTLINK_CHANNEL_NOT_OPEN);
        ASSERT(all_zero_bytes(w.ch[0].material, 32));
        ASSERT(all_zero_bytes(w.ch[0].punch.cfg.key, 32));
    } TEST_END;
    return failures;
}

static int dlc_case_same_role(void)
{
    int failures = 0;
    TEST_CASE("channel: two ends claiming the same role never open") {
        static struct world w;
        world_init(&w, 25, NS_NAT_NONE, NS_NAT_NONE);
        for (int i = 0; i < 2; i++) {
            struct directlink_channel_config cfg =
                make_cfg(&w, i, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22);
            cfg.initiator = true;
            ASSERT_EQ(directlink_channel_open_at(&w.ch[i], &cfg, &w.host[1 - i]),
                      DIRECTLINK_CHANNEL_OK);
        }
        run_until_settled(&w);
        ASSERT_EQ(directlink_channel_state(&w.ch[0]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT_EQ(directlink_channel_state(&w.ch[1]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT(w.ch[0].link.stats.dropped_auth + w.ch[0].link.stats.dropped_malformed > 0);
    } TEST_END;
    return failures;
}

static int over_recv(void *ctx, void *data, size_t cap, uint8_t addr[4],
                     uint16_t *port)
{
    int *calls = ctx;
    (void)data;
    memset(addr, 0, 4);
    *port = 1;
    return (*calls)++ == 0 ? (int)cap + 500 : 0;
}

static int over_send(void *ctx, const uint8_t addr[4], uint16_t port,
                     const void *data, size_t len)
{
    (void)ctx; (void)addr; (void)port; (void)data;
    return (int)len;
}

static int dlc_case_overreporting_seam(void)
{
    int failures = 0;
    TEST_CASE("channel: a seam reporting more than the buffer is ignored") {
        static struct world w;
        world_init(&w, 26, NS_NAT_NONE, NS_NAT_NONE);
        int calls = 0;
        struct directlink_channel_config cfg =
            make_cfg(&w, 0, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22);
        cfg.net = (struct gamelink_ops){.send = over_send, .recv = over_recv, .ctx = &calls};
        ASSERT_EQ(directlink_channel_open_at(&w.ch[0], &cfg, &w.host[1]), DIRECTLINK_CHANNEL_OK);
        ASSERT_EQ((int)directlink_channel_poll(&w.ch[0], sink_collect, &w.sink[0]), 0);
        ASSERT_EQ(w.ch[0].stats.dropped_early, (uint32_t)1);
    } TEST_END;
    return failures;
}

static bool dlc_consent_flag(void *ctx)
{
    return *(const bool *)ctx;
}

static int dlc_count_send(void *ctx, const uint8_t addr[4], uint16_t port,
                          const void *data, size_t len)
{
    uint32_t *sent = (uint32_t *)ctx;
    (void)addr;
    (void)port;
    (void)data;
    (*sent)++;
    return (int)len;
}

static int dlc_count_recv(void *ctx, void *data, size_t cap, uint8_t addr[4],
                          uint16_t *port)
{
    (void)ctx;
    (void)data;
    (void)cap;
    (void)addr;
    (void)port;
    return 0;
}

static int dlc_case_onion_only_and_consent(void)
{
    int failures = 0;
    TEST_CASE("channel: onlynet=onion and missing/revoked consent refuse with 0 egress") {
        static struct world w;
        struct directlink_policy policy;
        struct directlink_peer peer;
        memset(&peer, 0, sizeof peer);
        peer.scope = DIRECTLINK_SCOPE_INTRA_FLEET;
        peer.paired = true;

        /* 1. Missing consent (default off policy) and onion-only both refuse
         *    open & open_at, wipe secrets, and emit 0 datagrams. */
        world_init(&w, 27, NS_NAT_NONE, NS_NAT_NONE);
        uint32_t sent = 0;
        directlink_policy_default(&policy);
        struct directlink_channel_config cfg =
            make_cfg(&w, 0, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22);
        cfg.net = (struct gamelink_ops){.send = dlc_count_send, .recv = dlc_count_recv, .ctx = &sent};
        cfg.policy = &policy;
        cfg.peer = &peer;
        ASSERT_EQ(directlink_channel_open(&w.ch[0], &cfg),
                  DIRECTLINK_CHANNEL_POLICY_REFUSED);
        ASSERT_EQ(sent, (uint32_t)0);
        ASSERT_EQ(directlink_channel_state(&w.ch[0]), DIRECTLINK_CHANNEL_CLOSED);
        ASSERT_STR_EQ(
            directlink_channel_status_label(DIRECTLINK_CHANNEL_POLICY_REFUSED),
            "policy_refused");

        policy.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] =
            DIRECTLINK_SETTING_DIRECT_ALLOWED;
        netbase_set_onlynet_onion(true);
        cfg = make_cfg(&w, 0, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22);
        cfg.net = (struct gamelink_ops){.send = dlc_count_send, .recv = dlc_count_recv, .ctx = &sent};
        cfg.policy = &policy;
        cfg.peer = &peer;
        ASSERT_EQ(directlink_channel_open_at(&w.ch[0], &cfg, &w.host[1]),
                  DIRECTLINK_CHANNEL_POLICY_REFUSED);
        ASSERT_EQ(sent, (uint32_t)0);
        ASSERT_EQ(directlink_channel_state(&w.ch[0]), DIRECTLINK_CHANNEL_CLOSED);

        /* 2. Mid-session -onlynet=onion flip halts an OPEN channel with 0 egress. */
        netbase_set_onlynet_onion(false);
        world_init(&w, 28, NS_NAT_NONE, NS_NAT_NONE);
        for (int i = 0; i < 2; i++) {
            cfg = make_cfg(&w, i, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22);
            cfg.policy = &policy;
            cfg.peer = &peer;
            ASSERT_EQ(directlink_channel_open_at(&w.ch[i], &cfg, &w.host[1 - i]),
                      DIRECTLINK_CHANNEL_OK);
        }
        run_until_settled(&w);
        ASSERT(both_open(&w));
        uint8_t msg[4] = {0xDE, 0xAD, 0xBE, 0xEF};
        ASSERT_EQ(directlink_channel_send(&w.ch[0], msg, sizeof msg),
                  DIRECTLINK_CHANNEL_OK);
        run_for(&w, 100);
        ASSERT_EQ(w.sink[1].count, (size_t)1);

        uint64_t egress_before = w.ch[0].link.stats.sent + w.ch[1].link.stats.sent;
        netbase_set_onlynet_onion(true);
        ASSERT_EQ(directlink_channel_send(&w.ch[0], msg, sizeof msg),
                  DIRECTLINK_CHANNEL_POLICY_REFUSED);
        ASSERT_EQ(directlink_channel_state(&w.ch[0]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT(!w.ch[0].link.open);
        run_for(&w, w.ch[1].keepalive_ms * 2);
        ASSERT_EQ(directlink_channel_state(&w.ch[1]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT(!w.ch[1].link.open);
        ASSERT_EQ(w.ch[0].link.stats.sent + w.ch[1].link.stats.sent,
                  egress_before);

        /* 3. Mid-session consent revocation (enforce_policy + dynamic callback)
         *    halts OPEN channels immediately with 0 further egress. */
        netbase_set_onlynet_onion(false);
        world_init(&w, 29, NS_NAT_NONE, NS_NAT_NONE);
        bool consent = true;
        for (int i = 0; i < 2; i++) {
            cfg = make_cfg(&w, i, DIRECTLINK_SCOPE_INTRA_FLEET, 0x22);
            cfg.policy = &policy;
            cfg.peer = &peer;
            cfg.direct_allowed = dlc_consent_flag;
            cfg.direct_allowed_ctx = &consent;
            ASSERT_EQ(directlink_channel_open_at(&w.ch[i], &cfg, &w.host[1 - i]),
                      DIRECTLINK_CHANNEL_OK);
        }
        run_until_settled(&w);
        ASSERT(both_open(&w));
        egress_before = w.ch[0].link.stats.sent + w.ch[1].link.stats.sent;
        policy.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] =
            DIRECTLINK_SETTING_OFF;
        ASSERT(!directlink_channel_enforce_policy(&w.ch[0], &policy, &peer));
        ASSERT_EQ(directlink_channel_state(&w.ch[0]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT(!w.ch[0].link.open);
        consent = false;
        ASSERT_EQ(directlink_channel_send(&w.ch[1], msg, sizeof msg),
                  DIRECTLINK_CHANNEL_POLICY_REFUSED);
        ASSERT_EQ(directlink_channel_state(&w.ch[1]), DIRECTLINK_CHANNEL_FALLBACK);
        ASSERT(!w.ch[1].link.open);
        run_for(&w, w.ch[1].keepalive_ms * 2);
        ASSERT_EQ(w.ch[0].link.stats.sent + w.ch[1].link.stats.sent,
                  egress_before);
    } TEST_END;
    netbase_set_onlynet_onion(false);
    return failures;
}

/* Slice 3 deterministic tests. */

static bool open_recovery_world_budget(struct world *w, struct recovery_pipe pipe[2],
                                uint8_t psk, enum gamelink_fec_mode fec, uint64_t peer_id)
{
    world_init(w, 50, NS_NAT_NONE, NS_NAT_NONE);
    memset(pipe, 0, 2 * sizeof *pipe);
    for (int i = 0; i < 2; i++) {
        pipe[i].peer = &pipe[1 - i];
        pipe[i].remote = w->host[1 - i];
        w->tap[i].pipe = &pipe[i];
        struct directlink_channel_config cfg = make_cfg(w, i, DIRECTLINK_SCOPE_INTRA_FLEET, psk);
        cfg.recovery = (struct directlink_recovery_config){
            .enabled = true, .key_epoch = 1, .max_fec = fec,
        };
        if (peer_id)
            boot_mesh_buffer_budget_bind_gamelink(&cfg.recovery, peer_id + (uint64_t)i);
        if (directlink_channel_open_at(&w->ch[i], &cfg, &w->host[1 - i]) != DIRECTLINK_CHANNEL_OK)
            return false;
    }
    run_until_settled(w);
    run_for(w, 200);
    return both_open(w);
}

static bool open_recovery_world(struct world *w, struct recovery_pipe pipe[2],
                                uint8_t psk, enum gamelink_fec_mode fec)
{
    return open_recovery_world_budget(w, pipe, psk, fec, 0);
}

static int dlc_case_recovery_budget(void)
{
    int failures = 0;
    static struct world w;
    static struct recovery_pipe pipe[2];
    struct boot_mesh_buffer_budget_ref *ref = NULL;
    TEST_CASE("channel v2: node budget charges reliable payload and sent wire until ACK") {
        boot_mesh_buffer_budget_start();
        ref = boot_mesh_buffer_budget_acquire();
        ASSERT(ref != NULL);
        struct mesh_buffer_budget *budget = boot_mesh_buffer_budget_ptr(ref);
        ASSERT(open_recovery_world_budget(&w, pipe, 0x25, GAMELINK_FEC_NONE, 2500));
        struct mesh_buffer_budget_stats base, queued, sent, acked;
        ASSERT(mesh_buffer_budget_stats(budget, &base).ok);
        ASSERT(base.interactive_reserved_bytes > 0u);
        uint8_t msg[100] = {0x42};
        ASSERT_EQ(directlink_channel_enqueue(&w.ch[0], msg, sizeof msg,
            DIRECTLINK_RELIABLE_CONTROL, 0, false), DIRECTLINK_CHANNEL_OK);
        ASSERT(mesh_buffer_budget_stats(budget, &queued).ok);
        ASSERT_EQ(queued.interactive_reserved_bytes, base.interactive_reserved_bytes + sizeof msg);
        ASSERT_EQ(pipe[1].count, 0u);
        (void)directlink_channel_poll(&w.ch[0], sink_collect, &w.sink[0]);
        ASSERT_EQ(pipe[1].count, 1u);
        size_t wire = pipe[1].queue[pipe[1].head].len;
        ASSERT(mesh_buffer_budget_stats(budget, &sent).ok);
        ASSERT_EQ(sent.interactive_reserved_bytes, queued.interactive_reserved_bytes + wire);
        ASSERT_EQ(sent.bulk_reserved_bytes, base.bulk_reserved_bytes);
        run_for(&w, 200);
        ASSERT_EQ(w.sink[1].count, 1u);
        ASSERT(mesh_buffer_budget_stats(budget, &acked).ok);
        ASSERT_EQ(acked.interactive_reserved_bytes, base.interactive_reserved_bytes);
        ASSERT_EQ(acked.bulk_reserved_bytes, base.bulk_reserved_bytes);
        for (size_t i = 0; i < 2; i++)
            directlink_channel_close(&w.ch[i]);
        ASSERT(mesh_buffer_budget_stats(budget, &acked).ok);
        ASSERT_EQ(acked.interactive_reserved_bytes, 0u);
        ASSERT_EQ(acked.bulk_reserved_bytes, 0u);
        ASSERT_EQ(acked.active_leases, 0u);
    } TEST_END;
    for (size_t i = 0; i < 2; i++)
        directlink_channel_close(&w.ch[i]);
    boot_mesh_buffer_budget_release(&ref);
    if (!boot_mesh_buffer_budget_stop())
        failures++;
    return failures;
}

static int dlc_case_recovery_rtt(void)
{
    int failures = 0;
    TEST_CASE("recovery: RFC 9002 erratum 7539 and ACK delay bounds") {
        struct gamelink_rtt rtt = {.max_ack_delay = 50};
        gamelink_rtt_sample(&rtt, 200, 100);
        ASSERT_EQ(rtt.min_rtt, 200u);
        ASSERT_EQ(rtt.smoothed_rtt, 200u);
        ASSERT_EQ(rtt.rttvar, 100u);
        gamelink_rtt_sample(&rtt, 280, 0);
        ASSERT_EQ(rtt.latest_rtt, 280u);
        ASSERT_EQ(rtt.rttvar, 95u);
        ASSERT_EQ(rtt.smoothed_rtt, 210u);
        gamelink_rtt_sample(&rtt, 300, 100);
        ASSERT_EQ(rtt.smoothed_rtt, 215u);
        ASSERT_EQ(rtt.rttvar, 81u);
        gamelink_rtt_sample(&rtt, 210, 50);
        ASSERT_EQ(rtt.smoothed_rtt, 214u);
        gamelink_rtt_sample(&rtt, 150, 50);
        ASSERT_EQ(rtt.min_rtt, 150u);
        ASSERT_EQ(rtt.smoothed_rtt, 206u);

        struct gamelink_rtt spike = {.max_ack_delay = 25000};
        gamelink_rtt_sample(&spike, 40000, 30000);
        ASSERT_EQ(spike.smoothed_rtt, 40000u);
        gamelink_rtt_sample(&spike, 200000, UINT64_MAX - 1);
        ASSERT_EQ(spike.min_rtt, 40000u);
        ASSERT_EQ(spike.smoothed_rtt, 56875u);
        ASSERT_EQ(spike.rttvar, 48750u);
    } TEST_END;
    return failures;
}

static int dlc_case_recovery_loss(void)
{
    int failures = 0;
    TEST_CASE("recovery: ACK thresholds, PTO backoff and NewReno epochs") {
        struct gamelink_recovery r;
        gamelink_recovery_init(&r, 3, 1200, 100, 0);
        gamelink_recovery_sent(&r, 0, 0, 1000, true, false, 1);
        ASSERT(!gamelink_recovery_pto_due(&r, 999099));
        ASSERT(gamelink_recovery_pto_due(&r, 999100));
        gamelink_recovery_detect(&r, 999100, NULL, NULL);
        ASSERT_EQ(r.sent[0].state, GAMELINK_SENT_PENDING);
        gamelink_recovery_pto_sent(&r);
        ASSERT_EQ(gamelink_recovery_pto(&r), 1998200u);

        for (uint64_t pn = 1; pn <= 3; pn++)
            gamelink_recovery_sent(&r, pn, pn * 100, 1000, true, false, pn + 1);
        struct gamelink_ack_range a = {3, 3};
        gamelink_recovery_ack(&r, &a, 1, 500, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.pto_count, 0u);
        ASSERT_EQ(r.sent[0].state, GAMELINK_SENT_LOST);
        ASSERT_EQ(r.sent[1].state, GAMELINK_SENT_PENDING);
        ASSERT_EQ(r.loss_time_us, 1100u);
        ASSERT_EQ(r.cwnd, 6500u);
        gamelink_recovery_detect(&r, 1099, NULL, NULL);
        ASSERT_EQ(r.sent[1].state, GAMELINK_SENT_PENDING);
        gamelink_recovery_detect(&r, 1100, NULL, NULL);
        ASSERT_EQ(r.sent[1].state, GAMELINK_SENT_LOST);
        ASSERT_EQ(r.cwnd, 6500u);
        gamelink_recovery_sent(&r, 4, 1101, 1000, true, false, 5);
        a = (struct gamelink_ack_range){4, 4};
        gamelink_recovery_ack(&r, &a, 1, 1301, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.cwnd, 6684u);
        ASSERT_EQ(r.in_flight, 0u);

        gamelink_recovery_init(&r, 3, 1200, 0, 0);
        gamelink_recovery_sent(&r, 0, 0, 1000, true, false, 1);
        gamelink_recovery_sent(&r, GAMELINK_SENT_HISTORY, 100, 100, false, false, 0);
        const struct gamelink_ack_range wrap[] = {{GAMELINK_SENT_HISTORY, GAMELINK_SENT_HISTORY}, {0, 0}};
        gamelink_recovery_ack(&r, wrap, 2, 200, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.in_flight, 0u);
        ASSERT_EQ(r.sent[0].state, GAMELINK_SENT_ACKED);
        gamelink_recovery_init(&r, 3, 1200, 0, 0);
        gamelink_recovery_sent(&r, 0, 0, 1000, true, false, 1);
        gamelink_recovery_sent(&r, GAMELINK_SENT_HISTORY, 100, 100, false, false, 0);
        gamelink_recovery_ack(&r, wrap, 1, 200, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.in_flight, 0u);
        ASSERT_EQ(r.sent[0].state, GAMELINK_SENT_LOST);
        ASSERT(!r.rtt.sampled);

        gamelink_recovery_init(&r, 3, 1200, 0, 0);
        gamelink_recovery_sent(&r, 0, 0, 100, true, false, 0);
        a = (struct gamelink_ack_range){0, 0};
        gamelink_recovery_ack(&r, &a, 1, 1000, 0, NULL, NULL, NULL);
        gamelink_recovery_sent(&r, 1, 2000, 1000, true, false, 1);
        gamelink_recovery_sent(&r, 2, 6000, 1000, true, false, 2);
        gamelink_recovery_sent(&r, 3, 12000, 1000, true, false, 3);
        gamelink_recovery_sent(&r, 4, 13000, 100, true, false, 4);
        a = (struct gamelink_ack_range){4, 4};
        gamelink_recovery_ack(&r, &a, 1, 14000, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.cwnd, 2400u);
        ASSERT_EQ(r.ssthresh, 2400u);
    } TEST_END;
    return failures;
}

static int dlc_case_recovery_reordering(void)
{
    int failures = 0;
    TEST_CASE("recovery: late ACKs temporarily tolerate one extra burst, never extra time") {
        struct gamelink_recovery r;
        gamelink_recovery_init(&r, 1, 1200, 0, 0);
        for (unsigned i = 0; i < 4; i++)
            gamelink_recovery_sent(&r, i, 0, 100, true, false, i + 1);
        struct gamelink_ack_range a = {1, 3};
        gamelink_recovery_ack(&r, &a, 1, 40000, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.sent[0].state, GAMELINK_SENT_LOST);
        ASSERT_EQ(r.reorder_acks_left, 0u);
        uint64_t window = r.cwnd;
        a = (struct gamelink_ack_range){0, 0};
        gamelink_recovery_ack(&r, &a, 1, 41000, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.reorder_acks_left, 64u);
        ASSERT_EQ(r.cwnd, window);
        ASSERT_EQ(r.in_flight, 0u);

        for (unsigned i = 4; i < 8; i++)
            gamelink_recovery_sent(&r, i, 50000, 100, true, false, i + 1);
        a = (struct gamelink_ack_range){5, 7};
        gamelink_recovery_ack(&r, &a, 1, 90000, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.sent[4].state, GAMELINK_SENT_PENDING);
        ASSERT_EQ(r.reorder_acks_left, 63u);
        a = (struct gamelink_ack_range){0, 0};
        for (unsigned i = 0; i < 128; i++)
            gamelink_recovery_ack(&r, &a, 1, 90000, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.reorder_acks_left, 63u);
        uint64_t due = r.loss_time_us;
        ASSERT(due > 90000 && due < 96000);
        gamelink_recovery_detect(&r, due - 1, NULL, NULL);
        ASSERT_EQ(r.sent[4].state, GAMELINK_SENT_PENDING);
        gamelink_recovery_detect(&r, due, NULL, NULL);
        ASSERT_EQ(r.sent[4].state, GAMELINK_SENT_LOST);

        for (unsigned i = 8; i <= 14; i++)
            gamelink_recovery_sent(&r, i, 100000, 100, true, false, i + 1);
        a = (struct gamelink_ack_range){9, 14};
        gamelink_recovery_ack(&r, &a, 1, 140000, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.sent[8].state, GAMELINK_SENT_LOST);
        ASSERT_EQ(r.reorder_acks_left, 62u);
        /* Fresh late evidence refreshes the window. Replaying either gap cannot. */
        a = (struct gamelink_ack_range){4, 4};
        gamelink_recovery_ack(&r, &a, 1, 141000, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.reorder_acks_left, 64u);
        for (unsigned i = 15; i < 79; i++) {
            gamelink_recovery_sent(&r, i, 150000 + i * 50000u, 100, true, false, i + 1);
            a = (struct gamelink_ack_range){i, i};
            gamelink_recovery_ack(&r, &a, 1, 190000 + i * 50000u, 0, NULL, NULL, NULL);
            a = (struct gamelink_ack_range){0, 4};
            gamelink_recovery_ack(&r, &a, 1, 191000 + i * 50000u, 0, NULL, NULL, NULL);
            ASSERT_EQ(r.reorder_acks_left, 78u - i);
        }
        ASSERT_EQ(r.reorder_acks_left, 0u);
        ASSERT_EQ(r.in_flight, 0u);
    } TEST_END;
    return failures;
}

static int dlc_case_recovery_edges(void)
{
    int failures = 0;
    TEST_CASE("recovery: ordered ACKs and the last usable packet numbers") {
        struct gamelink_recovery r;
        gamelink_recovery_init(&r, 1, 1200, 0, 0);
        for (unsigned i = 0; i < 80; i++) {
            uint64_t now = i * 50000u;
            gamelink_recovery_sent(&r, i, now, 100, true, false, i + 1);
            struct gamelink_ack_range ordered = {i, i};
            gamelink_recovery_ack(&r, &ordered, 1, now + 40000, 0, NULL, NULL, NULL);
            ASSERT_EQ(r.reorder_acks_left, 0u);
            ASSERT_EQ(r.in_flight, 0u);
        }

        const uint64_t first = UINT64_MAX - 4;
        for (unsigned i = 0; i < 4; i++)
            gamelink_recovery_sent(&r, first + i, 4000000, 100, true, false, i + 1);
        ASSERT(!gamelink_recovery_can_send(&r, UINT64_MAX, 4040000, 100, true, false));
        ASSERT(!gamelink_recovery_can_send(&r, 0, 4040000, 100, true, false));
        struct gamelink_ack_range a = {first + 1, first + 2};
        gamelink_recovery_ack(&r, &a, 1, 4040000, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.sent[first % GAMELINK_SENT_HISTORY].state, GAMELINK_SENT_PENDING);
        ASSERT_EQ(r.in_flight, 200u);
        a = (struct gamelink_ack_range){UINT64_MAX, UINT64_MAX};
        gamelink_recovery_ack(&r, &a, 1, 4040000, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.largest_acked, first + 2);
        a = (struct gamelink_ack_range){first + 3, first + 3};
        gamelink_recovery_ack(&r, &a, 1, 4040000, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.largest_acked, UINT64_MAX - 1);
        ASSERT_EQ(r.sent[first % GAMELINK_SENT_HISTORY].state, GAMELINK_SENT_LOST);
        ASSERT_EQ(r.in_flight, 0u);
        ASSERT_EQ(r.reorder_acks_left, 0u);
    } TEST_END;
    return failures;
}

static void dlc_step_ms(struct world *w)
{
    for (unsigned i = 0; i < 2; i++)
        (void)directlink_channel_poll(&w->ch[i], sink_collect, &w->sink[i]);
    ns_advance(&w->net, w->net.now_ms + 1);
}

static int dlc_case_channel_reordered_loss(void)
{
    int failures = 0;
    static struct world w;
    static struct recovery_pipe pipe[2];
    TEST_CASE("channel v2: late authenticated delivery then genuine reliable loss") {
        ASSERT(open_recovery_world(&w, pipe, 0x2a, GAMELINK_FEC_NONE));
        /* Establish a path RTT before pacing the four-packet bursts. */
        const uint8_t warmup = 0;
        ASSERT_EQ(directlink_channel_send(&w.ch[0], &warmup, 1), DIRECTLINK_CHANNEL_OK);
        run_for(&w, 150);
        ASSERT_EQ(w.sink[1].count, 1u);
        ASSERT(w.ch[0].stats.smoothed_rtt_us <= 50000u);
        w.sink[1] = (struct sink){0};
        for (unsigned round = 0; round < 2; round++) {
            /* Hold the first sealed datagram. Only the first round releases it. */
            w.tap[0].drop_application = 1;
            for (unsigned i = 0; i < 4; i++) {
                uint8_t msg[100] = {0};
                msg[sizeof msg - 1] = (uint8_t)(4 * round + i + 1);
                enum directlink_delivery kind = round && !i ?
                    DIRECTLINK_RELIABLE_CONTROL : DIRECTLINK_ONE_SHOT;
                ASSERT_EQ(directlink_channel_enqueue(&w.ch[0], msg, sizeof msg,
                    kind, 0, false), DIRECTLINK_CHANNEL_OK);
            }
            dlc_step_ms(&w);
            struct gamelink_v2_header held;
            ASSERT_EQ(w.tap[0].drop_application, 0u);
            ASSERT(gamelink_wire_v2_parse_header(w.tap[0].held[0], w.tap[0].held_len[0], &held));
            for (unsigned i = 0; i < 35 && !pipe_acks_packet(&pipe[0], held.seq + 3); i++)
                dlc_step_ms(&w);
            ASSERT(pipe_acks_packet(&pipe[0], held.seq + 3));
            ASSERT(!pipe_acks_packet(&pipe[0], held.seq));
            ASSERT_EQ(w.sink[1].count, 4u * round + 3u);
            /* Process the gap ACK before the independent time threshold. */
            for (unsigned i = 0; i < 21 && pipe_acks_packet(&pipe[0], held.seq + 3); i++)
                dlc_step_ms(&w);
            ASSERT(!pipe_acks_packet(&pipe[0], held.seq + 3));
            ASSERT_EQ(w.ch[0].stats.original_losses, 1u);
            if (!round) {
                ASSERT(pipe_send(&pipe[1], w.net.now_ms, w.tap[0].held[0], w.tap[0].held_len[0]));
                run_for(&w, 20);
                ASSERT(pipe_acks_packet(&pipe[0], held.seq));
            }
            run_for(&w, 300);
            ASSERT_EQ(w.ch[0].stats.original_losses, round + 1u);
            ASSERT_EQ(w.sink[1].count, 4u * (round + 1u));
        }
        const uint8_t expected[] = {2, 3, 4, 1, 6, 7, 8, 5};
        ASSERT(memcmp(w.sink[1].order, expected, sizeof expected) == 0);
        ASSERT_EQ(w.ch[1].stats.delivered, 9u);
        ASSERT_EQ(w.ch[0].stats.expired, 0u);
        ASSERT(both_open(&w));
    } TEST_END;
    for (unsigned i = 0; i < 2; i++)
        directlink_channel_close(&w.ch[i]);
    return failures;
}

static int dlc_case_probe_timeouts(void)
{
    int failures = 0;
    TEST_CASE("PMTU: repeated revalidation loss returns to base and rejects stale replies") {
        struct gamelink_pmtu p;
        gamelink_pmtu_init(&p, 9, 1232);
        ASSERT_EQ(gamelink_pmtu_next(&p, 0), 1200u);
        gamelink_pmtu_sent(&p, 0);
        ASSERT(gamelink_pmtu_confirm(&p, 9, p.probe_id, 1200, 1));
        ASSERT_EQ(gamelink_pmtu_next(&p, 1), 1232u);
        gamelink_pmtu_sent(&p, 1);
        ASSERT(gamelink_pmtu_confirm(&p, 9, p.probe_id, 1232, 2));
        uint64_t now = p.due_us;
        for (unsigned attempt = 0; attempt < 3; attempt++) {
            ASSERT_EQ(gamelink_pmtu_next(&p, now), 1232u);
            gamelink_pmtu_sent(&p, now);
            now = p.due_us;
            ASSERT_EQ(gamelink_pmtu_next(&p, now - 1), 0u);
        }
        uint64_t stale = p.probe_id;
        ASSERT_EQ(gamelink_pmtu_next(&p, now), 1200u);
        ASSERT_EQ(p.limit, 1200u);
        gamelink_pmtu_sent(&p, now);
        ASSERT(!gamelink_pmtu_confirm(&p, 9, stale, 1232, now + 1));
        ASSERT(gamelink_pmtu_confirm(&p, 9, p.probe_id, 1200, now + 1));
        ASSERT_EQ(gamelink_pmtu_next(&p, now + 1), 1232u);
    } TEST_END;
    return failures;
}

static int dlc_case_retry_expiry(void)
{
    int failures = 0;
    TEST_CASE("delivery: PTO cannot revive a waiting frame at its deadline") {
        struct gamelink_delivery_queue q = {0};
        uint64_t expired = 0;
        ASSERT(gamelink_delivery_push(&q, NULL, 0, DIRECTLINK_UNTIL_DEADLINE, 200, true));
        q.frames[0].waiting = true;
        ASSERT(!gamelink_delivery_next(&q, 199, 128, false, true, 0, &expired));
        ASSERT(gamelink_delivery_next(&q, 199, 128, true, true, 0, &expired));
        ASSERT(!gamelink_delivery_next(&q, 200, 128, true, true, 0, &expired));
        ASSERT(!gamelink_delivery_next(&q, 201, 128, true, true, 0, &expired));
        ASSERT_EQ(expired, 1u);
    } TEST_END;
    return failures;
}

/* Recovery-only simulation. Each 200 ms period offers a simultaneous burst
 * of 32 frames with a 100 ms lifetime. ACKs return immediately from the
 * receiver. Count only the first on-time arrival of each 64-byte payload. */
struct dlc_trace {
    unsigned latency[100], delivered, retries, blackholes;
};

struct dlc_flight {
    uint64_t pn;
    bool attempted;
    bool sent, done, counted;
};

static void dlc_trace_loss(void *user, const struct gamelink_sent_packet *p)
{
    if (p->pmtu_probe)
        return;
    struct dlc_flight *flight = user;
    struct dlc_flight *f = &flight[(p->frame_id - 1) % 32];
    if (f->sent && f->pn == p->number)
        f->sent = false;
}

struct dlc_round {
    struct dlc_flight flight[32];
    struct { uint64_t number; unsigned due, index; } events[96];
    unsigned n, leg, round;
    bool drop, reorder;
};

static bool dlc_send_burst(struct gamelink_recovery *r, struct dlc_trace *trace,
                           struct dlc_round *b, unsigned ms, uint64_t *pn)
{
    uint64_t now = (b->round * 200u + ms) * 1000u;
    for (unsigned i = 0; i < 32; i++) {
        struct dlc_flight *f = &b->flight[i];
        if (f->sent || f->done)
            continue;
        if (!gamelink_recovery_can_send(r, *pn, now, 128, true, false))
            break;
        if (b->n == 96)
            return false;
        bool drop = !f->attempted && i == 7 && b->drop;
        trace->retries += f->attempted;
        gamelink_recovery_sent(r, *pn, now, 128, true, false, b->round * 32u + i + 1);
        f->pn = (*pn)++;
        f->sent = true;
        f->attempted = true;
        if (drop)
            continue;
        unsigned jitter = b->reorder && i % 6 == 0 ? 4 : 0;
        unsigned arrival = ms + b->leg + jitter;
        b->events[b->n].number = f->pn;
        b->events[b->n].due = arrival + b->leg;
        b->events[b->n++].index = i;
        if (!f->counted && arrival < 100) {
            trace->latency[arrival]++;
            trace->delivered++;
            f->counted = true;
        }
    }
    return true;
}

static struct dlc_trace dlc_simulate(bool reorder, unsigned loss_period)
{
    struct gamelink_recovery r;
    gamelink_recovery_init(&r, 1, 1200, 0, 0);
    struct dlc_trace trace = {0};
    struct gamelink_pmtu path;
    gamelink_pmtu_init(&path, 1, 1232);
    uint64_t probe_due = 0, probe_pn = 0;
    uint64_t pn = 0;
    for (unsigned round = 0; round < 32; round++) {
        struct dlc_round b = {.round = round, .leg = 20 + 2 * (round % 5),
                              .drop = round % loss_period == 0, .reorder = reorder};
        for (unsigned ms = 0; ms < 200; ms++) {
            uint64_t now = (round * 200u + ms) * 1000u;
            if (probe_due && now == probe_due) {
                struct gamelink_ack_range a = {probe_pn, probe_pn};
                gamelink_recovery_ack(&r, &a, 1, now, 0, NULL, dlc_trace_loss, b.flight);
                if (!gamelink_pmtu_confirm(&path, 1, path.probe_id, path.target, now))
                    return (struct dlc_trace){0};
                probe_due = 0;
            }
            for (unsigned i = 0; i < b.n; i++) {
                if (b.events[i].due != ms)
                    continue;
                struct gamelink_ack_range a = {b.events[i].number, b.events[i].number};
                b.flight[b.events[i].index].done = true;
                gamelink_recovery_ack(&r, &a, 1, now, 0, NULL, dlc_trace_loss, b.flight);
            }
            gamelink_recovery_detect(&r, now, dlc_trace_loss, b.flight);
            uint16_t size = gamelink_pmtu_next(&path, now);
            if (size && gamelink_recovery_can_send(&r, pn, now, size, true, false)) {
                gamelink_pmtu_sent(&path, now);
                probe_pn = pn++;
                gamelink_recovery_sent(&r, probe_pn, now, size, true, true, 0);
                if (size > 1200)
                    trace.blackholes++;
                else
                    probe_due = now + b.leg * 2000u;
            }
            if (ms < 100 && !dlc_send_burst(&r, &trace, &b, ms, &pn))
                return (struct dlc_trace){0};
        }
    }
    return trace;
}

static unsigned dlc_percentile(const struct dlc_trace *trace, unsigned pct)
{
    unsigned count = 0;
    for (unsigned ms = 0; ms < 100; ms++) {
        count += trace->latency[ms];
        if (100 * count >= pct * trace->delivered)
            return ms;
    }
    return 100;
}

static int dlc_case_recovery_trace(void)
{
    int failures = 0;
    TEST_CASE("recovery: paced bursts with variable RTT, loss, reordering and a 1200-byte path") {
        static const struct {
            bool reorder;
            unsigned loss_period, p50, p95, p99, delivered, retries;
        } cases[] = {
            {false, 2, 48, 90, 96, 1000, 16},
            {true,  2, 50, 91, 97,  998, 17},
            {false, 8, 36, 55, 76, 1023,  4},
            {true,  8, 36, 56, 76, 1023,  5},
        };
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            struct dlc_trace t = dlc_simulate(cases[i].reorder, cases[i].loss_period);
            ASSERT_EQ(t.blackholes, 7u);
            ASSERT_EQ(t.delivered, cases[i].delivered);
            ASSERT_EQ(t.retries, cases[i].retries);
            ASSERT_EQ(dlc_percentile(&t, 50), cases[i].p50);
            ASSERT_EQ(dlc_percentile(&t, 95), cases[i].p95);
            ASSERT_EQ(dlc_percentile(&t, 99), cases[i].p99);
        }
    } TEST_END;
    return failures;
}

static int dlc_case_recovery_history_gap(void)
{
    int failures = 0;
    TEST_CASE("recovery: persistent congestion cannot bridge untracked packet numbers") {
        for (unsigned missing = 0; missing < 2; missing++) {
            struct gamelink_recovery r;
            gamelink_recovery_init(&r, 1, 1200, 0, 0);
            gamelink_recovery_sent(&r, 0, 0, 100, true, false, 0);
            struct gamelink_ack_range a = {0, 0};
            gamelink_recovery_ack(&r, &a, 1, 1000, 0, NULL, NULL, NULL);
            gamelink_recovery_sent(&r, 1, 2000, 1000, true, false, 1);
            gamelink_recovery_sent(&r, 2, 3000, 100, true, false, 2);
            a = (struct gamelink_ack_range){2, 2};
            gamelink_recovery_ack(&r, &a, 1, 4000, 0, NULL, NULL, NULL);
            ASSERT_EQ(r.sent[1].state, GAMELINK_SENT_LOST);
            ASSERT_EQ(r.sent[2].state, GAMELINK_SENT_ACKED);
            if (missing)
                r.sent[2].state = GAMELINK_SENT_EMPTY;
            gamelink_recovery_sent(&r, 3, 14000, 1000, true, false, 3);
            gamelink_recovery_sent(&r, 4, 15000, 100, true, false, 4);
            a = (struct gamelink_ack_range){4, 4};
            gamelink_recovery_ack(&r, &a, 1, 16000, 0, NULL, NULL, NULL);
            ASSERT_EQ(r.sent[3].state, GAMELINK_SENT_LOST);
            ASSERT(r.cwnd > 2u * r.mtu);
        }
    } TEST_END;
    return failures;
}

static int dlc_case_recovery_pacing(void)
{
    int failures = 0;
    TEST_CASE("recovery: adaptive departure clock accounts for control, data and probes") {
        struct gamelink_recovery r;
        gamelink_recovery_init(&r, 1, 1200, 0, 1000000);
        gamelink_rtt_sample(&r.rtt, 10000, 0);
        ASSERT_EQ(gamelink_recovery_rate(&r), 1000000u);
        const uint16_t sizes[] = {100, 1200, 800};
        for (unsigned i = 0; i < 3; i++) {
            ASSERT(gamelink_recovery_can_send(&r, i, 0, sizes[i], i != 0, false));
            gamelink_recovery_sent(&r, i, 0, sizes[i], i != 0, i == 1, 0);
        }
        ASSERT_EQ(r.departure_us, 2100u);
        ASSERT(!gamelink_recovery_can_send(&r, 3, 2099, 50, false, true));
        ASSERT(gamelink_recovery_can_send(&r, 3, 2100, 50, false, false));
        r.cwnd = 2400;
        ASSERT_EQ(gamelink_recovery_rate(&r), 300000u);
        gamelink_recovery_sent(&r, 3, 2100, 600, false, false, 0);
        ASSERT_EQ(r.departure_us, 4100u);
    } TEST_END;
    return failures;
}

static int dlc_case_recovery_pmtu(void)
{
    int failures = 0;
    TEST_CASE("PMTU: generation-bound base, search, blackhole and error recovery") {
        struct gamelink_pmtu p;
        gamelink_pmtu_init(&p, 5, 1232);
        ASSERT_EQ(p.state, GAMELINK_PMTU_BASE);
        ASSERT_EQ(gamelink_pmtu_next(&p, 0), 1200u);
        gamelink_pmtu_sent(&p, 0);
        ASSERT(!gamelink_pmtu_confirm(&p, 4, p.probe_id, 1200, 1));
        ASSERT(!gamelink_pmtu_confirm(&p, 5, p.probe_id, 1232, 1));
        ASSERT(gamelink_pmtu_confirm(&p, 5, p.probe_id, 1200, 1));
        ASSERT_EQ(p.state, GAMELINK_PMTU_SEARCHING);
        ASSERT_EQ(gamelink_pmtu_next(&p, 1), 1232u);
        gamelink_pmtu_sent(&p, 1);
        ASSERT(gamelink_pmtu_confirm(&p, 5, p.probe_id, 1232, 2));
        ASSERT_EQ(p.limit, 1232u);
        ASSERT_EQ(p.state, GAMELINK_PMTU_SEARCH_COMPLETE);
        gamelink_pmtu_blackhole(&p, 10);
        ASSERT_EQ(p.state, GAMELINK_PMTU_BLACKHOLE);
        ASSERT_EQ(p.limit, 1200u);
        ASSERT_EQ(gamelink_pmtu_next(&p, 10), 1200u);
        ASSERT_EQ(p.state, GAMELINK_PMTU_BASE);
        gamelink_pmtu_emsgsize(&p, 1200, 10);
        ASSERT_EQ(p.state, GAMELINK_PMTU_ERROR);
        ASSERT_EQ(gamelink_pmtu_next(&p, 10000009), 0u);
        uint64_t now = 10000010;
        ASSERT_EQ(gamelink_pmtu_next(&p, now), 548u);
        gamelink_pmtu_sent(&p, now);
        ASSERT(gamelink_pmtu_confirm(&p, 5, p.probe_id, 548, ++now));
        for (unsigned i = 0; i < 20 && p.state == GAMELINK_PMTU_SEARCHING; i++) {
            uint16_t candidate = gamelink_pmtu_next(&p, now);
            if (!candidate)
                break;
            if (candidate > 900) {
                gamelink_pmtu_emsgsize(&p, candidate, now);
            } else {
                gamelink_pmtu_sent(&p, now);
                ASSERT(gamelink_pmtu_confirm(&p, 5, p.probe_id, candidate, ++now));
            }
        }
        ASSERT_EQ(p.limit, 900u);
        ASSERT_EQ(p.state, GAMELINK_PMTU_SEARCH_COMPLETE);

        struct gamelink_recovery r;
        gamelink_recovery_init(&r, 5, 1200, 0, 0);
        gamelink_recovery_sent(&r, 0, 0, 1232, true, true, 0);
        gamelink_recovery_sent(&r, 3, 0, 100, false, false, 0);
        struct gamelink_ack_range a = {3, 3};
        gamelink_recovery_ack(&r, &a, 1, 1, 0, NULL, NULL, NULL);
        ASSERT_EQ(r.sent[0].state, GAMELINK_SENT_LOST);
        ASSERT_EQ(r.cwnd, 12000u);
        ASSERT_EQ(r.in_flight, 0u);
    } TEST_END;
    return failures;
}

static int dlc_case_channel_pmtu_shrink(void)
{
    int failures = 0;
    static struct world w;
    static struct recovery_pipe pipe[2];
    TEST_CASE("channel v2: PMTU shrink evicts oversize frames and frees the queue") {
        ASSERT(open_recovery_world(&w, pipe, 0x23, GAMELINK_FEC_NONE));
        const uint8_t large[1000] = {0};
        for (unsigned i = 0; i < GAMELINK_DELIVERY_SLOTS; i++) {
            ASSERT_EQ(directlink_channel_enqueue(&w.ch[0], large, sizeof large,
                DIRECTLINK_RELIABLE_CONTROL, 0, false), DIRECTLINK_CHANNEL_OK);
        }
        w.tap[0].max_wire = 900;
        w.tap[1].max_wire = 900;
        step(&w);
        ASSERT_EQ(w.ch[0].stats.dropped_mtu, GAMELINK_DELIVERY_SLOTS);
        ASSERT_EQ(directlink_channel_enqueue(&w.ch[0], large, sizeof large,
            DIRECTLINK_RELIABLE_CONTROL, 0, false), DIRECTLINK_CHANNEL_TOO_LARGE);
        ASSERT_EQ(directlink_channel_send(&w.ch[0], large, 100), DIRECTLINK_CHANNEL_OK);
        run_for(&w, 200);
        ASSERT_EQ(w.sink[1].count, 1u);
        ASSERT_EQ(directlink_channel_send(&w.ch[0], large, 700), DIRECTLINK_CHANNEL_TOO_LARGE);
        run_for(&w, 12000);
        ASSERT_EQ(directlink_channel_send(&w.ch[0], large, 700), DIRECTLINK_CHANNEL_OK);
        ASSERT_EQ(directlink_channel_send(&w.ch[0], large, 850), DIRECTLINK_CHANNEL_TOO_LARGE);
        run_for(&w, 200);
        ASSERT_EQ(w.sink[1].count, 2u);
        ASSERT_EQ(w.ch[0].stats.dropped_mtu, GAMELINK_DELIVERY_SLOTS);
    } TEST_END;
    for (size_t i = 0; i < 2; i++)
        directlink_channel_close(&w.ch[i]);
    return failures;
}

static int dlc_case_batch_pmtu(void)
{
    int failures = 0;
    static struct world w;
    static struct recovery_pipe pipe[2];
    struct boot_mesh_buffer_budget_ref *ref = NULL;
    TEST_CASE("channel v2: a short UDP batch commits its prefix and immediately lowers PMTU") {
        boot_mesh_buffer_budget_start();
        ref = boot_mesh_buffer_budget_acquire();
        ASSERT(ref);
        struct mesh_buffer_budget *budget = boot_mesh_buffer_budget_ptr(ref);
        ASSERT(open_recovery_world_budget(&w, pipe, 0x28, GAMELINK_FEC_NONE, 2600));
        struct directlink_channel *ch = &w.ch[0];
        struct directlink_recovery *r = ch->recovery;
        ch->net.batch = &tap_batch_ops;
        r->pmtu.base = 900;
        r->pmtu.limit = r->pmtu.ceiling;
        directlink_sync_pmtu(ch);
        w.tap[0].max_wire = r->pmtu.base;
        const uint8_t small[128] = {0x11}, large[950] = {0x22};
        ASSERT_EQ(directlink_channel_send(ch, small, sizeof small), DIRECTLINK_CHANNEL_OK);
        ASSERT_EQ(directlink_channel_send(ch, large, sizeof large), DIRECTLINK_CHANNEL_OK);
        ASSERT_EQ(directlink_channel_send(ch, small, sizeof small), DIRECTLINK_CHANNEL_OK);
        size_t overhead = CHANNEL_DATA_HEADER + directlink_recovery_overhead(ch);
        uint64_t pn = ch->link.send_seq, sent = ch->link.stats.sent;
        size_t flight = r->packet.in_flight;
        unsigned queued_wire = pipe[1].count;
        ch->link.bucket_bytes = (int64_t)ch->link.burst_bytes;
        ch->link.bucket_last_ns = gamelink_now_ns(&ch->link);

        directlink_send_delivery_batch(ch);
        size_t committed = overhead + sizeof small;
        ASSERT_EQ(pipe[1].count, queued_wire + 1u);
        ASSERT_EQ(ch->link.stats.sent, sent + 1u);
        ASSERT_EQ(ch->link.sent_frontier, pn + 1u);
        ASSERT_EQ(ch->link.send_seq, pn + 3u);
        ASSERT_EQ(r->packet.in_flight, flight + committed);
        ASSERT_EQ(ch->link.bucket_bytes, (int64_t)(ch->link.burst_bytes - committed));
        ASSERT_EQ(r->pmtu.upper, overhead + sizeof large - 1u);
        ASSERT_EQ(r->pmtu.limit, r->pmtu.base);
        ASSERT_EQ(r->packet.mtu, r->pmtu.limit);
        ASSERT_EQ(ch->stats.dropped_mtu, 1u);
        struct mesh_buffer_budget_stats stats;
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, sizeof small + committed);

        directlink_send_delivery_batch(ch);
        ASSERT_EQ(ch->link.sent_frontier, pn + 4u);
        run_for(&w, 200);
        ASSERT_EQ(w.sink[1].count, 2u);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 0u);
        directlink_channel_close(&w.ch[0]);
        directlink_channel_close(&w.ch[1]);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.interactive_reserved_bytes, 0u);
        ASSERT_EQ(stats.active_leases, 0u);
    } TEST_END;
    for (size_t i = 0; i < 2; i++)
        directlink_channel_close(&w.ch[i]);
    boot_mesh_buffer_budget_release(&ref);
    if (!boot_mesh_buffer_budget_stop())
        failures++;
    return failures;
}

static int dlc_case_channel_piggyback_rtt(void)
{
    int failures = 0;
    static struct world w;
    static struct recovery_pipe pipe[2];
    TEST_CASE("channel v2: delayed piggyback ACK retires flight without inflating RTT") {
        ASSERT(open_recovery_world(&w, pipe, 0x24, GAMELINK_FEC_NONE));
        const uint8_t msg[100] = {0};
        ASSERT_EQ(directlink_channel_send(&w.ch[0], msg, sizeof msg), DIRECTLINK_CHANNEL_OK);
        run_for(&w, 200);
        uint64_t srtt = w.ch[0].stats.smoothed_rtt_us;
        uint64_t cwnd = w.ch[0].stats.congestion_window_bytes;
        ASSERT(srtt >= 40000u && srtt <= 50000u);

        /* Refuse standalone ACKs, then allow the reply data to carry the
         * pending ACK after the peer has held it for several polls. */
        w.tap[1].min_wire = 150;
        ASSERT_EQ(directlink_channel_send(&w.ch[0], msg, sizeof msg), DIRECTLINK_CHANNEL_OK);
        run_for(&w, 60);
        ASSERT_EQ(w.sink[1].count, 2u);
        ASSERT_EQ(w.ch[0].stats.congestion_window_bytes, cwnd);
        ASSERT_EQ(directlink_channel_send(&w.ch[1], msg, sizeof msg), DIRECTLINK_CHANNEL_OK);
        run_for(&w, 30);
        ASSERT_EQ(w.sink[0].count, 1u);
        ASSERT(w.ch[0].stats.congestion_window_bytes > cwnd);
        ASSERT_EQ(w.ch[0].stats.smoothed_rtt_us, srtt);
    } TEST_END;
    for (size_t i = 0; i < 2; i++)
        directlink_channel_close(&w.ch[i]);
    return failures;
}

static int64_t enqueue_cutoff_ns(void *self)
{
    return simnet_now_ns(self) + INT64_C(1000000);
}

static int dlc_case_recovery_channel(bool batch)
{
    int failures = 0;
    static struct world w;
    struct boot_mesh_buffer_budget_ref *ref = NULL;
    TEST_CASE("channel v2: expiry, committed loss, reliable retry and authenticated FEC") {
        static struct recovery_pipe pipe[2];
        boot_mesh_buffer_budget_start();
        ref = boot_mesh_buffer_budget_acquire();
        ASSERT(ref != NULL);
        struct mesh_buffer_budget *budget = boot_mesh_buffer_budget_ptr(ref);
        ASSERT(open_recovery_world_budget(&w, pipe, batch ? 0x27 : 0x22, GAMELINK_FEC_XOR_4_1, 2200));
        if (batch)
            for (size_t i = 0; i < 2; ++i)
                w.ch[i].net.batch = &tap_batch_ops;
        uint8_t msg[100] = {0x42};
        int64_t now_us = w.net.now_ms * 1000;
        ASSERT_EQ(directlink_channel_enqueue(&w.ch[0], msg, sizeof msg,
            DIRECTLINK_UNTIL_DEADLINE, now_us, false), DIRECTLINK_CHANNEL_EXPIRED);
        ASSERT_EQ(w.ch[0].stats.deadline_expired, 1u);
        /* The channel sees the last valid millisecond, enqueue sees the cutoff. */
        clock_iface_t enqueue_clock = w.clock;
        enqueue_clock.now_monotonic_ns = enqueue_cutoff_ns;
        const clock_iface_t *saved_clock = w.ch[0].link.clock;
        w.ch[0].link.clock = &enqueue_clock;
        ASSERT_EQ(directlink_channel_send_deadline(&w.ch[0], msg, sizeof msg, w.net.now_ms),
                  DIRECTLINK_CHANNEL_EXPIRED);
        w.ch[0].link.clock = saved_clock;
        ASSERT_EQ(w.ch[0].stats.expired, 2u);
        ASSERT_EQ(w.ch[0].stats.deadline_expired, 2u);
        ASSERT_EQ(directlink_channel_enqueue(&w.ch[0], msg, sizeof msg,
            DIRECTLINK_ONE_SHOT, now_us + 5000, false), DIRECTLINK_CHANNEL_OK);
        ns_advance(&w.net, w.net.now_ms + 10);
        step(&w);
        ASSERT_EQ(w.ch[0].stats.expired, 3u);

        /* A valid frame reaches the peer after its deadline. */
        ASSERT_EQ(directlink_channel_enqueue(&w.ch[0], msg, sizeof msg,
            DIRECTLINK_ONE_SHOT, w.net.now_ms * 1000 + 10000, false), DIRECTLINK_CHANNEL_OK);
        run_for(&w, 150);
        ASSERT_EQ(w.sink[1].count, 0u);
        ASSERT_EQ(w.ch[1].stats.expired, 1u);

        /* Seed packet loss and require reliable control to be retried. */
        w.tap[0].drop_application = 2;
        ASSERT_EQ(directlink_channel_enqueue(&w.ch[0], msg, sizeof msg,
            DIRECTLINK_UNTIL_DEADLINE, w.net.now_ms * 1000 + 5000, false), DIRECTLINK_CHANNEL_OK);
        ASSERT_EQ(directlink_channel_enqueue(&w.ch[0], msg, sizeof msg,
            DIRECTLINK_RELIABLE_CONTROL, 0, false), DIRECTLINK_CHANNEL_OK);
        for (unsigned i = 0; i < 5; i++)
            ASSERT_EQ(directlink_channel_send(&w.ch[0], msg, sizeof msg), DIRECTLINK_CHANNEL_OK);
        run_for(&w, 700);
        ASSERT_EQ(w.ch[0].stats.expired, 4u);
        ASSERT_EQ(w.sink[1].count, 6u);
        ASSERT(w.ch[0].stats.original_losses >= 2u);

        uint64_t original_losses = w.ch[0].stats.original_losses;
        struct mesh_buffer_budget_stats before_fec, queued_fec, received_fec;
        ASSERT(mesh_buffer_budget_stats(budget, &before_fec).ok);
        w.tap[0].drop_application = 1;
        for (unsigned i = 0; i < 4; i++)
            ASSERT_EQ(directlink_channel_enqueue(&w.ch[0], msg, sizeof msg,
                DIRECTLINK_ONE_SHOT, w.net.now_ms * 1000 + 1000000, true), DIRECTLINK_CHANNEL_OK);
        ASSERT(mesh_buffer_budget_stats(budget, &queued_fec).ok);
        ASSERT_EQ(queued_fec.bulk_reserved_bytes, before_fec.bulk_reserved_bytes + 4u * sizeof msg);
        run_for(&w, 400);
        ASSERT_EQ(w.sink[1].count, 10u);
        ASSERT_EQ(w.ch[1].stats.fec_recovered, 1u);
        ASSERT(w.ch[0].stats.fec_wire_bytes > 0u);
        ASSERT_EQ(w.ch[0].stats.original_losses, original_losses + 1u);
        ASSERT(mesh_buffer_budget_stats(budget, &received_fec).ok);
        /* Completed parity, flight and the reconstructed group all drain. */
        ASSERT_EQ(received_fec.bulk_reserved_bytes, before_fec.bulk_reserved_bytes);

        uint64_t cwnd = w.ch[0].stats.congestion_window_bytes;
        uint64_t native_received = w.ch[1].link.stats.recv;
        uint64_t rejected = w.ch[1].link.stats.dropped_old;
        ASSERT(w.tap[0].held_len[0] > 0);
        ASSERT(pipe_send(&pipe[1], w.net.now_ms, w.tap[0].held[0], w.tap[0].held_len[0]));
        run_for(&w, 50);
        ASSERT_EQ(w.ch[1].link.stats.dropped_old, rejected + 1u);
        ASSERT_EQ(w.ch[1].link.stats.recv, native_received);
        ASSERT_EQ(w.sink[1].count, 10u);
        ASSERT_EQ(w.ch[0].stats.original_losses, original_losses + 1u);
        ASSERT_EQ(w.ch[0].stats.congestion_window_bytes, cwnd);

        struct gamelink_v2_header original;
        ASSERT(gamelink_wire_v2_parse_header(w.tap[0].held[0], w.tap[0].held_len[0], &original));
        ASSERT_EQ(directlink_channel_send(&w.ch[1], msg, sizeof msg), DIRECTLINK_CHANNEL_OK);
        step(&w);
        ASSERT(pipe_acks_packet(&pipe[0], w.ch[1].link.recv_highest));
        ASSERT(!pipe_acks_packet(&pipe[0], original.seq));
        run_for(&w, 200);

        /* Send one source of the next group and leave parity incomplete.
         * Before receipt the reservation is one group plus the wire bytes.
         * After ACK the two equal-sized TX and RX groups remain. */
        ASSERT(mesh_buffer_budget_stats(budget, &before_fec).ok);
        ASSERT_EQ(before_fec.bulk_reserved_bytes, 0u);
        ASSERT_EQ(directlink_channel_enqueue(&w.ch[0], msg, sizeof msg,
            DIRECTLINK_ONE_SHOT, w.net.now_ms * 1000 + 1000000, true), DIRECTLINK_CHANNEL_OK);
        ASSERT_EQ(pipe[1].count, 0u);
        (void)directlink_channel_poll(&w.ch[0], sink_collect, &w.sink[0]);
        ASSERT_EQ(pipe[1].count, 1u);
        size_t source_wire = pipe[1].queue[pipe[1].head].len;
        ASSERT(mesh_buffer_budget_stats(budget, &queued_fec).ok);
        ASSERT(queued_fec.bulk_reserved_bytes > source_wire);
        size_t reorder_bytes = queued_fec.bulk_reserved_bytes - source_wire;
        run_for(&w, 200);
        ASSERT(mesh_buffer_budget_stats(budget, &received_fec).ok);
        ASSERT_EQ(received_fec.bulk_reserved_bytes, 2u * reorder_bytes);
        directlink_channel_close(&w.ch[0]);
        ASSERT(mesh_buffer_budget_stats(budget, &received_fec).ok);
        ASSERT_EQ(received_fec.bulk_reserved_bytes, reorder_bytes);
        directlink_channel_close(&w.ch[1]);
        ASSERT(mesh_buffer_budget_stats(budget, &received_fec).ok);
        ASSERT_EQ(received_fec.bulk_reserved_bytes, 0u);
        ASSERT_EQ(received_fec.interactive_reserved_bytes, 0u);
        ASSERT_EQ(received_fec.active_leases, 0u);
    } TEST_END;
    for (size_t i = 0; i < 2; i++)
        directlink_channel_close(&w.ch[i]);
    boot_mesh_buffer_budget_release(&ref);
    if (!boot_mesh_buffer_budget_stop())
        failures++;
    return failures;
}

static uint64_t pacing_work(size_t bytes, uint64_t rate)
{
    return (bytes * UINT64_C(1000000) + rate - 1u) / rate;
}

static int dlc_case_mixed_fec_batch_retry(void)
{
    int failures = 0;
    static struct world w;
    static struct recovery_pipe pipe[2];
    struct boot_mesh_buffer_budget_ref *ref = NULL;
    TEST_CASE("channel v2: mixed source and parity batches recover loss after prefix and EAGAIN") {
        boot_mesh_buffer_budget_start();
        ref = boot_mesh_buffer_budget_acquire();
        ASSERT(ref);
        struct mesh_buffer_budget *budget = boot_mesh_buffer_budget_ptr(ref);
        ASSERT(open_recovery_world_budget(&w, pipe, 0x29, GAMELINK_FEC_XOR_4_1, 2700));
        struct directlink_channel *ch = &w.ch[0];
        struct directlink_recovery *r = ch->recovery;
        struct batch_limit limit = {.cap = GAMELINK_PACING_BURST};
        w.tap[0].batch_limit = &limit;
        ch->net.batch = &tap_batch_ops;
        gamelink_fec_observe(&r->fec_policy, true);
        ASSERT_EQ(pipe[1].count, 0u);
        w.tap[0].drop_application = 1;
        uint8_t msg[100] = {0};
        for (uint8_t i = 0; i < 4; ++i) {
            msg[sizeof msg - 1u] = i;
            ASSERT_EQ(directlink_channel_enqueue(ch, msg, sizeof msg,
                DIRECTLINK_ONE_SHOT, w.net.now_ms * 1000 + 1000000, true), DIRECTLINK_CHANNEL_OK);
            if (i == 1) {
                directlink_send_delivery_batch(ch);
                ASSERT_EQ(limit.attempted, 2u);
            }
        }
        ASSERT_EQ(pipe[1].count, 1u);
        ASSERT(r->tx);
        ASSERT_EQ(r->tx->next, 2u);
        if (directlink_now_us(ch) < r->packet.departure_us)
            ns_advance(&w.net, (int64_t)(r->packet.departure_us / 1000u + 1u));
        uint64_t now = directlink_now_us(ch), pn = ch->link.send_seq;
        ASSERT(now >= r->packet.departure_us);
        ch->link.bucket_bytes = (int64_t)ch->link.burst_bytes;
        ch->link.bucket_last_ns = gamelink_now_ns(&ch->link);
        uint64_t rate = gamelink_recovery_rate(&r->packet);
        uint64_t parity_before = ch->stats.fec_wire_bytes;
        size_t flight = r->packet.in_flight;
        struct mesh_buffer_budget_stats before, stats;
        ASSERT(mesh_buffer_budget_stats(budget, &before).ok);

        limit.cap = 1;
        directlink_send_delivery_batch(ch);
        ASSERT_EQ(limit.attempted, 3u); /* two sources and parity */
        ASSERT_EQ(pipe[1].count, 2u);
        ASSERT_EQ(r->tx->next, 3u);
        ASSERT_EQ(ch->link.send_seq, pn + 3u);
        ASSERT_EQ(ch->link.sent_frontier, pn + 1u);
        ASSERT_EQ(ch->stats.fec_wire_bytes, parity_before);
        size_t prefix = pipe[1].queue[(pipe[1].head + 1u) % RECOVERY_PIPE_SLOTS].len;
        uint64_t departure = now + pacing_work(prefix, rate);
        int64_t credit = (int64_t)(ch->link.burst_bytes - prefix);
        ASSERT_EQ(r->packet.departure_us, departure);
        ASSERT_EQ(r->packet.burst, 1u);
        ASSERT_EQ(r->packet.in_flight, flight + prefix);
        ASSERT_EQ(ch->link.bucket_bytes, credit);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        size_t reserved = before.bulk_reserved_bytes - sizeof msg + prefix;
        ASSERT_EQ(stats.bulk_reserved_bytes, reserved);
        size_t leases = stats.active_leases;

        limit.cap = 0; /* EAGAIN before the first datagram */
        directlink_send_delivery_batch(ch);
        ASSERT_EQ(limit.attempted, 2u); /* one source and parity */
        ASSERT_EQ(pipe[1].count, 2u);
        ASSERT_EQ(r->tx->next, 3u);
        ASSERT_EQ(ch->link.send_seq, pn + 5u);
        ASSERT_EQ(ch->link.sent_frontier, pn + 1u);
        ASSERT_EQ(r->packet.departure_us, departure);
        ASSERT_EQ(r->packet.burst, 1u);
        ASSERT_EQ(r->packet.in_flight, flight + prefix);
        ASSERT_EQ(ch->link.bucket_bytes, credit);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, reserved);
        ASSERT_EQ(stats.active_leases, leases);

        limit.cap = GAMELINK_PACING_BURST;
        directlink_send_delivery_batch(ch);
        ASSERT_EQ(limit.attempted, 2u);
        ASSERT_EQ(pipe[1].count, 4u);
        ASSERT(!r->tx);
        ASSERT_EQ(ch->link.sent_frontier, pn + 7u);
        ASSERT_EQ(ch->link.send_seq, pn + 7u);
        for (unsigned i = 0; i < 2; ++i) {
            const struct recovery_datagram *d =
                &pipe[1].queue[(pipe[1].head + 2u + i) % RECOVERY_PIPE_SLOTS];
            struct gamelink_v2_header header;
            ASSERT(gamelink_wire_v2_parse_header(d->bytes, d->len, &header));
            ASSERT_EQ(header.seq, pn + 5u + i);
            departure += pacing_work(d->len, rate);
            flight += d->len;
            credit -= (int64_t)d->len;
        }
        ASSERT_EQ(r->packet.departure_us, departure);
        ASSERT_EQ(r->packet.burst, GAMELINK_PACING_BURST);
        ASSERT_EQ(r->packet.in_flight, flight + prefix);
        ASSERT_EQ(ch->link.bucket_bytes, credit);
        ASSERT(ch->stats.fec_wire_bytes > parity_before);
        run_for(&w, 400);
        ASSERT_EQ(w.sink[1].count, 4u);
        ASSERT_EQ(w.sink[1].order[3], 0u); /* recovered dropped first source */
        ASSERT_EQ(w.ch[1].stats.fec_recovered, 1u);
        ASSERT_EQ(w.ch[1].link.stats.dropped_auth, 0u);
        ASSERT_EQ(r->packet.in_flight, 0u);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.bulk_reserved_bytes, 0u);
        directlink_channel_close(&w.ch[0]);
        directlink_channel_close(&w.ch[1]);
        ASSERT(mesh_buffer_budget_stats(budget, &stats).ok);
        ASSERT_EQ(stats.interactive_reserved_bytes, 0u);
        ASSERT_EQ(stats.active_leases, 0u);
    } TEST_END;
    for (size_t i = 0; i < 2; i++)
        directlink_channel_close(&w.ch[i]);
    boot_mesh_buffer_budget_release(&ref);
    if (!boot_mesh_buffer_budget_stop())
        failures++;
    return failures;
}

static bool queue_fec_test_frame(struct world *w, struct recovery_pipe *dest,
    struct gamelink_v2_header *header, const uint8_t *frame, size_t len)
{
    uint8_t wire[GAMELINK_V2_UDP_CEILING];
    size_t wire_len;
    header->seq++;
    return gamelink_wire_v2_seal(w->ch[0].link.tx_key, true, header, frame, len,
                                  wire, sizeof wire, &wire_len) &&
        pipe_send(dest, w->net.now_ms, wire, wire_len);
}

static int dlc_case_rx_fec_budget(void)
{
    int failures = 0;
    static struct world w;
    static struct recovery_pipe pipe[2];
    const uint64_t sender = 2600;
    struct boot_mesh_buffer_budget_ref *ref = NULL;
    struct mesh_buffer_budget *budget = NULL;
    struct mesh_buffer_lease other[4] = {0};
    TEST_CASE("channel v2: denied newer FEC group preserves an older group for parity recovery") {
        boot_mesh_buffer_budget_start();
        ref = boot_mesh_buffer_budget_acquire();
        ASSERT(ref != NULL);
        budget = boot_mesh_buffer_budget_ptr(ref);
        ASSERT(open_recovery_world_budget(&w, pipe, 0x26, GAMELINK_FEC_XOR_4_1, sender));

        enum { TRACKED = 0x08, FEC = 0x0a, FEC_HEADER = 11, DATA_HEADER = 35 };
        struct gamelink_v2_header header = {
            .session_id = w.ch[0].link.session_id,
            .key_epoch = w.ch[0].link.config.key_epoch,
            .seq = w.ch[0].link.send_seq,
        };
        uint8_t data[5][2 + GAMELINK_V2_HEADER_BYTES + SHAKE_WRAP_TAG_SIZE + DATA_HEADER + 1] = {0};
        uint8_t *shards[10] = {data[0], data[1], data[2], data[3], data[4]};
        for (uint8_t i = 0; i < 4; i++) {
            uint8_t frame[DATA_HEADER + 1] = {TRACKED, GAMELINK_FEC_XOR_4_1, i};
            zcl_write_u64_be(frame + 3, 1);
            zcl_write_u64_be(frame + FEC_HEADER, i + 1u);
            frame[DATA_HEADER] = i + 1u;
            size_t len;
            header.seq++;
            ASSERT(gamelink_wire_v2_seal(w.ch[0].link.tx_key, true, &header,
                frame, sizeof frame, data[i] + 2, sizeof data[i] - 2, &len));
            ASSERT_EQ(len, sizeof data[i] - 2);
            data[i][1] = (uint8_t)len;
            if (i != 0)
                ASSERT(pipe_send(&pipe[1], w.net.now_ms, data[i] + 2, len));
        }
        (void)directlink_channel_poll(&w.ch[1], sink_collect, &w.sink[1]);
        ASSERT_EQ(w.sink[1].count, 3u);
        ASSERT_EQ(w.ch[1].stats.fec_recovered, 0u);

        struct mesh_buffer_budget_stats older, full, denied, recovered;
        ASSERT(mesh_buffer_budget_stats(budget, &older).ok);
        ASSERT(older.bulk_reserved_bytes > 0u);
        for (size_t i = 0; i < 4; i++) {
            size_t charge = MESH_BUFFER_BUDGET_PAIRED_STREAM_MAX -
                (i == 0 ? older.bulk_reserved_bytes : 0);
            size_t granted;
            ASSERT(mesh_buffer_budget_reserve(budget, &other[i], sender + 1,
                MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED, charge, charge, &granted).ok);
        }
        ASSERT(mesh_buffer_budget_stats(budget, &full).ok);
        ASSERT_EQ(full.bulk_reserved_bytes, MESH_BUFFER_BUDGET_PAIRED_PEER_MAX);

        /* Group 9 would evict group 1 from the eight-slot receive window. */
        uint8_t parity[FEC_HEADER + sizeof data[4]] = {FEC, GAMELINK_FEC_XOR_4_1, 4};
        zcl_write_u64_be(parity + 3, 9);
        ASSERT(queue_fec_test_frame(&w, &pipe[1], &header, parity, sizeof parity));
        (void)directlink_channel_poll(&w.ch[1], sink_collect, &w.sink[1]);
        ASSERT(mesh_buffer_budget_stats(budget, &denied).ok);

        ASSERT(gamelink_fec_encode(GAMELINK_FEC_XOR_4_1, shards, sizeof data[0]));
        zcl_write_u64_be(parity + 3, 1);
        memcpy(parity + FEC_HEADER, data[4], sizeof data[4]);
        ASSERT(queue_fec_test_frame(&w, &pipe[1], &header, parity, sizeof parity));
        (void)directlink_channel_poll(&w.ch[1], sink_collect, &w.sink[1]);
        ASSERT_EQ(w.ch[1].stats.fec_recovered, 1u);
        ASSERT_EQ(w.sink[1].count, 4u);
        ASSERT_EQ(w.sink[1].last[0], 1u);
        ASSERT_EQ(denied.refusals, full.refusals + 1u);
        ASSERT_EQ(denied.bulk_reserved_bytes, full.bulk_reserved_bytes);
        ASSERT(mesh_buffer_budget_stats(budget, &recovered).ok);
        ASSERT_EQ(recovered.bulk_reserved_bytes,
                  full.bulk_reserved_bytes - older.bulk_reserved_bytes);
    } TEST_END;
    for (size_t i = 0; i < 2; i++)
        directlink_channel_close(&w.ch[i]);
    for (size_t i = 0; i < 4; i++)
        if (other[i].active && !mesh_buffer_budget_release_all(budget, &other[i]).ok)
            failures++;
    boot_mesh_buffer_budget_release(&ref);
    if (!boot_mesh_buffer_budget_stop())
        failures++;
    return failures;
}

static bool xor_send_four(struct world *w, unsigned start)
{
    w->tap[0].mode = TAP_HOLD;
    w->tap[0].held_n = 0;
    for (unsigned i = start; i < start + 4; ++i) {
        uint8_t data[10];
        memset(data, (int)i, sizeof data);
        if (directlink_channel_send(&w->ch[0], data, i % 10u + 1u) != DIRECTLINK_CHANNEL_OK)
            return false;
    }
    return true;
}

static void xor_release(struct tap *t, size_t i)
{
    (void)simnet_send(&t->end, t->held_ip[i], t->held_port[i], t->held[i], t->held_len[i]);
}

struct xor_trace {
    uint64_t seen;
    bool bad;
};

static void xor_collect(void *user, const uint8_t *data, size_t len)
{
    struct xor_trace *trace = user;
    if (!len || data[0] >= 40 || len != data[0] % 10u + 1u ||
        (trace->seen & (UINT64_C(1) << data[0]))) {
        trace->bad = true;
        return;
    }
    for (size_t i = 0; i < len; ++i)
        if (data[i] != data[0])
            trace->bad = true;
    trace->seen |= UINT64_C(1) << data[0];
}

static int dlc_case_xor_trace(bool enabled, bool loss)
{
    int failures = 0;
    TEST_CASE("channel: clean and 10 percent loss traces preserve every delivered byte") {
        static struct world w;
        static struct directlink_xor_fec fec[2];
        open_known(&w, 901);
        if (enabled) {
            ASSERT(directlink_channel_set_fec(&w.ch[0], &fec[0], loss ? 100000 : 0));
            ASSERT(directlink_channel_set_fec(&w.ch[1], &fec[1], 0));
        }
        struct xor_trace trace = {0};
        bool protected_loss = enabled && loss;
        uint64_t bytes = w.ch[0].link.stats.sent_bytes;
        uint64_t expected = (UINT64_C(1) << 40) - 1;
        for (unsigned start = 0; start < 40; start += 4) {
            ASSERT(xor_send_four(&w, start));
            struct tap *t = &w.tap[0];
            for (size_t i = 0; i < t->held_n; ++i) {
                unsigned id = start + (unsigned)i;
                if (loss && i < 4 && id % 10 == 3) {
                    if (!enabled)
                        expected &= ~(UINT64_C(1) << id);
                    continue;
                }
                xor_release(t, i);
            }
            ns_advance(&w.net, w.net.now_ms + 100);
            (void)directlink_channel_poll(&w.ch[1], xor_collect, &trace);
        }
        ASSERT(!trace.bad);
        ASSERT_EQ(trace.seen, expected);
        ASSERT_EQ(w.ch[1].stats.delivered, !enabled ? 36u : 40u);
        ASSERT_EQ(w.ch[1].stats.fec_recovered, protected_loss ? 4u : 0u);
        ASSERT_EQ(w.ch[0].stats.parity_sent, protected_loss ? 10u : 0u);
        ASSERT_EQ(w.ch[0].link.stats.sent_bytes - bytes,
                  220u + 40u * DIRECTLINK_CHANNEL_OVERHEAD + w.ch[0].stats.fec_wire_bytes);
        if (!loss)
            ASSERT_EQ(w.ch[0].stats.fec_wire_bytes, 0u);
        directlink_channel_close(&w.ch[0]);
        directlink_channel_close(&w.ch[1]);
    } TEST_END;
    return failures;
}

static int dlc_case_xor_burst(void)
{
    int failures = 0;
    TEST_CASE("channel: double loss stays silent, next block repairs once") {
        static struct world w;
        static struct directlink_xor_fec fec[2];
        open_known(&w, 902);
        ASSERT(directlink_channel_set_fec(&w.ch[0], &fec[0], 50000));
        ASSERT(directlink_channel_set_fec(&w.ch[1], &fec[1], 0));
        struct tap *t = &w.tap[0];
        ASSERT(xor_send_four(&w, 0));
        for (unsigned i = 2; i <= 4; ++i)
            xor_release(t, i);
        run_for(&w, 100);
        ASSERT_EQ(w.sink[1].count, 2u);
        ASSERT_EQ(w.ch[1].stats.fec_recovered, 0u);
        ASSERT(xor_send_four(&w, 4));
        for (unsigned i = 4; i > 0; --i)
            xor_release(t, i);
        run_for(&w, 100);
        ASSERT_EQ(w.ch[1].stats.fec_recovered, 1u);
        ASSERT_EQ(w.sink[1].count, 6u);
        xor_release(t, 0);
        xor_release(t, 4);
        run_for(&w, 100);
        ASSERT_EQ(w.sink[1].count, 6u);
    } TEST_END;
    return failures;
}

static int dlc_case_xor_security(void)
{
    int failures = 0;
    TEST_CASE("channel: parity requires authenticated bytes and confirmed source") {
        static struct world w;
        static struct directlink_xor_fec fec[2];
        open_known(&w, 903);
        ASSERT(directlink_channel_set_fec(&w.ch[0], &fec[0], 50000));
        ASSERT(directlink_channel_set_fec(&w.ch[1], &fec[1], 0));
        struct tap *t = &w.tap[0];
        ASSERT(xor_send_four(&w, 0));
        ASSERT_EQ(t->held_n, 5u);
        for (unsigned i = 0; i < 3; ++i)
            xor_release(t, i);
        (void)ns_send(&w.net, t->third, &w.host[1], t->held[4], t->held_len[4]);
        t->held[4][t->held_len[4] - 1] ^= 1;
        xor_release(t, 4);
        run_for(&w, 100);
        ASSERT_EQ(w.sink[1].count, 3u);
        ASSERT_EQ(w.ch[1].stats.dropped_source, 1u);
        ASSERT_EQ(w.ch[1].link.stats.dropped_auth, 1u);
        t->held[4][t->held_len[4] - 1] ^= 1;
        xor_release(t, 4);
        run_for(&w, 100);
        ASSERT_EQ(w.ch[1].stats.fec_recovered, 1u);
        ASSERT_EQ(w.sink[1].last_len, 4u);
        ASSERT(memcmp(w.sink[1].last, "\3\3\3\3", 4) == 0);
    } TEST_END;
    return failures;
}

static int dlc_case_xor_limits(void)
{
    int failures = 0;
    TEST_CASE("channel: inclusive deadlines, adaptive parity, legacy peer and rekey") {
        static struct world w;
        static struct directlink_xor_fec fec;
        open_known(&w, 904);
        struct directlink_channel *ch = &w.ch[0];
        uint64_t seq = ch->link.send_seq, bytes = ch->link.stats.sent_bytes;
        ASSERT_EQ(directlink_channel_send_deadline(ch, NULL, 0, w.net.now_ms - 1),
                  DIRECTLINK_CHANNEL_EXPIRED);
        ASSERT_EQ(ch->stats.deadline_expired, 1u);
        ASSERT_EQ(ch->link.send_seq, seq);
        ASSERT_EQ(ch->link.stats.sent_bytes, bytes);
        ASSERT_EQ(directlink_channel_send_deadline(ch, NULL, 0, w.net.now_ms),
                  DIRECTLINK_CHANNEL_OK);
        ASSERT(directlink_channel_set_fec(ch, &fec, 10000));
        for (unsigned i = 0; i < 8; ++i)
            ASSERT_EQ(directlink_channel_send(ch, NULL, 0), DIRECTLINK_CHANNEL_OK);
        run_for(&w, 100);
        ASSERT_EQ(w.sink[1].count, 9u);
        ASSERT_EQ(ch->stats.parity_sent, 1u);
        ASSERT(directlink_channel_set_fec(ch, &fec, 50000));
        seq = ch->link.send_seq;
        w.tap[0].max_wire = DIRECTLINK_CHANNEL_OVERHEAD + 4u;
        ASSERT(xor_send_four(&w, 0));
        ASSERT_EQ(w.tap[0].held_n, 4u);
        ASSERT_EQ(ch->stats.parity_sent, 1u);
        ASSERT_EQ(ch->link.send_seq, seq + 5u);
        w.tap[0].max_wire = 0;
        ch->link.bucket_bytes = 4 * DIRECTLINK_CHANNEL_OVERHEAD + 10;
        ASSERT(xor_send_four(&w, 0));
        ASSERT_EQ(w.tap[0].held_n, 4u);
        ASSERT_EQ(ch->link.send_seq, seq + 9u);
        ch->link.bucket_bytes = GAMELINK_DEFAULT_BURST_BYTES;
        ch->link.send_seq = DIRECTLINK_CHANNEL_REKEY_DATAGRAMS - 4;
        ASSERT(xor_send_four(&w, 0));
        ASSERT_EQ(ch->link.send_seq, DIRECTLINK_CHANNEL_REKEY_DATAGRAMS);
        ASSERT_EQ(ch->stats.parity_sent, 1u);
        ASSERT_EQ(directlink_channel_send(ch, NULL, 0), DIRECTLINK_CHANNEL_REKEY);
    } TEST_END;
    return failures;
}

static int dlc_case_xor_invalid(void)
{
    int failures = 0;
    TEST_CASE("channel: sealed truncated and impossible parity cannot deliver") {
        static struct world w;
        static struct directlink_xor_fec fec;
        open_known(&w, 905);
        ASSERT(directlink_channel_set_fec(&w.ch[1], &fec, 0));
        const uint8_t invalid[] = {0x14, 0xff, 0xff, 0, 0, 0, 0};
        for (size_t i = 0; i < 2; ++i) {
            ASSERT(xor_send_four(&w, 0));
            ASSERT_EQ(gamelink_send(&w.ch[0].link, invalid, i ? sizeof invalid : 2, NULL),
                      GAMELINK_OK);
            for (unsigned j = 1; j <= 4; ++j)
                xor_release(&w.tap[0], j);
            run_for(&w, 100);
        }
        ASSERT_EQ(w.sink[1].count, 6u);
        ASSERT_EQ(w.ch[1].stats.fec_recovered, 0u);
    } TEST_END;
    return failures;
}

int test_directlink_channel(void)
{
    int failures = 0;
    failures += dlc_case_xor_trace(true, false);
    failures += dlc_case_xor_trace(false, true);
    failures += dlc_case_xor_trace(true, true);
    failures += dlc_case_xor_burst();
    failures += dlc_case_xor_security();
    failures += dlc_case_xor_limits();
    failures += dlc_case_xor_invalid();
    failures += dlc_case_derive();
    failures += dlc_case_nat_models();
    failures += dlc_case_nat_models_2();
    failures += dlc_case_nat_models_3();
    failures += dlc_case_psk();
    failures += dlc_case_psk_2();
    failures += dlc_case_psk_3();
    failures += dlc_case_hostile();
    failures += dlc_case_hostile_2();
    failures += dlc_case_hostile_3();
    failures += dlc_case_hostile_4();
    failures += dlc_case_limits();
    failures += dlc_case_single_use();
    failures += dlc_case_wipe_on_failure();
    failures += dlc_case_address_policy();
    failures += dlc_case_liveness();
    failures += dlc_case_rebinding();
    failures += dlc_case_same_role();
    failures += dlc_case_overreporting_seam();
    failures += dlc_case_onion_only_and_consent();
    failures += dlc_case_recovery_rtt();
    failures += dlc_case_recovery_loss();
    failures += dlc_case_recovery_history_gap();
    failures += dlc_case_recovery_reordering();
    failures += dlc_case_recovery_edges();
    failures += dlc_case_channel_reordered_loss();
    failures += dlc_case_probe_timeouts();
    failures += dlc_case_retry_expiry();
    failures += dlc_case_recovery_trace();
    failures += dlc_case_recovery_pacing();
    failures += dlc_case_recovery_pmtu();
    failures += dlc_case_channel_pmtu_shrink();
    failures += dlc_case_batch_pmtu();
    failures += dlc_case_channel_piggyback_rtt();
    failures += dlc_case_recovery_channel(false);
    failures += dlc_case_recovery_channel(true);
    failures += dlc_case_mixed_fec_batch_retry();
    failures += dlc_case_recovery_budget();
    failures += dlc_case_rx_fec_budget();
    return failures;
}
