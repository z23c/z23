/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Authenticated "ip" mesh_stream service with fail-closed inbound
 * anti-spoof validation and outbound overlay routing.
 *
 * LOCK ORDER: send lock -> mesh_stream lane lock -> IP state lock.
 */

// one-result-type-ok:closed-security-verdict

#include "config/mesh_tun.h"
#include "boot_mesh_status_internal.h"
#include "mesh_tun_internal.h"
#include "config/boot_internal.h"
#include "config/mesh_stream.h"

#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/netbase.h"
#include "net/noise_transport.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define TUN_IP_TAG "net.mesh_tun"
#define MESH_TUN_ZIP1 "ZIP1"
#define MESH_TUN_ZIP2 "ZIP2"
#define MESH_TUN_OPEN_MAGIC_LEN 4u
#define MESH_TUN_STREAM_WINDOW MESH_STREAM_INITIAL_WINDOW
#define MESH_TUN_GRANT_THRESHOLD 32768u
#define MESH_TUN_NEGOTIATION_SECONDS 5
#define MESH_TUN_FALLBACK_MAX 128u /* Detached bootstrap buffers have their own bound. */
#define MESH_TUN_BATCH_BYTES (MESH_TUN_READS_PER_BATCH * (2u + MESH_OVERLAY_MTU))

struct tun_bootstrap {
    struct tun_bootstrap *next;
    struct noise_transport_snapshot session;
    size_t count;
    size_t len;
    uint8_t records[];
};

struct tun_stream_state {
    uint32_t pending_grant;
    bool zip2_enabled;
    struct tun_bootstrap *bootstrap; /* While waiting for the ZIP2 reply. */
};

/* Serialize the visit and any subsequent open, including fallback opens. */
static zcl_mutex_t g_tun_send_lock;
static zcl_mutex_t g_tun_ip_lock;
static zcl_once_t g_tun_ip_once = ZCL_ONCE_INIT;
static struct boot_svc_ctx *g_tun_ip_svc;
static bool g_tun_ip_registered;
static mesh_tun_inbound_sink_fn g_tun_sink;
static void *g_tun_sink_ctx;
static struct tun_bootstrap *g_tun_fallback_head;
static struct tun_bootstrap *g_tun_fallback_tail;
static _Atomic size_t g_tun_fallback_count;

#ifdef ZCL_TESTING
static bool g_tun_test_pub_set;
static uint8_t g_tun_test_pub[32];
#endif

static _Atomic uint64_t g_tun_in_ok;
static _Atomic uint64_t g_tun_in_refused;
static _Atomic uint64_t g_tun_spoof_refused;
static _Atomic uint64_t g_tun_out_ok;
static _Atomic uint64_t g_tun_out_refused;
static _Atomic uint64_t g_tun_bytes_in;
static _Atomic uint64_t g_tun_bytes_out;

static void tun_ip_lock_init(void)
{
    zcl_mutex_init(&g_tun_ip_lock);
    zcl_mutex_init(&g_tun_send_lock);
}

static void tun_send_lock(void)
{
    (void)zcl_once_call(&g_tun_ip_once, tun_ip_lock_init);
    zcl_mutex_lock(&g_tun_send_lock);
}

static void tun_ip_lock(void)
{
    (void)zcl_once_call(&g_tun_ip_once, tun_ip_lock_init);
    zcl_mutex_lock(&g_tun_ip_lock);
}

static void tun_ip_unlock(void) { zcl_mutex_unlock(&g_tun_ip_lock); }

const char *mesh_tun_mode_string(enum mesh_tun_mode mode)
{
    switch (mode) {
    case MESH_TUN_MODE_ACTIVE: return "active";
    case MESH_TUN_MODE_SOCKS5_ONLY: return "socks5_only";
    case MESH_TUN_MODE_OFF: break;
    }
    return "off";
}

static struct net_manager *tun_net_manager_locked(void)
{
    struct boot_svc_ctx *svc = g_tun_ip_svc;
    return svc && svc->msg_processor ? svc->msg_processor->net_mgr : NULL;
}

static bool tun_local_overlay_ip(struct mesh_overlay_ip *out)
{
    uint8_t pubkey[32];
    tun_ip_lock();
#ifdef ZCL_TESTING
    if (g_tun_test_pub_set) {
        memcpy(pubkey, g_tun_test_pub, sizeof(pubkey));
        tun_ip_unlock();
        return mesh_overlay_derive_ip(pubkey, out);
    }
#endif
    struct net_manager *net = tun_net_manager_locked();
    if (net)
        memcpy(pubkey, net->identity_pub, sizeof(pubkey));
    tun_ip_unlock();
    return net && mesh_overlay_derive_ip(pubkey, out);
}

static struct tun_stream_state *tun_state_alloc(void)
{
    /* Use the service logger for this bounded allocation to keep the
     * stream service's CAP_NONE closure. */
    struct tun_stream_state *state =
        calloc(1, sizeof(*state)); /* raw-alloc-ok:mesh-tun-stream-owner */
    if (!state)
        LOG_ERROR(TUN_IP_TAG, "cannot allocate TUN stream state");
    return state;
}

static enum mesh_stream_refusal tun_service_open(
    struct mesh_stream *st, const uint8_t *payload, size_t len,
    uint8_t *reply, size_t reply_cap, size_t *reply_len, void *ctx)
{
    (void)reply;
    (void)reply_cap;
    (void)ctx;
    *reply_len = 0;
    if (!payload || len != MESH_TUN_OPEN_MAGIC_LEN)
        return MESH_STREAM_REFUSED_MALFORMED;
    bool zip2 = memcmp(payload, MESH_TUN_ZIP2, len) == 0;
    if (!zip2 && memcmp(payload, MESH_TUN_ZIP1, len) != 0)
        return MESH_STREAM_REFUSED_MALFORMED;
    struct tun_stream_state *state = tun_state_alloc();
    if (!state)
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    /* Queue the acknowledgement before allowing outbound traffic on ZIP2.
     * A failed acknowledgement refuses the OPEN and owns no stream state. */
    if (zip2 && (st->send_credit < len || !mesh_stream_send(st, payload, len))) {
        free(state);
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    }
    state->zip2_enabled = zip2;
    st->service_state = state;
    return MESH_STREAM_OK;
}

static void tun_deliver_inbound(const uint8_t peer_static[32],
                                const uint8_t *pkt, size_t pkt_len)
{
    tun_ip_lock();
    mesh_tun_inbound_sink_fn sink = g_tun_sink;
    void *sink_ctx = g_tun_sink_ctx;
    tun_ip_unlock();
    if (sink) {
        sink(peer_static, pkt, pkt_len, sink_ctx);
        return;
    }
    mesh_tun_dev_write(pkt, pkt_len);
}

static size_t tun_packet_length(const uint8_t *record)
{
    return ((size_t)record[0] << 8) | record[1];
}

/* Locally encoded records are contiguous. Keep whole packets within both
 * the available credit and the wire payload ceiling. */
static size_t tun_send_records(struct mesh_stream *st, const uint8_t *records,
                               size_t len)
{
    const struct tun_stream_state *state = st->service_state;
    size_t sent = 0, offset = 0;
    while (offset < len) {
        size_t frame_len = tun_packet_length(records + offset) + 2u;
        size_t limit = st->send_credit;
        if (limit > MESH_STREAM_PAYLOAD_MAX)
            limit = MESH_STREAM_PAYLOAD_MAX;
        if (frame_len > limit)
            break;
        size_t frame_count = 1;
        if (state && state->zip2_enabled) {
            while (frame_len < len - offset) {
                size_t next = tun_packet_length(records + offset + frame_len) + 2u;
                if (next > limit - frame_len)
                    break;
                frame_len += next;
                frame_count++;
            }
        }
        if (!mesh_stream_send(st, records + offset, frame_len))
            break;
        sent += frame_count;
        offset += frame_len;
    }
    atomic_fetch_add(&g_tun_out_ok, sent);
    atomic_fetch_add(&g_tun_bytes_out, offset - 2u * sent);
    return sent;
}

static void tun_flush_grant(struct mesh_stream *st, struct tun_stream_state *state)
{
    uint32_t grant = state->pending_grant;
    state->pending_grant = 0;
    /* The stream layer updates recv_credit even if queuing WINDOW fails.
     * Closing avoids granting those bytes twice on retry. */
    if (grant && !mesh_stream_grant(st, grant))
        mesh_stream_close(st, MESH_STREAM_REFUSED_UNAVAILABLE, NULL, 0);
}

static void tun_service_tick(struct mesh_stream *st, int64_t now, void *ctx)
{
    (void)ctx;
    struct tun_stream_state *state = st->service_state;
    if (!state)
        return;
    if (state->bootstrap && now - st->opened_unix >= MESH_TUN_NEGOTIATION_SECONDS) {
        mesh_stream_close(st, MESH_STREAM_REFUSED_UNAVAILABLE, NULL, 0);
        return;
    }
    tun_flush_grant(st, state);
}

static void tun_receive_packet(const struct mesh_stream *st, const uint8_t *pkt,
                               size_t pkt_len, const struct mesh_overlay_ip *sender_ip,
                               const struct mesh_overlay_ip *local_ip)
{
    struct mesh_overlay_packet_meta meta;
    enum mesh_overlay_packet_verdict v = mesh_overlay_packet_validate_inbound(
        pkt, pkt_len, sender_ip, local_ip, &meta);
    if (v != MESH_OVERLAY_PKT_OK) {
        atomic_fetch_add(&g_tun_in_refused, 1);
        if (v == MESH_OVERLAY_PKT_ERR_SRC_SPOOFED)
            atomic_fetch_add(&g_tun_spoof_refused, 1);
        LOG_WARN(TUN_IP_TAG, "dropped inbound ip packet: %s",
                 mesh_overlay_packet_verdict_string(v));
        return;
    }
    atomic_fetch_add(&g_tun_in_ok, 1);
    atomic_fetch_add(&g_tun_bytes_in, (uint64_t)pkt_len);
    tun_deliver_inbound(st->peer_static, pkt, pkt_len);
}

static bool tun_records_valid(const uint8_t *payload, size_t len, bool zip2)
{
    if (!payload || len < 2u)
        return false;
    if (!zip2) {
        size_t pkt_len = tun_packet_length(payload);
        return pkt_len > 0 && (size_t)pkt_len + 2u == len;
    }
    while (len >= 2u) {
        size_t pkt_len = tun_packet_length(payload);
        if (pkt_len == 0 || pkt_len > len - 2u)
            return false;
        payload += pkt_len + 2u;
        len -= pkt_len + 2u;
    }
    return len == 0;
}

static void tun_service_data(struct mesh_stream *st, const uint8_t *payload,
                             size_t len, void *ctx)
{
    (void)ctx;
    struct tun_stream_state *state = st->service_state;
    if (!state) {
        mesh_stream_close(st, MESH_STREAM_REFUSED_UNAVAILABLE, NULL, 0);
        return;
    }
    if (state->bootstrap) {
        if (len != MESH_TUN_OPEN_MAGIC_LEN ||
            memcmp(payload, MESH_TUN_ZIP2, len) != 0) {
            mesh_stream_close(st, MESH_STREAM_REFUSED_MALFORMED, NULL, 0);
            return;
        }
        state->zip2_enabled = true;
        struct tun_bootstrap *boot = state->bootstrap;
        state->bootstrap = NULL;
        size_t sent = tun_send_records(st, boot->records, boot->len);
        atomic_fetch_add(&g_tun_out_refused, boot->count - sent);
        free(boot);
    } else {
        struct mesh_overlay_ip sender_ip, local_ip;
        /* Malformed framing discards the entire frame. A well-framed
         * packet with an invalid IP header/address drops only that packet. */
        if (!tun_records_valid(payload, len, state->zip2_enabled) ||
            !mesh_overlay_derive_ip(st->peer_static, &sender_ip) ||
            !tun_local_overlay_ip(&local_ip)) {
            atomic_fetch_add(&g_tun_in_refused, 1);
        } else {
            for (size_t off = 0; off < len;) {
                size_t pkt_len = tun_packet_length(payload + off);
                tun_receive_packet(st, payload + off + 2u, pkt_len,
                                   &sender_ip, &local_ip);
                off += pkt_len + 2u;
            }
        }
    }
    state->pending_grant += (uint32_t)len;
    if (state->pending_grant >= MESH_TUN_GRANT_THRESHOLD ||
        st->recv_credit <= MESH_TUN_STREAM_WINDOW / 2u)
        tun_flush_grant(st, state);
}

static void tun_service_release(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    struct tun_stream_state *state = st->service_state;
    if (state && state->bootstrap) {
        atomic_fetch_add(&g_tun_out_refused, state->bootstrap->count);
        free(state->bootstrap);
    }
    free(state);
    st->service_state = NULL;
}

static bool tun_queue_fallback(struct tun_stream_state *state)
{
    tun_ip_lock();
    if (g_tun_fallback_count == MESH_TUN_FALLBACK_MAX) {
        tun_ip_unlock();
        return false;
    }
    struct tun_bootstrap *boot = state->bootstrap;
    state->bootstrap = NULL;
    if (g_tun_fallback_tail)
        g_tun_fallback_tail->next = boot;
    else
        g_tun_fallback_head = boot;
    g_tun_fallback_tail = boot;
    g_tun_fallback_count++;
    tun_ip_unlock();
    return true;
}

static void tun_service_close(struct mesh_stream *st,
                              enum mesh_stream_refusal reason,
                              const uint8_t *payload, size_t len, void *ctx)
{
    (void)payload;
    (void)len;
    (void)ctx;
    struct tun_stream_state *state = st->service_state;
    /* The legacy OPEN handler refuses ZIP2 with an empty MALFORMED close.
     * Use the stream decoder's verdict before any DATA or WINDOW. The
     * VPN tick opens ZIP1 on the same session and replays the unsent group. */
    bool legacy = st->remote_closed && reason == MESH_STREAM_REFUSED_MALFORMED &&
                  len == 0 && !st->peer_answered && state && state->bootstrap;
    bool queued = legacy && tun_queue_fallback(state);
    tun_service_release(st, NULL);
    if (queued)
        mesh_vpn_request_tick();
    if (!legacy)
        mesh_stream_release(st);
}

void mesh_tun_wire(struct boot_svc_ctx *svc)
{
    tun_ip_lock();
    g_tun_ip_svc = svc;
    bool already = g_tun_ip_registered;
    tun_ip_unlock();
    if (!already) {
        struct mesh_stream_service reg = {
            .name = MESH_TUN_SERVICE_NAME,
            .required_pairing_capability = MESH_PAIRING_CAP_TUNNEL,
            .on_open = tun_service_open,
            .on_data = tun_service_data,
            .on_close = tun_service_close,
            .on_tick = tun_service_tick,
            .on_release = tun_service_release,
        };
        if (mesh_stream_service_register(&reg)) {
            tun_ip_lock();
            g_tun_ip_registered = true;
            tun_ip_unlock();
            LOG_INFO(TUN_IP_TAG, "ip overlay stream service armed");
        }
    }
}

static struct tun_bootstrap *tun_take_fallback(void)
{
    tun_ip_lock();
    struct tun_bootstrap *head = g_tun_fallback_head;
    g_tun_fallback_head = NULL;
    g_tun_fallback_tail = NULL;
    g_tun_fallback_count = 0;
    tun_ip_unlock();
    return head;
}

void mesh_tun_shutdown(void)
{
    mesh_tun_close_device();
    tun_send_lock();
    tun_ip_lock();
    bool was_reg = g_tun_ip_registered;
    g_tun_ip_registered = false;
    g_tun_ip_svc = NULL;
    g_tun_sink = NULL;
    g_tun_sink_ctx = NULL;
    tun_ip_unlock();
    if (was_reg)
        mesh_stream_service_unregister(MESH_TUN_SERVICE_NAME);
    for (struct tun_bootstrap *boot = tun_take_fallback(); boot;) {
        struct tun_bootstrap *next = boot->next;
        atomic_fetch_add(&g_tun_out_refused, boot->count);
        free(boot);
        boot = next;
    }
    zcl_mutex_unlock(&g_tun_send_lock);
}

static bool tun_same_session(const struct noise_transport_snapshot *session,
                              const uint8_t peer[32], const uint8_t transcript[32],
                              uint64_t generation)
{
    return session->connection_generation == generation &&
           memcmp(session->remote_static, peer, 32) == 0 &&
           memcmp(session->transcript_hash, transcript, 32) == 0;
}

static bool tun_fallback_waiting(const struct noise_transport_snapshot *session)
{
    if (atomic_load_explicit(&g_tun_fallback_count, memory_order_relaxed) == 0)
        return false;
    tun_ip_lock();
    bool waiting = false;
    for (const struct tun_bootstrap *boot = g_tun_fallback_head;
         boot && !waiting; boot = boot->next) {
        waiting = tun_same_session(&boot->session, session->remote_static,
                                   session->transcript_hash, session->connection_generation);
    }
    tun_ip_unlock();
    return waiting;
}

struct tun_send_visit {
    const struct noise_transport_snapshot *session;
    const uint8_t *records;
    size_t len;
    size_t sent;
    bool found_live_stream;
    bool fallback_waiting;
    bool refused_zip2;
};

static bool tun_send_visitor(struct mesh_stream *st, void *ctx)
{
    struct tun_send_visit *v = ctx;
    if (!tun_same_session(v->session, st->peer_static, st->transcript_hash,
                          st->connection_generation))
        return true;
    /* A refusal may have arrived since session selection. Leave the first
     * group for the VPN tick and backpressure this newer group. */
    if (tun_fallback_waiting(v->session)) {
        v->fallback_waiting = true;
        return false;
    }
    if (st->ended) {
        /* Only ZIP2 negotiation refusals linger in this service. */
        v->refused_zip2 = true;
        return true;
    }
    v->found_live_stream = true;
    struct tun_stream_state *state = st->service_state;
    if (state && !state->bootstrap)
        v->sent = tun_send_records(st, v->records, v->len);
    return false;
}

static size_t tun_send_on_session(struct tun_send_visit *visit, size_t count,
                                  enum mesh_stream_refusal *refusal)
{
    *refusal = MESH_STREAM_OK;
    mesh_stream_visit(MESH_TUN_SERVICE_NAME, tun_send_visitor, visit);
    if (visit->found_live_stream || visit->fallback_waiting)
        return visit->sent;
    /* The stream table can reclaim the ended slot before the VPN tick.
     * The pending replay still owns the session's next TUN send. */
    if (tun_fallback_waiting(visit->session))
        return 0;

    struct tun_stream_state *state = tun_state_alloc();
    if (!state)
        return 0;
    bool zip2 = !visit->refused_zip2;
    if (zip2) {
        struct tun_bootstrap *boot =
            malloc(sizeof(*boot) + visit->len); /* raw-alloc-ok:mesh-tun-stream-owner */
        if (!boot) {
            LOG_ERROR(TUN_IP_TAG, "cannot buffer %zu bytes for ZIP2 negotiation",
                      visit->len);
            free(state);
            return 0;
        }
        *boot = (struct tun_bootstrap){
            .session = *visit->session, .count = count, .len = visit->len,
        };
        memcpy(boot->records, visit->records, visit->len);
        state->bootstrap = boot;
    }

    *refusal = mesh_stream_open_bound(
        MESH_TUN_SERVICE_NAME, visit->session->remote_static, visit->session,
        MESH_TUN_STREAM_WINDOW, (const uint8_t *)(zip2 ? MESH_TUN_ZIP2 : MESH_TUN_ZIP1),
        MESH_TUN_OPEN_MAGIC_LEN, state, NULL);
    if (*refusal != MESH_STREAM_OK) {
        free(state->bootstrap);
        free(state);
        return 0;
    }
    /* The stream owns state after OPEN. It may already have processed a
     * reply or a refusal on another thread. */
    if (zip2)
        return count;
    mesh_stream_visit(MESH_TUN_SERVICE_NAME, tun_send_visitor, visit);
    return visit->sent;
}

static bool tun_fallback_session(struct net_manager *net,
                                 const struct noise_transport_snapshot *bound,
                                 struct noise_transport_snapshot *current)
{
    if (!net)
        return false;
    if (boot_mesh_select_preferred_session(net, bound->remote_static, current, NULL) &&
        tun_same_session(current, bound->remote_static, bound->transcript_hash,
                         bound->connection_generation))
        return true;
    return !netbase_onlynet_onion() &&
           boot_mesh_select_tor_session(net, bound->remote_static, current) &&
           tun_same_session(current, bound->remote_static, bound->transcript_hash,
                            bound->connection_generation);
}

static void tun_flush_fallback_locked(struct net_manager *net)
{
    for (struct tun_bootstrap *boot = tun_take_fallback(); boot;) {
        struct tun_bootstrap *next = boot->next;
        const struct noise_transport_snapshot *bound = &boot->session;
        struct noise_transport_snapshot current;
        size_t sent = 0;
        /* Recheck pairing and route policy before retrying the same bound
         * session. An old refusal never downgrades a new Noise session. */
        if (tun_fallback_session(net, bound, &current)) {
            struct tun_send_visit visit = {
                .session = &current, .records = boot->records, .len = boot->len,
                .refused_zip2 = true,
            };
            enum mesh_stream_refusal refusal;
            sent = tun_send_on_session(&visit, boot->count, &refusal);
        }
        atomic_fetch_add(&g_tun_out_refused, boot->count - sent);
        free(boot);
        boot = next;
    }
}

void mesh_tun_flush_fallback(void)
{
    tun_send_lock();
    tun_ip_lock();
    struct net_manager *net = tun_net_manager_locked();
    tun_ip_unlock();
    tun_flush_fallback_locked(net);
    zcl_mutex_unlock(&g_tun_send_lock);
}

static size_t tun_send_run(struct net_manager *net, const uint8_t peer[32],
                           const uint8_t *records, size_t len, size_t count)
{
    struct noise_transport_snapshot preferred;
    bool direct = false;
    size_t sent = 0;
    if (net && boot_mesh_select_preferred_session(net, peer, &preferred, &direct)) {
        struct tun_send_visit visit = {
            .session = &preferred, .records = records, .len = len,
        };
        enum mesh_stream_refusal refusal;
        sent = tun_send_on_session(&visit, count, &refusal);
        if (direct && !netbase_onlynet_onion() &&
            (refusal == MESH_STREAM_REFUSED_PEER_NOT_CONNECTED ||
             refusal == MESH_STREAM_REFUSED_UNAVAILABLE) &&
            boot_mesh_select_tor_session(net, peer, &preferred)) {
            visit = (struct tun_send_visit){
                .session = &preferred, .records = records, .len = len,
            };
            sent = tun_send_on_session(&visit, count, &refusal);
        }
    }
    atomic_fetch_add(&g_tun_out_refused, count - sent);
    return sent;
}

static size_t tun_send_batch(const struct mesh_tun_packet *packets, size_t count,
                             const struct mesh_overlay_table *table,
                             enum mesh_overlay_packet_verdict *last_verdict)
{
    struct mesh_overlay_ip local_ip;
    if (count == 0)
        return 0;
    tun_send_lock();
    tun_ip_lock();
    struct net_manager *net = tun_net_manager_locked();
    tun_ip_unlock();
    if (!tun_local_overlay_ip(&local_ip)) {
        atomic_fetch_add(&g_tun_out_refused, count);
        *last_verdict = MESH_OVERLAY_PKT_ERR_EMPTY;
        zcl_mutex_unlock(&g_tun_send_lock);
        return 0;
    }
    uint8_t records[MESH_TUN_BATCH_BYTES];
    const struct mesh_overlay_entry *target = NULL;
    size_t len = 0, wait_count = 0, sent = 0;
    for (size_t i = 0; i < count; i++) {
        const struct mesh_overlay_entry *peer = NULL;
        struct mesh_overlay_packet_meta meta;
        const struct mesh_tun_packet *pkt = &packets[i];
        *last_verdict = mesh_overlay_packet_route_outbound(
            pkt->data, pkt->len, &local_ip, table, &peer, &meta);
        if (target && (*last_verdict != MESH_OVERLAY_PKT_OK || peer != target ||
                       pkt->len + 2u > sizeof(records) - len)) {
            sent += tun_send_run(net, target->noise_pubkey, records, len, wait_count);
            target = NULL;
            len = 0;
            wait_count = 0;
        }
        if (*last_verdict != MESH_OVERLAY_PKT_OK) {
            atomic_fetch_add(&g_tun_out_refused, 1);
            continue;
        }
        target = peer;
        records[len] = (uint8_t)(pkt->len >> 8);
        records[len + 1u] = (uint8_t)pkt->len;
        memcpy(records + len + 2u, pkt->data, pkt->len);
        len += 2u + pkt->len;
        wait_count++;
    }
    if (target)
        sent += tun_send_run(net, target->noise_pubkey, records, len, wait_count);
    zcl_mutex_unlock(&g_tun_send_lock);
    return sent;
}

size_t mesh_tun_send_batch(const struct mesh_tun_packet *packets, size_t count,
                           const struct mesh_overlay_table *table)
{
    enum mesh_overlay_packet_verdict verdict;
    return tun_send_batch(packets, count, table, &verdict);
}

enum mesh_overlay_packet_verdict mesh_tun_send_packet(
    const uint8_t *pkt, size_t len, const struct mesh_overlay_table *table)
{
    struct mesh_tun_packet packet = {pkt, len};
    enum mesh_overlay_packet_verdict verdict = MESH_OVERLAY_PKT_OK;
    if (tun_send_batch(&packet, 1, table, &verdict) == 0 &&
        verdict == MESH_OVERLAY_PKT_OK)
        return MESH_OVERLAY_PKT_ERR_PEER_UNPAIRED;
    return verdict;
}

void mesh_tun_set_inbound_sink(mesh_tun_inbound_sink_fn fn, void *ctx)
{
    tun_ip_lock();
    g_tun_sink = fn;
    g_tun_sink_ctx = ctx;
    tun_ip_unlock();
}

void mesh_tun_get_stats(struct mesh_tun_stats *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    mesh_tun_dev_snapshot(out);
    out->inbound_ok = atomic_load_explicit(&g_tun_in_ok, memory_order_relaxed);
    out->inbound_refused =
        atomic_load_explicit(&g_tun_in_refused, memory_order_relaxed);
    out->spoofed_refused =
        atomic_load_explicit(&g_tun_spoof_refused, memory_order_relaxed);
    out->outbound_ok =
        atomic_load_explicit(&g_tun_out_ok, memory_order_relaxed);
    out->outbound_refused =
        atomic_load_explicit(&g_tun_out_refused, memory_order_relaxed);
    out->bytes_in =
        atomic_load_explicit(&g_tun_bytes_in, memory_order_relaxed);
    out->bytes_out =
        atomic_load_explicit(&g_tun_bytes_out, memory_order_relaxed);
}

#ifdef ZCL_TESTING
void mesh_tun_test_bind(struct boot_svc_ctx *svc)
{
    if (svc) {
        mesh_tun_wire(svc);
    } else {
        mesh_tun_shutdown();
    }
}

void mesh_tun_test_reset(void)
{
    mesh_tun_close_device();
    mesh_tun_dev_reset_stats();
    tun_ip_lock();
    g_tun_sink = NULL;
    g_tun_sink_ctx = NULL;
    g_tun_test_pub_set = false;
    memset(g_tun_test_pub, 0, sizeof(g_tun_test_pub));
    tun_ip_unlock();
    atomic_store_explicit(&g_tun_in_ok, 0, memory_order_relaxed);
    atomic_store_explicit(&g_tun_in_refused, 0, memory_order_relaxed);
    atomic_store_explicit(&g_tun_spoof_refused, 0, memory_order_relaxed);
    atomic_store_explicit(&g_tun_out_ok, 0, memory_order_relaxed);
    atomic_store_explicit(&g_tun_out_refused, 0, memory_order_relaxed);
    atomic_store_explicit(&g_tun_bytes_in, 0, memory_order_relaxed);
    atomic_store_explicit(&g_tun_bytes_out, 0, memory_order_relaxed);
}

void mesh_tun_test_set_local_pubkey(const uint8_t pubkey[32])
{
    tun_ip_lock();
    if (pubkey) {
        memcpy(g_tun_test_pub, pubkey, 32);
        g_tun_test_pub_set = true;
    } else {
        g_tun_test_pub_set = false;
        memset(g_tun_test_pub, 0, sizeof(g_tun_test_pub));
    }
    tun_ip_unlock();
}
#endif
