/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Authenticated "ip" mesh_stream service with fail-closed inbound
 * anti-spoof validation and outbound overlay routing.
 *
 * LOCK ORDER: g_tun_ip_lock is strictly INNER to mesh_stream's lane lock.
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
#include <string.h>

#define TUN_IP_TAG "net.mesh_tun"
#define MESH_TUN_OPEN_MAGIC "ZIP1"
#define MESH_TUN_OPEN_MAGIC_LEN 4u
#define MESH_TUN_STREAM_WINDOW MESH_STREAM_INITIAL_WINDOW

static zcl_mutex_t g_tun_ip_lock;
static zcl_once_t g_tun_ip_once = ZCL_ONCE_INIT;
static struct boot_svc_ctx *g_tun_ip_svc;
static bool g_tun_ip_registered;
static mesh_tun_inbound_sink_fn g_tun_sink;
static void *g_tun_sink_ctx;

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

static void tun_ip_lock_init(void) { zcl_mutex_init(&g_tun_ip_lock); }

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

static bool tun_local_overlay_ip(struct mesh_overlay_ip *out)
{
#ifdef ZCL_TESTING
    if (g_tun_test_pub_set)
        return mesh_overlay_derive_ip(g_tun_test_pub, out);
#endif
    struct boot_svc_ctx *svc = g_tun_ip_svc;
    if (!svc || !svc->msg_processor || !svc->msg_processor->net_mgr)
        return false;
    return mesh_overlay_derive_ip(svc->msg_processor->net_mgr->identity_pub,
                                  out);
}

static enum mesh_stream_refusal tun_service_open(
    struct mesh_stream *st, const uint8_t *payload, size_t len,
    uint8_t *reply, size_t reply_cap, size_t *reply_len, void *ctx)
{
    (void)st;
    (void)reply;
    (void)reply_cap;
    (void)ctx;
    *reply_len = 0;
    if (!payload || len != MESH_TUN_OPEN_MAGIC_LEN ||
        memcmp(payload, MESH_TUN_OPEN_MAGIC, MESH_TUN_OPEN_MAGIC_LEN) != 0)
        return MESH_STREAM_REFUSED_MALFORMED;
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

static void tun_service_data(struct mesh_stream *st, const uint8_t *payload,
                             size_t len, void *ctx)
{
    (void)ctx;
    if (!st || !payload || len < 2u) {
        atomic_fetch_add(&g_tun_in_refused, 1);
        if (st && len > 0)
            (void)mesh_stream_grant(st, (uint32_t)len);
        return;
    }
    uint16_t pkt_len =
        (uint16_t)(((uint16_t)payload[0] << 8) | (uint16_t)payload[1]);
    if (pkt_len == 0 || (size_t)pkt_len + 2u != len) {
        atomic_fetch_add(&g_tun_in_refused, 1);
        (void)mesh_stream_grant(st, (uint32_t)len);
        return;
    }
    struct mesh_overlay_ip sender_ip;
    struct mesh_overlay_ip local_ip;
    if (!mesh_overlay_derive_ip(st->peer_static, &sender_ip) ||
        !tun_local_overlay_ip(&local_ip)) {
        atomic_fetch_add(&g_tun_in_refused, 1);
        (void)mesh_stream_grant(st, (uint32_t)len);
        return;
    }
    struct mesh_overlay_packet_meta meta;
    enum mesh_overlay_packet_verdict v = mesh_overlay_packet_validate_inbound(
        payload + 2, pkt_len, &sender_ip, &local_ip, &meta);
    if (v != MESH_OVERLAY_PKT_OK) {
        atomic_fetch_add(&g_tun_in_refused, 1);
        if (v == MESH_OVERLAY_PKT_ERR_SRC_SPOOFED)
            atomic_fetch_add(&g_tun_spoof_refused, 1);
        LOG_WARN(TUN_IP_TAG, "dropped inbound ip packet: %s",
                 mesh_overlay_packet_verdict_string(v));
        (void)mesh_stream_grant(st, (uint32_t)len);
        return;
    }
    atomic_fetch_add(&g_tun_in_ok, 1);
    atomic_fetch_add(&g_tun_bytes_in, (uint64_t)pkt_len);
    tun_deliver_inbound(st->peer_static, payload + 2, pkt_len);
    (void)mesh_stream_grant(st, (uint32_t)len);
}

static void tun_service_close(struct mesh_stream *st,
                              enum mesh_stream_refusal reason,
                              const uint8_t *payload, size_t len, void *ctx)
{
    (void)reason;
    (void)payload;
    (void)len;
    (void)ctx;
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
        };
        if (mesh_stream_service_register(&reg)) {
            tun_ip_lock();
            g_tun_ip_registered = true;
            tun_ip_unlock();
            LOG_INFO(TUN_IP_TAG, "ip overlay stream service armed");
        }
    }
}

void mesh_tun_shutdown(void)
{
    mesh_tun_close_device();
    tun_ip_lock();
    bool was_reg = g_tun_ip_registered;
    g_tun_ip_registered = false;
    g_tun_ip_svc = NULL;
    g_tun_sink = NULL;
    g_tun_sink_ctx = NULL;
    tun_ip_unlock();
    if (was_reg)
        mesh_stream_service_unregister(MESH_TUN_SERVICE_NAME);
}

struct tun_send_visit {
    const uint8_t *peer_static;
    const struct noise_transport_snapshot *require_session;
    const uint8_t *frame;
    size_t frame_len;
    bool sent;
};

static bool tun_send_visitor(struct mesh_stream *st, void *ctx)
{
    struct tun_send_visit *v = ctx;
    if (st->ended || memcmp(st->peer_static, v->peer_static, 32) != 0)
        return true;
    if (v->require_session &&
        (memcmp(st->transcript_hash, v->require_session->transcript_hash, 32) !=
             0 ||
         st->connection_generation != v->require_session->connection_generation))
        return true;
    if (mesh_stream_send(st, v->frame, v->frame_len)) {
        v->sent = true;
        return false;
    }
    return true;
}

static enum mesh_stream_refusal tun_open_stream(
    const uint8_t peer_static[32], bool onion_only,
    const struct noise_transport_snapshot *tor_session, uint64_t *sid_out)
{
    if (onion_only) {
        if (!tor_session)
            return MESH_STREAM_REFUSED_PEER_NOT_CONNECTED;
        return mesh_stream_open_bound(
            MESH_TUN_SERVICE_NAME, peer_static, tor_session,
            MESH_TUN_STREAM_WINDOW, (const uint8_t *)MESH_TUN_OPEN_MAGIC,
            MESH_TUN_OPEN_MAGIC_LEN, NULL, sid_out);
    }
    struct boot_svc_ctx *svc = g_tun_ip_svc;
    if (svc && svc->msg_processor && svc->msg_processor->net_mgr) {
        struct noise_transport_snapshot snap;
        struct p2p_node *direct = boot_mesh_find_transport_peer(
            svc->msg_processor->net_mgr, peer_static, true, &snap);
        if (direct) {
            p2p_node_release(direct);
            enum mesh_stream_refusal r = mesh_stream_open_bound(
                MESH_TUN_SERVICE_NAME, peer_static, &snap,
                MESH_TUN_STREAM_WINDOW, (const uint8_t *)MESH_TUN_OPEN_MAGIC,
                MESH_TUN_OPEN_MAGIC_LEN, NULL, sid_out);
            if (r == MESH_STREAM_OK)
                return r;
        }
    }
    return mesh_stream_open(MESH_TUN_SERVICE_NAME, peer_static,
                            MESH_TUN_STREAM_WINDOW,
                            (const uint8_t *)MESH_TUN_OPEN_MAGIC,
                            MESH_TUN_OPEN_MAGIC_LEN, NULL, sid_out);
}

static bool tun_find_tor_session(const uint8_t peer_static[32],
                                 struct noise_transport_snapshot *out)
{
    struct boot_svc_ctx *svc = g_tun_ip_svc;
    if (!svc || !svc->msg_processor || !svc->msg_processor->net_mgr)
        return false;
    struct p2p_node *tor_peer = boot_mesh_find_transport_peer(
        svc->msg_processor->net_mgr, peer_static, false, out);
    if (!tor_peer)
        return false;
    p2p_node_release(tor_peer);
    return true;
}

enum mesh_overlay_packet_verdict mesh_tun_send_packet(
    const uint8_t *pkt, size_t len, const struct mesh_overlay_table *table)
{
    struct mesh_overlay_ip local_ip;
    if (!tun_local_overlay_ip(&local_ip)) {
        atomic_fetch_add(&g_tun_out_refused, 1);
        return MESH_OVERLAY_PKT_ERR_EMPTY;
    }
    const struct mesh_overlay_entry *peer = NULL;
    struct mesh_overlay_packet_meta meta;
    enum mesh_overlay_packet_verdict v = mesh_overlay_packet_route_outbound(
        pkt, len, &local_ip, table, &peer, &meta);
    if (v != MESH_OVERLAY_PKT_OK) {
        atomic_fetch_add(&g_tun_out_refused, 1);
        return v;
    }
    bool onion_only = netbase_onlynet_onion();
    struct noise_transport_snapshot tor_snap;
    if (onion_only && !tun_find_tor_session(peer->noise_pubkey, &tor_snap)) {
        atomic_fetch_add(&g_tun_out_refused, 1);
        return MESH_OVERLAY_PKT_ERR_PEER_UNPAIRED;
    }
    uint8_t frame[2u + MESH_OVERLAY_MTU];
    frame[0] = (uint8_t)((len >> 8) & 0xffu);
    frame[1] = (uint8_t)(len & 0xffu);
    memcpy(frame + 2, pkt, len);
    struct tun_send_visit visit = {
        .peer_static = peer->noise_pubkey,
        .require_session = onion_only ? &tor_snap : NULL,
        .frame = frame,
        .frame_len = 2u + len,
        .sent = false,
    };
    mesh_stream_visit(MESH_TUN_SERVICE_NAME, tun_send_visitor, &visit);
    if (!visit.sent) {
        uint64_t sid = 0;
        if (tun_open_stream(peer->noise_pubkey, onion_only,
                            onion_only ? &tor_snap : NULL, &sid) ==
            MESH_STREAM_OK)
            mesh_stream_visit(MESH_TUN_SERVICE_NAME, tun_send_visitor, &visit);
    }
    if (!visit.sent) {
        atomic_fetch_add(&g_tun_out_refused, 1);
        return MESH_OVERLAY_PKT_ERR_PEER_UNPAIRED;
    }
    atomic_fetch_add(&g_tun_out_ok, 1);
    atomic_fetch_add(&g_tun_bytes_out, (uint64_t)len);
    return MESH_OVERLAY_PKT_OK;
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
    mesh_tun_dev_snapshot(&out->mode, &out->configured, &out->ipv4_ready,
                          &out->ipv6_ready, &out->mtu, out->ifname,
                          out->reason);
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
