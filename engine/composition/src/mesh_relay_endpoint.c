/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Local endpoint termination and client initiator lane for the
 * authenticated 1-hop "rel" Mesh VPN NAT-traversal relay service.
 *
 * LOCK ORDER: relay_lock() is strictly INNER to mesh_stream's lane lock.
 */

#include "config/mesh_relay.h"
#include "mesh_relay_internal.h"

#include "base/cleanse.h"
#include "base/safe_alloc.h"

#include <stdlib.h>
#include <string.h>

struct relay_service_entry {
    bool used;
    uint8_t magic[MESH_RELAY_SERVICE_MAGIC_LEN];
    struct mesh_relay_hooks hooks;
};

struct relay_endpoint_slot {
    bool used;
    bool live;
    bool is_client;
    bool close_requested;
    bool abort_requested;
    bool hooks_bound;
    uint32_t handle;
    uint8_t peer_pub[32];
    uint8_t relay_pub[32];
    uint8_t magic_buf[MESH_RELAY_SERVICE_MAGIC_LEN];
    uint8_t magic_len;
    struct mesh_relay_hooks hooks;
    uint8_t *tx_buf;
    size_t tx_len;
    uint32_t rx_grant;
};

static struct relay_endpoint_slot g_endpoints[RELAY_ENDPOINTS_MAX];
static struct mesh_relay_hooks g_hooks;
static struct relay_service_entry g_services[MESH_RELAY_SERVICES_MAX];
static uint32_t g_next_handle = 1u;

static struct relay_service_entry *relay_find_service_locked(
    const uint8_t magic[MESH_RELAY_SERVICE_MAGIC_LEN])
{
    for (size_t i = 0; i < MESH_RELAY_SERVICES_MAX; i++) {
        if (g_services[i].used &&
            memcmp(g_services[i].magic, magic, MESH_RELAY_SERVICE_MAGIC_LEN) == 0)
            return &g_services[i];
    }
    return NULL;
}

static bool relay_has_any_service_locked(void)
{
    for (size_t i = 0; i < MESH_RELAY_SERVICES_MAX; i++) {
        if (g_services[i].used)
            return true;
    }
    return false;
}

static bool relay_handle_in_use_locked(uint32_t h)
{
    uint32_t tag_gen = h & 0xfffffu;
    for (size_t i = 0; i < RELAY_ENDPOINTS_MAX; i++) {
        if (!g_endpoints[i].used)
            continue;
        if (g_endpoints[i].handle == h ||
            (g_endpoints[i].handle & 0xfffffu) == tag_gen)
            return true;
    }
    return false;
}

static uint32_t relay_alloc_handle_locked(void)
{
    for (size_t tries = 0; tries <= RELAY_ENDPOINTS_MAX + 2u; tries++) {
        uint32_t h = g_next_handle++;
        if (h == 0 || (h & 0xfffffu) == 0)
            continue;
        if (!relay_handle_in_use_locked(h))
            return h;
    }
    return 0;
}

static struct relay_endpoint_slot *relay_find_ep_by_tag_locked(size_t idx,
                                                               uint32_t gen)
{
    if (idx >= RELAY_ENDPOINTS_MAX)
        return NULL;
    struct relay_endpoint_slot *ep = &g_endpoints[idx];
    if (!ep->used || (ep->handle & 0xfffffu) != gen)
        return NULL;
    return ep;
}

static struct relay_endpoint_slot *relay_find_ep_by_handle_locked(
    uint32_t handle)
{
    if (handle == 0)
        return NULL;
    for (size_t i = 0; i < RELAY_ENDPOINTS_MAX; i++) {
        if (g_endpoints[i].used && g_endpoints[i].handle == handle)
            return &g_endpoints[i];
    }
    return NULL;
}

static size_t relay_find_free_ep_locked(void)
{
    for (size_t i = 0; i < RELAY_ENDPOINTS_MAX; i++) {
        if (!g_endpoints[i].used)
            return i;
    }
    return RELAY_ENDPOINTS_MAX;
}

static void relay_ep_free_locked(struct relay_endpoint_slot *ep)
{
    free(ep->tx_buf);
    memset(ep, 0, sizeof(*ep));
}

void relay_ep_reset_locked(void)
{
    for (size_t i = 0; i < RELAY_ENDPOINTS_MAX; i++)
        relay_ep_free_locked(&g_endpoints[i]);
    memset(&g_hooks, 0, sizeof(g_hooks));
    memset(g_services, 0, sizeof(g_services));
}

static enum mesh_stream_refusal relay_validate_deliver_open(
    const struct mesh_stream *st, const uint8_t *payload, size_t len,
    uint8_t origin_pub[32])
{
    if (mesh_relay_decode_deliver(payload, len, origin_pub) != MESH_RELAY_OK ||
        mesh_relay_check_pair(st->peer_static, origin_pub) != MESH_RELAY_OK ||
        st->recv_credit > MESH_RELAY_BUF_CAP)
        return MESH_STREAM_REFUSED_MALFORMED;
    uint8_t local_pub[32];
    if (!relay_local_pubkey(local_pub))
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    if (memcmp(local_pub, origin_pub, sizeof(local_pub)) == 0)
        return MESH_STREAM_REFUSED_MALFORMED;
    /* Zero transitive trust amplification: origin A must also be paired here. */
    if (!relay_peer_has_tunnel_cap(origin_pub))
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    return MESH_STREAM_OK;
}

static size_t relay_ep_claim_slot_locked(const uint8_t peer_pub[32],
                                         bool is_client, uint8_t *tx_buf,
                                         uint32_t *handle_out)
{
    size_t idx = relay_find_free_ep_locked();
    if (idx == RELAY_ENDPOINTS_MAX)
        return RELAY_ENDPOINTS_MAX;
    uint32_t handle = relay_alloc_handle_locked();
    if (handle == 0)
        return RELAY_ENDPOINTS_MAX;
    struct relay_endpoint_slot *ep = &g_endpoints[idx];
    memset(ep, 0, sizeof(*ep));
    ep->used = true;
    ep->live = true;
    ep->is_client = is_client;
    ep->handle = handle;
    memcpy(ep->peer_pub, peer_pub, 32);
    ep->tx_buf = tx_buf;
    *handle_out = handle;
    return idx;
}

enum mesh_stream_refusal relay_ep_accept_deliver(struct mesh_stream *st,
                                                 const uint8_t *payload,
                                                 size_t len)
{
    uint8_t origin_pub[32];
    enum mesh_stream_refusal vr =
        relay_validate_deliver_open(st, payload, len, origin_pub);
    if (vr != MESH_STREAM_OK)
        return vr;

    relay_lock();
    struct mesh_relay_hooks hooks = g_hooks;
    bool legacy = hooks.on_deliver != NULL;
    bool has_svcs = !legacy && relay_has_any_service_locked();
    relay_unlock();
    if (!legacy && !has_svcs)
        return MESH_STREAM_REFUSED_UNAVAILABLE;

    uint8_t *tx_buf = zcl_malloc(MESH_RELAY_BUF_CAP, "mesh_relay_ep_tx");
    if (!tx_buf)
        return MESH_STREAM_REFUSED_UNAVAILABLE;

    uint32_t handle = 0;
    relay_lock();
    size_t idx = relay_ep_claim_slot_locked(origin_pub, false, tx_buf, &handle);
    if (idx < RELAY_ENDPOINTS_MAX) {
        memcpy(g_endpoints[idx].relay_pub, st->peer_static, 32);
        if (legacy) {
            g_endpoints[idx].hooks = hooks;
            g_endpoints[idx].hooks_bound = true;
        }
    }
    void *tag =
        (idx < RELAY_ENDPOINTS_MAX)
            ? relay_make_tag(RELAY_ROLE_DELIVERED, idx, handle & 0xfffffu)
            : NULL;
    relay_unlock();
    if (idx == RELAY_ENDPOINTS_MAX) {
        free(tx_buf);
        return MESH_STREAM_REFUSED_CAP;
    }

    if (legacy &&
        !hooks.on_deliver(origin_pub, st->peer_static, handle, hooks.ctx)) {
        relay_lock();
        if (g_endpoints[idx].used && g_endpoints[idx].handle == handle)
            relay_ep_free_locked(&g_endpoints[idx]);
        relay_unlock();
        return MESH_STREAM_CLOSED_BY_SERVICE;
    }
    st->service_state = tag;
    return MESH_STREAM_OK;
}

struct relay_demux_bind_out {
    uint8_t magic_copy[MESH_RELAY_SERVICE_MAGIC_LEN];
    uint8_t peer_pub[32];
    uint8_t relay_pub[32];
    struct mesh_relay_hooks hooks;
    uint32_t handle;
    size_t take;
    bool ready;
    bool unknown;
};

static void relay_ep_demux_step_locked(size_t idx, uint32_t gen,
                                       const uint8_t *payload, size_t len,
                                       struct relay_demux_bind_out *out)
{
    memset(out, 0, sizeof(*out));
    struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
    if (!ep || !ep->live || ep->hooks_bound)
        return;
    size_t need = MESH_RELAY_SERVICE_MAGIC_LEN - ep->magic_len;
    out->take = len < need ? len : need;
    if (out->take > 0) {
        memcpy(ep->magic_buf + ep->magic_len, payload, out->take);
        ep->magic_len = (uint8_t)(ep->magic_len + out->take);
    }
    if (ep->magic_len < MESH_RELAY_SERVICE_MAGIC_LEN)
        return;
    struct relay_service_entry *svc = relay_find_service_locked(ep->magic_buf);
    if (!svc) {
        out->unknown = true;
        return;
    }
    ep->hooks = svc->hooks;
    ep->hooks_bound = true;
    out->hooks = svc->hooks;
    memcpy(out->magic_copy, ep->magic_buf, sizeof(out->magic_copy));
    memcpy(out->peer_pub, ep->peer_pub, 32);
    memcpy(out->relay_pub, ep->relay_pub, 32);
    out->handle = ep->handle;
    out->ready = true;
}

static bool relay_ep_demux_bind(struct mesh_stream *st, size_t idx,
                                uint32_t gen, const uint8_t *payload,
                                size_t len, size_t *credit)
{
    struct relay_demux_bind_out b;
    relay_lock();
    relay_ep_demux_step_locked(idx, gen, payload, len, &b);
    relay_unlock();

    if (b.unknown) {
        mesh_stream_close(st, MESH_STREAM_REFUSED_SERVICE_UNKNOWN, NULL, 0);
        return false;
    }
    if (!b.ready)
        return true;
    if (b.hooks.on_deliver &&
        !b.hooks.on_deliver(b.peer_pub, b.relay_pub, b.handle, b.hooks.ctx)) {
        relay_lock();
        struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
        if (ep && ep->handle == b.handle)
            relay_ep_free_locked(ep);
        relay_unlock();
        mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
        return false;
    }
    if (b.hooks.defer_rx_credit)
        *credit = b.take;
    if (b.hooks.on_data) {
        b.hooks.on_data(b.peer_pub, b.handle, b.magic_copy,
                        sizeof(b.magic_copy), false, b.hooks.ctx);
        if (!st->ended && len > b.take)
            b.hooks.on_data(b.peer_pub, b.handle, payload + b.take,
                            len - b.take, false, b.hooks.ctx);
    }
    return true;
}

static void relay_ep_flush_rx_grant(struct mesh_stream *st, uint32_t grant)
{
    if (grant > 0 && !st->ended && !mesh_stream_grant(st, grant))
        mesh_stream_close(st, MESH_STREAM_REFUSED_UNAVAILABLE, NULL, 0);
}

void relay_ep_on_data(struct mesh_stream *st, size_t idx, uint32_t gen,
                      const uint8_t *payload, size_t len)
{
    struct mesh_relay_hooks hooks;
    memset(&hooks, 0, sizeof(hooks));
    uint8_t peer_pub[32];
    uint32_t handle = 0;
    bool is_client = false;
    bool found = false;
    bool need_demux = false;

    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
    if (ep && ep->live) {
        found = true;
        if (!ep->hooks_bound && !ep->is_client) {
            need_demux = true;
        } else {
            hooks = ep->hooks_bound ? ep->hooks : g_hooks;
            memcpy(peer_pub, ep->peer_pub, 32);
            handle = ep->handle;
            is_client = ep->is_client;
        }
    }
    relay_unlock();

    if (!found) {
        mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
        return;
    }
    size_t credit = len;
    if (need_demux) {
        if (!relay_ep_demux_bind(st, idx, gen, payload, len, &credit))
            return;
    } else if (hooks.on_data) {
        if (hooks.defer_rx_credit)
            credit = 0;
        hooks.on_data(peer_pub, handle, payload, len, is_client, hooks.ctx);
    }
    if (credit > 0 && credit <= UINT32_MAX)
        relay_ep_flush_rx_grant(st, (uint32_t)credit);
}

static size_t relay_ep_prepare_tick_locked(struct relay_endpoint_slot *ep,
                                           uint32_t send_credit,
                                           uint8_t chunk[MESH_RELAY_DATA_MAX],
                                           bool *close_now)
{
    size_t send_n = 0;
    if (ep->tx_len > 0 && send_credit > 0) {
        send_n = ep->tx_len;
        if (send_n > send_credit)
            send_n = send_credit;
        if (send_n > MESH_RELAY_DATA_MAX)
            send_n = MESH_RELAY_DATA_MAX;
        memcpy(chunk, ep->tx_buf, send_n);
    }
    if (ep->close_requested && ep->tx_len == send_n)
        *close_now = true;
    return send_n;
}

static void relay_ep_capture_tx_ready_locked(
    const struct relay_endpoint_slot *ep, bool close_now,
    mesh_relay_on_tx_ready_fn *fn_out, void **ctx_out,
    uint32_t *handle_out, bool *is_client_out)
{
    *fn_out = NULL;
    *ctx_out = NULL;
    *handle_out = 0;
    *is_client_out = false;
    if (!ep || !ep->live || close_now)
        return;
    const struct mesh_relay_hooks *hk =
        ep->hooks_bound ? &ep->hooks : (ep->is_client ? &g_hooks : NULL);
    if (hk && hk->on_tx_ready) {
        *fn_out = hk->on_tx_ready;
        *ctx_out = hk->ctx;
        *handle_out = ep->handle;
        *is_client_out = ep->is_client;
    }
}

#define RELAY_EP_TICK_BURST_MAX 4u

static bool relay_ep_tick_one(struct mesh_stream *st, size_t idx, uint32_t gen,
                              bool *sent_any_out, bool *close_now_out)
{
    uint8_t chunk[MESH_RELAY_DATA_MAX];
    size_t send_n = 0;
    bool close_now = false;

    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
    if (ep && ep->live)
        send_n = relay_ep_prepare_tick_locked(ep, st->send_credit, chunk,
                                              &close_now);
    relay_unlock();

    bool sent_ok = false;
    if (send_n > 0) {
        if (mesh_stream_send(st, chunk, send_n)) {
            sent_ok = true;
            *sent_any_out = true;
            relay_lock();
            ep = relay_find_ep_by_tag_locked(idx, gen);
            if (ep && ep->tx_len >= send_n) {
                size_t rem = ep->tx_len - send_n;
                if (rem > 0)
                    memmove(ep->tx_buf, ep->tx_buf + send_n, rem);
                ep->tx_len = rem;
            }
            relay_unlock();
        } else {
            close_now = false;
        }
    }
    if (close_now) {
        *close_now_out = true;
        return false;
    }
    return sent_ok;
}

static void relay_ep_check_tx(size_t idx, uint32_t gen)
{
    mesh_relay_check_tx_fn check = NULL;
    void *ctx = NULL;
    uint32_t handle = 0;
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
    if (ep && ep->live && ep->hooks_bound && ep->tx_len) {
        check = ep->hooks.check_tx;
        ctx = ep->hooks.ctx;
        handle = ep->handle;
    }
    relay_unlock();
    if (check && !check(handle, ctx))
        (void)mesh_relay_abort(handle);
}

void relay_ep_tick(struct mesh_stream *st, size_t idx, uint32_t gen)
{
    relay_ep_check_tx(idx, gen);
    bool sent_any = false;
    bool close_now = false;
    for (unsigned burst = 0; burst < RELAY_EP_TICK_BURST_MAX; burst++) {
        if (!relay_ep_tick_one(st, idx, gen, &sent_any, &close_now))
            break;
    }

    mesh_relay_on_tx_ready_fn on_tx_ready = NULL;
    void *tx_ctx = NULL;
    uint32_t tx_handle = 0;
    bool tx_is_client = false;
    if (sent_any && !close_now) {
        relay_lock();
        struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
        relay_ep_capture_tx_ready_locked(ep, close_now, &on_tx_ready, &tx_ctx,
                                         &tx_handle, &tx_is_client);
        relay_unlock();
    }
    if (on_tx_ready)
        on_tx_ready(tx_handle, tx_is_client, tx_ctx);
    if (close_now) {
        relay_lock();
        struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
        bool aborted = ep && ep->abort_requested;
        relay_unlock();
        mesh_stream_close(st, aborted ? MESH_STREAM_REFUSED_MALFORMED :
                          MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
        return;
    }

    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
    size_t rem_tx = 0;
    uint32_t grant = 0;
    if (ep && ep->live) {
        rem_tx = ep->tx_len;
        grant = ep->rx_grant;
        ep->rx_grant = 0;
    }
    if (rem_tx > 0 && st->send_credit > 0)
        relay_mark_need_tick_locked();
    relay_unlock();

    relay_ep_flush_rx_grant(st, grant);
    mesh_stream_arm_credit_wake(st, (rem_tx > 0 && st->send_credit == 0) ? 1u : 0u);
}

void relay_ep_on_close(struct mesh_stream *st, size_t idx, uint32_t gen,
                       enum mesh_stream_refusal reason)
{
    struct mesh_relay_hooks hooks;
    memset(&hooks, 0, sizeof(hooks));
    uint8_t peer_pub[32];
    uint32_t handle = 0;
    bool is_client = false;
    bool notify = false;

    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
    if (ep) {
        memcpy(peer_pub, ep->peer_pub, 32);
        handle = ep->handle;
        is_client = ep->is_client;
        if (ep->hooks_bound) {
            hooks = ep->hooks;
            notify = ep->live;
        } else if (ep->is_client) {
            hooks = g_hooks;
            notify = ep->live;
        }
        relay_ep_free_locked(ep);
    }
    relay_unlock();

    if (notify && hooks.on_close)
        hooks.on_close(peer_pub, handle, reason, is_client, hooks.ctx);
    mesh_stream_release(st);
}

void relay_ep_on_release(size_t idx, uint32_t gen)
{
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
    if (ep)
        relay_ep_free_locked(ep);
    relay_unlock();
}

static enum mesh_stream_refusal relay_open_via_impl(
    const uint8_t relay_pubkey[32], const uint8_t target_pubkey[32],
    const struct mesh_relay_hooks *bound_hooks, uint32_t *handle_out)
{
    if (handle_out)
        *handle_out = 0;
    if (!relay_pubkey || !target_pubkey || !handle_out)
        return MESH_STREAM_REFUSED_MALFORMED;
    if (mesh_relay_check_pair(relay_pubkey, target_pubkey) != MESH_RELAY_OK)
        return MESH_STREAM_REFUSED_MALFORMED;
    uint8_t wire[MESH_RELAY_OPEN_LEN];
    if (mesh_relay_encode_open(target_pubkey, wire) != MESH_RELAY_OK)
        return MESH_STREAM_REFUSED_MALFORMED;
    uint8_t *tx_buf = zcl_malloc(MESH_RELAY_BUF_CAP, "mesh_relay_cli_tx");
    if (!tx_buf)
        return MESH_STREAM_REFUSED_UNAVAILABLE;

    uint32_t handle = 0;
    relay_lock();
    size_t idx =
        relay_ep_claim_slot_locked(target_pubkey, true, tx_buf, &handle);
    if (idx < RELAY_ENDPOINTS_MAX && bound_hooks) {
        g_endpoints[idx].hooks = *bound_hooks;
        g_endpoints[idx].hooks_bound = true;
    }
    void *tag = (idx < RELAY_ENDPOINTS_MAX)
                    ? relay_make_tag(RELAY_ROLE_CLIENT, idx, handle & 0xfffffu)
                    : NULL;
    relay_unlock();
    if (idx == RELAY_ENDPOINTS_MAX) {
        free(tx_buf);
        return MESH_STREAM_REFUSED_CAP;
    }

    /* Publish handle before opening so synchronous callbacks observe it. */
    *handle_out = handle;
    uint64_t sid = 0;
    enum mesh_stream_refusal rc =
        relay_open_stream(relay_pubkey, wire, tag, &sid);
    if (rc != MESH_STREAM_OK) {
        *handle_out = 0;
        relay_lock();
        if (g_endpoints[idx].used && g_endpoints[idx].handle == handle)
            relay_ep_free_locked(&g_endpoints[idx]);
        relay_unlock();
        return rc;
    }
    return MESH_STREAM_OK;
}

enum mesh_stream_refusal mesh_relay_open_via(const uint8_t relay_pubkey[32],
                                             const uint8_t target_pubkey[32],
                                             uint32_t *handle_out)
{
    return relay_open_via_impl(relay_pubkey, target_pubkey, NULL, handle_out);
}

enum mesh_stream_refusal mesh_relay_open_service(
    const uint8_t target_pubkey[32],
    const uint8_t magic[MESH_RELAY_SERVICE_MAGIC_LEN], uint32_t *handle_out)
{
    if (handle_out)
        *handle_out = 0;
    if (!target_pubkey || !magic || !handle_out)
        return MESH_STREAM_REFUSED_MALFORMED;
    struct mesh_relay_hooks svc_hooks;
    bool found = false;
    relay_lock();
    struct relay_service_entry *e = relay_find_service_locked(magic);
    if (e) {
        svc_hooks = e->hooks;
        found = true;
    }
    relay_unlock();
    if (!found)
        return MESH_STREAM_REFUSED_SERVICE_UNKNOWN;
    uint8_t relay_pub[32];
    if (!relay_pick_relay_peer(target_pubkey, relay_pub))
        return MESH_STREAM_REFUSED_PEER_NOT_CONNECTED;
    return relay_open_via_impl(relay_pub, target_pubkey, &svc_hooks,
                               handle_out);
}

bool mesh_relay_send(uint32_t handle, const uint8_t *data, size_t len)
{
    if (handle == 0 || (!data && len > 0))
        return false;
    bool ok = false;
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_handle_locked(handle);
    if (ep && ep->live && !ep->close_requested &&
        len <= MESH_RELAY_BUF_CAP - ep->tx_len) {
        if (len > 0) {
            memcpy(ep->tx_buf + ep->tx_len, data, len);
            ep->tx_len += len;
        }
        relay_mark_need_tick_locked();
        ok = true;
    }
    relay_unlock();
    return ok;
}

size_t mesh_relay_tx_room(uint32_t handle)
{
    if (handle == 0)
        return 0;
    size_t room = 0;
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_handle_locked(handle);
    if (ep && ep->live && !ep->close_requested &&
        ep->tx_len < MESH_RELAY_BUF_CAP)
        room = MESH_RELAY_BUF_CAP - ep->tx_len;
    relay_unlock();
    return room;
}

void mesh_relay_grant(uint32_t handle, uint32_t credit)
{
    if (credit == 0)
        return;
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_handle_locked(handle);
    if (ep && ep->live && ep->hooks_bound && ep->hooks.defer_rx_credit &&
        credit <= MESH_RELAY_WINDOW - ep->rx_grant) {
        ep->rx_grant += credit;
        relay_mark_need_tick_locked();
    }
    relay_unlock();
}

static bool relay_ep_request_close(uint32_t handle, bool abort)
{
    if (handle == 0)
        return false;
    bool ok = false;
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_handle_locked(handle);
    if (ep && ep->live) {
        ep->close_requested = true;
        if (abort && !ep->abort_requested) {
            ep->abort_requested = true;
            memory_cleanse(ep->tx_buf, MESH_RELAY_BUF_CAP);
            ep->tx_len = 0;
            ep->rx_grant = 0;
        }
        relay_mark_need_tick_locked();
        ok = true;
    }
    relay_unlock();
    return ok;
}

bool mesh_relay_close(uint32_t handle)
{
    return relay_ep_request_close(handle, false);
}

bool mesh_relay_abort(uint32_t handle)
{
    return relay_ep_request_close(handle, true);
}

void mesh_relay_set_hooks(const struct mesh_relay_hooks *hooks)
{
    relay_lock();
    if (hooks)
        g_hooks = *hooks;
    else
        memset(&g_hooks, 0, sizeof(g_hooks));
    g_hooks.defer_rx_credit = false;
    relay_unlock();
}

bool mesh_relay_register_service(
    const uint8_t magic[MESH_RELAY_SERVICE_MAGIC_LEN],
    const struct mesh_relay_hooks *hooks)
{
    if (!magic || !hooks)
        return false;
    bool ok = false;
    relay_lock();
    struct relay_service_entry *e = relay_find_service_locked(magic);
    if (!e) {
        for (size_t i = 0; i < MESH_RELAY_SERVICES_MAX; i++) {
            if (!g_services[i].used) {
                e = &g_services[i];
                break;
            }
        }
    }
    if (e) {
        e->used = true;
        memcpy(e->magic, magic, MESH_RELAY_SERVICE_MAGIC_LEN);
        e->hooks = *hooks;
        ok = true;
    }
    relay_unlock();
    return ok;
}

void mesh_relay_unregister_service(
    const uint8_t magic[MESH_RELAY_SERVICE_MAGIC_LEN])
{
    if (!magic)
        return;
    relay_lock();
    struct relay_service_entry *e = relay_find_service_locked(magic);
    if (e)
        memset(e, 0, sizeof(*e));
    relay_unlock();
}
