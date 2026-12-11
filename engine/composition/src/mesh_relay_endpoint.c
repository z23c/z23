/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Local endpoint termination and client initiator lane for the
 * authenticated 1-hop "rel" Mesh VPN NAT-traversal relay service.
 *
 * LOCK ORDER: relay_lock() is strictly INNER to mesh_stream's lane lock.
 */

#include "config/mesh_relay.h"
#include "mesh_relay_internal.h"

#include "platform/time_compat.h"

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
    struct relay_grants grants;
    uint8_t magic_buf[MESH_RELAY_SERVICE_MAGIC_LEN];
    uint8_t magic_len;
    struct mesh_relay_hooks hooks;
    struct mesh_receive_ring transmit;
    struct mesh_receive_ring initial_receive;
    struct mesh_receive_credit credit;
    uint32_t receive_capacity;
    uint32_t delivered_unconsumed;
    int64_t credit_due_ms;
};

static struct relay_endpoint_slot g_endpoints[RELAY_ENDPOINTS_MAX];
static struct mesh_relay_hooks g_hooks;
static struct relay_service_entry g_services[MESH_RELAY_SERVICES_MAX];
static uint32_t g_endpoint_gen[RELAY_ENDPOINTS_MAX];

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


static struct relay_endpoint_slot *relay_find_ep_by_tag_locked(size_t idx,
                                                               uint32_t gen)
{
    if (idx >= RELAY_ENDPOINTS_MAX)
        return NULL;
    struct relay_endpoint_slot *ep = &g_endpoints[idx];
    if (!ep->used || (ep->handle / RELAY_ENDPOINTS_MAX) != gen)
        return NULL;
    return ep;
}

static struct relay_endpoint_slot *relay_find_ep_by_handle_locked(
    uint32_t handle)
{
    struct relay_endpoint_slot *ep = &g_endpoints[handle % RELAY_ENDPOINTS_MAX];
    return ep->used && ep->handle == handle ? ep : NULL;
}

static size_t relay_find_free_ep_locked(void)
{
    for (size_t i = 0; i < RELAY_ENDPOINTS_MAX; i++) {
        if (!g_endpoints[i].used && g_endpoint_gen[i] < RELAY_GEN_MAX)
            return i;
    }
    return RELAY_ENDPOINTS_MAX;
}

static bool relay_ep_refresh_origin(struct stream_data_authority *origin)
{
    /* A delivered service can install its first end-to-end credential
     * between OPEN and its first magic byte. This advances generation zero
     * on the same live TUNNEL grant. Never rebind a running service. */
    struct stream_data_authority first;
    if (!origin->service || origin->feature_pairing_generation ||
        !relay_pin_grant(&first, origin->peer_static, false) ||
        !first.feature_pairing_generation || first.db != origin->db ||
        strcmp(first.feature_pairing_id, origin->feature_pairing_id) != 0)
        return false;
    *origin = first;
    return true;
}

bool relay_ep_pairing_current(size_t idx, uint32_t gen)
{
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
    bool unbound = ep && !ep->is_client && !ep->hooks_bound &&
                   !ep->magic_len && !ep->transmit.length;
    relay_unlock();
    /* Published endpoints remain bound for the stream callback. */
    if (!ep || !relay_grant_current(&ep->grants.hop))
        return false;
    struct stream_data_authority *origin = &ep->grants.other;
    if (!origin->db || relay_grant_current(origin))
        return true;

    return unbound && relay_ep_refresh_origin(origin);
}

static void relay_ep_free_locked(struct relay_endpoint_slot *ep)
{
    mesh_receive_ring_clear(&ep->transmit);
    mesh_receive_ring_clear(&ep->initial_receive);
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
    struct relay_grants *grants)
{
    uint8_t origin_pub[32];
    if (mesh_relay_decode_deliver(payload, len, origin_pub) != MESH_RELAY_OK ||
        mesh_relay_check_pair(st->peer_static, origin_pub) != MESH_RELAY_OK ||
        st->recv_credit > MESH_STREAM_INITIAL_WINDOW)
        return MESH_STREAM_REFUSED_MALFORMED;
    uint8_t local_pub[32];
    if (!relay_local_pubkey(local_pub))
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    if (memcmp(local_pub, origin_pub, sizeof(local_pub)) == 0)
        return MESH_STREAM_REFUSED_MALFORMED;
    /* Zero transitive trust amplification: origin A must also be paired here. */
    if (!relay_pin_grant(&grants->other, origin_pub, false) &&
        !relay_pin_plain_tunnel(&grants->other, origin_pub, false))
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    if (!relay_pin_grant(&grants->hop, st->peer_static, false) &&
        (st->negotiated_features || !relay_pin_plain_tunnel(&grants->hop, st->peer_static, true)))
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    return MESH_STREAM_OK;
}

static size_t relay_ep_claim_slot_locked(const uint8_t peer_pub[32],
                                         const struct relay_grants *grants,
                                         bool is_client, uint32_t initial_window,
                                         uint32_t *handle_out)
{
    const uint8_t *relay_pub = grants->hop.peer_static;
    size_t idx = relay_find_free_ep_locked();
    if (idx == RELAY_ENDPOINTS_MAX)
        return RELAY_ENDPOINTS_MAX;
    uint32_t handle = ++g_endpoint_gen[idx] * RELAY_ENDPOINTS_MAX + (uint32_t)idx;
    struct relay_endpoint_slot *ep = &g_endpoints[idx];
    if (!mesh_receive_ring_reserve(&ep->transmit, relay_pub, MESH_BUFFER_TIER_PAIRED,
                                   MESH_RELAY_BUF_CAP, MESH_RELAY_BUF_CAP) ||
        !mesh_receive_ring_reserve(&ep->initial_receive, relay_pub, MESH_BUFFER_TIER_PAIRED,
                                   initial_window, initial_window)) {
        relay_ep_free_locked(ep);
        return RELAY_ENDPOINTS_MAX;
    }
    ep->used = true;
    ep->live = true;
    ep->is_client = is_client;
    ep->handle = handle;
    memcpy(ep->peer_pub, peer_pub, 32);
    ep->grants = *grants;
    ep->credit.target = initial_window;
    ep->receive_capacity = initial_window;
    *handle_out = handle;
    return idx;
}

/* Move the initial reservation with the ring and call the service outside
 * relay_lock, since it may enter its own component lock. */
static bool relay_ep_adopt_receive(size_t idx, uint32_t handle,
                                   const struct mesh_relay_hooks *hooks)
{
    if (!hooks->on_receive_capacity)
        return true;
    struct mesh_receive_ring initial = {0};
    relay_lock();
    struct relay_endpoint_slot *ep = &g_endpoints[idx];
    uint32_t expected = ep->receive_capacity;
    uint8_t relay_pub[32];
    memcpy(relay_pub, ep->grants.hop.peer_static, sizeof(relay_pub));
    bool is_client = ep->is_client;
    bool moved = ep->used && ep->handle == handle &&
                 mesh_receive_ring_move(&ep->initial_receive, &initial);
    relay_unlock();
    if (!moved)
        return false;
    uint32_t adopted = hooks->on_receive_capacity(handle, relay_pub, &initial,
                                                   is_client, hooks->ctx);
    mesh_receive_ring_clear(&initial);
    return adopted == expected;
}

static void relay_ep_cancel(size_t idx, uint32_t handle)
{
    relay_lock();
    if (g_endpoints[idx].used && g_endpoints[idx].handle == handle)
        relay_ep_free_locked(&g_endpoints[idx]);
    relay_unlock();
}

enum mesh_stream_refusal relay_ep_accept_deliver(struct mesh_stream *st,
                                                 const uint8_t *payload,
                                                 size_t len)
{
    struct relay_grants grants;
    const uint8_t *origin_pub = grants.other.peer_static;
    enum mesh_stream_refusal vr =
        relay_validate_deliver_open(st, payload, len, &grants);
    if (vr != MESH_STREAM_OK)
        return vr;

    relay_lock();
    struct mesh_relay_hooks hooks = g_hooks;
    bool legacy = hooks.on_deliver != NULL;
    bool has_svcs = !legacy && relay_has_any_service_locked();
    relay_unlock();
    if (!legacy && !has_svcs)
        return MESH_STREAM_REFUSED_UNAVAILABLE;

    uint32_t handle = 0;
    relay_lock();
    size_t idx = relay_ep_claim_slot_locked(origin_pub, &grants, false,
                                            st->recv_credit, &handle);
    if (idx < RELAY_ENDPOINTS_MAX) {
        if (legacy) {
            g_endpoints[idx].hooks = hooks;
            g_endpoints[idx].hooks_bound = true;
        }
    }
    void *tag =
        (idx < RELAY_ENDPOINTS_MAX)
            ? relay_make_tag(RELAY_ROLE_DELIVERED, idx, handle / RELAY_ENDPOINTS_MAX)
            : NULL;
    relay_unlock();
    if (idx == RELAY_ENDPOINTS_MAX)
        return MESH_STREAM_REFUSED_CAP;

    if (legacy &&
        !hooks.on_deliver(origin_pub, st->peer_static, handle, hooks.ctx)) {
        relay_ep_cancel(idx, handle);
        return MESH_STREAM_CLOSED_BY_SERVICE;
    }
    if (legacy && !relay_ep_adopt_receive(idx, handle, &hooks)) {
        relay_ep_cancel(idx, handle);
        if (hooks.on_close)
            hooks.on_close(origin_pub, handle, MESH_STREAM_REFUSED_CAP,
                           false, hooks.ctx);
        return MESH_STREAM_REFUSED_CAP;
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
    memcpy(out->relay_pub, ep->grants.hop.peer_static, 32);
    out->handle = ep->handle;
    out->ready = true;
}

static bool relay_ep_demux_bind(struct mesh_stream *st, size_t idx,
                                uint32_t gen, const uint8_t *payload,
                                size_t len)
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
        relay_ep_cancel(idx, b.handle);
        mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
        return false;
    }
    if (!relay_ep_adopt_receive(idx, b.handle, &b.hooks)) {
        mesh_stream_close(st, MESH_STREAM_REFUSED_CAP, NULL, 0);
        return false;
    }
    if (b.hooks.defer_rx_credit)
        mesh_relay_endpoint_grant_rx(b.handle, sizeof(b.magic_copy));
    if (b.hooks.on_data) {
        b.hooks.on_data(b.peer_pub, b.handle, b.magic_copy,
                        sizeof(b.magic_copy), false, b.hooks.ctx);
        if (!st->ended && len > b.take)
            b.hooks.on_data(b.peer_pub, b.handle, payload + b.take,
                            len - b.take, false, b.hooks.ctx);
    }
    return true;
}

static bool relay_ep_flush_rx_grant(struct mesh_stream *st, uint32_t grant)
{
    if (mesh_stream_grant(st, grant))
        return true;
    mesh_stream_close(st, MESH_STREAM_REFUSED_UNAVAILABLE, NULL, 0);
    return false;
}

static void relay_ep_flush_credit(struct mesh_stream *st, size_t idx,
                                   uint32_t gen, bool flush_remainder)
{
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
    if (!ep || !ep->live || ep->close_requested) {
        relay_unlock();
        return;
    }
    struct mesh_receive_credit credit = ep->credit;
    uint32_t capacity = ep->receive_capacity;
    bool remainder_due = flush_remainder ||
                         platform_time_monotonic_ms() >= ep->credit_due_ms;
    struct mesh_relay_hooks hooks = ep->hooks;
    bool grow = ep->hooks_bound && hooks.on_receive_capacity &&
        mesh_receive_credit_wants_growth(&credit, st, capacity);
    uint32_t handle = ep->handle;
    bool is_client = ep->is_client;
    relay_unlock();

    if (grow) {
        uint32_t backed = hooks.on_receive_capacity(handle, st->peer_static,
                                                      NULL, is_client, hooks.ctx);
        if (backed > capacity)
            capacity = backed;
    }
    uint32_t pending = credit.pending;
    if (!mesh_receive_credit_flush(&credit, st, capacity, remainder_due,
                                   relay_ep_flush_rx_grant))
        return;

    /* A socket write can add consumption concurrently. Subtract only the
     * credit that this turn queued. */
    relay_lock();
    ep->receive_capacity = capacity;
    ep->credit.target = credit.target;
    ep->credit.growth_at = credit.growth_at;
    ep->credit.pending -= pending - credit.pending;
    if (!ep->credit.pending)
        ep->credit_due_ms = 0;
    relay_unlock();
}

static void relay_ep_complete_delivery(struct mesh_stream *st, size_t idx,
                                       uint32_t gen)
{
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
    bool implicit = ep && (ep->hooks_bound || ep->is_client) &&
                    !ep->hooks.defer_rx_credit;
    if (implicit) {
        mesh_receive_credit_consume(&ep->credit, ep->delivered_unconsumed);
        ep->delivered_unconsumed = 0;
    }
    relay_unlock();
    relay_ep_flush_credit(st, idx, gen, implicit);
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
        ep->delivered_unconsumed += (uint32_t)len;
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
    if (need_demux) {
        if (!relay_ep_demux_bind(st, idx, gen, payload, len))
            return;
    } else if (hooks.on_data) {
        hooks.on_data(peer_pub, handle, payload, len, is_client, hooks.ctx);
    }
    if (st->used && !st->ended)
        relay_ep_complete_delivery(st, idx, gen);
}

static size_t relay_ep_prepare_tick_locked(struct relay_endpoint_slot *ep,
                                           uint32_t send_credit,
                                           uint8_t chunk[MESH_RELAY_DATA_MAX],
                                           bool *close_now)
{
    size_t send_n = 0;
    if (ep->transmit.length > 0 && send_credit > 0) {
        send_n = mesh_receive_ring_span(&ep->transmit);
        if (send_n > send_credit)
            send_n = send_credit;
        if (send_n > MESH_RELAY_DATA_MAX)
            send_n = MESH_RELAY_DATA_MAX;
        memcpy(chunk, ep->transmit.data + ep->transmit.offset, send_n);
    }
    if (ep->close_requested && ep->transmit.length == send_n)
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
        enum relay_role role = relay_parse_tag(st->service_state, NULL, NULL);
        if (!relay_forward_current(st, role, idx, gen)) {
            return false;
        }
        if (mesh_stream_send(st, chunk, send_n)) {
            sent_ok = true;
            *sent_any_out = true;
            relay_lock();
            ep = relay_find_ep_by_tag_locked(idx, gen);
            if (ep)
                mesh_receive_ring_consume(&ep->transmit, (uint32_t)send_n);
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
    if (ep && ep->live && ep->hooks_bound && ep->transmit.length) {
        check = ep->hooks.check_tx;
        ctx = ep->hooks.ctx;
        handle = ep->handle;
    }
    relay_unlock();
    if (check && !check(handle, ctx))
        (void)mesh_relay_abort(handle);
}

static void relay_ep_rearm_tx(struct mesh_stream *st, size_t idx, uint32_t gen)
{
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
    size_t rem_tx = ep && ep->live ? ep->transmit.length : 0;
    if (rem_tx > 0 && st->send_credit > 0)
        relay_mark_need_tick_locked();
    relay_unlock();
    mesh_stream_arm_credit_wake(st, (rem_tx > 0 && st->send_credit == 0) ? 1u : 0u);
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
    if (!st->used || st->ended)
        return;
    if (close_now) {
        relay_lock();
        struct relay_endpoint_slot *ep = relay_find_ep_by_tag_locked(idx, gen);
        bool aborted = ep && ep->abort_requested;
        relay_unlock();
        mesh_stream_close(st, aborted ? MESH_STREAM_REFUSED_MALFORMED :
                          MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
        return;
    }

    relay_ep_rearm_tx(st, idx, gen);
    relay_ep_flush_credit(st, idx, gen, false);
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
    struct mesh_relay_hooks hooks = {0};
    struct relay_grants grants = {0};
    if (!relay_pin_grant(&grants.hop, relay_pubkey, true))
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    uint32_t handle = 0;
    relay_lock();
    size_t idx = relay_ep_claim_slot_locked(target_pubkey, &grants, true,
                                            MESH_RELAY_WINDOW, &handle);
    if (idx == RELAY_ENDPOINTS_MAX) {
        relay_unlock();
        return MESH_STREAM_REFUSED_CAP;
    }
    hooks = bound_hooks ? *bound_hooks : g_hooks;
    g_endpoints[idx].hooks = hooks;
    g_endpoints[idx].hooks_bound = bound_hooks || hooks.on_receive_capacity;
    relay_unlock();
    if (!relay_ep_adopt_receive(idx, handle, &hooks)) {
        relay_ep_cancel(idx, handle);
        return MESH_STREAM_REFUSED_CAP;
    }

    /* Publish handle before opening so synchronous callbacks observe it. */
    *handle_out = handle;
    void *tag = relay_make_tag(RELAY_ROLE_CLIENT, idx, handle / RELAY_ENDPOINTS_MAX);
    uint64_t sid = 0;
    enum mesh_stream_refusal rc =
        relay_open_stream(relay_pubkey, wire, tag, &sid);
    if (rc != MESH_STREAM_OK) {
        *handle_out = 0;
        relay_ep_cancel(idx, handle);
        if (hooks.on_receive_capacity && hooks.on_close)
            hooks.on_close(target_pubkey, handle, rc, true, hooks.ctx);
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
        mesh_receive_ring_append(&ep->transmit, data, len)) {
        relay_mark_need_tick_locked();
        ok = true;
    }
    relay_unlock();
    return ok;
}

void mesh_relay_endpoint_grant_rx(uint32_t handle, uint32_t bytes)
{
    if (!bytes)
        return;
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_handle_locked(handle);
    bool ok = ep && ep->live && ep->hooks_bound &&
              ep->hooks.defer_rx_credit && bytes <= ep->delivered_unconsumed;
    if (ok) {
        ep->delivered_unconsumed -= bytes;
        if (!ep->credit.pending)
            ep->credit_due_ms = platform_time_monotonic_ms() +
                                MESH_RECEIVE_CREDIT_DELAY_MS;
        mesh_receive_credit_consume(&ep->credit, bytes);
        if (ep->credit.pending == bytes ||
            ep->credit.pending >= 32u * 1024u)
            relay_mark_need_tick_locked();
    }
    relay_unlock();
}

void mesh_relay_grant(uint32_t handle, uint32_t bytes)
{
    mesh_relay_endpoint_grant_rx(handle, bytes);
}

size_t mesh_relay_tx_room(uint32_t handle)
{
    if (handle == 0)
        return 0;
    size_t room = 0;
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_handle_locked(handle);
    if (ep && ep->live && !ep->close_requested)
        room = ep->transmit.capacity - ep->transmit.length;
    relay_unlock();
    return room;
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
            mesh_receive_ring_clear(&ep->transmit);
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

static bool relay_shutdown_endpoint_stream(struct mesh_stream *st, void *ctx)
{
    if (!st->ended && st->service_state == ctx) {
        mesh_stream_close(st, MESH_STREAM_ENDED_SHUTDOWN, NULL, 0);
        return false;
    }
    return true;
}

void mesh_relay_endpoint_shutdown(uint32_t handle)
{
    relay_lock();
    struct relay_endpoint_slot *ep = relay_find_ep_by_handle_locked(handle);
    void *tag = ep ? relay_make_tag(ep->is_client ? RELAY_ROLE_CLIENT :
                                    RELAY_ROLE_DELIVERED,
                                    (size_t)(ep - g_endpoints),
                                    handle / RELAY_ENDPOINTS_MAX) : NULL;
    relay_unlock();
    if (tag)
        mesh_stream_visit(MESH_RELAY_SERVICE_NAME, relay_shutdown_endpoint_stream,
                          tag);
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
