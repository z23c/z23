/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: 1-hop "Z23C" relay fallback bridge for mesh_distcc. Registers
 * "Z23C" on the shared mesh_relay demux (zero extra wire framing because
 * VCS_DIST_WIRE_REQ_MAGIC already begins with "Z23C"), enforces
 * MESH_PAIRING_CAP_COMPILE on origin_pubkey at the target worker, and drives
 * bounded backpressured chunking via mesh_relay_tx_room() and on_tx_ready.
 */

#include "mesh_distcc_internal.h"

#include "config/boot_internal.h"
#include "config/mesh_relay.h"
#include "models/mesh_pairing.h"
#include "platform/time_compat.h"
#include "util/sync.h"

#include <string.h>

#define MDR_MAP_MAX 32u

static const uint8_t k_distcc_relay_magic[MESH_RELAY_SERVICE_MAGIC_LEN] = {
    'Z', '2', '3', 'C'
};

struct mdr_slot {
    uint32_t handle;
    struct mesh_distcc_session *session;
};

static zcl_once_t g_mdr_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_mdr_mu;
static struct mdr_slot g_mdr_map[MDR_MAP_MAX];

static void mdr_once_init(void)
{
    zcl_mutex_init(&g_mdr_mu);
}

static void mdr_init(void)
{
    zcl_once_call(&g_mdr_once, mdr_once_init);
}

static bool mdr_map_put(uint32_t handle, struct mesh_distcc_session *s)
{
    if (handle == 0 || !s)
        return false;
    mdr_init();
    bool stored = false;
    zcl_mutex_lock(&g_mdr_mu);
    for (size_t i = 0; i < MDR_MAP_MAX; i++) {
        if (g_mdr_map[i].handle == 0) {
            g_mdr_map[i].handle = handle;
            g_mdr_map[i].session = s;
            stored = true;
            break;
        }
    }
    zcl_mutex_unlock(&g_mdr_mu);
    return stored;
}

static struct mesh_distcc_session *mdr_map_get_ref(uint32_t handle)
{
    if (handle == 0)
        return NULL;
    mdr_init();
    struct mesh_distcc_session *s = NULL;
    zcl_mutex_lock(&g_mdr_mu);
    for (size_t i = 0; i < MDR_MAP_MAX; i++) {
        if (g_mdr_map[i].handle == handle) {
            s = g_mdr_map[i].session;
            if (s) {
                zcl_mutex_lock(&s->mu);
                s->refcount++;
                zcl_mutex_unlock(&s->mu);
            }
            break;
        }
    }
    zcl_mutex_unlock(&g_mdr_mu);
    return s;
}

static struct mesh_distcc_session *mdr_map_take(uint32_t handle)
{
    if (handle == 0)
        return NULL;
    mdr_init();
    struct mesh_distcc_session *s = NULL;
    zcl_mutex_lock(&g_mdr_mu);
    for (size_t i = 0; i < MDR_MAP_MAX; i++) {
        if (g_mdr_map[i].handle == handle) {
            s = g_mdr_map[i].session;
            g_mdr_map[i].handle = 0;
            g_mdr_map[i].session = NULL;
            break;
        }
    }
    zcl_mutex_unlock(&g_mdr_mu);
    return s;
}

static bool mdr_origin_allows_compile(const uint8_t origin_pubkey[32])
{
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb || !ndb->open)
        return false;
    int64_t now = (int64_t)platform_time_wall_time_t();
    return db_mesh_pairing_noise_allows(ndb, origin_pubkey, now,
                                        MESH_PAIRING_CAP_COMPILE);
}

static size_t mdr_drain_once(uint32_t handle, const uint8_t *buf, size_t len,
                             size_t sent)
{
    while (sent < len) {
        size_t room = mesh_relay_tx_room(handle);
        if (room == 0)
            break;
        size_t chunk = len - sent;
        if (chunk > room)
            chunk = room;
        if (chunk > MESH_RELAY_DATA_MAX)
            chunk = MESH_RELAY_DATA_MAX;
        if (!mesh_relay_send(handle, buf + sent, chunk))
            break;
        sent += chunk;
    }
    return sent;
}

void mesh_distcc_relay_flush(struct mesh_distcc_session *s,
                             bool close_when_done)
{
    if (!s)
        return;
    zcl_mutex_lock(&s->mu);
    if (s->stream_gone || s->relay_handle == 0 || !s->out_buf) {
        zcl_mutex_unlock(&s->mu);
        return;
    }
    if (s->relay_flushing) {
        s->relay_flush_again = true;
        zcl_mutex_unlock(&s->mu);
        return;
    }
    s->relay_flushing = true;
    uint32_t handle = s->relay_handle;
    const uint8_t *buf = s->out_buf;
    size_t len = s->out_len;
    size_t sent = s->out_sent;
    zcl_mutex_unlock(&s->mu);

    bool send_close = false;
    for (;;) {
        sent = mdr_drain_once(handle, buf, len, sent);
        zcl_mutex_lock(&s->mu);
        s->out_sent = sent;
        bool more = s->relay_flush_again && !s->stream_gone && sent < len;
        s->relay_flush_again = false;
        if (more) {
            zcl_mutex_unlock(&s->mu);
            continue;
        }
        s->relay_flushing = false;
        zcl_cond_broadcast(&s->cv);
        if (close_when_done && sent >= len && !s->stream_gone &&
            !s->relay_close_sent) {
            send_close = !mesh_distcc_server_response_is_miss(s);
            s->relay_close_sent = send_close;
        }
        zcl_mutex_unlock(&s->mu);
        break;
    }
    if (send_close)
        (void)mesh_relay_close(handle);
}

static bool mdr_on_deliver(const uint8_t origin_pubkey[32],
                           const uint8_t relay_pubkey[32],
                           uint32_t handle, void *ctx)
{
    (void)relay_pubkey;
    (void)ctx;
    if (!mdr_origin_allows_compile(origin_pubkey))
        return false;
    struct mesh_distcc_session *s =
        mesh_distcc_server_session_new(origin_pubkey);
    if (!s)
        return false;
    s->relay_handle = handle;
    if (!mdr_map_put(handle, s)) {
        mesh_distcc_session_unref(s);
        return false;
    }
    return true;
}

static void mdr_on_data(const uint8_t peer_pubkey[32], uint32_t handle,
                        const uint8_t *data, size_t len, bool is_client,
                        void *ctx)
{
    (void)peer_pubkey;
    (void)ctx;
    struct mesh_distcc_session *s = mdr_map_get_ref(handle);
    if (!s)
        return;
    if (is_client)
        mesh_distcc_client_accept_bytes(NULL, s, data, len);
    else
        mesh_distcc_server_accept_bytes(NULL, s, data, len);
    mesh_distcc_session_unref(s);
}

static void mdr_on_tx_ready(uint32_t handle, bool is_client, void *ctx)
{
    (void)ctx;
    struct mesh_distcc_session *s = mdr_map_get_ref(handle);
    if (!s)
        return;
    if (is_client) {
        mesh_distcc_relay_flush(s, false);
    } else {
        zcl_mutex_lock(&s->mu);
        bool ready = s->response_ready;
        zcl_mutex_unlock(&s->mu);
        if (ready)
            mesh_distcc_relay_flush(s, true);
    }
    mesh_distcc_session_unref(s);
}

static void mdr_on_close(const uint8_t peer_pubkey[32], uint32_t handle,
                         enum mesh_stream_refusal reason, bool is_client,
                         void *ctx)
{
    (void)peer_pubkey;
    (void)is_client;
    (void)ctx;
    struct mesh_distcc_session *s = mdr_map_take(handle);
    if (!s)
        return;
    zcl_mutex_lock(&s->mu);
    s->stream_gone = true;
    if (!s->client_done) {
        s->close_reason = reason;
        s->client_done = true;
        zcl_cond_broadcast(&s->cv);
    }
    zcl_mutex_unlock(&s->mu);
    mesh_distcc_session_unref(s);
}

bool mesh_distcc_relay_register(void)
{
    mdr_init();
    struct mesh_relay_hooks hooks;
    memset(&hooks, 0, sizeof(hooks));
    hooks.on_deliver = mdr_on_deliver;
    hooks.on_data = mdr_on_data;
    hooks.on_close = mdr_on_close;
    hooks.on_tx_ready = mdr_on_tx_ready;
    return mesh_relay_register_service(k_distcc_relay_magic, &hooks);
}

void mesh_distcc_relay_unregister(void)
{
    mdr_init();
    mesh_relay_unregister_service(k_distcc_relay_magic);
    struct mesh_distcc_session *orphans[MDR_MAP_MAX];
    size_t n_orphans = 0;
    zcl_mutex_lock(&g_mdr_mu);
    for (size_t i = 0; i < MDR_MAP_MAX; i++) {
        if (g_mdr_map[i].handle != 0) {
            orphans[n_orphans++] = g_mdr_map[i].session;
            g_mdr_map[i].handle = 0;
            g_mdr_map[i].session = NULL;
        }
    }
    zcl_mutex_unlock(&g_mdr_mu);
    for (size_t i = 0; i < n_orphans; i++) {
        struct mesh_distcc_session *s = orphans[i];
        zcl_mutex_lock(&s->mu);
        s->stream_gone = true;
        if (!s->client_done) {
            s->close_reason = MESH_STREAM_ENDED_SHUTDOWN;
            s->client_done = true;
            zcl_cond_broadcast(&s->cv);
        }
        zcl_mutex_unlock(&s->mu);
        mesh_distcc_session_unref(s);
    }
}

enum mesh_stream_refusal mesh_distcc_relay_open_client(
    const uint8_t peer_noise_static[32], struct mesh_distcc_session *s)
{
    if (!peer_noise_static || !s)
        return MESH_STREAM_REFUSED_MALFORMED;
    uint32_t handle = 0;
    enum mesh_stream_refusal r =
        mesh_relay_open_service(peer_noise_static, k_distcc_relay_magic,
                                &handle);
    if (r != MESH_STREAM_OK)
        return r;
    zcl_mutex_lock(&s->mu);
    s->relay_handle = handle;
    zcl_mutex_unlock(&s->mu);
    if (!mdr_map_put(handle, s)) {
        zcl_mutex_lock(&s->mu);
        s->relay_handle = 0;
        zcl_mutex_unlock(&s->mu);
        (void)mesh_relay_close(handle);
        return MESH_STREAM_REFUSED_CAP;
    }
    if (mesh_relay_tx_room(handle) == 0) {
        if (mdr_map_take(handle) != NULL) {
            zcl_mutex_lock(&s->mu);
            s->relay_handle = 0;
            zcl_mutex_unlock(&s->mu);
            (void)mesh_relay_close(handle);
            return MESH_STREAM_REFUSED_PEER_NOT_CONNECTED;
        }
        /* mdr_on_close already took the map's reference and signaled s->cv. */
        return MESH_STREAM_OK;
    }
    mesh_distcc_relay_flush(s, false);
    return MESH_STREAM_OK;
}

void mesh_distcc_relay_close_client(struct mesh_distcc_session *s)
{
    if (!s)
        return;
    zcl_mutex_lock(&s->mu);
    uint32_t handle = s->relay_handle;
    s->stream_gone = true;
    zcl_mutex_unlock(&s->mu);
    if (handle == 0)
        return;
    struct mesh_distcc_session *taken = mdr_map_take(handle);
    (void)mesh_relay_close(handle);
    if (taken)
        mesh_distcc_session_unref(taken);
}
