/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Authenticated mesh "ping" stream service.
 *
 * LOCK ORDER: g_ping_lock is strictly INNER to mesh_stream's lane lock.
 * Never call mesh_stream_open or mesh_stream_visit while holding g_ping_lock.
 */

#include "config/mesh_ping.h"
#include "boot_mesh_status_internal.h"
#include "config/boot_internal.h"
#include "config/mesh_relay.h"
#include "config/mesh_stream.h"

#include "base/serialize_le.h"
#include "crypto/random_secret.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "platform/clock.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <errno.h>
#include <stdatomic.h>
#include <string.h>

#define PING_TAG "net.mesh_ping"
#define MESH_PING_REQUIRED_CAP MESH_PAIRING_CAP_STATUS_READ
#define MESH_PING_PENDING_MAX 16u
#define MESH_PING_OBSERVED_PEERS_MAX 64u
#define MESH_PING_RELAY_REQ_BYTES (MESH_RELAY_SERVICE_MAGIC_LEN + MESH_PING_REQ_BYTES)

static const uint8_t k_ping_relay_magic[MESH_RELAY_SERVICE_MAGIC_LEN] = {
    'Z', 'P', 'N', 'G'
};

struct mesh_ping_pending {
    bool used;
    bool done;
    uint32_t token;
    uint32_t relay_handle;
    uint8_t relay_resp[MESH_PING_RESP_BYTES];
    size_t relay_resp_len;
    uint8_t nonce[8];
    uint8_t peer_static[32];
    int64_t sent_mono_us;
    struct mesh_ping_observation path;
    struct mesh_ping_result result;
};

struct mesh_ping_observed_peer {
    bool used;
    uint8_t peer_static[32];
    uint64_t last_observed_ms;
    struct mesh_ping_observation paths[MESH_PING_TRANSPORT_COUNT];
};

struct mesh_ping_relay_in {
    bool used;
    uint32_t handle;
    uint8_t buf[MESH_PING_RELAY_REQ_BYTES];
    size_t len;
};

static zcl_mutex_t g_ping_lock;
static zcl_cond_t g_ping_cond;
static zcl_once_t g_ping_once = ZCL_ONCE_INIT;
static struct boot_svc_ctx *g_ping_svc;
static bool g_ping_registered;
static struct mesh_ping_pending g_pending[MESH_PING_PENDING_MAX];
static struct mesh_ping_observed_peer g_observed[MESH_PING_OBSERVED_PEERS_MAX];
static struct mesh_ping_relay_in g_relay_in[MESH_PING_PENDING_MAX];
static uint32_t g_next_token = 1u;
static _Atomic uint64_t g_ping_handled;

#ifdef ZCL_TESTING
static _Thread_local int64_t g_ping_test_time_us;

void mesh_ping_test_time_us(int64_t monotonic_us)
{
    g_ping_test_time_us = monotonic_us;
}
#endif

static int64_t ping_now_us(void)
{
#ifdef ZCL_TESTING
    if (g_ping_test_time_us > 0)
        return g_ping_test_time_us;
#endif
    return platform_time_monotonic_us();
}

static void ping_lock_init(void)
{
    zcl_mutex_init(&g_ping_lock);
    zcl_cond_init(&g_ping_cond);
}

static void ping_lock(void)
{
    (void)zcl_once_call(&g_ping_once, ping_lock_init);
    zcl_mutex_lock(&g_ping_lock);
}

static void ping_unlock(void) { zcl_mutex_unlock(&g_ping_lock); }

static struct mesh_ping_observed_peer *ping_observed_peer_locked(
    const uint8_t peer_static[32], bool create)
{
    struct mesh_ping_observed_peer *oldest = &g_observed[0];
    for (size_t i = 0; i < MESH_PING_OBSERVED_PEERS_MAX; i++) {
        struct mesh_ping_observed_peer *entry = &g_observed[i];
        if (entry->used && memcmp(entry->peer_static, peer_static, 32) == 0)
            return entry;
        if (!entry->used || entry->last_observed_ms < oldest->last_observed_ms)
            oldest = entry;
    }
    if (!create)
        return NULL;
    *oldest = (struct mesh_ping_observed_peer){.used = true};
    memcpy(oldest->peer_static, peer_static, 32);
    return oldest;
}

bool mesh_ping_last_observation(const uint8_t peer_static[32],
                               enum mesh_ping_transport transport,
                               uint64_t now_mono_ms,
                               struct mesh_ping_observation *out)
{
    if (!peer_static || !out || transport == MESH_PING_TRANSPORT_UNKNOWN ||
        (unsigned)transport >= MESH_PING_TRANSPORT_COUNT)
        return false;
    ping_lock();
    const struct mesh_ping_observed_peer *entry =
        ping_observed_peer_locked(peer_static, false);
    bool fresh = false;
    if (entry) {
        const struct mesh_ping_observation *sample = &entry->paths[transport];
        fresh = sample->transport == transport &&
                now_mono_ms >= sample->observed_mono_ms &&
                now_mono_ms - sample->observed_mono_ms <=
                    MESH_PING_OBSERVATION_MAX_AGE_MS;
        if (fresh)
            *out = *sample;
    }
    ping_unlock();
    return fresh;
}

static void ping_record_observation_locked(const struct mesh_ping_pending *slot,
                                           int64_t now_mono_us)
{
    if (slot->path.transport == MESH_PING_TRANSPORT_UNKNOWN)
        return;
    struct mesh_ping_observation sample = slot->path;
    sample.observed_mono_ms = (uint64_t)now_mono_us / 1000u;
    sample.rtt_us = (uint64_t)slot->result.rtt_us;
    sample.rtt_ms = sample.rtt_us / 1000u;
    struct mesh_ping_observed_peer *entry =
        ping_observed_peer_locked(slot->peer_static, true);
    if (sample.observed_mono_ms >= entry->paths[sample.transport].observed_mono_ms)
        entry->paths[sample.transport] = sample;
    if (sample.observed_mono_ms > entry->last_observed_ms)
        entry->last_observed_ms = sample.observed_mono_ms;
}

static void ping_cond_wait_ms(uint32_t wait_ms)
{
#ifdef _WIN32
    SleepConditionVariableCS(&g_ping_cond, &g_ping_lock, (DWORD)wait_ms);
#else
    struct timespec ts;
    if (platform_time_realtime_timespec(&ts) != 0)
        return;
    ts.tv_sec += (time_t)(wait_ms / 1000u);
    ts.tv_nsec += (long)((wait_ms % 1000u) * 1000000u);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    (void)pthread_cond_timedwait(&g_ping_cond, &g_ping_lock, &ts);
#endif
}

static bool ping_local_overlay_ip(struct mesh_overlay_ip *out)
{
    struct boot_svc_ctx *svc = g_ping_svc;
    if (!svc || !svc->msg_processor || !svc->msg_processor->net_mgr)
        return false;
    return mesh_overlay_derive_ip(svc->msg_processor->net_mgr->identity_pub,
                                  out);
}

static struct mesh_ping_pending *ping_find_locked(uint32_t token)
{
    if (token == 0)
        return NULL;
    for (size_t i = 0; i < MESH_PING_PENDING_MAX; i++) {
        if (g_pending[i].used && g_pending[i].token == token)
            return &g_pending[i];
    }
    return NULL;
}

static struct mesh_ping_pending *ping_alloc_locked(const uint8_t peer_static[32],
                                                   const uint8_t nonce[8],
                                                   int64_t sent_mono_us)
{
    for (size_t i = 0; i < MESH_PING_PENDING_MAX; i++) {
        if (g_pending[i].used)
            continue;
        memset(&g_pending[i], 0, sizeof(g_pending[i]));
        g_pending[i].used = true;
        if (g_next_token == 0)
            g_next_token = 1u;
        g_pending[i].token = g_next_token++;
        memcpy(g_pending[i].nonce, nonce, 8);
        memcpy(g_pending[i].peer_static, peer_static, 32);
        g_pending[i].sent_mono_us = sent_mono_us;
        memcpy(g_pending[i].result.nonce, nonce, 8);
        return &g_pending[i];
    }
    return NULL;
}

static bool ping_build_response(const uint8_t req[MESH_PING_REQ_BYTES],
                                uint8_t resp[MESH_PING_RESP_BYTES])
{
    struct mesh_overlay_ip local_ip;
    if (!ping_local_overlay_ip(&local_ip))
        return false;
    memcpy(resp, req, 16);
    int64_t now_ms = clock_now_wall_ms();
    zcl_write_u64_be(resp + 16, (uint64_t)now_ms);
    memcpy(resp + 24, local_ip.ipv4, 4);
    memcpy(resp + 28, local_ip.ipv6, 16);
    return true;
}

static void ping_apply_reply_locked(struct mesh_ping_pending *slot,
                                    const uint8_t *payload, size_t len,
                                    int64_t now_mono_us)
{
    bool valid = payload && len == MESH_PING_RESP_BYTES &&
                 slot->sent_mono_us >= 0 && now_mono_us >= slot->sent_mono_us &&
                 memcmp(payload, slot->nonce, 8) == 0 &&
                 (int64_t)zcl_read_u64_be(payload + 8) == slot->sent_mono_us;
    if (valid) {
        slot->result.ok = true;
        slot->result.refusal = MESH_STREAM_OK;
        slot->result.rtt_us = now_mono_us - slot->sent_mono_us;
        slot->result.responder_unix_ms = (int64_t)zcl_read_u64_be(payload + 16);
        memcpy(slot->result.responder_ip.ipv4, payload + 24, 4);
        memcpy(slot->result.responder_ip.ipv6, payload + 28, 16);
        ping_record_observation_locked(slot, now_mono_us);
    } else {
        slot->result.ok = false;
        slot->result.refusal = MESH_STREAM_REFUSED_MALFORMED;
    }
    slot->done = true;
    zcl_cond_broadcast(&g_ping_cond);
}

static struct mesh_ping_pending *ping_find_by_relay_locked(uint32_t handle)
{
    if (handle == 0)
        return NULL;
    for (size_t i = 0; i < MESH_PING_PENDING_MAX; i++) {
        if (g_pending[i].used && g_pending[i].relay_handle == handle)
            return &g_pending[i];
    }
    return NULL;
}

static struct mesh_ping_relay_in *ping_relay_in_find_locked(uint32_t handle)
{
    if (handle == 0)
        return NULL;
    for (size_t i = 0; i < MESH_PING_PENDING_MAX; i++) {
        if (g_relay_in[i].used && g_relay_in[i].handle == handle)
            return &g_relay_in[i];
    }
    return NULL;
}

static bool ping_relay_on_deliver(const uint8_t origin_pubkey[32],
                                  const uint8_t relay_pubkey[32],
                                  uint32_t handle, void *ctx)
{
    (void)origin_pubkey;
    (void)relay_pubkey;
    (void)ctx;
    bool ok = false;
    ping_lock();
    for (size_t i = 0; i < MESH_PING_PENDING_MAX; i++) {
        if (!g_relay_in[i].used) {
            memset(&g_relay_in[i], 0, sizeof(g_relay_in[i]));
            g_relay_in[i].used = true;
            g_relay_in[i].handle = handle;
            ok = true;
            break;
        }
    }
    ping_unlock();
    return ok;
}

static void ping_relay_client_data(uint32_t handle, const uint8_t *data,
                                   size_t len)
{
    int64_t now_mono_us = ping_now_us();
    bool close_now = false;
    ping_lock();
    struct mesh_ping_pending *slot = ping_find_by_relay_locked(handle);
    if (slot && !slot->done) {
        size_t space = MESH_PING_RESP_BYTES - slot->relay_resp_len;
        if (len > space) {
            ping_apply_reply_locked(slot, NULL, 0, now_mono_us);
            close_now = true;
        } else {
            if (len > 0) {
                memcpy(slot->relay_resp + slot->relay_resp_len, data, len);
                slot->relay_resp_len += len;
            }
            if (slot->relay_resp_len == MESH_PING_RESP_BYTES) {
                ping_apply_reply_locked(slot, slot->relay_resp,
                                        MESH_PING_RESP_BYTES, now_mono_us);
                close_now = true;
            }
        }
    }
    ping_unlock();
    if (close_now)
        (void)mesh_relay_close(handle);
}

static void ping_relay_responder_data(uint32_t handle, const uint8_t *data,
                                      size_t len)
{
    uint8_t req[MESH_PING_REQ_BYTES];
    bool ready = false, invalid = false;
    ping_lock();
    struct mesh_ping_relay_in *in = ping_relay_in_find_locked(handle);
    if (in) {
        size_t space = MESH_PING_RELAY_REQ_BYTES - in->len;
        if (len > space) {
            memset(in, 0, sizeof(*in));
            invalid = true;
        } else {
            if (len > 0) {
                memcpy(in->buf + in->len, data, len);
                in->len += len;
            }
            if (in->len == MESH_PING_RELAY_REQ_BYTES) {
                if (memcmp(in->buf, k_ping_relay_magic,
                           MESH_RELAY_SERVICE_MAGIC_LEN) == 0) {
                    memcpy(req, in->buf + MESH_RELAY_SERVICE_MAGIC_LEN,
                           sizeof(req));
                    ready = true;
                } else {
                    invalid = true;
                }
                memset(in, 0, sizeof(*in));
            }
        }
    }
    ping_unlock();
    if (invalid) {
        (void)mesh_relay_close(handle);
        return;
    }
    if (!ready)
        return;
    uint8_t resp[MESH_PING_RESP_BYTES];
    if (ping_build_response(req, resp) &&
        mesh_relay_send(handle, resp, sizeof(resp)))
        atomic_fetch_add(&g_ping_handled, 1);
    (void)mesh_relay_close(handle);
}

static void ping_relay_on_data(const uint8_t peer_pubkey[32], uint32_t handle,
                               const uint8_t *data, size_t len, bool is_client,
                               void *ctx)
{
    (void)peer_pubkey;
    (void)ctx;
    if (is_client)
        ping_relay_client_data(handle, data, len);
    else
        ping_relay_responder_data(handle, data, len);
}

static void ping_relay_on_close(const uint8_t peer_pubkey[32], uint32_t handle,
                                enum mesh_stream_refusal reason, bool is_client,
                                void *ctx)
{
    (void)peer_pubkey;
    (void)ctx;
    ping_lock();
    if (is_client) {
        struct mesh_ping_pending *slot = ping_find_by_relay_locked(handle);
        if (slot && !slot->done) {
            slot->done = true;
            slot->result.ok = false;
            slot->result.refusal = reason;
            zcl_cond_broadcast(&g_ping_cond);
        }
    } else {
        struct mesh_ping_relay_in *in = ping_relay_in_find_locked(handle);
        if (in)
            memset(in, 0, sizeof(*in));
    }
    ping_unlock();
}

static enum mesh_stream_refusal ping_service_open(
    struct mesh_stream *st, const uint8_t *payload, size_t len,
    uint8_t *reply, size_t reply_cap, size_t *reply_len, void *ctx)
{
    (void)reply;
    (void)reply_cap;
    (void)ctx;
    *reply_len = 0;
    if (!payload || len != MESH_PING_REQ_BYTES)
        return MESH_STREAM_REFUSED_MALFORMED;
    uint8_t resp[MESH_PING_RESP_BYTES];
    if (!ping_build_response(payload, resp))
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    if (!mesh_stream_send(st, resp, sizeof(resp)))
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    atomic_fetch_add(&g_ping_handled, 1);
    mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
    return MESH_STREAM_OK;
}

static void ping_service_data(struct mesh_stream *st, const uint8_t *payload,
                              size_t len, void *ctx)
{
    (void)ctx;
    if (!st || !st->local_initiator)
        return;
    uint32_t token = (uint32_t)(uintptr_t)st->service_state;
    int64_t now_mono_us = ping_now_us();
    ping_lock();
    struct mesh_ping_pending *slot = ping_find_locked(token);
    if (slot && !slot->done)
        ping_apply_reply_locked(slot, payload, len, now_mono_us);
    ping_unlock();
    mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
}

static void ping_service_close(struct mesh_stream *st,
                               enum mesh_stream_refusal reason,
                               const uint8_t *payload, size_t len, void *ctx)
{
    (void)payload;
    (void)len;
    (void)ctx;
    if (st && st->local_initiator) {
        uint32_t token = (uint32_t)(uintptr_t)st->service_state;
        ping_lock();
        struct mesh_ping_pending *slot = ping_find_locked(token);
        if (slot && !slot->done) {
            slot->done = true;
            slot->result.ok = false;
            slot->result.refusal = reason;
            zcl_cond_broadcast(&g_ping_cond);
        }
        ping_unlock();
    }
    mesh_stream_release(st);
}

void mesh_ping_wire(struct boot_svc_ctx *svc)
{
    ping_lock();
    g_ping_svc = svc;
    bool already = g_ping_registered;
    ping_unlock();
    if (!already) {
        struct mesh_stream_service reg = {
            .name = MESH_PING_SERVICE_NAME,
            .priority = MESH_STREAM_PRIO_INTERACTIVE,
            .required_pairing_capability = MESH_PING_REQUIRED_CAP,
            .on_open = ping_service_open,
            .on_data = ping_service_data,
            .on_close = ping_service_close,
        };
        if (mesh_stream_service_register(&reg)) {
            ping_lock();
            g_ping_registered = true;
            ping_unlock();
        }
    }
    const struct mesh_relay_hooks relay_hooks = {
        .on_deliver = ping_relay_on_deliver,
        .on_data = ping_relay_on_data,
        .on_close = ping_relay_on_close,
        .ctx = NULL,
    };
    (void)mesh_relay_register_service(k_ping_relay_magic, &relay_hooks);
}

void mesh_ping_shutdown(void)
{
    mesh_relay_unregister_service(k_ping_relay_magic);
    ping_lock();
    bool was_reg = g_ping_registered;
    g_ping_registered = false;
    g_ping_svc = NULL;
    memset(g_relay_in, 0, sizeof(g_relay_in));
    memset(g_observed, 0, sizeof(g_observed));
    for (size_t i = 0; i < MESH_PING_PENDING_MAX; i++) {
        if (g_pending[i].used && !g_pending[i].done) {
            g_pending[i].done = true;
            g_pending[i].result.ok = false;
            g_pending[i].result.refusal = MESH_STREAM_ENDED_SHUTDOWN;
        }
    }
    zcl_cond_broadcast(&g_ping_cond);
    ping_unlock();
    if (was_reg)
        mesh_stream_service_unregister(MESH_PING_SERVICE_NAME);
}

static enum mesh_stream_refusal ping_open_bound(
    const uint8_t peer_static[32], const struct noise_transport_snapshot *snap,
    bool direct, const uint8_t req[MESH_PING_REQ_BYTES], uint32_t token)
{
    ping_lock();
    struct mesh_ping_pending *slot = ping_find_locked(token);
    if (slot) {
        slot->path = (struct mesh_ping_observation){
            .transport = direct ? MESH_PING_TRANSPORT_DIRECT_TCP
                                : MESH_PING_TRANSPORT_ONION,
            .connection_serial = snap->connection_serial,
            .connection_generation = snap->connection_generation,
        };
    }
    ping_unlock();
    uint64_t stream_id = 0;
    enum mesh_stream_refusal result = mesh_stream_open_bound(
        MESH_PING_SERVICE_NAME, peer_static, snap, 4096u, req,
        MESH_PING_REQ_BYTES, (void *)(uintptr_t)token, &stream_id);
    boot_mesh_record_session_open(snap, direct, result);
    return result;
}

static enum mesh_stream_refusal ping_selector_refusal(enum boot_mesh_session_result result)
{
    if (result == BOOT_MESH_SESSION_ADMISSION_REFUSED)
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    if (result == BOOT_MESH_SESSION_NOT_CONNECTED)
        return MESH_STREAM_REFUSED_PEER_NOT_CONNECTED;
    return MESH_STREAM_REFUSED_UNAVAILABLE;
}

static bool ping_can_retry_open(enum mesh_stream_refusal result)
{
    return result == MESH_STREAM_REFUSED_PEER_NOT_CONNECTED ||
           result == MESH_STREAM_REFUSED_UNAVAILABLE;
}

static enum mesh_stream_refusal ping_open_stream(
    const uint8_t peer_static[32], const uint8_t req[MESH_PING_REQ_BYTES],
    uint32_t token)
{
    ping_lock();
    struct boot_svc_ctx *svc = g_ping_svc;
    ping_unlock();
    struct net_manager *nm = svc && svc->msg_processor ? svc->msg_processor->net_mgr : NULL;
    struct noise_transport_snapshot snap;
    bool direct = false;
    enum boot_mesh_session_result selected =
        boot_mesh_select_session(nm, peer_static, MESH_PING_REQUIRED_CAP,
                                 &snap, &direct, false);
    if (selected != BOOT_MESH_SESSION_OK)
        return ping_selector_refusal(selected);
    enum mesh_stream_refusal r = ping_open_bound(peer_static, &snap, direct, req,
                                                token);
    if (direct && ping_can_retry_open(r)) {
        selected = boot_mesh_select_onion_session(nm, peer_static, MESH_PING_REQUIRED_CAP,
                                                  &snap);
        if (selected == BOOT_MESH_SESSION_OK)
            return ping_open_bound(peer_static, &snap, false, req, token);
        if (selected != BOOT_MESH_SESSION_NOT_CONNECTED)
            return ping_selector_refusal(selected);
    }
    return r;
}

static enum mesh_stream_refusal ping_open_via_relay(
    const uint8_t peer_static[32], const uint8_t req[MESH_PING_REQ_BYTES],
    uint32_t token)
{
    uint32_t handle = 0;
    enum mesh_stream_refusal r =
        mesh_relay_open_service(peer_static, k_ping_relay_magic, &handle);
    if (r != MESH_STREAM_OK)
        return r;
    ping_lock();
    struct mesh_ping_pending *slot = ping_find_locked(token);
    if (slot) {
        slot->relay_handle = handle;
        slot->path = (struct mesh_ping_observation){
            .transport = MESH_PING_TRANSPORT_RELAY,
        };
    }
    ping_unlock();
    uint8_t pkt[MESH_PING_RELAY_REQ_BYTES];
    memcpy(pkt, k_ping_relay_magic, MESH_RELAY_SERVICE_MAGIC_LEN);
    memcpy(pkt + MESH_RELAY_SERVICE_MAGIC_LEN, req, MESH_PING_REQ_BYTES);
    if (!mesh_relay_send(handle, pkt, sizeof(pkt))) {
        (void)mesh_relay_close(handle);
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    }
    return MESH_STREAM_OK;
}

static enum mesh_stream_refusal ping_open_with_fallback(
    const uint8_t peer_static[32], const uint8_t req[MESH_PING_REQ_BYTES],
    uint32_t token)
{
    enum mesh_stream_refusal r = ping_open_stream(peer_static, req, token);
    if (!netbase_onlynet_onion() && ping_can_retry_open(r)) {
        if (!boot_mesh_new_session_admitted(peer_static, MESH_PING_REQUIRED_CAP))
            return MESH_STREAM_REFUSED_PEER_UNPAIRED;
        if (ping_open_via_relay(peer_static, req, token) == MESH_STREAM_OK)
            return MESH_STREAM_OK;
    }
    return r;
}

bool mesh_ping_start(const uint8_t peer_static[32], uint32_t *token_out,
                     enum mesh_stream_refusal *refusal_out)
{
    if (token_out)
        *token_out = 0;
    if (refusal_out)
        *refusal_out = MESH_STREAM_OK;
    if (!peer_static || !token_out) {
        if (refusal_out)
            *refusal_out = MESH_STREAM_REFUSED_MALFORMED;
        return false;
    }
    uint8_t nonce[8];
    if (!zcl_random_secret_bytes(nonce, sizeof(nonce), "mesh_ping_nonce")) {
        if (refusal_out)
            *refusal_out = MESH_STREAM_REFUSED_UNAVAILABLE;
        return false;
    }
    int64_t sent_mono_us = ping_now_us();
    ping_lock();
    struct mesh_ping_pending *slot =
        ping_alloc_locked(peer_static, nonce, sent_mono_us);
    uint32_t token = slot ? slot->token : 0;
    ping_unlock();
    if (token == 0) {
        if (refusal_out)
            *refusal_out = MESH_STREAM_REFUSED_CAP;
        return false;
    }
    uint8_t req[MESH_PING_REQ_BYTES];
    memcpy(req, nonce, 8);
    zcl_write_u64_be(req + 8, (uint64_t)sent_mono_us);
    enum mesh_stream_refusal r =
        ping_open_with_fallback(peer_static, req, token);
    if (r != MESH_STREAM_OK) {
        mesh_ping_cancel(token);
        if (refusal_out)
            *refusal_out = r;
        LOG_WARN(PING_TAG, "ping open refused: %s",
                 mesh_stream_refusal_string(r));
        return false;
    }
    *token_out = token;
    return true;
}

bool mesh_ping_take_result(uint32_t token, struct mesh_ping_result *out)
{
    if (!out || token == 0)
        return false;
    ping_lock();
    struct mesh_ping_pending *slot = ping_find_locked(token);
    if (!slot || !slot->done) {
        ping_unlock();
        return false;
    }
    *out = slot->result;
    memset(slot, 0, sizeof(*slot));
    ping_unlock();
    return true;
}

void mesh_ping_cancel(uint32_t token)
{
    if (token == 0)
        return;
    uint32_t rh = 0;
    ping_lock();
    struct mesh_ping_pending *slot = ping_find_locked(token);
    if (slot) {
        rh = slot->relay_handle;
        memset(slot, 0, sizeof(*slot));
    }
    ping_unlock();
    if (rh != 0)
        (void)mesh_relay_close(rh);
}

bool mesh_ping_peer(const uint8_t peer_static[32],
                    struct mesh_ping_result *result_out, uint32_t timeout_ms)
{
    if (!result_out)
        return false;
    memset(result_out, 0, sizeof(*result_out));
    uint32_t token = 0;
    enum mesh_stream_refusal refusal = MESH_STREAM_OK;
    if (!mesh_ping_start(peer_static, &token, &refusal)) {
        result_out->ok = false;
        result_out->refusal = refusal;
        return false;
    }
    uint32_t budget = timeout_ms ? timeout_ms : MESH_PING_DEFAULT_TIMEOUT_MS;
    int64_t deadline_ms = platform_time_monotonic_ms() + (int64_t)budget;
    ping_lock();
    for (;;) {
        struct mesh_ping_pending *slot = ping_find_locked(token);
        if (!slot) {
            ping_unlock();
            result_out->ok = false;
            result_out->refusal = MESH_STREAM_ENDED_SHUTDOWN;
            return false;
        }
        if (slot->done) {
            *result_out = slot->result;
            memset(slot, 0, sizeof(*slot));
            ping_unlock();
            return result_out->ok;
        }
        int64_t now_ms = platform_time_monotonic_ms();
        if (now_ms >= deadline_ms) {
            uint32_t rh = slot->relay_handle;
            memset(slot, 0, sizeof(*slot));
            ping_unlock();
            if (rh != 0)
                (void)mesh_relay_close(rh);
            result_out->ok = false;
            result_out->timed_out = true;
            result_out->refusal = MESH_STREAM_ENDED_IDLE;
            return false;
        }
        int64_t rem = deadline_ms - now_ms;
        uint32_t slice = rem > 250 ? 250u : (uint32_t)rem;
        ping_cond_wait_ms(slice);
    }
}

uint64_t mesh_ping_handled_total(void)
{
    return atomic_load_explicit(&g_ping_handled, memory_order_relaxed);
}

#ifdef ZCL_TESTING
void mesh_ping_test_observe(const struct noise_transport_snapshot *session,
                            enum mesh_ping_transport transport,
                            int64_t observed_us, int64_t rtt_us)
{
    struct mesh_ping_pending slot = {
        .path = {
            .transport = transport,
            .connection_serial = session->connection_serial,
            .connection_generation = session->connection_generation,
        },
        .result.rtt_us = rtt_us,
    };
    memcpy(slot.peer_static, session->remote_static, 32);
    ping_lock();
    ping_record_observation_locked(&slot, observed_us);
    ping_unlock();
}

void mesh_ping_test_bind(struct boot_svc_ctx *svc)
{
    if (svc) {
        mesh_ping_wire(svc);
    } else {
        mesh_ping_shutdown();
    }
}

void mesh_ping_test_reset(void)
{
    ping_lock();
    memset(g_pending, 0, sizeof(g_pending));
    memset(g_relay_in, 0, sizeof(g_relay_in));
    memset(g_observed, 0, sizeof(g_observed));
    atomic_store_explicit(&g_ping_handled, 0, memory_order_relaxed);
    ping_unlock();
}
#endif
