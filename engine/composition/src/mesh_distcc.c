/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: "c23cc" mesh stream service registration, streaming request
 * reassembly, bounded refusal/response framing, and lifecycle wiring. */

#include "mesh_distcc_internal.h"

#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "config/boot_internal.h"
#include "config/mesh_relay.h"
#include "config/runtime.h"
#include "models/mesh_pairing.h"
#include "util/log_macros.h"

#include <stdlib.h>
#include <string.h>

#define DISTCC_TAG "mesh.distcc"
#define MESH_DISTCC_WAKE_CREDIT_MIN (uint32_t)(64u * 1024u)

static struct boot_svc_ctx *g_distcc_svc = NULL;
static bool g_distcc_registered = false;

struct distcc_server_session {
    struct mesh_distcc_session session;
    uint8_t origin[32];
    bool continued;
};

struct boot_svc_ctx *mesh_distcc_service_ctx(void)
{
    return g_distcc_svc;
}

struct mesh_distcc_session *mesh_distcc_session_new(enum mesh_distcc_role role,
                                                    uint32_t initial_refs)
{
    size_t size = role == MESH_DISTCC_ROLE_SERVER
                ? sizeof(struct distcc_server_session)
                : sizeof(struct mesh_distcc_session);
    struct mesh_distcc_session *s = zcl_calloc(1, size, "mesh_distcc_session");
    if (!s)
        return NULL;
    s->role = role;
    s->refcount = initial_refs;
    zcl_mutex_init(&s->mu);
    zcl_cond_init(&s->cv);
    return s;
}

struct mesh_distcc_session *mesh_distcc_server_session_new(const uint8_t origin[32])
{
    struct mesh_distcc_session *s =
        mesh_distcc_session_new(MESH_DISTCC_ROLE_SERVER, 1u);
    if (s)
        memcpy(((struct distcc_server_session *)s)->origin, origin, 32);
    return s;
}

const uint8_t *mesh_distcc_server_session_origin(const struct mesh_distcc_session *s)
{
    return ((const struct distcc_server_session *)s)->origin;
}

bool mesh_distcc_server_session_continued(const struct mesh_distcc_session *s)
{
    return ((const struct distcc_server_session *)s)->continued;
}

static bool distcc_response_is_miss(const uint8_t *wire, size_t len)
{
    return len == VCS_DIST_WIRE_RESP_HDR_LEN &&
           zcl_read_u32_le(wire + 12) == VCS_DIST_STATUS_CACHE_MISS;
}

bool mesh_distcc_server_response_is_miss(const struct mesh_distcc_session *s)
{
    return distcc_response_is_miss(s->out_buf, s->out_len);
}

void mesh_distcc_session_unref(struct mesh_distcc_session *s)
{
    if (!s)
        return;
    bool destroy = false;
    zcl_mutex_lock(&s->mu);
    if (s->refcount > 0)
        s->refcount--;
    destroy = (s->refcount == 0);
    zcl_mutex_unlock(&s->mu);
    if (!destroy)
        return;
    free(s->in_buf);
    free(s->out_buf);
    zcl_cond_destroy(&s->cv);
    zcl_mutex_destroy(&s->mu);
    free(s);
}

bool mesh_distcc_encode_status_resp(enum vcs_dist_wire_status status,
                                    int32_t exit_code,
                                    uint64_t elapsed_ms,
                                    const uint8_t *err_bytes,
                                    size_t err_len,
                                    uint8_t **wire_out,
                                    size_t *wire_len_out)
{
    if (!wire_out || !wire_len_out)
        return false;
    if (err_len > VCS_DIST_WIRE_MAX_STDERR)
        err_len = VCS_DIST_WIRE_MAX_STDERR;
    struct vcs_dist_wire_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.version = VCS_DIST_WIRE_VERSION;
    resp.status = (uint32_t)status;
    resp.exit_code = exit_code;
    resp.elapsed_ms = elapsed_ms;
    resp.stderr_len = (uint32_t)err_len;
    resp.stderr_bytes = err_len ? err_bytes : NULL;
    size_t need = vcs_dist_wire_resp_encoded_size(0, resp.stderr_len);
    if (need == 0)
        return false;
    uint8_t *buf = zcl_malloc(need, "mesh_distcc_status_resp");
    if (!buf)
        return false;
    size_t encoded = 0;
    if (!vcs_dist_wire_resp_encode(&resp, buf, need, &encoded)) {
        free(buf);
        return false;
    }
    *wire_out = buf;
    *wire_len_out = encoded;
    return true;
}

static bool distcc_buf_append(struct mesh_distcc_session *s,
                              const uint8_t *data, size_t len, size_t hard_cap)
{
    if (len == 0)
        return true;
    if (len > hard_cap || s->in_len > hard_cap - len)
        return false;
    size_t need = s->in_len + len;
    if (need > s->in_cap) {
        size_t cap = s->in_cap ? s->in_cap : 4096u;
        while (cap < need) {
            if (cap >= hard_cap / 2u) {
                cap = hard_cap;
                break;
            }
            cap *= 2u;
        }
        if (s->in_expected >= need && cap > s->in_expected)
            cap = s->in_expected;
        uint8_t *nb = zcl_realloc(s->in_buf, cap, "mesh_distcc_in_buf");
        if (!nb)
            return false;
        s->in_buf = nb;
        s->in_cap = cap;
    }
    memcpy(s->in_buf + s->in_len, data, len);
    s->in_len += len;
    return true;
}

static void distcc_update_credit_wake(struct mesh_stream *st, size_t sent,
                                      size_t len, bool send_failed)
{
    if (sent >= len || st->ended || send_failed || st->send_credit > 0) {
        mesh_stream_arm_credit_wake(st, 0);
        return;
    }
    size_t rem = len - sent;
    uint32_t wake_min = (rem < MESH_DISTCC_WAKE_CREDIT_MIN)
                            ? (uint32_t)rem
                            : MESH_DISTCC_WAKE_CREDIT_MIN;
    mesh_stream_arm_credit_wake(st, wake_min);
}

void mesh_distcc_flush_outbound(struct mesh_stream *st,
                                struct mesh_distcc_session *s,
                                bool close_when_done)
{
    if (!st || !s || st->ended)
        return;
    zcl_mutex_lock(&s->mu);
    uint8_t *buf = s->out_buf;
    size_t len = s->out_len;
    size_t sent = s->out_sent;

    bool send_failed = false;
    while (sent < len && st->send_credit > 0 && !st->ended) {
        size_t chunk = len - sent;
        if (chunk > MESH_DISTCC_CHUNK_MAX)
            chunk = MESH_DISTCC_CHUNK_MAX;
        if (chunk > st->send_credit)
            chunk = st->send_credit;
        if (!mesh_stream_send(st, buf + sent, chunk)) {
            send_failed = true;
            break;
        }
        sent += chunk;
    }

    s->out_sent = sent;
    bool finished = (sent >= len);
    bool keep_open = close_when_done && mesh_distcc_server_response_is_miss(s);
    zcl_mutex_unlock(&s->mu);

    distcc_update_credit_wake(st, sent, len, send_failed);

    if (finished && close_when_done && !keep_open && !st->ended) {
        mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
        mesh_stream_release(st);
    }
}

static void distcc_server_send_refusal(struct mesh_stream *st,
                                       struct mesh_distcc_session *s,
                                       enum vcs_dist_wire_status status)
{
    const char *msg = vcs_dist_wire_status_string(status);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (!mesh_distcc_encode_status_resp(status, -1, 0,
                                        (const uint8_t *)msg, strlen(msg),
                                        &wire, &wire_len)) {
        if (s->relay_handle != 0) {
            (void)mesh_relay_close(s->relay_handle);
        } else if (st) {
            mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
            mesh_stream_release(st);
        }
        return;
    }
    zcl_mutex_lock(&s->mu);
    free(s->out_buf);
    s->out_buf = wire;
    s->out_len = wire_len;
    s->out_sent = 0;
    s->response_ready = true;
    zcl_mutex_unlock(&s->mu);
    if (s->relay_handle != 0)
        mesh_distcc_relay_flush(s, true);
    else
        mesh_distcc_flush_outbound(st, s, true);
}

static bool distcc_server_begin_frame(struct mesh_stream *st,
                                       struct mesh_distcc_session *s)
{
    bool continuing = false;
    zcl_mutex_lock(&s->mu);
    if (s->response_ready && mesh_distcc_server_response_is_miss(s)) {
        while (s->relay_flushing)
            zcl_cond_wait(&s->cv, &s->mu);
        if (s->out_sent == s->out_len) {
            continuing = true;
            ((struct distcc_server_session *)s)->continued = true;
            s->in_len = 0;
            s->in_expected = 0;
            s->in_header_checked = false;
            s->response_ready = false;
            s->worker_started = false;
        }
    }
    bool busy = s->response_ready || s->worker_started;
    zcl_mutex_unlock(&s->mu);
    if (busy)
        return false;
    if (continuing &&
        !db_mesh_pairing_noise_allows(app_runtime_node_db(),
                                     mesh_distcc_server_session_origin(s),
                                     (int64_t)platform_time_wall_time_t(),
                                     MESH_PAIRING_CAP_COMPILE)) {
        if (s->relay_handle != 0)
            (void)mesh_relay_close(s->relay_handle);
        else if (st) {
            mesh_stream_close(st, MESH_STREAM_REFUSED_PEER_UNPAIRED, NULL, 0);
            mesh_stream_release(st);
        }
        return false;
    }
    return true;
}

void mesh_distcc_server_accept_bytes(struct mesh_stream *st,
                                     struct mesh_distcc_session *s,
                                     const uint8_t *payload, size_t len)
{
    const size_t max_req = (size_t)VCS_DIST_WIRE_MESH_HDR_LEN +
                           (size_t)VCS_DIST_WIRE_MAX_FLAGS +
                           (size_t)VCS_DIST_WIRE_MAX_PREPROC;
    if (!distcc_server_begin_frame(st, s))
        return;
    if (!distcc_buf_append(s, payload, len, max_req)) {
        distcc_server_send_refusal(st, s, VCS_DIST_STATUS_OVERSIZED);
        return;
    }
    if (!s->in_header_checked && s->in_len >= VCS_DIST_WIRE_REQ_HDR_LEN) {
        enum vcs_dist_wire_status err = VCS_DIST_STATUS_OK;
        if (!vcs_dist_wire_mesh_req_peek_total(s->in_buf, s->in_len,
                                               &s->in_expected, &err)) {
            distcc_server_send_refusal(st, s, err);
            return;
        }
        s->in_header_checked = true;
    }
    if (!s->in_header_checked)
        return;
    if (s->in_len > s->in_expected) {
        distcc_server_send_refusal(st, s, VCS_DIST_STATUS_MALFORMED);
        return;
    }
    if (s->in_len < s->in_expected)
        return;
    /* The session owns the complete frame. The bounded worker verifies it
     * before it can reach either cache lookup or compilation. */
    if (!mesh_distcc_worker_dispatch(s)) {
        if (s->relay_handle != 0)
            mesh_distcc_relay_flush(s, true);
        else
            mesh_distcc_flush_outbound(st, s, true);
    }
}

/* A legacy worker sends MALFORMED followed by CLOSE. Keep the direct stream
 * ID reserved until that CLOSE arrives so it cannot end the v1 retry. */
static bool distcc_client_waits_for_close(const struct mesh_stream *st,
                                         const struct mesh_distcc_session *s)
{
    return st && zcl_read_u32_le(s->in_buf + 12) == VCS_DIST_STATUS_MALFORMED;
}

static void distcc_client_close_transport(struct mesh_stream *st,
                                          uint32_t relay_handle)
{
    if (relay_handle != 0) {
        (void)mesh_relay_close(relay_handle);
    } else if (st && !st->ended) {
        mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
        mesh_stream_release(st);
    }
}

void mesh_distcc_client_accept_bytes(struct mesh_stream *st,
                                     struct mesh_distcc_session *s,
                                     const uint8_t *payload, size_t len)
{
    const size_t max_resp = (size_t)VCS_DIST_WIRE_RESP_HDR_LEN +
                            (size_t)VCS_DIST_WIRE_MAX_OBJECT +
                            (size_t)VCS_DIST_WIRE_MAX_STDERR;
    zcl_mutex_lock(&s->mu);
    if (s->client_done) {
        zcl_mutex_unlock(&s->mu);
        return;
    }
    bool ok = distcc_buf_append(s, payload, len, max_resp);
    if (ok && !s->in_header_checked &&
        s->in_len >= VCS_DIST_WIRE_RESP_HDR_LEN) {
        ok = vcs_dist_wire_resp_peek_total(s->in_buf, s->in_len,
                                           &s->in_expected, NULL);
        s->in_header_checked = ok;
    }
    bool finished = !ok ||
        (s->in_header_checked && s->in_len >= s->in_expected);
    if (!finished) {
        zcl_mutex_unlock(&s->mu);
        return;
    }
    bool complete = ok && s->in_len == s->in_expected;
    if (complete && distcc_client_waits_for_close(st, s)) {
#ifdef ZCL_TESTING
        zcl_cond_broadcast(&s->cv); /* Let the client observe the parsed reply. */
#endif
        zcl_mutex_unlock(&s->mu);
        return;
    }
    if (!complete)
        s->close_reason = MESH_STREAM_REFUSED_MALFORMED;
    bool keep_open = complete && distcc_response_is_miss(s->in_buf, s->in_len);
    s->client_done = true;
    zcl_cond_broadcast(&s->cv);
    uint32_t relay_handle = s->relay_handle;
    zcl_mutex_unlock(&s->mu);
    if (!keep_open)
        distcc_client_close_transport(st, relay_handle);
}

static enum mesh_stream_refusal distcc_on_open(struct mesh_stream *st,
                                               const uint8_t *payload,
                                               size_t len, uint8_t *reply,
                                               size_t reply_cap,
                                               size_t *reply_len, void *ctx)
{
    (void)reply;
    (void)reply_cap;
    (void)reply_len;
    (void)ctx;
    struct mesh_distcc_session *s =
        mesh_distcc_server_session_new(st->peer_static);
    if (!s)
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    st->service_state = s;
    if (len > 0)
        mesh_distcc_server_accept_bytes(st, s, payload, len);
    return MESH_STREAM_OK;
}

static void distcc_on_local_open(struct mesh_stream *st)
{
    struct mesh_distcc_session *s = st->service_state;
    if (s && s->role == MESH_DISTCC_ROLE_CLIENT)
        mesh_distcc_flush_outbound(st, s, false);
}

static void distcc_on_data(struct mesh_stream *st, const uint8_t *payload,
                           size_t len, void *ctx)
{
    (void)ctx;
    struct mesh_distcc_session *s = st->service_state;
    if (!s)
        return;
    uint32_t credit = (uint32_t)len;
    if (s->role == MESH_DISTCC_ROLE_CLIENT) {
        /* Accumulate credit for object downloads. A small cache-hit object
         * fits in the initial window without extra upload frames. */
        credit = st->recv_credit <= MESH_STREAM_INITIAL_WINDOW / 2u
                 ? MESH_STREAM_INITIAL_WINDOW - st->recv_credit : 0u;
    }
    if (credit > 0 && !mesh_stream_grant(st, credit)) {
        mesh_stream_close(st, MESH_STREAM_REFUSED_CREDIT_EXCEEDED, NULL, 0);
        mesh_stream_release(st);
        return;
    }
    if (s->role == MESH_DISTCC_ROLE_SERVER)
        mesh_distcc_server_accept_bytes(st, s, payload, len);
    else
        mesh_distcc_client_accept_bytes(st, s, payload, len);
}

static void distcc_on_tick(struct mesh_stream *st, int64_t now_unix, void *ctx)
{
    (void)now_unix;
    (void)ctx;
    struct mesh_distcc_session *s = st->service_state;
    if (!s || st->ended)
        return;
    if (s->role == MESH_DISTCC_ROLE_SERVER) {
        zcl_mutex_lock(&s->mu);
        bool ready = s->response_ready;
        zcl_mutex_unlock(&s->mu);
        if (ready)
            mesh_distcc_flush_outbound(st, s, true);
    } else {
        mesh_distcc_flush_outbound(st, s, false);
    }
}

static void distcc_on_close(struct mesh_stream *st,
                            enum mesh_stream_refusal reason,
                            const uint8_t *payload, size_t len, void *ctx)
{
    (void)payload;
    (void)len;
    (void)ctx;
    struct mesh_distcc_session *s = st->service_state;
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
    mesh_stream_release(st);
}

static void distcc_on_release(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    struct mesh_distcc_session *s = st->service_state;
    st->service_state = NULL;
    mesh_distcc_session_unref(s);
}

static bool distcc_register_service(void)
{
    if (g_distcc_registered)
        return true;
    mesh_distcc_worker_init();
    struct mesh_stream_service svc;
    memset(&svc, 0, sizeof(svc));
    svc.name = MESH_DISTCC_SERVICE_NAME;
    svc.required_pairing_capability = MESH_PAIRING_CAP_COMPILE;
    svc.outbound_pairing_capability = MESH_PAIRING_CAP_STATUS_READ;
    svc.on_open = distcc_on_open;
    svc.on_local_open = distcc_on_local_open;
    svc.on_data = distcc_on_data;
    svc.on_tick = distcc_on_tick;
    svc.on_close = distcc_on_close;
    svc.on_release = distcc_on_release;
    if (!mesh_stream_service_register(&svc))
        return false;
    (void)mesh_distcc_relay_register();
    g_distcc_registered = true;
    return true;
}

static void distcc_configure_cache_dir(const struct boot_svc_ctx *svc)
{
    if (!svc)
        return;
    const char *dd = NULL;
    if (svc->datadir && svc->datadir[0])
        dd = svc->datadir;
    else if (svc->app_ctx && svc->app_ctx->datadir && svc->app_ctx->datadir[0])
        dd = svc->app_ctx->datadir;
    if (!dd)
        return;
    char dir[3840];
    int n = snprintf(dir, sizeof(dir), "%s/distcc_cache", dd);
    if (n > 0 && (size_t)n < sizeof(dir))
        mesh_distcc_cache_set_dir(dir);
}

void mesh_distcc_wire(struct boot_svc_ctx *svc)
{
    if (g_distcc_svc) {
        LOG_ERROR(DISTCC_TAG, "c23cc service is already wired");
        return;
    }
    g_distcc_svc = svc;
    if (!distcc_register_service()) {
        g_distcc_svc = NULL;
        LOG_ERROR(DISTCC_TAG, "c23cc service registration failed");
        return;
    }
    distcc_configure_cache_dir(svc);
    mesh_distcc_ipc_daemon_start(svc);
}

void mesh_distcc_shutdown(void)
{
    mesh_distcc_ipc_stop();
    mesh_distcc_ipc_cooldown_reset();
    mesh_distcc_relay_unregister();
    mesh_stream_service_unregister(MESH_DISTCC_SERVICE_NAME);
    mesh_distcc_worker_shutdown();
    g_distcc_registered = false;
    g_distcc_svc = NULL;
}

#ifdef ZCL_TESTING
bool mesh_distcc_test_bind(struct boot_svc_ctx *svc)
{
    g_distcc_svc = svc;
    app_runtime_set_current(svc ? &svc->runtime : NULL);
    mesh_stream_test_bind(svc);
    return distcc_register_service();
}

static bool distcc_test_tick_visit(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    distcc_on_tick(st, 0, NULL);
    return true;
}

void mesh_distcc_test_tick(void)
{
    mesh_stream_visit(MESH_DISTCC_SERVICE_NAME, distcc_test_tick_visit, NULL);
}

bool mesh_distcc_test_wait_idle(uint32_t timeout_ms)
{
    return mesh_distcc_worker_wait_idle(timeout_ms);
}

bool mesh_distcc_test_request(const uint8_t *wire, size_t wire_len,
                               uint8_t **resp_out, size_t *resp_len_out,
                               bool *dispatched_out)
{
    const uint8_t origin[32] = {1};
    return mesh_distcc_test_request_from(wire, wire_len, origin, resp_out,
                                         resp_len_out, dispatched_out);
}

bool mesh_distcc_test_request_from(const uint8_t *wire, size_t wire_len,
                                    const uint8_t origin[32], uint8_t **resp_out,
                                    size_t *resp_len_out, bool *dispatched_out)
{
    *resp_out = NULL;
    *resp_len_out = 0;
    struct mesh_distcc_session *s =
        mesh_distcc_server_session_new(origin);
    if (!s)
        return false;
    const size_t split = VCS_DIST_WIRE_REQ_HDR_LEN - 1u;
    if (wire_len > split) {
        mesh_distcc_server_accept_bytes(NULL, s, wire, split);
        mesh_distcc_server_accept_bytes(NULL, s, wire + split, 1u);
        wire += VCS_DIST_WIRE_REQ_HDR_LEN;
        wire_len -= VCS_DIST_WIRE_REQ_HDR_LEN;
    }
    mesh_distcc_server_accept_bytes(NULL, s, wire, wire_len);
    *dispatched_out = s->worker_started;
    bool ok = mesh_distcc_worker_wait_idle(5000) && s->out_buf;
    if (ok) {
        *resp_out = s->out_buf;
        *resp_len_out = s->out_len;
        s->out_buf = NULL;
    }
    mesh_distcc_session_unref(s);
    return ok;
}

bool mesh_distcc_test_request_status(const uint8_t *wire, size_t wire_len,
                                      enum vcs_dist_wire_status *status_out,
                                      bool *dispatched_out)
{
    uint8_t *reply = NULL;
    size_t reply_len = 0;
    struct vcs_dist_wire_resp resp;
    bool ok = mesh_distcc_test_request(wire, wire_len, &reply, &reply_len,
                                       dispatched_out) &&
              vcs_dist_wire_resp_decode(reply, reply_len, &resp);
    if (ok)
        *status_out = (enum vcs_dist_wire_status)resp.status;
    free(reply);
    return ok;
}
#endif
