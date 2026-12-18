/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: outbound "c23cc" mesh stream client, active-client shutdown
 * cancellation registry, and shared peer+toolchain quarantine table. */

#include "mesh_distcc_internal.h"

#include "base/safe_alloc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MDC_ACTIVE_CAP 32u

static zcl_once_t g_client_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_quarantine_mu;
static struct vcs_dist_quarantine_table g_quarantine;
static zcl_mutex_t g_active_mu;
static struct mesh_distcc_session *g_active_clients[MDC_ACTIVE_CAP];

#ifdef ZCL_TESTING
static _Thread_local mesh_distcc_test_exchange_fn g_test_exchange;
static _Thread_local void *g_test_exchange_ctx;
static _Thread_local _Atomic bool *g_test_close_wait_flag;

void mesh_distcc_test_set_close_wait_flag(_Atomic bool *flag)
{
    g_test_close_wait_flag = flag;
}

void mesh_distcc_test_set_exchange(mesh_distcc_test_exchange_fn exchange,
                                    void *ctx)
{
    g_test_exchange = exchange;
    g_test_exchange_ctx = ctx;
}
#endif

static void mdc_once_init(void)
{
    zcl_mutex_init(&g_quarantine_mu);
    vcs_dist_quarantine_init(&g_quarantine);
    zcl_mutex_init(&g_active_mu);
    memset(g_active_clients, 0, sizeof(g_active_clients));
}

static void mdc_init(void)
{
    (void)zcl_once_call(&g_client_once, mdc_once_init);
}

static void mdc_active_register(struct mesh_distcc_session *s)
{
    mdc_init();
    zcl_mutex_lock(&g_active_mu);
    for (size_t i = 0; i < MDC_ACTIVE_CAP; i++) {
        if (!g_active_clients[i]) {
            g_active_clients[i] = s;
            break;
        }
    }
    zcl_mutex_unlock(&g_active_mu);
}

static void mdc_active_unregister(struct mesh_distcc_session *s)
{
    mdc_init();
    zcl_mutex_lock(&g_active_mu);
    for (size_t i = 0; i < MDC_ACTIVE_CAP; i++) {
        if (g_active_clients[i] == s) {
            g_active_clients[i] = NULL;
            break;
        }
    }
    zcl_mutex_unlock(&g_active_mu);
}

/* Lock order: always g_active_mu -> s->mu (never reversed). */
void mesh_distcc_client_cancel_inflight(void)
{
    mdc_init();
    zcl_mutex_lock(&g_active_mu);
    for (size_t i = 0; i < MDC_ACTIVE_CAP; i++) {
        struct mesh_distcc_session *s = g_active_clients[i];
        if (!s)
            continue;
        zcl_mutex_lock(&s->mu);
        s->cancelled = true;
        zcl_cond_broadcast(&s->cv);
        zcl_mutex_unlock(&s->mu);
    }
    zcl_mutex_unlock(&g_active_mu);
}

void mesh_distcc_record_quarantine(const uint8_t peer_id[32],
                                   const uint8_t toolchain_fp[32])
{
    mdc_init();
    zcl_mutex_lock(&g_quarantine_mu);
    (void)vcs_dist_quarantine_record_mismatch(&g_quarantine, peer_id,
                                              toolchain_fp);
    zcl_mutex_unlock(&g_quarantine_mu);
}

bool mesh_distcc_peer_is_quarantined(const uint8_t peer_id[32],
                                     const uint8_t toolchain_fp[32])
{
    mdc_init();
    zcl_mutex_lock(&g_quarantine_mu);
    bool q = vcs_dist_quarantine_is_quarantined(&g_quarantine, peer_id,
                                                toolchain_fp);
    zcl_mutex_unlock(&g_quarantine_mu);
    return q;
}

void mesh_distcc_quarantine_reset(void)
{
    mdc_init();
    zcl_mutex_lock(&g_quarantine_mu);
    vcs_dist_quarantine_init(&g_quarantine);
    zcl_mutex_unlock(&g_quarantine_mu);
    mesh_distcc_ipc_cooldown_reset();
}

void mesh_distcc_remote_result_free(struct mesh_distcc_remote_result *res)
{
    if (!res)
        return;
    free(res->obj_bytes);
    free(res->stderr_bytes);
    memset(res, 0, sizeof(*res));
}

static bool mdc_close_session_visit(struct mesh_stream *st, void *ctx)
{
    if (st->local_initiator && st->service_state == ctx && !st->ended) {
        mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
        return false;
    }
    return true;
}

static bool mdc_copy_buf(const uint8_t *src, size_t len, uint8_t **dst_out)
{
    *dst_out = NULL;
    if (len == 0)
        return true;
    uint8_t *p = zcl_malloc(len, "mesh_distcc_client_copy");
    if (!p)
        return false;
    memcpy(p, src, len);
    *dst_out = p;
    return true;
}

static bool mdc_unpack_response(struct mesh_distcc_session *s,
                                const uint8_t peer_static[32],
                                const uint8_t toolchain_fp[32],
                                struct mesh_distcc_remote_result *out)
{
    struct vcs_dist_wire_resp resp;
    if (!vcs_dist_wire_resp_decode(s->in_buf, s->in_len, &resp)) {
        snprintf(out->error, sizeof(out->error), "%s",
                 mesh_stream_refusal_string(s->close_reason));
        return false;
    }
    out->transport_ok = true;
    out->status = (enum vcs_dist_wire_status)resp.status;
    out->exit_code = resp.exit_code;
    out->elapsed_ms = resp.elapsed_ms;
    out->confinement_mask = resp.confinement_mask;
    memcpy(out->object_sha3, resp.object_sha3, 32);
    memcpy(out->stderr_sha3, resp.stderr_sha3, 32);
    out->obj_len = resp.obj_len;
    out->stderr_len = resp.stderr_len;
    if (!mdc_copy_buf(resp.obj_bytes, resp.obj_len, &out->obj_bytes) ||
        !mdc_copy_buf(resp.stderr_bytes, resp.stderr_len, &out->stderr_bytes)) {
        mesh_distcc_remote_result_free(out);
        snprintf(out->error, sizeof(out->error), "out_of_memory");
        return false;
    }
    if (out->status == VCS_DIST_STATUS_TOOLCHAIN_MISMATCH)
        mesh_distcc_record_quarantine(peer_static, toolchain_fp);
    if (out->status != VCS_DIST_STATUS_OK) {
        snprintf(out->error, sizeof(out->error), "%s",
                 vcs_dist_wire_status_string(out->status));
        return false;
    }
    return true;
}

static bool mdc_wait_session(struct mesh_distcc_session *s,
                             int64_t deadline_ms, bool *cancelled_out)
{
    mdc_active_register(s);
    zcl_mutex_lock(&s->mu);
    while (!s->client_done && !s->cancelled && !mesh_distcc_ipc_is_stopping()) {
        int64_t now_ms = platform_time_monotonic_ms();
        if (now_ms >= deadline_ms)
            break;
        uint32_t rem = (uint32_t)(deadline_ms - now_ms);
#ifdef ZCL_TESTING
        /* A fully parsed reply leaves client_done false only pending CLOSE. */
        if (g_test_close_wait_flag && s->in_header_checked &&
            s->in_len == s->in_expected)
            atomic_store(g_test_close_wait_flag, true);
#endif
        (void)mesh_distcc_cond_wait_ms(&s->cv, &s->mu, rem);
    }
    bool done = s->client_done;
    bool cancelled = s->cancelled || mesh_distcc_ipc_is_stopping();
    zcl_mutex_unlock(&s->mu);
    mdc_active_unregister(s);
    *cancelled_out = cancelled;
    return done;
}

static enum mesh_stream_refusal mdc_open_with_relay_fallback(
    const uint8_t peer_noise_static[32], struct mesh_distcc_session *s)
{
    enum mesh_stream_refusal opened = mesh_stream_open(
        MESH_DISTCC_SERVICE_NAME, peer_noise_static, 0, NULL, 0, s, NULL);
    if (opened == MESH_STREAM_REFUSED_PEER_NOT_CONNECTED ||
        opened == MESH_STREAM_REFUSED_UNAVAILABLE) {
        if (mesh_distcc_relay_open_client(peer_noise_static, s) ==
            MESH_STREAM_OK)
            opened = MESH_STREAM_OK;
    }
    return opened;
}

static bool mdc_refuse_busy_peer(const uint8_t peer_pk[32], bool check_busy,
                                 struct mesh_distcc_remote_result *out)
{
    if (!check_busy || !mesh_distcc_peer_skip_busy(peer_pk))
        return false;
    out->status = VCS_DIST_STATUS_HOST_BUSY;
    snprintf(out->error, sizeof(out->error), "peer_busy_cooldown");
    return true;
}

static void mdc_close_session(struct mesh_distcc_session *s)
{
    if (s->relay_handle != 0)
        mesh_distcc_relay_close_client(s);
    else
        mesh_stream_visit(MESH_DISTCC_SERVICE_NAME, mdc_close_session_visit, s);
}

static bool mdc_continue_session(struct mesh_distcc_session *s,
                                 uint8_t *wire, size_t wire_len,
                                 int64_t deadline_ms)
{
    zcl_mutex_lock(&s->mu);
    int64_t remaining = deadline_ms - platform_time_monotonic_ms();
    while (s->relay_flushing && remaining > 0) {
        (void)mesh_distcc_cond_wait_ms(&s->cv, &s->mu, (uint32_t)remaining);
        remaining = deadline_ms - platform_time_monotonic_ms();
    }
    bool ready = remaining > 0 && !s->stream_gone && !s->cancelled &&
                 s->out_sent == s->out_len;
    if (ready) {
        free(s->out_buf);
        s->out_buf = wire;
        s->out_len = wire_len;
        s->out_sent = 0;
        s->in_len = 0;
        s->in_expected = 0;
        s->in_header_checked = false;
        s->client_done = false;
    }
    zcl_mutex_unlock(&s->mu);
    if (ready) {
        if (s->relay_handle != 0)
            mesh_distcc_relay_flush(s, false);
        else
            mesh_stream_request_tick();
    }
    return ready;
}

/* Takes ownership of the encoded request. On a failed continuation, the
 * caller still owns the pending session and closes it. */
static struct mesh_distcc_session *mdc_begin_exchange(
    const uint8_t peer_noise_static[32], uint8_t *wire, size_t wire_len,
    int64_t deadline_ms, struct mesh_distcc_session **pending,
    struct mesh_distcc_remote_result *out)
{
    struct mesh_distcc_session *s = *pending;
    if (s) {
        if (!mdc_continue_session(s, wire, wire_len, deadline_ms)) {
            free(wire);
            snprintf(out->error, sizeof(out->error), "distcc_stream_closed");
            return NULL;
        }
        *pending = NULL;
        return s;
    }

    s = mesh_distcc_session_new(MESH_DISTCC_ROLE_CLIENT, 2u);
    if (!s) {
        free(wire);
        snprintf(out->error, sizeof(out->error), "out_of_memory");
        return NULL;
    }
    s->out_buf = wire;
    s->out_len = wire_len;
    enum mesh_stream_refusal opened =
        mdc_open_with_relay_fallback(peer_noise_static, s);
    if (opened != MESH_STREAM_OK) {
        mesh_distcc_session_unref(s);
        mesh_distcc_session_unref(s);
        snprintf(out->error, sizeof(out->error), "%s",
                 mesh_stream_refusal_string(opened));
        return NULL;
    }
    return s;
}

#ifdef ZCL_TESTING
static bool mdc_fixture_exchange(const uint8_t peer[32],
                                  const uint8_t toolchain_fp[32],
                                  uint8_t *wire, size_t wire_len, int64_t deadline_ms,
                                  struct mesh_distcc_remote_result *out)
{
    struct mesh_distcc_session fixture = {0};
    bool received = g_test_exchange(wire, wire_len, &fixture.in_buf,
                                     &fixture.in_len, g_test_exchange_ctx);
    bool ok = received && mdc_unpack_response(&fixture, peer, toolchain_fp, out);
    free(fixture.in_buf);
    free(wire);
    if (platform_time_monotonic_ms() >= deadline_ms) {
        mesh_distcc_remote_result_free(out);
        snprintf(out->error, sizeof(out->error), "distcc_timeout");
        return false;
    }
    return ok;
}
#endif

static uint8_t *mdc_encode_request(const struct mesh_distcc_client_request *request,
                                   enum vcs_dist_wire_req_mode mode, size_t wire_cap,
                                   size_t *wire_len,
                                   struct mesh_distcc_remote_result *out)
{
    uint8_t *wire = zcl_malloc(wire_cap, "mesh_distcc_req_wire");
    /* All uploads and every ordinary caller verify the payload independently. */
    bool encoded = wire && (mode == VCS_DIST_REQ_CACHE_PROBE && request->ipc_probe
        ? mesh_distcc_ipc_copy_probe(request, wire, wire_cap, wire_len)
        : vcs_dist_wire_mesh_req_encode(request->req, mode, wire, wire_cap, wire_len));
    if (!encoded) {
        free(wire);
        snprintf(out->error, sizeof(out->error), "encode_failed");
        return NULL;
    }
    return wire;
}

static bool mdc_exchange(const uint8_t peer_noise_static[32],
                          const struct mesh_distcc_client_request *request,
                          enum vcs_dist_wire_req_mode mode, size_t wire_cap,
                          int64_t deadline_ms,
                          struct mesh_distcc_session **pending,
                          struct mesh_distcc_remote_result *out)
{
    if (mesh_distcc_ipc_is_stopping()) {
        snprintf(out->error, sizeof(out->error), "distcc_cancelled");
        return false;
    }
    if (platform_time_monotonic_ms() >= deadline_ms) {
        snprintf(out->error, sizeof(out->error), "distcc_timeout");
        return false;
    }
    size_t wire_len = 0;
    const struct vcs_dist_wire_req *req = request->req;
    uint8_t *wire = mdc_encode_request(request, mode, wire_cap, &wire_len, out);
    if (!wire)
        return false;
    if (platform_time_monotonic_ms() >= deadline_ms) {
        free(wire);
        snprintf(out->error, sizeof(out->error), "distcc_timeout");
        return false;
    }
#ifdef ZCL_TESTING
    if (g_test_exchange)
        return mdc_fixture_exchange(peer_noise_static, req->toolchain_fp,
                                     wire, wire_len, deadline_ms, out);
#endif
    struct mesh_distcc_session *s =
        mdc_begin_exchange(peer_noise_static, wire, wire_len, deadline_ms,
                            pending, out);
    if (!s)
        return false;

    bool cancelled = false;
    bool done = mdc_wait_session(s, deadline_ms, &cancelled);
    if (!done || cancelled || platform_time_monotonic_ms() >= deadline_ms) {
        mdc_close_session(s);
        snprintf(out->error, sizeof(out->error), "%s",
                 cancelled ? "distcc_cancelled" : "distcc_timeout");
        mesh_distcc_session_unref(s);
        return false;
    }
    bool ok = mdc_unpack_response(s, peer_noise_static, req->toolchain_fp, out);
    if (platform_time_monotonic_ms() >= deadline_ms) {
        mesh_distcc_remote_result_free(out);
        snprintf(out->error, sizeof(out->error), "distcc_timeout");
        ok = false;
    }
    if (mode == VCS_DIST_REQ_CACHE_PROBE && out->transport_ok &&
        out->status == VCS_DIST_STATUS_CACHE_MISS)
        *pending = s;
    else {
        mdc_close_session(s);
        mesh_distcc_session_unref(s);
    }
    return ok;
}

/* Only normal exchanges can change the compile backoff. A busy response
 * to the initial probe indicates worker saturation, not a free cache path. */
static bool mdc_compile_exchange(const uint8_t peer[32],
                                 const struct mesh_distcc_client_request *request,
                                 enum vcs_dist_wire_req_mode mode, size_t cap,
                                 int64_t deadline, struct mesh_distcc_session **pending,
                                 struct mesh_distcc_remote_result *out)
{
    bool ok = mdc_exchange(peer, request, mode, cap, deadline, pending, out);
    if (out->transport_ok && out->status == VCS_DIST_STATUS_HOST_BUSY) {
        static const char busy[] = "host_admit_busy";
        bool slot_busy = (mode == VCS_DIST_REQ_ZLIB || mode == VCS_DIST_REQ_FRESH) &&
            out->stderr_len == sizeof(busy) - 1u &&
            memcmp(out->stderr_bytes, busy, sizeof(busy) - 1u) == 0;
        mesh_distcc_peer_record_busy_result(peer, true, slot_busy ? request->req : NULL);
    } else if (ok && out->exit_code == 0 && out->obj_len > 0)
        mesh_distcc_peer_record_busy_result(peer, false, NULL);
    return ok;
}

static bool mdc_request(const uint8_t peer_noise_static[32],
                        const struct mesh_distcc_client_request *request, size_t wire_cap,
                        int64_t deadline_ms, bool cache_only,
                        struct mesh_distcc_remote_result *out)
{
    const struct vcs_dist_wire_req *req = request->req;
    enum vcs_dist_wire_req_mode mode = VCS_DIST_REQ_RAW;
    struct mesh_distcc_session *pending = NULL;
    if (request->proof_peer) {
        /* Saturated peers can offer cache-only service, which cannot prove placement. */
        size_t cap = wire_cap + VCS_DIST_WIRE_MESH_HDR_LEN - VCS_DIST_WIRE_REQ_HDR_LEN;
        return !cache_only && mdc_compile_exchange(peer_noise_static, request,
            VCS_DIST_REQ_FRESH, cap, deadline_ms, &pending, out);
    }
    size_t probe_cap = VCS_DIST_WIRE_MESH_HDR_LEN + (size_t)req->flags_len;
    bool ok;
    if (cache_only) {
        /* Never continue a miss or downgrade a legacy MALFORMED to RAW. */
        ok = mdc_exchange(peer_noise_static, request, VCS_DIST_REQ_CACHE_PROBE,
                          probe_cap, deadline_ms, &pending, out);
    } else {
        if (req->preproc_len) {
            if (mdc_compile_exchange(peer_noise_static, request, VCS_DIST_REQ_CACHE_PROBE,
                                     probe_cap, deadline_ms, &pending, out))
                return true;
            if (!out->transport_ok)
                return false;
            if (out->status == VCS_DIST_STATUS_CACHE_MISS) {
                mode = VCS_DIST_REQ_ZLIB;
                wire_cap += VCS_DIST_WIRE_MESH_HDR_LEN - VCS_DIST_WIRE_REQ_HDR_LEN;
            } else if (out->status != VCS_DIST_STATUS_MALFORMED)
                return false;
            mesh_distcc_remote_result_free(out);
        }
        ok = mdc_compile_exchange(peer_noise_static, request, mode, wire_cap,
                                  deadline_ms, &pending, out);
    }
    if (pending) {
        mdc_close_session(pending);
        mesh_distcc_session_unref(pending);
    }
    return ok;
}

bool mesh_distcc_compile_remote_impl(
    const uint8_t peer_noise_static[32],
    struct mesh_distcc_client_request request,
    uint32_t timeout_ms, enum mesh_distcc_attempt attempt,
    struct mesh_distcc_remote_result *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    const struct vcs_dist_wire_req *req = request.req;
    if (!peer_noise_static || !req) {
        snprintf(out->error, sizeof(out->error), "invalid_args");
        return false;
    }
    if (mesh_distcc_ipc_is_stopping()) {
        snprintf(out->error, sizeof(out->error), "distcc_cancelled");
        return false;
    }
    if (mesh_distcc_peer_is_quarantined(peer_noise_static, req->toolchain_fp)) {
        out->status = VCS_DIST_STATUS_TOOLCHAIN_MISMATCH;
        snprintf(out->error, sizeof(out->error), "peer_toolchain_quarantined");
        return false;
    }
    if (mdc_refuse_busy_peer(peer_noise_static, attempt == MESH_DISTCC_DIRECT, out))
        return false;
    size_t wire_cap = vcs_dist_wire_req_encoded_size(req->flags_len,
                                                     req->preproc_len);
    if (wire_cap == 0) {
        out->status = VCS_DIST_STATUS_OVERSIZED;
        snprintf(out->error, sizeof(out->error), "oversized");
        return false;
    }

    int64_t deadline_ms = platform_time_monotonic_ms() +
                          (int64_t)(timeout_ms ? timeout_ms : 30000u);
    return mdc_request(peer_noise_static, &request, wire_cap, deadline_ms,
                       attempt == MESH_DISTCC_CACHE_ONLY, out);
}

bool mesh_distcc_compile_remote(const uint8_t peer_noise_static[32],
                                const struct vcs_dist_wire_req *req,
                                uint32_t timeout_ms,
                                struct mesh_distcc_remote_result *out)
{
    const struct mesh_distcc_client_request request = { .req = req };
    return mesh_distcc_compile_remote_impl(peer_noise_static, request, timeout_ms,
                                           MESH_DISTCC_DIRECT, out);
}
