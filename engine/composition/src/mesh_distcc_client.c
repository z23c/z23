/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: outbound "c23cc" mesh stream client, shared peer+toolchain
 * quarantine table, and POSIX-only owner-private Unix socket IPC bridge. */
// supervisor-ok:bounded-distcc-ipc - local AF_UNIX accept loop stopped via wakeup pipe and joined in mesh_distcc_ipc_stop

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "mesh_distcc_internal.h"

#include "base/safe_alloc.h"
#include "util/thread_registry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#endif

static zcl_once_t g_client_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_quarantine_mu;
static struct vcs_dist_quarantine_table g_quarantine;

static void mdc_once_init(void)
{
    zcl_mutex_init(&g_quarantine_mu);
    vcs_dist_quarantine_init(&g_quarantine);
}

static void mdc_init(void)
{
    (void)zcl_once_call(&g_client_once, mdc_once_init);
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
}

void mesh_distcc_remote_result_free(struct mesh_distcc_remote_result *res)
{
    if (!res)
        return;
    free(res->obj_bytes);
    free(res->stderr_bytes);
    memset(res, 0, sizeof(*res));
}

static bool mdc_close_by_id_visit(struct mesh_stream *st, void *ctx)
{
    const uint64_t *target = ctx;
    if (st->local_initiator && st->id == *target && !st->ended) {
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

bool mesh_distcc_compile_remote(const uint8_t peer_noise_static[32],
                                const struct vcs_dist_wire_req *req,
                                uint32_t timeout_ms,
                                struct mesh_distcc_remote_result *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    if (!peer_noise_static || !req) {
        snprintf(out->error, sizeof(out->error), "invalid_args");
        return false;
    }
    if (mesh_distcc_peer_is_quarantined(peer_noise_static, req->toolchain_fp)) {
        out->status = VCS_DIST_STATUS_TOOLCHAIN_MISMATCH;
        snprintf(out->error, sizeof(out->error), "peer_toolchain_quarantined");
        return false;
    }
    size_t wire_cap = vcs_dist_wire_req_encoded_size(req->flags_len,
                                                     req->preproc_len);
    if (wire_cap == 0) {
        out->status = VCS_DIST_STATUS_OVERSIZED;
        snprintf(out->error, sizeof(out->error), "oversized");
        return false;
    }
    uint8_t *wire = zcl_malloc(wire_cap, "mesh_distcc_req_wire");
    size_t wire_len = 0;
    if (!wire || !vcs_dist_wire_req_encode(req, wire, wire_cap, &wire_len)) {
        free(wire);
        snprintf(out->error, sizeof(out->error), "encode_failed");
        return false;
    }
    struct mesh_distcc_session *s =
        mesh_distcc_session_new(MESH_DISTCC_ROLE_CLIENT, 2u);
    if (!s) {
        free(wire);
        snprintf(out->error, sizeof(out->error), "out_of_memory");
        return false;
    }
    s->out_buf = wire;
    s->out_len = wire_len;

    uint64_t stream_id = 0;
    enum mesh_stream_refusal opened = mesh_stream_open(
        MESH_DISTCC_SERVICE_NAME, peer_noise_static, 0, NULL, 0, s, &stream_id);
    if (opened != MESH_STREAM_OK) {
        mesh_distcc_session_unref(s);
        mesh_distcc_session_unref(s);
        snprintf(out->error, sizeof(out->error), "%s",
                 mesh_stream_refusal_string(opened));
        return false;
    }

    uint32_t wait_limit = timeout_ms ? timeout_ms : 30000u;
    int64_t deadline_ms = platform_time_monotonic_ms() + (int64_t)wait_limit;
    zcl_mutex_lock(&s->mu);
    while (!s->client_done) {
        int64_t now_ms = platform_time_monotonic_ms();
        if (now_ms >= deadline_ms)
            break;
        uint32_t rem = (uint32_t)(deadline_ms - now_ms);
        (void)mesh_distcc_cond_wait_ms(&s->cv, &s->mu, rem);
    }
    bool done = s->client_done;
    zcl_mutex_unlock(&s->mu);

    if (!done) {
        mesh_stream_visit(MESH_DISTCC_SERVICE_NAME, mdc_close_by_id_visit,
                          &stream_id);
        snprintf(out->error, sizeof(out->error), "distcc_timeout");
        mesh_distcc_session_unref(s);
        return false;
    }
    bool ok = mdc_unpack_response(s, peer_noise_static, req->toolchain_fp, out);
    mesh_distcc_session_unref(s);
    return ok;
}

#if !defined(_WIN32)
static bool g_ipc_running = false;
static int g_ipc_listen_fd = -1;
static int g_ipc_wake_pipe[2] = { -1, -1 };
static pthread_t g_ipc_thread;
static char g_ipc_sock_path[256];
static mesh_distcc_ipc_handler_fn g_ipc_handler = NULL;
static void *g_ipc_handler_ctx = NULL;

static bool mdc_fd_io_exact(int fd, uint8_t *buf, size_t len, bool is_write)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = is_write ? write(fd, buf + off, len - off)
                             : read(fd, buf + off, len - off);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        off += (size_t)n;
    }
    return true;
}

static bool mdc_peer_uid_matches(int fd)
{
#if defined(__linux__)
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 &&
           clen == sizeof(cred) && cred.uid == geteuid();
#elif defined(__APPLE__)
    uid_t euid = 0;
    gid_t egid = 0;
    return getpeereid(fd, &euid, &egid) == 0 && euid == geteuid();
#else
    (void)fd;
    return false;
#endif
}

static bool mdc_fp_is_zero(const uint8_t fp[32])
{
    for (size_t i = 0; i < 32; i++) {
        if (fp[i] != 0)
            return false;
    }
    return true;
}

static void mdc_ipc_handle_conn(int fd)
{
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (!mdc_peer_uid_matches(fd))
        return;

    uint8_t hdr[VCS_DIST_WIRE_REQ_HDR_LEN];
    if (!mdc_fd_io_exact(fd, hdr, sizeof(hdr), false))
        return;
    size_t total = 0;
    enum vcs_dist_wire_status err = VCS_DIST_STATUS_OK;
    if (!vcs_dist_wire_req_peek_total(hdr, sizeof(hdr), &total, &err)) {
        uint8_t *resp = NULL;
        size_t rlen = 0;
        if (mesh_distcc_encode_status_resp(err, -1, 0, NULL, 0, &resp, &rlen)) {
            (void)mdc_fd_io_exact(fd, resp, rlen, true);
            free(resp);
        }
        return;
    }
    uint8_t *full = zcl_malloc(total, "mesh_distcc_ipc_req");
    if (!full)
        return;
    memcpy(full, hdr, sizeof(hdr));
    if (total > sizeof(hdr) &&
        !mdc_fd_io_exact(fd, full + sizeof(hdr), total - sizeof(hdr), false)) {
        free(full);
        return;
    }
    struct vcs_dist_wire_req req;
    uint8_t *resp = NULL;
    size_t rlen = 0;
    if (!vcs_dist_wire_req_decode(full, total, &req)) {
        (void)mesh_distcc_encode_status_resp(VCS_DIST_STATUS_MALFORMED, -1, 0,
                                             NULL, 0, &resp, &rlen);
    } else {
        if (mdc_fp_is_zero(req.toolchain_fp))
            (void)mesh_distcc_local_toolchain_fp(req.toolchain_fp);
        if (g_ipc_handler) {
            if (!g_ipc_handler(&req, &resp, &rlen, g_ipc_handler_ctx))
                (void)mesh_distcc_encode_status_resp(
                    VCS_DIST_STATUS_HOST_BUSY, -1, 0, NULL, 0, &resp, &rlen);
        } else {
            (void)mesh_distcc_encode_status_resp(
                VCS_DIST_STATUS_HOST_BUSY, -1, 0, NULL, 0, &resp, &rlen);
        }
    }
    if (resp && rlen > 0)
        (void)mdc_fd_io_exact(fd, resp, rlen, true);
    free(resp);
    free(full);
}

static void *mdc_ipc_loop(void *arg)
{
    (void)arg;
    for (;;) {
        struct pollfd fds[2] = {
            { .fd = g_ipc_listen_fd, .events = POLLIN, .revents = 0 },
            { .fd = g_ipc_wake_pipe[0], .events = POLLIN, .revents = 0 },
        };
        int rc = poll(fds, 2, -1);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (fds[1].revents & (POLLIN | POLLHUP | POLLERR))
            break;
        if (fds[0].revents & POLLIN) {
            int cfd = accept(g_ipc_listen_fd, NULL, NULL);
            if (cfd >= 0) {
                mdc_ipc_handle_conn(cfd);
                (void)close(cfd);
            }
        }
    }
    return NULL;
}
#endif

bool mesh_distcc_ipc_start(const char *sock_path,
                           mesh_distcc_ipc_handler_fn handler,
                           void *handler_ctx)
{
#if defined(_WIN32)
    (void)sock_path;
    (void)handler;
    (void)handler_ctx;
    return false;
#else
    if (!sock_path || !sock_path[0] || g_ipc_running)
        return false;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path))
        return false;
    if (pipe(g_ipc_wake_pipe) != 0)
        return false;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        (void)close(g_ipc_wake_pipe[0]);
        (void)close(g_ipc_wake_pipe[1]);
        g_ipc_wake_pipe[0] = g_ipc_wake_pipe[1] = -1;
        return false;
    }
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    (void)unlink(sock_path);
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        chmod(sock_path, 0600) != 0 || listen(fd, 16) != 0) {
        (void)close(fd);
        (void)unlink(sock_path);
        (void)close(g_ipc_wake_pipe[0]);
        (void)close(g_ipc_wake_pipe[1]);
        g_ipc_wake_pipe[0] = g_ipc_wake_pipe[1] = -1;
        return false;
    }
    g_ipc_listen_fd = fd;
    g_ipc_handler = handler;
    g_ipc_handler_ctx = handler_ctx;
    snprintf(g_ipc_sock_path, sizeof(g_ipc_sock_path), "%s", sock_path);
    if (thread_registry_spawn("zcl_distcc_ipc", mdc_ipc_loop, NULL, // thread-supervision-ok:local AF_UNIX accept loop stopped via wakeup pipe and joined in mesh_distcc_ipc_stop
                              &g_ipc_thread) != 0) {
        (void)close(fd);
        (void)unlink(sock_path);
        (void)close(g_ipc_wake_pipe[0]);
        (void)close(g_ipc_wake_pipe[1]);
        g_ipc_listen_fd = -1;
        g_ipc_wake_pipe[0] = g_ipc_wake_pipe[1] = -1;
        g_ipc_sock_path[0] = '\0';
        return false;
    }
    g_ipc_running = true;
    return true;
#endif
}

void mesh_distcc_ipc_stop(void)
{
#if !defined(_WIN32)
    if (!g_ipc_running)
        return;
    uint8_t byte = 1;
    ssize_t woke = write(g_ipc_wake_pipe[1], &byte, 1);
    (void)woke;
    (void)pthread_join(g_ipc_thread, NULL);
    (void)close(g_ipc_listen_fd);
    (void)close(g_ipc_wake_pipe[0]);
    (void)close(g_ipc_wake_pipe[1]);
    if (g_ipc_sock_path[0])
        (void)unlink(g_ipc_sock_path);
    g_ipc_listen_fd = -1;
    g_ipc_wake_pipe[0] = g_ipc_wake_pipe[1] = -1;
    g_ipc_sock_path[0] = '\0';
    g_ipc_handler = NULL;
    g_ipc_handler_ctx = NULL;
    g_ipc_running = false;
#endif
}
