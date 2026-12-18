/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: POSIX-only owner-private (0600, same-UID) AF_UNIX distcc IPC
 * listener with a bounded concurrent worker pool and instant shutdown
 * cancellation. */
// supervisor-ok:bounded-distcc-ipc - local AF_UNIX accept loop and fixed worker pool stopped via wakeup pipe + condvar broadcast and joined in mesh_distcc_ipc_stop

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "mesh_distcc_internal.h"

#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "util/thread_registry.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#define MDC_IPC_WORKERS 32u
#define MDC_IPC_QUEUE_CAP 128u
#define MDC_IPC_IO_CAP_MS 5000

static _Atomic bool g_ipc_stopping = false;

bool mesh_distcc_ipc_is_stopping(void)
{
    return atomic_load_explicit(&g_ipc_stopping, memory_order_acquire);
}

struct mesh_distcc_ipc_probe {
    struct vcs_dist_wire_req req;
    uint8_t header[VCS_DIST_WIRE_MESH_HDR_LEN];
};

bool mesh_distcc_ipc_copy_probe(const struct mesh_distcc_client_request *request,
                                uint8_t *wire, size_t cap, size_t *len)
{
    if (!request || !wire || !len)
        return false;
    const struct mesh_distcc_ipc_probe *probe = request->ipc_probe;
    if (!probe || request->req != &probe->req || !probe->req.preproc_len ||
        cap < sizeof(probe->header) + probe->req.flags_len)
        return false;
    memcpy(wire, probe->header, sizeof(probe->header));
    if (probe->req.flags_len)
        memcpy(wire + sizeof(probe->header), probe->req.flags_bytes,
               probe->req.flags_len);
    *len = sizeof(probe->header) + probe->req.flags_len;
    return true;
}

#if !defined(_WIN32)
struct mdc_ipc_job {
    int fd;
    int64_t deadline_ms;
};

static zcl_once_t g_ipc_sync_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_ipc_q_mu;
static zcl_cond_t g_ipc_q_cv;

static bool g_ipc_running = false;
static int g_ipc_listen_fd = -1;
static int g_ipc_wake_pipe[2] = { -1, -1 };
static pthread_t g_ipc_accept_thread;
static pthread_t g_ipc_workers[MDC_IPC_WORKERS];
static size_t g_ipc_workers_started = 0;
static char g_ipc_sock_path[256];
static mesh_distcc_ipc_handler_fn g_ipc_handler = NULL;
static void *g_ipc_handler_ctx = NULL;

static struct mdc_ipc_job g_ipc_queue[MDC_IPC_QUEUE_CAP];
static size_t g_ipc_q_head = 0;
static size_t g_ipc_q_count = 0;

static void mdc_ipc_sync_init(void)
{
    zcl_mutex_init(&g_ipc_q_mu);
    zcl_cond_init(&g_ipc_q_cv);
}

static ssize_t mdc_fd_io_step(int fd, uint8_t *buf, size_t len, bool is_write)
{
    if (!is_write)
        return read(fd, buf, len);
#if defined(MSG_NOSIGNAL)
    return send(fd, buf, len, MSG_NOSIGNAL);
#else
    return send(fd, buf, len, 0);
#endif
}

static bool mdc_fd_wait_ready(int fd, bool is_write, int64_t deadline_ms)
{
    int64_t rem = deadline_ms - platform_time_monotonic_ms();
    if (rem <= 0 || mesh_distcc_ipc_is_stopping())
        return false;
    int wait_ms = (rem > MDC_IPC_IO_CAP_MS) ? MDC_IPC_IO_CAP_MS : (int)rem;
    struct pollfd fds[2] = {
        { .fd = fd, .events = is_write ? POLLOUT : POLLIN, .revents = 0 },
        { .fd = g_ipc_wake_pipe[0], .events = POLLIN, .revents = 0 },
    };
    int rc = poll(fds, 2, wait_ms);
    if (rc < 0)
        return errno == EINTR;
    if (rc == 0 || (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) ||
        mesh_distcc_ipc_is_stopping())
        return false;
    short events = fds[0].revents;
    if (events & POLLNVAL)
        return false;
    /* Darwin can report POLLERR with unread bytes after the peer closes. */
    if (!is_write && (events & POLLIN))
        return true;
    if (events & POLLERR)
        return false;
    return (events & (is_write ? POLLOUT : POLLHUP)) != 0;
}

static bool mdc_fd_io_exact(int fd, uint8_t *buf, size_t len, bool is_write,
                            int64_t deadline_ms)
{
    size_t off = 0;
    while (off < len) {
        if (mesh_distcc_ipc_is_stopping() ||
            platform_time_monotonic_ms() >= deadline_ms)
            return false;
        if (!mdc_fd_wait_ready(fd, is_write, deadline_ms))
            return false;
        ssize_t n = mdc_fd_io_step(fd, buf + off, len - off, is_write);
        if (n < 0 &&
            (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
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

static void mdc_ipc_send_status(int fd, enum vcs_dist_wire_status status,
                                int64_t deadline_ms)
{
    uint8_t *resp = NULL;
    size_t rlen = 0;
    if (mesh_distcc_encode_status_resp(status, -1, 0, NULL, 0, &resp, &rlen)) {
        (void)mdc_fd_io_exact(fd, resp, rlen, true, deadline_ms);
        free(resp);
    }
}

static bool mdc_ipc_set_nonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static bool mdc_ipc_dispatch_req(struct mesh_distcc_ipc_probe *probe,
                                 const uint8_t *proof_peer,
                                 int64_t deadline_ms,
                                 uint8_t **resp_out, size_t *rlen_out)
{
    struct vcs_dist_wire_req *req = &probe->req;
    if (mdc_fp_is_zero(req->toolchain_fp)) {
        (void)mesh_distcc_local_toolchain_fp(req->toolchain_fp);
        memcpy(probe->header + VCS_DIST_WIRE_REQ_FP_OFFSET,
               req->toolchain_fp, sizeof(req->toolchain_fp));
    }
    if (g_ipc_handler)
        return !proof_peer &&
               g_ipc_handler(req, resp_out, rlen_out, g_ipc_handler_ctx);
    void *ctx = g_ipc_handler_ctx ? g_ipc_handler_ctx
                                  : mesh_distcc_service_ctx();
    const struct mesh_distcc_client_request request = {
        .req = req, .ipc_probe = probe, .proof_peer = proof_peer,
    };
    return mesh_distcc_daemon_ipc_dispatch_until(
        request, deadline_ms, resp_out, rlen_out, ctx);
}

static void mdc_ipc_handle_local_obs(int fd, int64_t deadline_ms)
{
    uint8_t body[MESH_DISTCC_IPC_OBS_LEN - 8u];
    if (!mdc_fd_io_exact(fd, body, sizeof(body), false, deadline_ms))
        return;
    uint32_t preproc_bytes = zcl_read_u32_le(body);
    uint32_t elapsed_ms = zcl_read_u32_le(body + 4u);
    uint32_t active_local = zcl_read_u32_le(body + 8u);
    mesh_distcc_ipc_record_local_obs((size_t)preproc_bytes, elapsed_ms,
                                     active_local);
}

static bool mdc_ipc_read_req_hdr(int fd, uint8_t hdr[VCS_DIST_WIRE_REQ_HDR_LEN],
                                 uint8_t proof[MESH_DISTCC_IPC_PROOF_PREFIX_LEN],
                                 int64_t deadline_ms)
{
    if (!mdc_fd_io_exact(fd, hdr, 8u, false, deadline_ms))
        return false;
    if (memcmp(hdr, MESH_DISTCC_IPC_OBS_MAGIC, 8u) == 0) {
        mdc_ipc_handle_local_obs(fd, deadline_ms);
        return false;
    }
    if (memcmp(hdr, MESH_DISTCC_IPC_PROOF_MAGIC, 8u) == 0) {
        if (!mdc_fd_io_exact(fd, proof + 8u, 32u, false, deadline_ms))
            return false;
        memcpy(proof, hdr, 8u);
        return mdc_fd_io_exact(fd, hdr, VCS_DIST_WIRE_REQ_HDR_LEN, false,
                               deadline_ms);
    }
    return mdc_fd_io_exact(fd, hdr + 8u, VCS_DIST_WIRE_REQ_HDR_LEN - 8u, false,
                           deadline_ms);
}

static void mdc_ipc_send_reply(int fd, struct mesh_distcc_ipc_probe *probe,
    uint8_t proof[MESH_DISTCC_IPC_PROOF_PREFIX_LEN], int64_t deadline_ms)
{
    uint8_t *resp = NULL;
    size_t len = 0;
    const uint8_t *peer = proof[0] ? proof + 8u : NULL;
    if (!mdc_ipc_dispatch_req(probe, peer,
                              deadline_ms, &resp, &len)) {
        mdc_ipc_send_status(fd, VCS_DIST_STATUS_HOST_BUSY, deadline_ms);
    } else if (resp && len > 0) {
        if (peer)
            memcpy(proof, MESH_DISTCC_IPC_REMOTE_MAGIC, 8u);
        if (!peer || mdc_fd_io_exact(fd, proof, MESH_DISTCC_IPC_PROOF_PREFIX_LEN,
                                     true, deadline_ms))
            (void)mdc_fd_io_exact(fd, resp, len, true, deadline_ms);
    }
    free(resp);
}

static void mdc_ipc_handle_conn(int fd, int64_t deadline_ms)
{
    int64_t now_ms = platform_time_monotonic_ms();
    if (mesh_distcc_ipc_is_stopping() || now_ms >= deadline_ms) {
        mdc_ipc_send_status(fd, VCS_DIST_STATUS_HOST_BUSY, deadline_ms);
        return;
    }
    if (!mdc_ipc_set_nonblock(fd) || !mdc_peer_uid_matches(fd))
        return;

    uint8_t hdr[VCS_DIST_WIRE_REQ_HDR_LEN];
    uint8_t proof[MESH_DISTCC_IPC_PROOF_PREFIX_LEN] = {0};
    if (!mdc_ipc_read_req_hdr(fd, hdr, proof, deadline_ms))
        return;
    size_t total = 0;
    enum vcs_dist_wire_status err = VCS_DIST_STATUS_OK;
    if (!vcs_dist_wire_req_peek_total(hdr, sizeof(hdr), &total, &err)) {
        mdc_ipc_send_status(fd, err, deadline_ms);
        return;
    }
    uint8_t *full = zcl_malloc(total, "mesh_distcc_ipc_req");
    if (!full)
        return;
    memcpy(full, hdr, sizeof(hdr));
    if (total > sizeof(hdr) &&
        !mdc_fd_io_exact(fd, full + sizeof(hdr), total - sizeof(hdr), false,
                         deadline_ms)) {
        free(full);
        return;
    }
    struct mesh_distcc_ipc_probe probe;
    if (!vcs_dist_wire_req_decode_probe(full, total, &probe.req, probe.header)) {
        mdc_ipc_send_status(fd, VCS_DIST_STATUS_MALFORMED, deadline_ms);
    } else {
        mdc_ipc_send_reply(fd, &probe, proof, deadline_ms);
    }
    free(full);
}

static bool mdc_ipc_queue_push(int fd, int64_t deadline_ms)
{
    zcl_mutex_lock(&g_ipc_q_mu);
    if (mesh_distcc_ipc_is_stopping() || g_ipc_q_count >= MDC_IPC_QUEUE_CAP) {
        zcl_mutex_unlock(&g_ipc_q_mu);
        return false;
    }
    size_t tail = (g_ipc_q_head + g_ipc_q_count) % MDC_IPC_QUEUE_CAP;
    g_ipc_queue[tail].fd = fd;
    g_ipc_queue[tail].deadline_ms = deadline_ms;
    g_ipc_q_count++;
    zcl_cond_signal(&g_ipc_q_cv);
    zcl_mutex_unlock(&g_ipc_q_mu);
    return true;
}

static bool mdc_ipc_queue_pop(struct mdc_ipc_job *out)
{
    zcl_mutex_lock(&g_ipc_q_mu);
    while (g_ipc_q_count == 0 && !mesh_distcc_ipc_is_stopping())
        zcl_cond_wait(&g_ipc_q_cv, &g_ipc_q_mu);
    if (mesh_distcc_ipc_is_stopping() || g_ipc_q_count == 0) {
        zcl_mutex_unlock(&g_ipc_q_mu);
        return false;
    }
    *out = g_ipc_queue[g_ipc_q_head];
    g_ipc_q_head = (g_ipc_q_head + 1u) % MDC_IPC_QUEUE_CAP;
    g_ipc_q_count--;
    zcl_mutex_unlock(&g_ipc_q_mu);
    return true;
}

static void mdc_ipc_queue_drain_close(void)
{
    zcl_mutex_lock(&g_ipc_q_mu);
    while (g_ipc_q_count > 0) {
        int fd = g_ipc_queue[g_ipc_q_head].fd;
        g_ipc_q_head = (g_ipc_q_head + 1u) % MDC_IPC_QUEUE_CAP;
        g_ipc_q_count--;
        if (fd >= 0)
            (void)close(fd);
    }
    g_ipc_q_head = 0;
    zcl_mutex_unlock(&g_ipc_q_mu);
}

static void *mdc_ipc_worker_loop(void *arg)
{
    (void)arg;
    struct mdc_ipc_job job;
    while (mdc_ipc_queue_pop(&job)) {
        mdc_ipc_handle_conn(job.fd, job.deadline_ms);
        (void)close(job.fd);
    }
    return NULL;
}

static void *mdc_ipc_accept_loop(void *arg)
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
        if ((fds[1].revents & (POLLIN | POLLHUP | POLLERR)) ||
            mesh_distcc_ipc_is_stopping())
            break;
        if (fds[0].revents & POLLIN) {
            int cfd = accept(g_ipc_listen_fd, NULL, NULL);
            if (cfd < 0)
                continue;
            (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);
            int64_t dl = platform_time_monotonic_ms() +
                         (int64_t)mesh_distcc_ipc_total_budget_ms();
            if (!mdc_ipc_queue_push(cfd, dl))
                (void)close(cfd);
        }
    }
    return NULL;
}

static void mdc_ipc_close_handles(void)
{
    if (g_ipc_listen_fd >= 0)
        (void)close(g_ipc_listen_fd);
    if (g_ipc_wake_pipe[0] >= 0)
        (void)close(g_ipc_wake_pipe[0]);
    if (g_ipc_wake_pipe[1] >= 0)
        (void)close(g_ipc_wake_pipe[1]);
    if (g_ipc_sock_path[0])
        (void)unlink(g_ipc_sock_path);
    g_ipc_listen_fd = -1;
    g_ipc_wake_pipe[0] = g_ipc_wake_pipe[1] = -1;
    g_ipc_sock_path[0] = '\0';
}

static bool mdc_ipc_bind_socket(const char *sock_path)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path))
        return false;
    if (pipe(g_ipc_wake_pipe) != 0)
        return false;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        mdc_ipc_close_handles();
        return false;
    }
    g_ipc_listen_fd = fd;
#if defined(SO_NOSIGPIPE)
    /* Darwin inherits this on accept. A peer that has already closed can
     * leave readable bytes but make setsockopt on its accepted fd fail. */
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) {
        mdc_ipc_close_handles();
        return false;
    }
#endif
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    (void)unlink(sock_path);
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    snprintf(g_ipc_sock_path, sizeof(g_ipc_sock_path), "%s", sock_path);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        chmod(sock_path, 0600) != 0 || listen(fd, 128) != 0) {
        mdc_ipc_close_handles();
        return false;
    }
    return true;
}

static void mdc_ipc_close_wake_writer(void)
{
    if (g_ipc_wake_pipe[1] >= 0) {
        int wfd = g_ipc_wake_pipe[1];
        g_ipc_wake_pipe[1] = -1;
        (void)close(wfd);
    }
}

static void mdc_ipc_stop_workers(void)
{
    atomic_store_explicit(&g_ipc_stopping, true, memory_order_release);
    mdc_ipc_close_wake_writer();
    zcl_mutex_lock(&g_ipc_q_mu);
    zcl_cond_broadcast(&g_ipc_q_cv);
    zcl_mutex_unlock(&g_ipc_q_mu);
    mesh_distcc_client_cancel_inflight();
    for (size_t i = 0; i < g_ipc_workers_started; i++)
        (void)pthread_join(g_ipc_workers[i], NULL);
    g_ipc_workers_started = 0;
    mdc_ipc_queue_drain_close();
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
    (void)zcl_once_call(&g_ipc_sync_once, mdc_ipc_sync_init);
    atomic_store_explicit(&g_ipc_stopping, false, memory_order_release);
    if (!mdc_ipc_bind_socket(sock_path))
        return false;

    g_ipc_handler = handler;
    g_ipc_handler_ctx = handler_ctx;
    g_ipc_workers_started = 0;
    for (size_t i = 0; i < MDC_IPC_WORKERS; i++) {
        if (thread_registry_spawn("zcl_distcc_ipc_w", mdc_ipc_worker_loop, NULL, // thread-supervision-ok:bounded distcc IPC pool stopped via condvar broadcast and joined in mesh_distcc_ipc_stop
                                  &g_ipc_workers[i]) != 0) {
            mdc_ipc_stop_workers();
            mdc_ipc_close_handles();
            atomic_store_explicit(&g_ipc_stopping, false, memory_order_release);
            return false;
        }
        g_ipc_workers_started++;
    }
    if (thread_registry_spawn("zcl_distcc_ipc", mdc_ipc_accept_loop, NULL, // thread-supervision-ok:local AF_UNIX accept loop stopped via wakeup pipe and joined in mesh_distcc_ipc_stop
                              &g_ipc_accept_thread) != 0) {
        mdc_ipc_stop_workers();
        mdc_ipc_close_handles();
        atomic_store_explicit(&g_ipc_stopping, false, memory_order_release);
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
    atomic_store_explicit(&g_ipc_stopping, true, memory_order_release);
    mdc_ipc_close_wake_writer();
    (void)pthread_join(g_ipc_accept_thread, NULL);
    mdc_ipc_stop_workers();
    mdc_ipc_close_handles();
    g_ipc_handler = NULL;
    g_ipc_handler_ctx = NULL;
    g_ipc_running = false;
    atomic_store_explicit(&g_ipc_stopping, false, memory_order_release);
#endif
}

#if !defined(_WIN32)
static int mdc_proof_connect(const char *path)
{
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    struct stat st;
    if (!path || strlen(path) >= sizeof(addr.sun_path) ||
        lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 077u) != 0)
        return -1;
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
#ifdef SO_NOSIGPIPE
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) {
        close(fd);
        return -1;
    }
#endif
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && mdc_ipc_set_nonblock(fd) &&
        connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
        mdc_peer_uid_matches(fd))
        return fd;
    close(fd);
    return -1;
}

static bool mdc_proof_read_object(
    int fd, int64_t deadline, uint8_t *buffer,
    size_t capacity, struct vcs_dist_wire_resp *response)
{
    size_t total = 0;
    const size_t head = VCS_DIST_WIRE_RESP_HDR_LEN;
    return capacity >= head && mdc_fd_io_exact(fd, buffer, head, false, deadline) &&
        vcs_dist_wire_resp_peek_total(buffer, head, &total, NULL) && total <= capacity &&
        mdc_fd_io_exact(fd, buffer + head, total - head, false, deadline) &&
        vcs_dist_wire_resp_decode(buffer, total, response) &&
        response->status == VCS_DIST_STATUS_OK && response->exit_code == 0 &&
        response->obj_len > 0 && response->elapsed_ms > 0;
}

static enum mesh_distcc_proof_result mdc_proof_receive(
    int fd, int64_t deadline, const uint8_t peer[32], uint8_t *buffer,
    size_t capacity, struct vcs_dist_wire_resp *response)
{
    uint8_t prefix[MESH_DISTCC_IPC_PROOF_PREFIX_LEN];
    if (!mdc_fd_io_exact(fd, prefix, sizeof(prefix), false, deadline))
        return MESH_DISTCC_PROOF_REFUSED;
    bool remote = memcmp(prefix, MESH_DISTCC_IPC_REMOTE_MAGIC, 8u) == 0 &&
                  memcmp(prefix + 8u, peer, 32u) == 0;
    bool fallback = memcmp(prefix, MESH_DISTCC_IPC_FALLBACK_MAGIC, 8u) == 0 &&
                    mdc_fp_is_zero(prefix + 8u);
    if ((!remote && !fallback) ||
        !mdc_proof_read_object(fd, deadline, buffer, capacity, response))
        return MESH_DISTCC_PROOF_REFUSED;
    return remote ? MESH_DISTCC_PROOF_REMOTE : MESH_DISTCC_PROOF_LOCAL_FALLBACK;
}
#endif

enum mesh_distcc_proof_result mesh_distcc_ipc_proof(
    const char *path, const uint8_t peer[32], const struct vcs_dist_wire_req *req,
    uint8_t *buffer, size_t capacity, struct vcs_dist_wire_resp *response)
{
#if defined(_WIN32)
    (void)path; (void)peer; (void)req; (void)buffer; (void)capacity; (void)response;
    return MESH_DISTCC_PROOF_UNAVAILABLE;
#else
    size_t size = 0;
    if (!vcs_dist_wire_req_encode(req, buffer, capacity, &size))
        return MESH_DISTCC_PROOF_REFUSED;
    int fd = mdc_proof_connect(path);
    if (fd < 0)
        return MESH_DISTCC_PROOF_UNAVAILABLE;
    uint8_t prefix[MESH_DISTCC_IPC_PROOF_PREFIX_LEN];
    memcpy(prefix, MESH_DISTCC_IPC_PROOF_MAGIC, 8u);
    memcpy(prefix + 8u, peer, 32u);
    int64_t deadline = platform_time_monotonic_ms() + mesh_distcc_ipc_total_budget_ms();
    enum mesh_distcc_proof_result result = MESH_DISTCC_PROOF_REFUSED;
    if (mdc_fd_io_exact(fd, prefix, sizeof(prefix), true, deadline) &&
        mdc_fd_io_exact(fd, buffer, size, true, deadline))
        result = mdc_proof_receive(fd, deadline, peer, buffer, capacity, response);
    close(fd);
    return result;
#endif
}
