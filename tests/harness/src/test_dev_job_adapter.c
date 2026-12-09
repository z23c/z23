/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: end-to-end tests for the dedicated loopback typed loopback job adapter
 * (replay-proof SHA3-256 auth, strict verb/repo allowlist, per-peer ownership,
 * cross-peer cancel refusal, over-capacity refusal, real-process cancel, and
 * shutdown cleanup). */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "command/native_dev_fleet_job.h"
#include "command/native_dev_job_adapter.h"
#include "json/json.h"
#include "platform/clock.h"
#include "platform/rng.h"
#include "test/test_core.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define FJS_CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: test_dev_job_adapter: %s (%s:%d)\n", \
                (msg), __FILE__, __LINE__); \
        return 1; \
    } \
} while (0)

#if !defined(_WIN32)
struct fjs_fake_job {
    bool used;
    char job_id[65];
    char log[256];
    pid_t pid;
    bool quick_pass;
    bool cancelled;
};

struct fjs_exec_ctx {
    struct fjs_fake_job jobs[8];
    unsigned next_id;
    unsigned start_calls;
    bool force_attach_first;
    bool sleep_on_wait;
    int64_t last_wait_timeout_s;
    unsigned wait_calls;
    char last_cwd[256];
    char log_dir[256];
};

static pid_t fjs_spawn_sleeper_session(void)
{
    int sync_fd[2];
    if (pipe(sync_fd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(sync_fd[0]);
        close(sync_fd[1]);
        return -1;
    }
    if (pid == 0) {
        close(sync_fd[0]);
        (void)setsid();
        pid_t child = fork();
        if (child == 0) {
            close(sync_fd[1]);
            for (;;) (void)pause();
        }
        char b = 1;
        ssize_t w = write(sync_fd[1], &b, 1);
        (void)w;
        close(sync_fd[1]);
        for (;;) (void)pause();
    }
    close(sync_fd[1]);
    char b = 0;
    ssize_t r = read(sync_fd[0], &b, 1);
    (void)r;
    close(sync_fd[0]);
    return pid;
}

static bool fjs_kill_session(pid_t sid)
{
    if (sid <= 0) return true;
    (void)kill(-sid, SIGTERM);
    int64_t deadline = (clock_now_monotonic_ns() / 1000000) + 2000;
    for (;;) {
        int status = 0;
        (void)waitpid(sid, &status, WNOHANG);
        if (kill(-sid, 0) != 0 && errno == ESRCH) return true;
        if ((clock_now_monotonic_ns() / 1000000) >= deadline) break;
        (void)poll(NULL, 0, 10);
    }
    (void)kill(-sid, SIGKILL);
    int status = 0;
    (void)waitpid(sid, &status, 0);
    return kill(-sid, 0) != 0 && errno == ESRCH;
}

static struct fjs_fake_job *fjs_find_fake(struct fjs_exec_ctx *c, const char *id)
{
    if (!id) return NULL;
    for (size_t i = 0; i < 8; ++i)
        if (c->jobs[i].used && !strcmp(c->jobs[i].job_id, id))
            return &c->jobs[i];
    return NULL;
}

static void fjs_fill_start_reply(struct zcl_command_reply *reply,
                                 const struct fjs_fake_job *j,
                                 const char *state, const char *head)
{
    json_set_object(&reply->data);
    (void)json_push_kv_str(&reply->data, "job_id", j->job_id);
    (void)json_push_kv_str(&reply->data, "state", state);
    (void)json_push_kv_int(&reply->data, "pid", (int64_t)j->pid);
    (void)json_push_kv_str(&reply->data, "log", j->log);
    (void)json_push_kv_str(&reply->data, "preflight_head", head ? head : "");
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}

static void fjs_test_exec_start(struct fjs_exec_ctx *c, const struct json_value *in,
                                struct zcl_command_reply *reply)
{
    c->start_calls++;
    const char *task = json_get_str(json_get(in, "task"));
    const char *head = json_get_str(json_get(in, "expected_head"));
    const char *cwd = json_get_str(json_get(in, "cwd"));
    if (cwd) (void)snprintf(c->last_cwd, sizeof c->last_cwd, "%s", cwd);
    if (c->force_attach_first && c->jobs[0].used) {
        fjs_fill_start_reply(reply, &c->jobs[0], "attached", head);
        return;
    }
    struct fjs_fake_job *j = &c->jobs[c->next_id % 8u];
    memset(j, 0, sizeof *j);
    j->used = true;
    char id_buf[65], dir_buf[256];
    (void)snprintf(id_buf, sizeof id_buf, "job-%u", ++c->next_id);
    (void)snprintf(dir_buf, sizeof dir_buf, "%s", c->log_dir);
    (void)snprintf(j->job_id, sizeof j->job_id, "%s", id_buf);
    (void)snprintf(j->log, sizeof j->log, "%s/%s.log", dir_buf, id_buf);
    j->quick_pass = task && !strcmp(task, "test");
    j->pid = j->quick_pass ? 0 : fjs_spawn_sleeper_session();
    fjs_fill_start_reply(reply, j, "started", head);
}

static void fjs_test_exec(const struct json_value *in,
                          struct zcl_command_reply *reply, void *vctx)
{
    struct fjs_exec_ctx *c = (struct fjs_exec_ctx *)vctx;
    const char *op = json_get_str(json_get(in, "operation"));
    if (op && !strcmp(op, "start")) {
        fjs_test_exec_start(c, in, reply);
        return;
    }
    const char *id = json_get_str(json_get(in, "job_id"));
    struct fjs_fake_job *j = fjs_find_fake(c, id);
    if (!j) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                               "JOB_NOT_FOUND", "exec", false, false, "missing", "dev.fleet.job");
        return;
    }
    json_set_object(&reply->data);
    (void)json_push_kv_str(&reply->data, "job_id", j->job_id);
    (void)json_push_kv_str(&reply->data, "log", j->log);
    if (op && !strcmp(op, "cancel")) {
        (void)fjs_kill_session(j->pid);
        j->cancelled = true;
        (void)json_push_kv_str(&reply->data, "state", "cancelled");
        (void)json_push_kv_int(&reply->data, "rc", -15);
    } else {
        const struct json_value *tv = json_get(in, "timeout_s");
        c->last_wait_timeout_s = tv && tv->type == JSON_INT ? json_get_int(tv) : -1;
        c->wait_calls++;
        if (c->sleep_on_wait && !j->cancelled && !j->quick_pass && c->last_wait_timeout_s > 0)
            (void)poll(NULL, 0, (int)(c->last_wait_timeout_s * 1000));
        const char *st = j->cancelled ? "failed" : (j->quick_pass ? "passed" : "running");
        (void)json_push_kv_str(&reply->data, "state", st);
        (void)json_push_kv_int(&reply->data, "rc", j->cancelled ? -15 : 0);
    }
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}

struct fjs_srv_arg {
    struct fj_svc_state *st;
    int fd;
};

static void *fjs_srv_thread(void *arg)
{
    struct fjs_srv_arg *a = (struct fjs_srv_arg *)arg;
    (void)zcl_fj_svc_handle_conn(a->st, a->fd);
    close(a->fd);
    return NULL;
}

static int fjs_rpc(struct fj_svc_state *st, const uint8_t key[FJ_SVC_KEY_BYTES],
                   const char *req_json, char *resp, size_t cap)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    struct fjs_srv_arg arg = {.st = st, .fd = sv[1]};
    pthread_t th;
    if (pthread_create(&th, NULL, fjs_srv_thread, &arg) != 0) {
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    bool to = false;
    int rc = zcl_fj_svc_client_rpc_fd(sv[0], key, req_json, resp, cap, 5000, &to);
    close(sv[0]);
    (void)pthread_join(th, NULL);
    return rc;
}

static int fjs_t_auth_and_replay(struct fj_svc_state *st,
                                 const uint8_t key_a[FJ_SVC_KEY_BYTES],
                                 const uint8_t key_bad[FJ_SVC_KEY_BYTES])
{
    char resp[4096] = {0};
    int rc = fjs_rpc(st, key_bad, "{\"operation\":\"wait\",\"job_id\":\"job-1\"}",
                     resp, sizeof resp);
    FJS_CHECK(rc == 1, "wrong key must be refused");
    FJS_CHECK(strstr(resp, "JOB_AUTH_REFUSED") != NULL, "wrong key error code");
    FJS_CHECK(st->auth_refused == 1, "auth_refused counter increments");

    /* Replay attack: capture MAC signed for connection 1's nonce, replay on connection 2. */
    const char *req = "{\"operation\":\"wait\",\"job_id\":\"job-1\"}";
    size_t rlen = strlen(req);
    uint8_t n1[FJ_SVC_NONCE_BYTES], n2[FJ_SVC_NONCE_BYTES];
    uint8_t mac1[FJ_SVC_MAC_BYTES];
    FJS_CHECK(rng_host_fill(n1, sizeof n1), "nonce1");
    zcl_fj_svc_mac(key_a, n1, (const uint8_t *)req, rlen, mac1);

    int sv[2];
    FJS_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "replay socketpair");
    struct fjs_srv_arg arg = {.st = st, .fd = sv[1]};
    pthread_t th;
    FJS_CHECK(pthread_create(&th, NULL, fjs_srv_thread, &arg) == 0, "replay thread");
    uint8_t ftype = 0;
    size_t flen = 0;
    FJS_CHECK(zcl_fj_svc_read_frame(sv[0], &ftype, n2, sizeof n2, &flen, 2000) &&
              ftype == FJ_SVC_FRAME_CHALLENGE && flen == FJ_SVC_NONCE_BYTES,
              "read fresh server nonce");
    uint8_t replay_pkt[FJ_SVC_MAC_BYTES + 128];
    memcpy(replay_pkt, mac1, FJ_SVC_MAC_BYTES);
    memcpy(replay_pkt + FJ_SVC_MAC_BYTES, req, rlen);
    FJS_CHECK(zcl_fj_svc_write_frame(sv[0], FJ_SVC_FRAME_REQUEST, replay_pkt,
                                     FJ_SVC_MAC_BYTES + rlen, 2000),
              "write replayed packet");
    memset(resp, 0, sizeof resp);
    FJS_CHECK(zcl_fj_svc_read_frame(sv[0], &ftype, (uint8_t *)resp, sizeof resp - 1u,
                                    &flen, 2000) &&
              ftype == FJ_SVC_FRAME_RESPONSE,
              "read replay refusal");
    close(sv[0]);
    (void)pthread_join(th, NULL);
    FJS_CHECK(strstr(resp, "JOB_AUTH_REFUSED") != NULL, "replayed MAC refused");
    FJS_CHECK(st->auth_refused == 2, "replay increments auth_refused");
    return 0;
}

static int fjs_t_allowlist_and_repo(struct fj_svc_state *st,
                                    const uint8_t key_a[FJ_SVC_KEY_BYTES],
                                    const char *outside_dir)
{
    char resp[4096] = {0}, req[512];
    int rc = fjs_rpc(st, key_a, "{\"operation\":\"shell\",\"argv\":[\"/bin/sh\"]}",
                     resp, sizeof resp);
    FJS_CHECK(rc == 1 && strstr(resp, "INVALID_INPUT") != NULL, "arbitrary argv refused");
    rc = fjs_rpc(st, key_a, "{\"operation\":\"place\"}", resp, sizeof resp);
    FJS_CHECK(rc == 1 && strstr(resp, "INVALID_INPUT") != NULL, "disallowed op refused");
    (void)snprintf(req, sizeof req,
                   "{\"operation\":\"start\",\"cwd\":\"%s\",\"expected_head\":\"0000000000000000000000000000000000000000\",\"task\":\"lint\"}",
                   outside_dir);
    rc = fjs_rpc(st, key_a, req, resp, sizeof resp);
    FJS_CHECK(rc == 1 && strstr(resp, "INVALID_INPUT") != NULL, "cwd outside repo refused");
    rc = fjs_rpc(st, key_a,
                 "{\"operation\":\"start\",\"cwd\":123,\"expected_head\":\"0000000000000000000000000000000000000000\",\"task\":\"lint\"}",
                 resp, sizeof resp);
    FJS_CHECK(rc == 1 && strstr(resp, "INVALID_INPUT") != NULL, "non-string cwd refused");
    return 0;
}

static int fjs_t_ownership_and_capacity(struct fj_svc_state *st,
                                        struct fjs_exec_ctx *ctx,
                                        const uint8_t key_a[FJ_SVC_KEY_BYTES],
                                        const uint8_t key_b[FJ_SVC_KEY_BYTES],
                                        const uint8_t key_bad[FJ_SVC_KEY_BYTES],
                                        const char *head)
{
    char resp[4096] = {0}, req[512];
    (void)snprintf(req, sizeof req,
                   "{\"operation\":\"start\",\"cwd\":\"%s\",\"expected_head\":\"%s\",\"task\":\"lint\"}",
                   st->repo, head);
    int rc = fjs_rpc(st, key_a, req, resp, sizeof resp);
    FJS_CHECK(rc == 0 && strstr(resp, "\"job_id\":\"job-1\"") != NULL, "peer-a start job-1");
    FJS_CHECK(strstr(resp, "\"owner_peer\":\"peer-a\"") != NULL, "peer-a owner field");
    pid_t pid1 = ctx->jobs[0].pid;
    FJS_CHECK(pid1 > 0 && kill(pid1, 0) == 0, "job-1 process alive");

    rc = fjs_rpc(st, key_b, req, resp, sizeof resp);
    FJS_CHECK(rc == 1 && strstr(resp, "OVER_CAPACITY") != NULL, "over-capacity refused");
    FJS_CHECK(st->capacity_refused == 1, "capacity_refused counter");

    st->max_active = 2;
    ctx->force_attach_first = true;
    rc = fjs_rpc(st, key_b, req, resp, sizeof resp);
    ctx->force_attach_first = false;
    st->max_active = 1;
    FJS_CHECK(rc == 1 && strstr(resp, "JOB_OWNER_MISMATCH") != NULL,
              "cross-peer start attach refused without stealing ownership");
    FJS_CHECK(strcmp(st->jobs[0].owner_id, "peer-a") == 0, "peer-a retains ownership");

    rc = fjs_rpc(st, key_b, "{\"operation\":\"cancel\",\"job_id\":\"job-1\"}",
                 resp, sizeof resp);
    FJS_CHECK(rc == 1 && strstr(resp, "JOB_OWNER_MISMATCH") != NULL, "cross-peer cancel refused");
    rc = fjs_rpc(st, key_b, "{\"operation\":\"wait\",\"job_id\":\"job-1\",\"timeout_s\":1}",
                 resp, sizeof resp);
    FJS_CHECK(rc == 1 && strstr(resp, "JOB_OWNER_MISMATCH") != NULL, "cross-peer wait refused");
    FJS_CHECK(st->owner_refused == 3, "owner_refused counter");
    FJS_CHECK(kill(pid1, 0) == 0, "job-1 still alive after cross-peer refusal");

    rc = fjs_rpc(st, key_bad, "{\"operation\":\"cancel\",\"job_id\":\"job-1\"}",
                 resp, sizeof resp);
    FJS_CHECK(rc == 1 && strstr(resp, "JOB_AUTH_REFUSED") != NULL, "bad key cancel refused");
    FJS_CHECK(kill(pid1, 0) == 0, "job-1 still alive after bad key refusal");
    return 0;
}

static int fjs_t_cancel_and_cleanup(struct fj_svc_state *st,
                                    struct fjs_exec_ctx *ctx,
                                    const uint8_t key_a[FJ_SVC_KEY_BYTES],
                                    const uint8_t key_b[FJ_SVC_KEY_BYTES],
                                    const char *head)
{
    char resp[4096] = {0}, req[512];
    pid_t pid1 = ctx->jobs[0].pid;
    int rc = fjs_rpc(st, key_a, "{\"operation\":\"cancel\",\"job_id\":\"job-1\"}",
                     resp, sizeof resp);
    FJS_CHECK(rc == 0 && strstr(resp, "\"state\":\"cancelled\"") != NULL, "peer-a cancel ok");
    FJS_CHECK(strstr(resp, ctx->jobs[0].log) != NULL, "peer-a cancel clean log");
    FJS_CHECK(kill(-pid1, 0) != 0 && errno == ESRCH, "zero surviving session members");

    (void)snprintf(req, sizeof req,
                   "{\"operation\":\"start\",\"expected_head\":\"%s\",\"task\":\"test\",\"group\":\"dev_job_cancel_policy\"}",
                   head);
    ctx->last_cwd[0] = '\0';
    rc = fjs_rpc(st, key_b, req, resp, sizeof resp);
    FJS_CHECK(rc == 0 && strstr(resp, "\"job_id\":\"job-2\"") != NULL, "peer-b start job-2");
    FJS_CHECK(strstr(resp, "\"owner_peer\":\"peer-b\"") != NULL, "peer-b owner field");
    FJS_CHECK(strcmp(ctx->last_cwd, st->repo) == 0, "omitted cwd defaults to canonical repo");

    rc = fjs_rpc(st, key_b, "{\"operation\":\"wait\",\"job_id\":\"job-2\",\"timeout_s\":5}",
                 resp, sizeof resp);
    FJS_CHECK(rc == 0 && strstr(resp, "\"state\":\"passed\"") != NULL, "peer-b wait passed");

    (void)snprintf(req, sizeof req,
                   "{\"operation\":\"start\",\"cwd\":\"%s\",\"expected_head\":\"%s\",\"task\":\"lint\"}",
                   st->repo, head);
    rc = fjs_rpc(st, key_a, req, resp, sizeof resp);
    FJS_CHECK(rc == 0 && strstr(resp, "\"job_id\":\"job-3\"") != NULL, "job-3 started");
    pid_t pid3 = ctx->jobs[2].pid;
    FJS_CHECK(pid3 > 0 && kill(pid3, 0) == 0, "job-3 alive");
    FJS_CHECK(zcl_fj_svc_cleanup_all(st) == 1, "shutdown cleanup cancels active job");
    FJS_CHECK(kill(-pid3, 0) != 0 && errno == ESRCH, "job-3 zero survivors after cleanup");
    return 0;
}

struct fjs_loop_srv {
    struct fj_svc_state *st;
    int lfd;
    unsigned conns;
};

static void *fjs_loop_srv_thread(void *arg)
{
    struct fjs_loop_srv *s = (struct fjs_loop_srv *)arg;
    for (unsigned i = 0; i < s->conns; ++i) {
        int cfd = accept(s->lfd, NULL, NULL);
        if (cfd < 0) break;
        (void)zcl_fj_svc_handle_conn(s->st, cfd);
        close(cfd);
    }
    return NULL;
}

static int fjs_tcp_connect_loopback(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int fjs_tcp_rpc(uint16_t port, const uint8_t key[FJ_SVC_KEY_BYTES],
                       const char *req_json, int timeout_ms, char *resp, size_t cap)
{
    int fd = fjs_tcp_connect_loopback(port);
    if (fd < 0) return -1;
    bool to = false;
    int rc = zcl_fj_svc_client_rpc_fd(fd, key, req_json, resp, cap, timeout_ms, &to);
    close(fd);
    return to ? -2 : rc;
}

struct fjs_bg_wait_arg {
    uint16_t port;
    const uint8_t *key;
    char req[128];
    int rc;
    char resp[4096];
};

static void *fjs_bg_wait_thread(void *arg)
{
    struct fjs_bg_wait_arg *a = (struct fjs_bg_wait_arg *)arg;
    a->rc = fjs_tcp_rpc(a->port, a->key, a->req, 10000, a->resp, sizeof a->resp);
    return NULL;
}

static int fjs_bind_ephemeral(uint16_t *port_out)
{
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(lfd, 8) != 0) {
        close(lfd);
        return -1;
    }
    socklen_t slen = sizeof addr;
    if (getsockname(lfd, (struct sockaddr *)&addr, &slen) != 0) {
        close(lfd);
        return -1;
    }
    *port_out = ntohs(addr.sin_port);
    return lfd;
}

static int fjs_t_wait_clamping(struct fj_svc_state *st, struct fjs_exec_ctx *ctx,
                               const uint8_t key_a[FJ_SVC_KEY_BYTES],
                               const uint8_t key_b[FJ_SVC_KEY_BYTES],
                               const char *job_id)
{
    char resp[4096] = {0}, req[192];
    (void)snprintf(req, sizeof req,
                   "{\"operation\":\"wait\",\"job_id\":\"%s\",\"timeout_s\":60}", job_id);
    int rc = fjs_rpc(st, key_a, req, resp, sizeof resp);
    FJS_CHECK(rc == 0 && ctx->last_wait_timeout_s == FJ_SVC_WAIT_SLICE_MAX_S,
              "long wait timeout_s clamped to FJ_SVC_WAIT_SLICE_MAX_S");

    (void)snprintf(req, sizeof req, "{\"operation\":\"wait\",\"job_id\":\"%s\"}", job_id);
    rc = fjs_rpc(st, key_a, req, resp, sizeof resp);
    FJS_CHECK(rc == 0 && ctx->last_wait_timeout_s == FJ_SVC_WAIT_SLICE_MAX_S,
              "omitted wait timeout_s bounded to FJ_SVC_WAIT_SLICE_MAX_S");

    (void)snprintf(req, sizeof req,
                   "{\"operation\":\"wait\",\"job_id\":\"%s\",\"timeout_s\":1}", job_id);
    rc = fjs_rpc(st, key_a, req, resp, sizeof resp);
    FJS_CHECK(rc == 0 && ctx->last_wait_timeout_s == 1,
              "short wait timeout_s preserved");

    unsigned before = ctx->wait_calls;
    (void)snprintf(req, sizeof req,
                   "{\"operation\":\"wait\",\"job_id\":\"%s\",\"timeout_s\":60}", job_id);
    rc = fjs_rpc(st, key_b, req, resp, sizeof resp);
    FJS_CHECK(rc == 1 && strstr(resp, "JOB_OWNER_MISMATCH") != NULL &&
              ctx->wait_calls == before,
              "wrong-peer long wait refused before exec");
    return 0;
}

static int fjs_t_overlap_client_checks(uint16_t port, pid_t pid4,
                                       const uint8_t key_a[FJ_SVC_KEY_BYTES],
                                       const uint8_t key_b[FJ_SVC_KEY_BYTES])
{
    char resp[4096] = {0};
    int bound_ms = (FJ_SVC_WAIT_SLICE_MAX_S + 4) * 1000;
    int rc = fjs_tcp_rpc(port, key_b, "{\"operation\":\"cancel\",\"job_id\":\"job-4\"}",
                         bound_ms, resp, sizeof resp);
    FJS_CHECK(rc == 1 && strstr(resp, "JOB_OWNER_MISMATCH") != NULL,
              "wrong-peer cancel during wait refused within bound");
    FJS_CHECK(kill(pid4, 0) == 0, "job-4 alive after cross-peer cancel");

    rc = fjs_tcp_rpc(port, key_a, "{\"operation\":\"cancel\",\"job_id\":\"job-4\"}",
                     bound_ms, resp, sizeof resp);
    FJS_CHECK(rc == 0 && strstr(resp, "\"state\":\"cancelled\"") != NULL,
              "authorized cancel during 60s wait completes within service bound");
    FJS_CHECK(strstr(resp, "\"rc\":-15") != NULL, "cancel rc -15");
    FJS_CHECK(kill(-pid4, 0) != 0 && errno == ESRCH, "zero survivors after concurrent cancel");

    rc = fjs_tcp_rpc(port, key_a, "{\"operation\":\"wait\",\"job_id\":\"job-4\",\"timeout_s\":5}",
                     bound_ms, resp, sizeof resp);
    FJS_CHECK(rc == 0 && strstr(resp, "\"state\":\"failed\"") != NULL,
              "post-cancel wait preserves state=failed contract");
    FJS_CHECK(strstr(resp, "\"rc\":-15") != NULL, "post-cancel wait rc -15");
    return 0;
}

static int fjs_t_overlapping_wait_cancel(struct fj_svc_state *st, struct fjs_exec_ctx *ctx,
                                         const uint8_t key_a[FJ_SVC_KEY_BYTES],
                                         const uint8_t key_b[FJ_SVC_KEY_BYTES],
                                         const char *head)
{
    char resp[4096] = {0}, req[512];
    (void)snprintf(req, sizeof req,
                   "{\"operation\":\"start\",\"cwd\":\"%s\",\"expected_head\":\"%s\",\"task\":\"lint\"}",
                   st->repo, head);
    int rc = fjs_rpc(st, key_a, req, resp, sizeof resp);
    FJS_CHECK(rc == 0 && strstr(resp, "\"job_id\":\"job-4\"") != NULL, "start job-4");
    pid_t pid4 = ctx->jobs[3].pid;
    FJS_CHECK(pid4 > 0 && kill(pid4, 0) == 0, "job-4 alive");
    if (fjs_t_wait_clamping(st, ctx, key_a, key_b, "job-4") != 0) return 1;

    uint16_t port = 0;
    int lfd = fjs_bind_ephemeral(&port);
    FJS_CHECK(lfd >= 0 && port > 0, "bind ephemeral loopback");
    ctx->sleep_on_wait = true;
    struct fjs_loop_srv srv = {.st = st, .lfd = lfd, .conns = 4};
    pthread_t srv_th, wait_th;
    FJS_CHECK(pthread_create(&srv_th, NULL, fjs_loop_srv_thread, &srv) == 0, "srv thread");

    struct fjs_bg_wait_arg bg = {.port = port, .key = key_a, .rc = -9};
    (void)snprintf(bg.req, sizeof bg.req,
                   "{\"operation\":\"wait\",\"job_id\":\"job-4\",\"timeout_s\":60}");
    FJS_CHECK(pthread_create(&wait_th, NULL, fjs_bg_wait_thread, &bg) == 0, "bg wait");
    (void)poll(NULL, 0, 200);

    int fail = fjs_t_overlap_client_checks(port, pid4, key_a, key_b);
    (void)pthread_join(wait_th, NULL);
    (void)pthread_join(srv_th, NULL);
    close(lfd);
    ctx->sleep_on_wait = false;
    if (fail) return fail;
    FJS_CHECK(bg.rc == 0 && strstr(bg.resp, "\"state\":\"running\"") != NULL,
              "overlapping wait slice completed cleanly");
    return 0;
}

static int fjs_t_lifecycle_ownership_capacity(struct fj_svc_state *st,
                                              struct fjs_exec_ctx *ctx,
                                              const uint8_t key_a[FJ_SVC_KEY_BYTES],
                                              const uint8_t key_b[FJ_SVC_KEY_BYTES],
                                              const uint8_t key_bad[FJ_SVC_KEY_BYTES])
{
    const char *head = "30b5bba046ed0017baabc7e61d2ea9d2ef76ed76";
    if (fjs_t_ownership_and_capacity(st, ctx, key_a, key_b, key_bad, head) != 0)
        return 1;
    if (fjs_t_cancel_and_cleanup(st, ctx, key_a, key_b, head) != 0)
        return 1;
    return fjs_t_overlapping_wait_cancel(st, ctx, key_a, key_b, head);
}
#endif

int test_dev_job_adapter(void);
int test_dev_job_adapter(void)
{
    int failures = 0;
    char job_key[128] = {0}, term_key[128] = {0};
    FJS_CHECK(zcl_fleet_job_tunnel_job_key("/state/r1-e1/client.json", job_key, sizeof job_key) &&
              !strcmp(job_key, "/state/r1-e1/job.key"),
              "job.key path derivation");
    FJS_CHECK(zcl_fleet_job_tunnel_key("/state/r1-e1/client.json", term_key, sizeof term_key) &&
              strcmp(job_key, term_key) != 0,
              "job.key distinct from terminal.key");
#if !defined(_WIN32)
    char root[256] = {0}, repo[300], other[300], audit[300];
    FJS_CHECK(test_mkdtemp(root, sizeof root, "fjsvc"), "mkdtemp");
    (void)snprintf(repo, sizeof repo, "%s/repo", root);
    (void)snprintf(other, sizeof other, "%s/other", root);
    (void)snprintf(audit, sizeof audit, "%s/audit.log", root);
    FJS_CHECK(mkdir(repo, 0700) == 0 && mkdir(other, 0700) == 0, "mkdir dirs");

    struct fjs_exec_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    (void)snprintf(ctx.log_dir, sizeof ctx.log_dir, "%s", root);

    struct fj_svc_state st;
    memset(&st, 0, sizeof st);
    char canon[PATH_MAX];
    FJS_CHECK(realpath(repo, canon) != NULL, "realpath repo");
    FJS_CHECK(snprintf(st.repo, sizeof st.repo, "%s", canon) < (int)sizeof st.repo,
              "repo fits");
    (void)snprintf(st.audit_file, sizeof st.audit_file, "%s", audit);
    st.max_active = 1;
    st.peer_count = 2;
    (void)snprintf(st.peers[0].id, sizeof st.peers[0].id, "peer-a");
    (void)snprintf(st.peers[1].id, sizeof st.peers[1].id, "peer-b");
    uint8_t key_bad[FJ_SVC_KEY_BYTES];
    FJS_CHECK(rng_host_fill(st.peers[0].key, FJ_SVC_KEY_BYTES) &&
              rng_host_fill(st.peers[1].key, FJ_SVC_KEY_BYTES) &&
              rng_host_fill(key_bad, FJ_SVC_KEY_BYTES),
              "rng keys");
    st.exec_fn = fjs_test_exec;
    st.exec_ctx = &ctx;

    failures += fjs_t_auth_and_replay(&st, st.peers[0].key, key_bad);
    failures += fjs_t_allowlist_and_repo(&st, st.peers[0].key, other);
    failures += fjs_t_lifecycle_ownership_capacity(&st, &ctx, st.peers[0].key,
                                                   st.peers[1].key, key_bad);
    struct stat ast;
    FJS_CHECK(stat(audit, &ast) == 0 && ast.st_size > 0, "audit log written");
    (void)test_rm_rf_recursive(root);
#endif
    if (!failures) printf("test_dev_job_adapter: all passed\n");
    else printf("test_dev_job_adapter: %d FAILED\n", failures);
    return failures;
}
