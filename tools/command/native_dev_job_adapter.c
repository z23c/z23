/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: wire framing, replay-proof SHA3-256 authentication, per-peer job
 * ownership, capacity gating, and typed dispatch for the loopback job adapter
 * service. Preserves interactive mesh terminal shell confinement untouched. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "native_dev_job_adapter.h"
#include "command/native_dev_job.h"
#include "base/cleanse.h"
#include "config/command_catalog.h"
#include "kernel/command_registry.h"
#include "platform/clock.h"
#include "platform/rng.h"
#include "sha3/sha3.h"
#include "util/log_macros.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <unistd.h>
#endif

void zcl_fj_svc_mac(const uint8_t key[FJ_SVC_KEY_BYTES],
                    const uint8_t nonce[FJ_SVC_NONCE_BYTES],
                    const uint8_t *payload, size_t payload_len,
                    uint8_t out[FJ_SVC_MAC_BYTES])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)FJ_SVC_DOMAIN, sizeof(FJ_SVC_DOMAIN) - 1u);
    sha3_256_write(&ctx, key, FJ_SVC_KEY_BYTES);
    sha3_256_write(&ctx, nonce, FJ_SVC_NONCE_BYTES);
    if (payload && payload_len)
        sha3_256_write(&ctx, payload, payload_len);
    sha3_256_finalize(&ctx, out);
}

void zcl_fj_svc_sign_request(uint8_t *payload, const uint8_t key[FJ_SVC_KEY_BYTES],
                             const uint8_t nonce[FJ_SVC_NONCE_BYTES],
                             const char *json, size_t len)
{
    zcl_fj_svc_mac(key, nonce, (const uint8_t *)json, len, payload);
    memcpy(payload + FJ_SVC_MAC_BYTES, json, len);
}

static bool fj_svc_ct_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

#if !defined(_WIN32)
static int64_t fj_svc_now_ms(void)
{
    return clock_now_monotonic_ns() / 1000000;
}

static bool fj_svc_poll_fd(int fd, short ev, int64_t deadline_ms)
{
    for (;;) {
        int64_t now = fj_svc_now_ms();
        int64_t rem = deadline_ms - now;
        if (rem <= 0) return false;
        int wait_ms = rem > 60000 ? 60000 : (int)rem;
        struct pollfd pfd = {.fd = fd, .events = ev};
        int r = poll(&pfd, 1, wait_ms);
        if (r > 0) return (pfd.revents & (ev | POLLHUP | POLLERR)) != 0;
        if (r == 0) return false;
        if (errno != EINTR) return false;
    }
}

static bool fj_svc_write_exact(int fd, const uint8_t *buf, size_t len, int64_t deadline_ms)
{
    size_t sent = 0;
    while (sent < len) {
        if (!fj_svc_poll_fd(fd, POLLOUT, deadline_ms)) return false;
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n > 0) { sent += (size_t)n; continue; }
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        return false;
    }
    return true;
}

static bool fj_svc_read_exact(int fd, uint8_t *buf, size_t len, int64_t deadline_ms)
{
    size_t got = 0;
    while (got < len) {
        if (!fj_svc_poll_fd(fd, POLLIN, deadline_ms)) return false;
        ssize_t n = read(fd, buf + got, len - got);
        if (n > 0) { got += (size_t)n; continue; }
        if (n == 0) return false;
        if (errno == EINTR || errno == EAGAIN) continue;
        return false;
    }
    return true;
}
#endif

bool zcl_fj_svc_write_frame(int fd, uint8_t type, const uint8_t *data,
                            size_t len, int timeout_ms)
{
#if defined(_WIN32)
    (void)fd; (void)type; (void)data; (void)len; (void)timeout_ms;
    return false;
#else
    if (fd < 0 || len > FJ_SVC_FRAME_MAX || (len && !data) || timeout_ms <= 0)
        return false;
    uint8_t hdr[FJ_SVC_HDR_BYTES];
    zcl_fj_svc_frame_header(hdr, type, (uint32_t)len);
    int64_t deadline = fj_svc_now_ms() + timeout_ms;
    return fj_svc_write_exact(fd, hdr, sizeof hdr, deadline) &&
           (!len || fj_svc_write_exact(fd, data, len, deadline));
#endif
}

bool zcl_fj_svc_read_frame(int fd, uint8_t *type_out, uint8_t *buf, size_t cap,
                           size_t *len_out, int timeout_ms)
{
    if (type_out) *type_out = 0;
    if (len_out) *len_out = 0;
#if defined(_WIN32)
    (void)fd; (void)buf; (void)cap; (void)timeout_ms;
    return false;
#else
    if (fd < 0 || !type_out || !buf || !len_out || timeout_ms <= 0)
        return false;
    uint8_t hdr[FJ_SVC_HDR_BYTES];
    int64_t deadline = fj_svc_now_ms() + timeout_ms;
    if (!fj_svc_read_exact(fd, hdr, sizeof hdr, deadline)) return false;
    uint32_t len = zcl_fj_svc_frame_length(hdr);
    if (len > FJ_SVC_FRAME_MAX || len > cap) return false;
    if (len && !fj_svc_read_exact(fd, buf, len, deadline)) return false;
    *type_out = hdr[0];
    *len_out = len;
    return true;
#endif
}

static void fj_svc_audit(const struct fj_svc_state *st, const char *event,
                         const char *owner, const char *job_id,
                         const char *detail)
{
    char line[512];
    int64_t ts = clock_now_wall_ms();
    int n = snprintf(line, sizeof line,
                     "ts_ms=%lld event=%s owner=%s job_id=%s detail=%s\n",
                     (long long)ts, event, owner ? owner : "-",
                     job_id ? job_id : "-", detail ? detail : "-");
    if (n <= 0 || (size_t)n >= sizeof line) return;
#if !defined(_WIN32)
    if (st && st->audit_file[0]) {
        int fd = open(st->audit_file, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (fd >= 0) {
            ssize_t w = write(fd, line, (size_t)n);
            (void)w;
            close(fd);
            return;
        }
    }
#else
    (void)st;
#endif
    (void)fputs(line, stderr);
}

static bool fj_svc_write_err_json(int fd, const char *code, const char *msg)
{
    struct json_value root, err;
    json_init(&root);
    json_init(&err);
    json_set_object(&root);
    json_set_object(&err);
    bool ok = json_push_kv_str(&err, "code", code) &&
              json_push_kv_str(&err, "message", msg) &&
              json_push_kv_bool(&err, "mutated", false) &&
              json_push_kv_str(&root, "schema", "zcl.result.v1") &&
              json_push_kv_str(&root, "command", "dev.fleet.job") &&
              json_push_kv_bool(&root, "ok", false) &&
              json_push_kv_str(&root, "status", "failed") &&
              json_push_kv(&root, "error", &err);
    char out[2048];
    size_t n = ok ? json_write(&root, out, sizeof out) : 0;
    json_free(&err);
    json_free(&root);
    if (!n || n >= sizeof out) return false;
    return zcl_fj_svc_write_frame(fd, FJ_SVC_FRAME_RESPONSE,
                                  (const uint8_t *)out, n,
                                  FJ_SVC_HANDSHAKE_MS);
}

static bool fj_svc_write_reply_json(struct fj_svc_state *st, int fd,
                                    const struct zcl_command_reply *reply,
                                    const char *owner_id)
{
    if (reply->status != ZCL_COMMAND_STATUS_PASSED) {
        const char *code = reply->error.code[0] ? reply->error.code : "JOB_FAILED";
        const char *msg = reply->error.message[0] ? reply->error.message : "job operation failed";
        return fj_svc_write_err_json(fd, code, msg);
    }
    struct json_value root, data;
    json_init(&root);
    json_init(&data);
    json_set_object(&root);
    bool ok = json_copy_checked(&data, &reply->data) &&
              (!owner_id || json_push_kv_str(&data, "owner_peer", owner_id)) &&
              json_push_kv_str(&root, "schema", "zcl.result.v1") &&
              json_push_kv_str(&root, "command", "dev.fleet.job") &&
              json_push_kv_bool(&root, "ok", true) &&
              json_push_kv_str(&root, "status", "passed") &&
              json_push_kv(&root, "data", &data);
    char *out = (char *)st->io_buf;
    size_t n = ok ? json_write(&root, out, sizeof st->io_buf) : 0;
    json_free(&data);
    json_free(&root);
    return n > 0 && n < sizeof st->io_buf &&
           zcl_fj_svc_write_frame(fd, FJ_SVC_FRAME_RESPONSE,
                                  (const uint8_t *)out, n,
                                  FJ_SVC_HANDSHAKE_MS);
}

static void fj_svc_default_exec(const struct json_value *input,
                                struct zcl_command_reply *reply, void *ctx)
{
    (void)ctx;
    struct zcl_command_request req;
    memset(&req, 0, sizeof req);
    req.spec = zcl_command_registry_find(zcl_command_catalog(), "dev.fleet.job", NULL);
    req.input = input;
    req.invoked_name = "dev.fleet.job";
    if (!req.spec) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                               "INTERNAL_ERROR", "dispatch", false, false,
                               "dev.fleet.job spec unavailable", "dev.fleet.job");
        return;
    }
    zcl_native_handle_dev_fleet_job(&req, reply);
}

static void fj_svc_exec(struct fj_svc_state *st, const struct json_value *input,
                        struct zcl_command_reply *reply)
{
    if (st->exec_fn) st->exec_fn(input, reply, st->exec_ctx);
    else fj_svc_default_exec(input, reply, NULL);
}

static bool fj_svc_allowed_key(const char *key)
{
    static const char *const keys[] = {
        "operation", "cwd", "expected_head", "task", "group",
        "bundle_sha256", "no_cache", "job_id", "timeout_s"
    };
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; ++i)
        if (key && !strcmp(key, keys[i])) return true;
    return false;
}

static bool fj_svc_req_keys_ok(const struct json_value *req)
{
    if (!req || req->type != JSON_OBJ || !req->num_children) return false;
    for (size_t i = 0; i < req->num_children; ++i) {
        if (!fj_svc_allowed_key(req->keys[i])) return false;
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(req->keys[i], req->keys[j])) return false;
    }
    return true;
}

static bool fj_svc_cwd_matches_repo(const struct fj_svc_state *st, const char *cwd)
{
    if (!cwd || !*cwd) return true;
#if defined(_WIN32)
    return !strcmp(cwd, st->repo);
#else
    char resolved[PATH_MAX];
    if (!realpath(cwd, resolved)) return false;
    return strcmp(resolved, st->repo) == 0;
#endif
}

static size_t fj_svc_refresh_active(struct fj_svc_state *st)
{
    size_t active = 0;
    for (size_t i = 0; i < FJ_SVC_MAX_JOBS; ++i) {
        struct fj_svc_job *j = &st->jobs[i];
        if (!j->used || !j->active) continue;
#if !defined(_WIN32)
        if (j->pid > 0 && kill((pid_t)j->pid, 0) != 0 && errno == ESRCH) {
            j->active = false;
            continue;
        }
#endif
        active++;
    }
    return active;
}

static struct fj_svc_job *fj_svc_find_job(struct fj_svc_state *st, const char *id)
{
    if (!id || !*id) return NULL;
    for (size_t i = 0; i < FJ_SVC_MAX_JOBS; ++i)
        if (st->jobs[i].used && !strcmp(st->jobs[i].job_id, id))
            return &st->jobs[i];
    return NULL;
}

static struct fj_svc_job *fj_svc_alloc_slot(struct fj_svc_state *st)
{
    for (size_t i = 0; i < FJ_SVC_MAX_JOBS; ++i)
        if (!st->jobs[i].used) return &st->jobs[i];
    for (size_t i = 0; i < FJ_SVC_MAX_JOBS; ++i)
        if (!st->jobs[i].active) return &st->jobs[i];
    return NULL;
}

static const struct fj_svc_peer *fj_svc_auth(const struct fj_svc_state *st,
                                             const uint8_t nonce[FJ_SVC_NONCE_BYTES],
                                             const uint8_t mac[FJ_SVC_MAC_BYTES],
                                             const uint8_t *json_bytes,
                                             size_t json_len)
{
    const struct fj_svc_peer *matched = NULL;
    for (size_t i = 0; i < st->peer_count; ++i) {
        uint8_t expect[FJ_SVC_MAC_BYTES];
        zcl_fj_svc_mac(st->peers[i].key, nonce, json_bytes, json_len, expect);
        bool eq = fj_svc_ct_eq(expect, mac, FJ_SVC_MAC_BYTES);
        memory_cleanse(expect, sizeof expect);
        if (eq && !matched) matched = &st->peers[i];
    }
    return matched;
}

static bool fj_svc_record_started(struct fj_svc_state *st, int fd,
                                  const struct fj_svc_peer *peer,
                                  struct zcl_command_reply *reply)
{
    const char *jid = json_get_str(json_get(&reply->data, "job_id"));
    const char *log = json_get_str(json_get(&reply->data, "log"));
    const struct json_value *pv = json_get(&reply->data, "pid");
    struct fj_svc_job *slot = fj_svc_find_job(st, jid);
    if (slot && slot->active && strcmp(slot->owner_id, peer->id) != 0) {
        st->owner_refused++;
        fj_svc_audit(st, "JOB_SVC_OWNER_MISMATCH", peer->id, slot->job_id,
                     "cross-peer start attach refused");
        return fj_svc_write_err_json(fd, "JOB_OWNER_MISMATCH",
                                     "matching active job belongs to a different peer");
    }
    if (!slot) slot = fj_svc_alloc_slot(st);
    if (slot && jid && *jid) {
        memset(slot, 0, sizeof *slot);
        slot->used = true;
        slot->active = true;
        (void)snprintf(slot->job_id, sizeof slot->job_id, "%s", jid);
        (void)snprintf(slot->owner_id, sizeof slot->owner_id, "%s", peer->id);
        slot->pid = (pv && pv->type == JSON_INT) ? json_get_int(pv) : 0;
        if (log) (void)snprintf(slot->log, sizeof slot->log, "%s", log);
    }
    fj_svc_audit(st, "JOB_SVC_START", peer->id, jid ? jid : "-", "started");
    return fj_svc_write_reply_json(st, fd, reply, peer->id);
}

static bool fj_svc_handle_start(struct fj_svc_state *st, int fd,
                                const struct fj_svc_peer *peer,
                                const struct json_value *req)
{
    const struct json_value *cwd_v = json_get(req, "cwd");
    if (cwd_v) {
        const char *cwd = cwd_v->type == JSON_STR ? json_get_str(cwd_v) : NULL;
        if (!cwd || !*cwd || !fj_svc_cwd_matches_repo(st, cwd)) {
            fj_svc_audit(st, "JOB_SVC_CWD_REFUSED", peer->id, "-", "cwd outside canonical repo");
            return fj_svc_write_err_json(fd, "INVALID_INPUT", "cwd must match canonical service repo");
        }
    }
    unsigned cap = st->max_active ? st->max_active : FJ_SVC_DEFAULT_ACTIVE;
    if (fj_svc_refresh_active(st) >= cap || !fj_svc_alloc_slot(st)) {
        st->capacity_refused++;
        fj_svc_audit(st, "JOB_SVC_OVER_CAPACITY", peer->id, "-", "max_active reached");
        return fj_svc_write_err_json(fd, "OVER_CAPACITY", "job service active capacity reached");
    }
    struct json_value local_in;
    json_init(&local_in);
    if (!json_copy_checked(&local_in, req) ||
        (!cwd_v && !json_push_kv_str(&local_in, "cwd", st->repo))) {
        json_free(&local_in);
        return fj_svc_write_err_json(fd, "INTERNAL_ERROR", "failed to prepare start input");
    }
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, NULL);
    fj_svc_exec(st, &local_in, &reply);
    json_free(&local_in);
    bool sent = reply.status == ZCL_COMMAND_STATUS_PASSED
                    ? fj_svc_record_started(st, fd, peer, &reply)
                    : fj_svc_write_reply_json(st, fd, &reply, peer->id);
    zcl_command_reply_free(&reply);
    return sent;
}

/* Clamp each server-side wait RPC to FJ_SVC_WAIT_SLICE_MAX_S so a single
 * long wait can never head-of-line block a separate authorized cancel. */
static bool fj_svc_prepare_wait_req(const struct json_value *req,
                                    struct json_value *out)
{
    json_init(out);
    json_set_object(out);
    bool have_timeout = false;
    for (size_t i = 0; i < req->num_children; ++i) {
        if (strcmp(req->keys[i], "timeout_s") == 0) {
            have_timeout = true;
            const struct json_value *tv = &req->children[i];
            if (tv->type == JSON_INT && json_get_int(tv) > FJ_SVC_WAIT_SLICE_MAX_S) {
                if (!json_push_kv_int(out, "timeout_s", FJ_SVC_WAIT_SLICE_MAX_S))
                    return false;
                continue;
            }
        }
        if (!json_push_kv(out, req->keys[i], &req->children[i])) return false;
    }
    return have_timeout || json_push_kv_int(out, "timeout_s", FJ_SVC_WAIT_SLICE_MAX_S);
}

static bool fj_svc_handle_owned(struct fj_svc_state *st, int fd,
                                const struct fj_svc_peer *peer,
                                const struct json_value *req, bool is_cancel)
{
    const char *jid = json_get_str(json_get(req, "job_id"));
    struct fj_svc_job *job = fj_svc_find_job(st, jid);
    if (!job) {
        fj_svc_audit(st, "JOB_SVC_NOT_FOUND", peer->id, jid ? jid : "-", "unknown job_id");
        return fj_svc_write_err_json(fd, "JOB_NOT_FOUND", "unknown job_id");
    }
    if (strcmp(job->owner_id, peer->id) != 0) {
        st->owner_refused++;
        fj_svc_audit(st, "JOB_SVC_OWNER_MISMATCH", peer->id, job->job_id, "cross-peer refused");
        return fj_svc_write_err_json(fd, "JOB_OWNER_MISMATCH",
                                     "job belongs to a different authenticated peer");
    }
    struct json_value wait_req;
    json_init(&wait_req);
    const struct json_value *exec_in = req;
    if (!is_cancel) {
        if (!fj_svc_prepare_wait_req(req, &wait_req)) {
            json_free(&wait_req);
            return fj_svc_write_err_json(fd, "INTERNAL_ERROR", "failed to prepare wait slice");
        }
        exec_in = &wait_req;
    }
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, NULL);
    fj_svc_exec(st, exec_in, &reply);
    json_free(&wait_req);
    if (reply.status == ZCL_COMMAND_STATUS_PASSED) {
        const char *state = json_get_str(json_get(&reply.data, "state"));
        if (is_cancel || (state && strcmp(state, "running") != 0))
            job->active = false;
        fj_svc_audit(st, is_cancel ? "JOB_SVC_CANCEL" : "JOB_SVC_WAIT",
                     peer->id, job->job_id, state ? state : "ok");
    }
    bool sent = fj_svc_write_reply_json(st, fd, &reply, peer->id);
    zcl_command_reply_free(&reply);
    return sent;
}

static bool fj_svc_dispatch_req(struct fj_svc_state *st, int fd,
                                const struct fj_svc_peer *peer,
                                const uint8_t *json_bytes, size_t json_len)
{
    struct json_value req;
    json_init(&req);
    if (!json_len || !json_read(&req, (const char *)json_bytes, json_len) ||
        !fj_svc_req_keys_ok(&req)) {
        json_free(&req);
        fj_svc_audit(st, "JOB_SVC_INVALID_INPUT", peer->id, "-", "malformed or disallowed keys");
        return fj_svc_write_err_json(fd, "INVALID_INPUT",
                                     "request must be a typed start, wait, or cancel object");
    }
    const char *op = json_get_str(json_get(&req, "operation"));
    bool sent = false;
    if (op && !strcmp(op, "start")) sent = fj_svc_handle_start(st, fd, peer, &req);
    else if (op && !strcmp(op, "wait")) sent = fj_svc_handle_owned(st, fd, peer, &req, false);
    else if (op && !strcmp(op, "cancel")) sent = fj_svc_handle_owned(st, fd, peer, &req, true);
    else {
        fj_svc_audit(st, "JOB_SVC_INVALID_OP", peer->id, "-", op ? op : "missing");
        sent = fj_svc_write_err_json(fd, "INVALID_INPUT",
                                     "operation must be start, wait, or cancel");
    }
    json_free(&req);
    return sent;
}

bool zcl_fj_svc_handle_conn(struct fj_svc_state *st, int fd)
{
    if (!st || fd < 0) return false;
    st->sessions_total++;
    uint8_t nonce[FJ_SVC_NONCE_BYTES];
    if (!rng_host_fill(nonce, sizeof nonce)) return false;
    if (!zcl_fj_svc_write_frame(fd, FJ_SVC_FRAME_CHALLENGE, nonce, sizeof nonce,
                                FJ_SVC_HANDSHAKE_MS)) {
        memory_cleanse(nonce, sizeof nonce);
        return false;
    }
    uint8_t type = 0;
    size_t len = 0;
    bool ok = zcl_fj_svc_read_frame(fd, &type, st->io_buf, sizeof st->io_buf, &len,
                                    FJ_SVC_HANDSHAKE_MS);
    if (!ok || type != FJ_SVC_FRAME_REQUEST || len <= FJ_SVC_MAC_BYTES) {
        memory_cleanse(nonce, sizeof nonce);
        return false;
    }
    const uint8_t *json_bytes = st->io_buf + FJ_SVC_MAC_BYTES;
    size_t json_len = len - FJ_SVC_MAC_BYTES;
    const struct fj_svc_peer *peer = fj_svc_auth(st, nonce, st->io_buf, json_bytes, json_len);
    memory_cleanse(nonce, sizeof nonce);
    if (!peer) {
        st->auth_refused++;
        fj_svc_audit(st, "JOB_SVC_AUTH_REFUSED", "-", "-", "invalid mac or replay");
        return fj_svc_write_err_json(fd, "JOB_AUTH_REFUSED",
                                     "job service authentication refused");
    }
    return fj_svc_dispatch_req(st, fd, peer, json_bytes, json_len);
}

size_t zcl_fj_svc_cleanup_all(struct fj_svc_state *st)
{
    if (!st) return 0;
    size_t cancelled = 0;
    for (size_t i = 0; i < FJ_SVC_MAX_JOBS; ++i) {
        struct fj_svc_job *j = &st->jobs[i];
        if (!j->used || !j->active) continue;
        struct json_value in;
        json_init(&in);
        json_set_object(&in);
        if (json_push_kv_str(&in, "operation", "cancel") &&
            json_push_kv_str(&in, "job_id", j->job_id)) {
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, NULL);
            fj_svc_exec(st, &in, &reply);
            zcl_command_reply_free(&reply);
            cancelled++;
        }
        json_free(&in);
        j->active = false;
    }
    return cancelled;
}

static bool fj_svc_send_signed_req(int fd, const uint8_t key[FJ_SVC_KEY_BYTES],
                                   const uint8_t nonce[FJ_SVC_NONCE_BYTES],
                                   const char *req_json)
{
    size_t json_len = strlen(req_json);
    if (!json_len || json_len > FJ_SVC_REQUEST_MAX - FJ_SVC_MAC_BYTES) return false;
    uint8_t frame[FJ_SVC_REQUEST_MAX];
    zcl_fj_svc_sign_request(frame, key, nonce, req_json, json_len);
    bool wrote = zcl_fj_svc_write_frame(fd, FJ_SVC_FRAME_REQUEST, frame,
                                        FJ_SVC_MAC_BYTES + json_len, FJ_SVC_HANDSHAKE_MS);
    memory_cleanse(frame, FJ_SVC_MAC_BYTES);
    return wrote;
}

bool zcl_fj_svc_resp_is_ok(const char *resp_buf, size_t resp_len)
{
    struct json_value parsed;
    json_init(&parsed);
    bool ok = json_read(&parsed, resp_buf, resp_len);
    const struct json_value *v = ok ? json_get(&parsed, "ok") : NULL;
    bool res = v && v->type == JSON_BOOL && json_get_bool(v);
    json_free(&parsed);
    return res;
}

static bool fj_svc_rpc_args_ok(int fd, const uint8_t *key, const char *req_json,
                               const char *resp_buf, size_t resp_cap,
                               int timeout_ms)
{
    return fd >= 0 && key && req_json && resp_buf && resp_cap >= 2u && timeout_ms > 0;
}

static bool fj_svc_read_challenge(int fd, uint8_t nonce[FJ_SVC_NONCE_BYTES])
{
    uint8_t type = 0;
    size_t len = 0;
    return zcl_fj_svc_read_frame(fd, &type, nonce, FJ_SVC_NONCE_BYTES, &len,
                                 FJ_SVC_HANDSHAKE_MS) &&
           type == FJ_SVC_FRAME_CHALLENGE && len == FJ_SVC_NONCE_BYTES;
}

int zcl_fj_svc_client_rpc_fd(int fd, const uint8_t key[FJ_SVC_KEY_BYTES],
                             const char *req_json, char *resp_buf,
                             size_t resp_cap, int timeout_ms, bool *timed_out)
{
    if (timed_out) *timed_out = false;
    if (resp_buf && resp_cap) resp_buf[0] = '\0';
    if (!fj_svc_rpc_args_ok(fd, key, req_json, resp_buf, resp_cap, timeout_ms))
        return -1;
    uint8_t nonce[FJ_SVC_NONCE_BYTES];
    if (!fj_svc_read_challenge(fd, nonce) ||
        !fj_svc_send_signed_req(fd, key, nonce, req_json))
        return -1;
    uint8_t type = 0;
    size_t resp_len = 0;
    if (!zcl_fj_svc_read_frame(fd, &type, (uint8_t *)resp_buf, resp_cap - 1u,
                               &resp_len, timeout_ms)) {
        if (timed_out) *timed_out = true;
        return -1;
    }
    if (type != FJ_SVC_FRAME_RESPONSE || !resp_len) return -1;
    resp_buf[resp_len] = '\0';
    return zcl_fj_svc_resp_is_ok(resp_buf, resp_len) ? 0 : 1;
}
