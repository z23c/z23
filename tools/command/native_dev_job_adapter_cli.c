/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: CLI entry (`z23-dev dev fleet job serve`), loopback listener loop,
 * and zero-SSH PSK device-host tunnel client launcher for the typed job adapter. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "native_dev_job_adapter.h"
#include "base/cleanse.h"
#include "platform/clock.h"
#include "session/mesh_terminal_hub.h"
#include "util/log_macros.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static int64_t fj_svc_cli_now_ms(void)
{
    return clock_now_monotonic_ns() / 1000000;
}

#if !defined(_WIN32)
static volatile sig_atomic_t g_fj_svc_stop = 0;

static void fj_svc_on_signal(int sig)
{
    (void)sig;
    g_fj_svc_stop = 1;
}

static bool fj_svc_reap_child(pid_t pid)
{
    if (pid <= 0) return true;
    (void)kill(pid, SIGHUP);
    int64_t deadline = fj_svc_cli_now_ms() + 500;
    for (;;) {
        int st = 0;
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) return true;
        if (r < 0 && errno != EINTR) return false;
        if (fj_svc_cli_now_ms() >= deadline) break;
        (void)poll(NULL, 0, 10);
    }
    (void)kill(pid, SIGKILL);
    for (;;) {
        int st = 0;
        pid_t r = waitpid(pid, &st, 0);
        if (r == pid) return true;
        if (r < 0 && errno != EINTR) return false;
    }
}

static pid_t fj_svc_spawn_tunnel_client(const char *carrier, const char *route_file,
                                        int *fd_out)
{
    *fd_out = -1;
    char arg[1100];
    int n = snprintf(arg, sizeof arg, "--input-file=%s", route_file);
    struct stat st;
    if (n <= 0 || (size_t)n >= sizeof arg || stat(route_file, &st) != 0 ||
        !S_ISREG(st.st_mode))
        return -1;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    if (pid == 0) {
        close(sv[0]);
        int devnull = open("/dev/null", O_WRONLY);
        if (dup2(sv[1], 0) < 0 || dup2(sv[1], 1) < 0) _exit(127);
        if (devnull >= 0) {
            (void)dup2(devnull, 2);
            close(devnull);
        }
        close(sv[1]);
        char *const argv[] = {
            (char *)"z23", (char *)"ops", (char *)"mesh", (char *)"device",
            (char *)"host", (char *)"client", arg, NULL
        };
        execv(carrier, argv);
        _exit(127);
    }
    close(sv[1]);
    *fd_out = sv[0];
    return pid;
}
#endif

int zcl_fj_svc_tunnel_rpc(const char *carrier, const char *route_file,
                          const char *key_file, const char *req_json,
                          char *resp_buf, size_t resp_cap, int timeout_ms,
                          bool *timed_out)
{
    if (timed_out) *timed_out = false;
    if (resp_buf && resp_cap) resp_buf[0] = '\0';
#if defined(_WIN32)
    (void)carrier;
    return zcl_fj_svc_windows_rpc(route_file, key_file, req_json, resp_buf,
                                  resp_cap, timeout_ms, timed_out);
#else
    uint8_t key[FJ_SVC_KEY_BYTES];
    char why[128] = {0};
    if (!carrier || !route_file || !key_file ||
        !mesh_terminal_hub_key_load(key_file, key, why, sizeof why)) {
        return -1;
    }
    int fd = -1;
    pid_t pid = fj_svc_spawn_tunnel_client(carrier, route_file, &fd);
    if (pid <= 0 || fd < 0) {
        memory_cleanse(key, sizeof key);
        return -1;
    }
    int rc = zcl_fj_svc_client_rpc_fd(fd, key, req_json, resp_buf, resp_cap,
                                      timeout_ms, timed_out);
    memory_cleanse(key, sizeof key);
    close(fd);
    (void)fj_svc_reap_child(pid);
    return rc;
#endif
}

static bool fj_svc_resp_is_running(const char *resp_buf)
{
    if (!resp_buf || !*resp_buf) return false;
    struct json_value root;
    json_init(&root);
    bool parsed = json_read(&root, resp_buf, strlen(resp_buf));
    const struct json_value *ok = parsed ? json_get(&root, "ok") : NULL;
    const struct json_value *data = parsed ? json_get(&root, "data") : NULL;
    const char *state = data ? json_get_str(json_get(data, "state")) : NULL;
    bool running = ok && ok->type == JSON_BOOL && json_get_bool(ok) &&
                   state && strcmp(state, "running") == 0;
    json_free(&root);
    return running;
}
static int fj_svc_wait_slice_rpc(const char *carrier, const char *route_file,
                                 const char *key_file, const char *job_id,
                                 int64_t rem_ms, char *resp_buf,
                                 size_t resp_cap, bool *timed_out)
{
    int64_t rem_s = 1 + (rem_ms - 1) / 1000;
    int64_t slice_s = rem_s > FJ_SVC_WAIT_SLICE_MAX_S ? FJ_SVC_WAIT_SLICE_MAX_S : rem_s;
    int64_t slice_timeout_ms = slice_s * 1000 + 2000;
    if (slice_timeout_ms > 30000) slice_timeout_ms = 30000;
    char slice_json[192];
    int n = snprintf(slice_json, sizeof slice_json,
                     "{\"operation\":\"wait\",\"job_id\":\"%s\",\"timeout_s\":%lld}",
                     job_id, (long long)slice_s);
    if (n <= 0 || (size_t)n >= sizeof slice_json) return -1;
    return zcl_fj_svc_tunnel_rpc(carrier, route_file, key_file, slice_json,
                                 resp_buf, resp_cap, (int)slice_timeout_ms, timed_out);
}

static void fj_svc_wait_pause(void)
{
#if defined(_WIN32)
    Sleep(200);
#else
    (void)poll(NULL, 0, 200);
#endif
}

static int64_t fj_svc_wait_deadline(int64_t total_timeout_s)
{
    int64_t budget_s = total_timeout_s > 0 ? total_timeout_s : 1;
    int64_t start = fj_svc_cli_now_ms();
    return budget_s > (INT64_MAX - start) / 1000 ? INT64_MAX : start + budget_s * 1000;
}

static bool fj_svc_wait_retry_ready(int rc, const bool *timed_out, const char *resp_buf,
                                    int64_t slice_start, int64_t deadline)
{
    if (rc != 0 || (timed_out && *timed_out) || !fj_svc_resp_is_running(resp_buf))
        return false;
    int64_t after = fj_svc_cli_now_ms();
    if (after >= deadline) return false;
    if (after - slice_start < 200) {
        fj_svc_wait_pause();
        if (fj_svc_cli_now_ms() >= deadline) return false;
    }
    return true;
}

int zcl_fj_svc_tunnel_wait_rpc(const char *carrier, const char *route_file,
                               const char *key_file, const char *job_id,
                               int64_t total_timeout_s, char *resp_buf,
                               size_t resp_cap, bool *timed_out)
{
    if (timed_out) *timed_out = false;
    if (resp_buf && resp_cap) resp_buf[0] = '\0';
    if (!job_id || !*job_id) return -1;
    int64_t deadline = fj_svc_wait_deadline(total_timeout_s);
    int rc = -1;
    for (;;) {
        int64_t now = fj_svc_cli_now_ms();
        int64_t rem_ms = deadline - now;
        if (rem_ms <= 0) return rc;
        rc = fj_svc_wait_slice_rpc(carrier, route_file, key_file, job_id,
                                   rem_ms, resp_buf, resp_cap, timed_out);
        if (!fj_svc_wait_retry_ready(rc, timed_out, resp_buf, now, deadline))
            return rc;
    }
}

#if !defined(_WIN32)
struct fj_svc_cli_opts {
    bool init_key;
    char key_file[1024];
    char peer_specs[FJ_SVC_MAX_PEERS][1100];
    size_t peer_spec_count;
    char repo[1024];
    char audit_file[1024];
    uint16_t listen_port;
    unsigned max_active;
    uint64_t max_sessions;
    uint64_t lifetime_s;
};

static bool fj_svc_parse_u64(const char *s, uint64_t min_v, uint64_t max_v, uint64_t *out)
{
    if (!s || !*s || s[strspn(s, "0123456789")]) return false;
    errno = 0;
    unsigned long long v = strtoull(s, NULL, 10);
    if (errno || v < min_v || v > max_v) return false;
    *out = (uint64_t)v;
    return true;
}

static bool fj_svc_peer_id_ok(const char *id)
{
    size_t n = id ? strlen(id) : 0;
    if (!n || n > 32u) return false;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)id[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static bool fj_svc_parse_flag(const char *w, struct fj_svc_cli_opts *o)
{
    uint64_t v = 0;
    if (!strcmp(w, "--init-key")) { o->init_key = true; return true; }
    if (!strncmp(w, "--key_file=", 11))
        return snprintf(o->key_file, sizeof o->key_file, "%s", w + 11) < (int)sizeof o->key_file;
    if (!strncmp(w, "--peer_key=", 11)) {
        if (o->peer_spec_count >= FJ_SVC_MAX_PEERS) return false;
        char *dst = o->peer_specs[o->peer_spec_count++];
        return snprintf(dst, 1100, "%s", w + 11) < 1100;
    }
    if (!strncmp(w, "--repo=", 7))
        return snprintf(o->repo, sizeof o->repo, "%s", w + 7) < (int)sizeof o->repo;
    if (!strncmp(w, "--audit_file=", 13))
        return snprintf(o->audit_file, sizeof o->audit_file, "%s", w + 13) < (int)sizeof o->audit_file;
    if (!strncmp(w, "--listen_port=", 14) && fj_svc_parse_u64(w + 14, 0, 65535, &v)) {
        o->listen_port = (uint16_t)v;
        return true;
    }
    if (!strncmp(w, "--max_active=", 13) && fj_svc_parse_u64(w + 13, 1, FJ_SVC_ACTIVE_CAP, &v)) {
        o->max_active = (unsigned)v;
        return true;
    }
    if (!strncmp(w, "--max_sessions=", 15) && fj_svc_parse_u64(w + 15, 0, 100000, &v)) {
        o->max_sessions = v;
        return true;
    }
    if (!strncmp(w, "--lifetime_s=", 13) && fj_svc_parse_u64(w + 13, 1, 86400, &v)) {
        o->lifetime_s = v;
        return true;
    }
    return false;
}

static bool fj_svc_add_peer(struct fj_svc_state *st, const char *id, const char *path)
{
    if (st->peer_count >= FJ_SVC_MAX_PEERS) return false;
    struct fj_svc_peer *p = &st->peers[st->peer_count];
    char why[128] = {0};
    if (!mesh_terminal_hub_key_load(path, p->key, why, sizeof why)) {
        fprintf(stderr, "z23-dev: refused: KEY_INVALID: %s\n", why);
        return false;
    }
    if (id && *id) {
        if (!fj_svc_peer_id_ok(id)) {
            memory_cleanse(p->key, sizeof p->key);
            fprintf(stderr, "z23-dev: refused: INVALID_PEER_ID\n");
            return false;
        }
        (void)snprintf(p->id, sizeof p->id, "%s", id);
    } else {
        mesh_terminal_hub_key_fingerprint(p->key, p->id);
    }
    for (size_t i = 0; i < st->peer_count; ++i) {
        if (!strcmp(st->peers[i].id, p->id)) {
            memory_cleanse(p->key, sizeof p->key);
            fprintf(stderr, "z23-dev: refused: DUPLICATE_PEER_ID\n");
            return false;
        }
    }
    st->peer_count++;
    return true;
}

static bool fj_svc_load_peers(struct fj_svc_state *st, const struct fj_svc_cli_opts *o)
{
    if (o->key_file[0] && !fj_svc_add_peer(st, NULL, o->key_file)) return false;
    for (size_t i = 0; i < o->peer_spec_count; ++i) {
        const char *colon = strchr(o->peer_specs[i], ':');
        if (!colon || colon == o->peer_specs[i] || !colon[1]) {
            fprintf(stderr, "z23-dev: refused: INVALID_PEER_KEY_SPEC\n");
            return false;
        }
        char id[33];
        size_t id_len = (size_t)(colon - o->peer_specs[i]);
        if (id_len >= sizeof id) return false;
        memcpy(id, o->peer_specs[i], id_len);
        id[id_len] = '\0';
        if (!fj_svc_add_peer(st, id, colon + 1)) return false;
    }
    return st->peer_count > 0;
}

static int fj_svc_bind_loopback(uint16_t port, uint16_t *bound_port)
{
    *bound_port = 0;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    socklen_t slen = sizeof addr;
    if (getsockname(fd, (struct sockaddr *)&addr, &slen) != 0) {
        close(fd);
        return -1;
    }
    *bound_port = ntohs(addr.sin_port);
    return fd;
}

static int fj_svc_run_loop(struct fj_svc_state *st, const struct fj_svc_cli_opts *o)
{
    uint16_t port = 0;
    int lfd = fj_svc_bind_loopback(o->listen_port, &port);
    if (lfd < 0) {
        fprintf(stderr, "z23-dev: refused: LISTEN_FAILED\n");
        return 1;
    }
    g_fj_svc_stop = 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = fj_svc_on_signal;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)signal(SIGPIPE, SIG_IGN);
    fprintf(stderr,
            "event=JOB_SVC_LISTENING listen_port=%u peers=%zu max_active=%u wait_slice_max_s=%u repo=%s\n",
            (unsigned)port, st->peer_count, st->max_active,
            (unsigned)FJ_SVC_WAIT_SLICE_MAX_S, st->repo);
    fflush(stderr);
    int64_t deadline = fj_svc_cli_now_ms() + (int64_t)o->lifetime_s * 1000;
    while (!g_fj_svc_stop) {
        if (o->max_sessions && st->sessions_total >= o->max_sessions) break;
        int64_t rem = deadline - fj_svc_cli_now_ms();
        if (rem <= 0) break;
        int wait_ms = rem > 250 ? 250 : (int)rem;
        struct pollfd pfd = {.fd = lfd, .events = POLLIN};
        int pr = poll(&pfd, 1, wait_ms);
        if (pr <= 0) continue;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;
        int one = 1;
        (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        (void)zcl_fj_svc_handle_conn(st, cfd);
        close(cfd);
    }
    close(lfd);
    size_t cleaned = zcl_fj_svc_cleanup_all(st);
    fprintf(stderr,
            "event=JOB_SVC_TERMINAL sessions=%llu auth_refused=%llu owner_refused=%llu capacity_refused=%llu cancelled_on_exit=%zu\n",
            (unsigned long long)st->sessions_total, (unsigned long long)st->auth_refused,
            (unsigned long long)st->owner_refused, (unsigned long long)st->capacity_refused,
            cleaned);
    fflush(stderr);
    return 0;
}

static int fj_svc_cli_run(const char *const *words, size_t start, size_t count)
{
    struct fj_svc_cli_opts o;
    memset(&o, 0, sizeof o);
    o.max_active = FJ_SVC_DEFAULT_ACTIVE;
    o.lifetime_s = 3600;
    for (size_t i = start; i < count; ++i) {
        if (!fj_svc_parse_flag(words[i], &o)) {
            fprintf(stderr, "z23-dev: refused: INVALID_ARGUMENTS: usage: z23-dev dev fleet job serve --init-key --key_file=<path> | --key_file=<path> [--peer_key=id:path] --repo=<abs dir> --listen_port=<N> [--audit_file=<path>] [--max_active=N] [--max_sessions=N] [--lifetime_s=N]\n");
            return 2;
        }
    }
    if (o.init_key) {
        char fp[MESH_TERMINAL_HUB_FINGERPRINT_HEX + 1] = {0};
        char why[128] = {0};
        if (!o.key_file[0] || !mesh_terminal_hub_key_init(o.key_file, fp, why, sizeof why)) {
            fprintf(stderr, "z23-dev: refused: KEY_INIT_FAILED: %s\n", why[0] ? why : "key_file required");
            return 2;
        }
        fprintf(stderr, "event=JOB_SVC_KEY_CREATED key_fingerprint=%s path=%s\n", fp, o.key_file);
        return 0;
    }
    char canon[PATH_MAX];
    if (!o.repo[0] || !realpath(o.repo, canon)) {
        fprintf(stderr, "z23-dev: refused: INVALID_REPO\n");
        return 2;
    }
    struct fj_svc_state st;
    memset(&st, 0, sizeof st);
    (void)snprintf(st.repo, sizeof st.repo, "%s", canon);
    (void)snprintf(st.audit_file, sizeof st.audit_file, "%s", o.audit_file);
    st.max_active = o.max_active;
    int rc = 2;
    if (fj_svc_load_peers(&st, &o)) rc = fj_svc_run_loop(&st, &o);
    for (size_t i = 0; i < st.peer_count; ++i)
        memory_cleanse(st.peers[i].key, sizeof st.peers[i].key);
    return rc;
}
#endif

bool zcl_native_dev_job_adapter_try_serve(const char *const *words,
                                            size_t count, size_t consumed,
                                            int *rc)
{
    if (!words || !rc || consumed >= count || strcmp(words[consumed], "serve") != 0)
        return false;
#if defined(_WIN32)
    fprintf(stderr, "z23-dev: refused: UNSUPPORTED_PLATFORM\n");
    *rc = 2;
    return true;
#else
    *rc = fj_svc_cli_run(words, consumed + 1u, count);
    return true;
#endif
}
