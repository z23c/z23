/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Per-lead key identity verification checks for the terminal hub, run from
 * test_mesh_terminal_hub. Verifies server-authoritative lead names,
 * fail-closed name binding, empty client name resolution, and single-key
 * name_verified=0 parity. */

#define _GNU_SOURCE

#include "test/test_core.h"
#include "session/mesh_terminal_hub.h"

#include <stdio.h>
#include <string.h>

#if defined(__linux__)

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int lead_check(int failures, bool ok, const char *label)
{
    printf("  %s... %s\n", label, ok ? "OK" : "FAIL");
    return failures + (ok ? 0 : 1);
}

static int64_t lead_now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static void lead_key_fill(uint8_t key[MESH_TERMINAL_HUB_KEY_BYTES], uint8_t seed)
{
    for (size_t i = 0; i < MESH_TERMINAL_HUB_KEY_BYTES; i++)
        key[i] = (uint8_t)(seed + i * 11u);
}

static void lead_serve_cfg(struct mesh_terminal_hub_serve_cfg *cfg,
                           const char *fbsh, const char *dir, uint8_t seed)
{
    memset(cfg, 0, sizeof(*cfg));
    lead_key_fill(cfg->key, seed);
    cfg->shell_path = fbsh;
    cfg->workdir = dir;
    cfg->max_bytes_in = 1u << 20;
    cfg->max_bytes_out = 1u << 20;
    cfg->lifetime_seconds = 30;
    cfg->idle_seconds = 15;
    cfg->stop_fd = -1;
}

static bool lead_send(int fd, uint8_t type, const void *payload, size_t len)
{
    uint8_t f[MESH_TERMINAL_HUB_FRAME_MAX];
    if (len)
        memcpy(f + 3, payload, len);
    size_t total = mesh_terminal_hub_frame_seal(f, type, len);
    return total && send(fd, f, total, MSG_NOSIGNAL) == (ssize_t)total;
}

static bool lead_frame(int fd, uint8_t *type, uint8_t *payload, size_t *len)
{
    uint8_t buf[MESH_TERMINAL_HUB_FRAME_MAX];
    size_t have = 0, want = 3;
    int64_t deadline = lead_now_us() + 3000000;
    while (have < want) {
        int64_t left = (deadline - lead_now_us()) / 1000;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (left < 0 || poll(&p, 1, (int)left) <= 0)
            return false;
        ssize_t r = read(fd, buf + have, want - have);
        if (r <= 0)
            return false;
        have += (size_t)r;
        if (have == 3 && want == 3) {
            if (!mesh_terminal_hub_frame_header(buf, 3, type, len))
                return false;
            want = 3 + *len;
        }
    }
    memcpy(payload, buf + 3, *len);
    return true;
}

static bool lead_handshake_client(int fd,
                                  const uint8_t key[MESH_TERMINAL_HUB_KEY_BYTES],
                                  const char *claimed_name,
                                  int *frame_type, int *refusal)
{
    uint8_t type = 0, payload[MESH_TERMINAL_HUB_PAYLOAD_MAX], hello[256];
    size_t len = 0;
    if (!lead_frame(fd, &type, payload, &len) ||
        type != MESH_TERMINAL_HUB_CHALLENGE || len != 33) {
        *frame_type = -1;
        *refusal = 0;
        return false;
    }
    struct mesh_terminal_hub_request rq = {
        .cols = 80, .rows = 24, .name = claimed_name
    };
    size_t n = mesh_terminal_hub_hello_build(hello, key, payload + 1, &rq);
    if (n == 0 || !lead_send(fd, MESH_TERMINAL_HUB_HELLO, hello, n) ||
        !lead_frame(fd, &type, payload, &len)) {
        *frame_type = -1;
        *refusal = 0;
        return false;
    }
    *frame_type = (int)type;
    *refusal = (type == MESH_TERMINAL_HUB_REFUSE && len == 1) ? payload[0] : 0;
    if (type == MESH_TERMINAL_HUB_READY) {
        uint8_t close_reason = 0;
        (void)lead_send(fd, MESH_TERMINAL_HUB_CLOSE, &close_reason, 1);
    }
    return true;
}

static bool lead_run_session(const struct mesh_terminal_hub_serve_cfg *cfg,
                             const uint8_t key[MESH_TERMINAL_HUB_KEY_BYTES],
                             const char *claimed_name,
                             int *frame_type, int *refusal,
                             struct mesh_terminal_hub_report *report,
                             char *audit, size_t audit_cap)
{
    int sv[2], rp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
        return false;
    if (pipe2(rp, O_CLOEXEC) != 0) {
        close(sv[0]);
        close(sv[1]);
        return false;
    }
    pid_t pid = fork();
    if (pid == 0) {
        struct mesh_terminal_hub_report r;
        close(sv[0]);
        close(rp[0]);
        mesh_terminal_hub_serve_fd(sv[1], cfg, &r);
        ssize_t w = write(rp[1], &r, sizeof r);
        _exit(w == (ssize_t)sizeof r ? 0 : 1);
    }
    close(sv[1]);
    close(rp[1]);
    bool ok = pid > 0 && lead_handshake_client(sv[0], key, claimed_name,
                                               frame_type, refusal);
    close(sv[0]);
    ssize_t got = read(rp[0], report, sizeof *report);
    close(rp[0]);
    int status = 0;
    bool reaped = pid > 0 && waitpid(pid, &status, 0) == pid &&
                  WIFEXITED(status) && got == (ssize_t)sizeof *report;
    if (reaped)
        (void)mesh_terminal_hub_audit_line(audit, audit_cap, report);
    return ok && reaped;
}

static int lead_audit_line_cases(void)
{
    int failures = 0;
    char line[768];
    struct mesh_terminal_hub_report r;

    memset(&r, 0, sizeof r);
    r.admitted = true;
    r.name_verified = true;
    r.exit_code = 0;
    r.reason = MESH_TERMINAL_CLOSE_WORKER_EXITED;
    snprintf(r.name, sizeof r.name, "lead.beta");
    snprintf(r.exec, sizeof r.exec, "-");
    (void)mesh_terminal_hub_audit_line(line, sizeof line, &r);
    failures = lead_check(failures,
        strstr(line, "admitted=1") != NULL &&
        strstr(line, "name=lead.beta name_verified=1") != NULL,
        "audit line: admitted + name_verified emits name_verified=1");

    r.admitted = false;
    r.refusal = MESH_TERMINAL_HUB_REFUSE_CONFINEMENT;
    (void)mesh_terminal_hub_audit_line(line, sizeof line, &r);
    failures = lead_check(failures,
        strstr(line, "admitted=0 refusal=confinement") != NULL &&
        strstr(line, "name_verified=0") != NULL,
        "audit line: refused connection emits name_verified=0 even if name_verified was set");

    r.admitted = true;
    r.refusal = 0;
    r.name_verified = false;
    snprintf(r.name, sizeof r.name, "unverified.lead");
    (void)mesh_terminal_hub_audit_line(line, sizeof line, &r);
    failures = lead_check(failures,
        strstr(line, "admitted=1") != NULL &&
        strstr(line, "name=unverified.lead name_verified=0") != NULL,
        "audit line: admitted without name_verified emits name_verified=0");
    return failures;
}

static int lead_expect_ready(int failures,
                             const struct mesh_terminal_hub_serve_cfg *cfg,
                             const uint8_t key[MESH_TERMINAL_HUB_KEY_BYTES],
                             const char *claimed, const char *want_name,
                             bool want_verified, const char *label)
{
    int ftype = 0, refusal = 0;
    struct mesh_terminal_hub_report r;
    char audit[768], needle[128];
    bool ok = lead_run_session(cfg, key, claimed, &ftype, &refusal,
                               &r, audit, sizeof audit);
    snprintf(needle, sizeof needle, "name=%s name_verified=%u",
             want_name, want_verified ? 1u : 0u);
    bool pass = ok && ftype == MESH_TERMINAL_HUB_READY && r.admitted &&
                r.name_verified == want_verified &&
                strcmp(r.name, want_name) == 0 &&
                strstr(audit, "admitted=1") != NULL &&
                strstr(audit, needle) != NULL;
    if (!pass)
        printf("  diag %s: ok=%d ftype=%d refusal=%d admitted=%d name=%s verified=%d audit=%s\n",
               want_name, ok, ftype, refusal, r.admitted, r.name, r.name_verified, audit);
    return lead_check(failures, pass, label);
}

static int lead_verified_cases(const char *fbsh, const char *dir)
{
    int failures = 0, ftype = 0, refusal = 0;
    struct mesh_terminal_hub_serve_cfg cfg;
    struct mesh_terminal_hub_report r;
    char audit[768];
    struct mesh_terminal_hub_lead_key leads[2];
    memset(leads, 0, sizeof leads);
    snprintf(leads[0].name, sizeof leads[0].name, "lead.alpha");
    lead_key_fill(leads[0].key, 31);
    snprintf(leads[1].name, sizeof leads[1].name, "lead.beta");
    lead_key_fill(leads[1].key, 47);

    lead_serve_cfg(&cfg, fbsh, dir, 19);
    cfg.lead_keys = leads;
    cfg.lead_key_count = 2;

    failures = lead_expect_ready(failures, &cfg, leads[1].key, "lead.beta",
        "lead.beta", true,
        "per-lead key: matching lead authenticates with name=<lead> name_verified=1");

    bool ok = lead_run_session(&cfg, leads[1].key, "lead.alpha", &ftype, &refusal,
                               &r, audit, sizeof audit);
    failures = lead_check(failures,
        ok && ftype == MESH_TERMINAL_HUB_REFUSE &&
        refusal == MESH_TERMINAL_HUB_REFUSE_AUTH &&
        !r.admitted && !r.name_verified &&
        strstr(audit, "admitted=0 refusal=auth") != NULL &&
        strstr(audit, "name_verified=0") != NULL,
        "per-lead key: mismatched --name refused with AUTH and admitted=0 name_verified=0");

    failures = lead_expect_ready(failures, &cfg, leads[0].key, "",
        "lead.alpha", true,
        "per-lead key: empty client --name resolves to authoritative name=<lead> name_verified=1");

    lead_serve_cfg(&cfg, fbsh, dir, 61);
    failures = lead_expect_ready(failures, &cfg, cfg.key, "unverified.lead",
        "unverified.lead", false,
        "single-key mode: continues emitting name_verified=0");
    return failures;
}

static int lead_fail_closed_cases(const char *fbsh, const char *dir)
{
    int failures = 0, ftype = 0, refusal = 0;
    struct mesh_terminal_hub_serve_cfg cfg;
    struct mesh_terminal_hub_report r;
    char audit[768];
    struct mesh_terminal_hub_lead_key dup[2];
    memset(dup, 0, sizeof dup);
    snprintf(dup[0].name, sizeof dup[0].name, "lead.one");
    snprintf(dup[1].name, sizeof dup[1].name, "lead.two");
    lead_key_fill(dup[0].key, 83);
    lead_key_fill(dup[1].key, 83);

    lead_serve_cfg(&cfg, fbsh, dir, 19);
    cfg.lead_keys = dup;
    cfg.lead_key_count = 2;
    bool ok = lead_run_session(&cfg, dup[0].key, "lead.one", &ftype, &refusal,
                               &r, audit, sizeof audit);
    failures = lead_check(failures,
        ok && ftype == MESH_TERMINAL_HUB_REFUSE &&
        refusal == MESH_TERMINAL_HUB_REFUSE_AUTH &&
        !r.admitted && strstr(audit, "name_verified=0") != NULL,
        "per-lead key: duplicate key table fails closed with AUTH");

    cfg.lead_key_count = MESH_TERMINAL_HUB_LEAD_KEYS_MAX + 1u;
    ok = lead_run_session(&cfg, dup[0].key, "lead.one", &ftype, &refusal,
                          &r, audit, sizeof audit);
    failures = lead_check(failures,
        ok && ftype == MESH_TERMINAL_HUB_REFUSE &&
        refusal == MESH_TERMINAL_HUB_REFUSE_AUTH &&
        !r.admitted && strstr(audit, "name_verified=0") != NULL,
        "per-lead key: over-cap lead_key_count fails closed with AUTH");
    return failures;
}

int test_mesh_terminal_hub_lead_checks(const char *fbsh, const char *dir);
int test_mesh_terminal_hub_lead_checks(const char *fbsh, const char *dir)
{
    return lead_audit_line_cases() + lead_verified_cases(fbsh, dir) +
           lead_fail_closed_cases(fbsh, dir);
}

#else /* __linux__ */

int test_mesh_terminal_hub_lead_checks(const char *fbsh, const char *dir);
int test_mesh_terminal_hub_lead_checks(const char *fbsh, const char *dir)
{
    (void)fbsh;
    (void)dir;
    return 0;
}

#endif
