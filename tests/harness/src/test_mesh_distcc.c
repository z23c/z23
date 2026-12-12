/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: unit and integration tests for distributed C23 compilation
 * wire framing, earliest-completion offload scheduler, quarantine table,
 * ZCC_VERIFIED guard, and "c23cc" mesh stream service. */

#include "test/test_core.h"

#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "config/boot_internal.h"
#include "config/mesh_distcc.h"
#include "crypto/sha256.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "vcs/dist_compile_wire.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <dirent.h>
#include <errno.h>
#include <sys/file.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

extern int mesh_distcc_test_service_cases(void);
extern int mesh_distcc_test_ipc_cases(void);
extern int mesh_distcc_test_ipc_hardening_cases(void);

static int distcc_test_wire_req(void)
{
    int failures = 0;
    TEST("mesh_distcc wire: req encode/decode roundtrip and tamper refusals") {
        static const char k_flags[] = "-std=c23\n-O2\n";
        static const char k_tu[] = "int main(void) { return 0; }\n";
        struct vcs_dist_wire_req req;
        memset(&req, 0, sizeof(req));
        req.version = VCS_DIST_WIRE_VERSION;
        memset(req.toolchain_fp, 0x42, 32);
        req.flags_len = (uint32_t)strlen(k_flags);
        req.preproc_len = (uint32_t)strlen(k_tu);
        req.flags_bytes = (const uint8_t *)k_flags;
        req.preproc_bytes = (const uint8_t *)k_tu;

        uint8_t buf[512];
        size_t len = 0;
        ASSERT(vcs_dist_wire_req_encode(&req, buf, sizeof(buf), &len));
        ASSERT_EQ(len, VCS_DIST_WIRE_REQ_HDR_LEN + req.flags_len + req.preproc_len);

        struct vcs_dist_wire_req dec;
        ASSERT(vcs_dist_wire_req_decode(buf, len, &dec));
        ASSERT_EQ(dec.version, (uint32_t)VCS_DIST_WIRE_VERSION);
        ASSERT_EQ(dec.flags_len, req.flags_len);
        ASSERT_EQ(dec.preproc_len, req.preproc_len);
        ASSERT(memcmp(dec.toolchain_fp, req.toolchain_fp, 32) == 0);
        ASSERT(memcmp(dec.flags_bytes, k_flags, req.flags_len) == 0);
        ASSERT(memcmp(dec.preproc_bytes, k_tu, req.preproc_len) == 0);

        /* Truncated and trailing bytes refused. */
        ASSERT(!vcs_dist_wire_req_decode(buf, len - 1u, &dec));
        buf[len] = 0;
        ASSERT(!vcs_dist_wire_req_decode(buf, len + 1u, &dec));

        /* Payload tamper fails SHA3 check. */
        buf[len - 1u] ^= 0x01;
        ASSERT(!vcs_dist_wire_req_decode(buf, len, &dec));
        buf[len - 1u] ^= 0x01;

        /* Bad magic and bad version refused. */
        buf[0] ^= 0xff;
        ASSERT(!vcs_dist_wire_req_decode(buf, len, &dec));
        buf[0] ^= 0xff;
        zcl_write_u32_le(buf + 8, 99u);
        ASSERT(!vcs_dist_wire_req_decode(buf, len, &dec));
        zcl_write_u32_le(buf + 8, VCS_DIST_WIRE_VERSION);

        /* Oversized caps refused by peek and size helpers. */
        ASSERT_EQ(vcs_dist_wire_req_encoded_size(VCS_DIST_WIRE_MAX_FLAGS + 1u, 1u),
                  (size_t)0);
        ASSERT_EQ(vcs_dist_wire_req_encoded_size(1u, VCS_DIST_WIRE_MAX_PREPROC + 1u),
                  (size_t)0);
        zcl_write_u32_le(buf + 16, VCS_DIST_WIRE_MAX_PREPROC + 1u);
        size_t total = 0;
        enum vcs_dist_wire_status err = VCS_DIST_STATUS_OK;
        ASSERT(!vcs_dist_wire_req_peek_total(buf, sizeof(buf), &total, &err));
        ASSERT_EQ(err, VCS_DIST_STATUS_OVERSIZED);
        PASS();
    }
_test_next:
    return failures;
}

static int distcc_test_wire_incompressible(void)
{
    int failures = 0;
    TEST("mesh_distcc wire: an incompressible TU falls back to raw v2") {
        const uint8_t tu[] = ";;;;\n";
        struct vcs_dist_wire_req req = {
            .preproc_bytes = tu, .preproc_len = sizeof(tu) - 1u,
        };
        uint8_t wire[VCS_DIST_WIRE_MESH_HDR_LEN + sizeof(tu) - 1u];
        size_t len = 0;
        struct vcs_dist_wire_mesh_req decoded;
        ASSERT(vcs_dist_wire_mesh_req_encode(&req, VCS_DIST_REQ_ZLIB,
                                            wire, sizeof(wire), &len));
        ASSERT_EQ(len, sizeof(wire));
        ASSERT(vcs_dist_wire_mesh_req_decode(wire, len, &decoded));
        ASSERT_EQ(decoded.mode, VCS_DIST_REQ_RAW);
        ASSERT_EQ(decoded.req.version, (uint32_t)VCS_DIST_WIRE_MESH_VERSION);
        ASSERT_EQ(decoded.req.preproc_len, req.preproc_len);
        ASSERT(memcmp(decoded.req.preproc_bytes, tu, req.preproc_len) == 0);
        wire[len - 1u] ^= 1u;
        ASSERT(!vcs_dist_wire_mesh_req_decode(wire, len, &decoded));
        PASS();
    }
_test_next:
    return failures;
}

static int distcc_test_wire_resp(void)
{
    int failures = 0;
    TEST("mesh_distcc wire: resp encode/decode roundtrip and tamper refusals") {
        static const uint8_t k_obj[] = { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0 };
        static const char k_err[] = "warning: demo\n";
        struct vcs_dist_wire_resp resp;
        memset(&resp, 0, sizeof(resp));
        resp.version = VCS_DIST_WIRE_VERSION;
        resp.status = VCS_DIST_STATUS_OK;
        resp.exit_code = 0;
        resp.elapsed_ms = 123u;
        resp.confinement_mask = VCS_DIST_CONFINE_LANDLOCK | VCS_DIST_CONFINE_SECCOMP;
        resp.obj_len = (uint32_t)sizeof(k_obj);
        resp.stderr_len = (uint32_t)strlen(k_err);
        resp.obj_bytes = k_obj;
        resp.stderr_bytes = (const uint8_t *)k_err;
        memset(resp.worker_pubkey, 0xaa, 32);
        memset(resp.signature, 0xbb, 64);

        uint8_t buf[512];
        size_t len = 0;
        ASSERT(vcs_dist_wire_resp_encode(&resp, buf, sizeof(buf), &len));

        struct vcs_dist_wire_resp dec;
        ASSERT(vcs_dist_wire_resp_decode(buf, len, &dec));
        ASSERT_EQ(dec.status, (uint32_t)VCS_DIST_STATUS_OK);
        ASSERT_EQ(dec.elapsed_ms, UINT64_C(123));
        ASSERT_EQ(dec.confinement_mask, resp.confinement_mask);
        ASSERT_EQ(dec.obj_len, resp.obj_len);
        ASSERT_EQ(dec.stderr_len, resp.stderr_len);
        ASSERT(memcmp(dec.obj_bytes, k_obj, sizeof(k_obj)) == 0);
        ASSERT(memcmp(dec.stderr_bytes, k_err, resp.stderr_len) == 0);

        /* Tampered object bytes refused. */
        buf[VCS_DIST_WIRE_RESP_HDR_LEN] ^= 0x10;
        ASSERT(!vcs_dist_wire_resp_decode(buf, len, &dec));
        buf[VCS_DIST_WIRE_RESP_HDR_LEN] ^= 0x10;

        /* Truncated and bad magic refused. */
        ASSERT(!vcs_dist_wire_resp_decode(buf, len - 1u, &dec));
        buf[4] ^= 0x01;
        ASSERT(!vcs_dist_wire_resp_decode(buf, len, &dec));

        ASSERT_STR_EQ(vcs_dist_wire_status_string(VCS_DIST_STATUS_TOOLCHAIN_MISMATCH),
                      "toolchain_mismatch");
        ASSERT_STR_EQ(vcs_dist_wire_status_string(VCS_DIST_STATUS_DISALLOWED_FLAGS),
                      "disallowed_flags");
        ASSERT_STR_EQ(vcs_dist_wire_status_string(VCS_DIST_STATUS_OVERSIZED),
                      "oversized");
        PASS();
    }
_test_next:
    return failures;
}

static int distcc_test_scheduler_and_quarantine(void)
{
    int failures = 0;
    TEST("mesh_distcc sched: earliest-completion cost model and hysteresis") {
        struct vcs_dist_sched_est est;
        memset(&est, 0, sizeof(est));
        est.local_p50_ms = 600;
        est.local_p90_ms = 900;
        est.local_queue_ms = 400;   /* L = 1000 ms, margin = max(50, 200) = 200 */
        est.remote_p50_ms = 180;
        est.remote_p90_ms = 240;
        est.remote_queue_ms = 20;
        est.rtt_ms = 15;
        est.up_bps = 10u * 1000u * 1000u;   /* 10 MB/s -> 100 KB = 10 ms */
        est.down_bps = 10u * 1000u * 1000u; /* 10 MB/s -> 50 KB = 5 ms */
        est.verify_ms = 5;                  /* R = 235 ms; 235 + 200 < 1000 */
        ASSERT(vcs_dist_should_offload(&est, 100u * 1024u, 50u * 1024u));

        /* Local wins -> false. */
        est.local_p50_ms = 100;
        est.local_queue_ms = 0;
        ASSERT(!vcs_dist_should_offload(&est, 100u * 1024u, 50u * 1024u));

        /* Remote faster but inside 20% margin (L=1000, R=810, 810+200 >= 1000). */
        est.local_p50_ms = 1000;
        est.local_queue_ms = 0;
        est.remote_p50_ms = 770;
        ASSERT(!vcs_dist_should_offload(&est, 100u * 1024u, 50u * 1024u));

        /* Remote faster but inside 50ms floor (L=200, R=155 -> 205 >= 200). */
        est.local_p50_ms = 200;
        est.remote_p50_ms = 115;
        ASSERT(!vcs_dist_should_offload(&est, 100u * 1024u, 50u * 1024u));

        /* Quarantined peer stays local. */
        est.local_p50_ms = 1000;
        est.remote_p50_ms = 100;
        est.peer_quarantined = true;
        ASSERT(!vcs_dist_should_offload(&est, 100u * 1024u, 50u * 1024u));

        /* Oversized input stays local. */
        est.peer_quarantined = false;
        ASSERT(!vcs_dist_should_offload(&est, VCS_DIST_WIRE_MAX_PREPROC + 1u,
                                        4096u));
        PASS();
    }

    TEST("mesh_distcc quarantine: peer+toolchain mismatch tracking") {
        struct vcs_dist_quarantine_table tbl;
        vcs_dist_quarantine_init(&tbl);
        uint8_t p1[32], p2[32], fp1[32], fp2[32];
        memset(p1, 0x11, 32);
        memset(p2, 0x22, 32);
        memset(fp1, 0xa1, 32);
        memset(fp2, 0xb2, 32);
        ASSERT(!vcs_dist_quarantine_is_quarantined(&tbl, p1, fp1));
        ASSERT(vcs_dist_quarantine_record_mismatch(&tbl, p1, fp1));
        ASSERT(vcs_dist_quarantine_is_quarantined(&tbl, p1, fp1));
        ASSERT(!vcs_dist_quarantine_is_quarantined(&tbl, p2, fp1));
        ASSERT(!vcs_dist_quarantine_is_quarantined(&tbl, p1, fp2));
        vcs_dist_quarantine_clear(&tbl, p1, fp1);
        ASSERT(!vcs_dist_quarantine_is_quarantined(&tbl, p1, fp1));
        mesh_distcc_quarantine_reset();
        ASSERT(!mesh_distcc_peer_is_quarantined(p1, fp1));
        struct vcs_dist_wire_req req;
        memset(&req, 0, sizeof(req));
        req.version = VCS_DIST_WIRE_VERSION;
        memcpy(req.toolchain_fp, fp1, 32);
        struct mesh_distcc_remote_result res;
        ASSERT(!mesh_distcc_compile_remote(p1, &req, 100u, &res));
        mesh_distcc_remote_result_free(&res);
        PASS();
    }

    TEST("mesh_distcc shadow: size-bucketed observer splits remote compile vs net and evaluates vcs_dist_should_offload") {
        mesh_distcc_shutdown();
        uint8_t pk[32];
        memset(pk, 0x33, 32);
        bool would = true;

        /* Cold-start probe in small bucket (<64K): records baseline without
         * prematurely counting as shadow_would_local (preserves optimistic probe). */
        mesh_distcc_test_ipc_record_shadow(pk, 16u * 1024u, 4096u,
                                           250u, 200u, 1u, &would);
        struct mesh_distcc_ipc_stats st;
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.remote_compile_ms_total, (uint64_t)200);
        ASSERT_EQ(st.remote_net_ms_total, (uint64_t)50);
        ASSERT_EQ(st.shadow_would_offload, (uint64_t)0);
        ASSERT_EQ(st.shadow_would_local, (uint64_t)0);

        /* Under local queue pressure (qdepth=2 -> L = 600ms, R ~= 251ms + 120ms < 600ms),
         * shadow predictor agrees offload wins. */
        mesh_distcc_test_ipc_record_shadow(pk, 16u * 1024u, 4096u,
                                           250u, 200u, 2u, &would);
        ASSERT(would);
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.shadow_would_offload, (uint64_t)1);
        ASSERT_EQ(st.shadow_would_local, (uint64_t)0);

        /* With idle local machine (qdepth=0 -> L = 200ms, R ~= 251ms > L),
         * shadow predictor prefers local. */
        mesh_distcc_test_ipc_record_shadow(pk, 16u * 1024u, 4096u,
                                           250u, 200u, 0u, &would);
        ASSERT(!would);
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.shadow_would_offload, (uint64_t)1);
        ASSERT_EQ(st.shadow_would_local, (uint64_t)1);

        /* Distinct size bucket (>=1M) starts with its own independent cold-start
         * probe and never mixes small-TU compile times with huge TUs. */
        mesh_distcc_test_ipc_record_shadow(pk, 1500u * 1024u, 256u * 1024u,
                                           1800u, 1200u, 2u, &would);
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.shadow_would_offload, (uint64_t)1);
        ASSERT_EQ(st.shadow_would_local, (uint64_t)1);
        ASSERT_EQ(st.remote_compile_ms_total, (uint64_t)1800);
        ASSERT_EQ(st.remote_net_ms_total, (uint64_t)750);
        /* Slow WAN link cold-start (~100 KB/s) must NOT fabricate inflated bps:
         * second huge TU on slow link must keep preferring local even with queue=2. */
        uint8_t slow_pk[32];
        memset(slow_pk, 0x44, 32);
        mesh_distcc_test_ipc_record_shadow(slow_pk, 1200u * 1024u, 200u * 1024u,
                                           14500u, 500u, 2u, &would);
        mesh_distcc_test_ipc_record_shadow(slow_pk, 1200u * 1024u, 200u * 1024u,
                                           14500u, 500u, 2u, &would);
        ASSERT(!would);
        mesh_distcc_shutdown();
        PASS();
    }
    TEST("mesh_distcc adaptive: warmup allows offload, tiny WAN TU skips local-faster, probe tickets re-explore") {
        mesh_distcc_shutdown();
        uint8_t pk[32];
        memset(pk, 0x55, 32);
        bool would = false;
        /* Warmup (< 2 samples) always permits offload even on non-probe ticket. */
        ASSERT(mesh_distcc_test_ipc_adaptive_should_try(pk, 16u * 1024u, 0u, 1u));
        mesh_distcc_test_ipc_record_shadow(pk, 16u * 1024u, 4096u,
                                           110u, 30u, 0u, &would);
        ASSERT(mesh_distcc_test_ipc_adaptive_should_try(pk, 16u * 1024u, 0u, 1u));
        /* After 2nd observation (30ms compile + 80ms WAN RTT), idle local
         * (qdepth=0) skips WAN on normal tickets, offloads under heavy queue
         * pressure (qdepth=10 -> L=330ms > R+50ms), and probes on ticket 16. */
        mesh_distcc_test_ipc_record_shadow(pk, 16u * 1024u, 4096u,
                                           110u, 30u, 0u, &would);
        ASSERT(!mesh_distcc_test_ipc_adaptive_should_try(pk, 16u * 1024u, 0u, 1u));
        ASSERT(mesh_distcc_test_ipc_adaptive_should_try(pk, 16u * 1024u, 10u, 1u));
        ASSERT(mesh_distcc_test_ipc_adaptive_should_try(pk, 16u * 1024u, 0u, 16u));
        mesh_distcc_shutdown();
        PASS();
    }
_test_next:
    return failures;
}

#if !defined(_WIN32)
static bool distcc_ipc_count_handler(const struct vcs_dist_wire_req *req,
                                     uint8_t **resp_wire_out,
                                     size_t *resp_wire_len_out,
                                     void *ctx)
{
    (void)req;
    (void)resp_wire_out;
    (void)resp_wire_len_out;
    atomic_int *hits = ctx;
    atomic_fetch_add(hits, 1);
    /* Returning false sends HOST_BUSY so zcc exercises transparent fallback. */
    return false;
}

static int distcc_wait_child(pid_t pid)
{
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static pid_t distcc_start_zcc(const char *zcc_bin, const char *cache_dir,
                              const char *sock_path, const char *datadir,
                              const char *home_dir, bool verified,
                              const char *src_path, const char *out_path)
{
    pid_t pid = fork();
    if (pid == 0) {
        if (setpgid(0, 0) != 0)
            _exit(126);
        sigset_t sigpipe;
        sigemptyset(&sigpipe);
        sigaddset(&sigpipe, SIGPIPE);
        if (signal(SIGPIPE, SIG_DFL) == SIG_ERR ||
            sigprocmask(SIG_UNBLOCK, &sigpipe, NULL) != 0)
            _exit(126);
        (void)setenv("ZCC_DIR", cache_dir, 1);
        (void)setenv("ZCL_DISTCC", "1", 1);
        if (sock_path)
            (void)setenv("ZCL_DISTCC_SOCK", sock_path, 1);
        else
            (void)unsetenv("ZCL_DISTCC_SOCK");
        if (datadir)
            (void)setenv("ZCL_DATADIR", datadir, 1);
        else
            (void)unsetenv("ZCL_DATADIR");
        if (home_dir)
            (void)setenv("HOME", home_dir, 1);
        if (verified)
            (void)setenv("ZCC_VERIFIED", "1", 1);
        else
            (void)unsetenv("ZCC_VERIFIED");
        (void)unsetenv("ZCC_DISABLE");
        (void)unsetenv("ZCC_AUDIT");
        execl(zcc_bin, zcc_bin, "cc", "-std=c23", "-O2",
              "-c", src_path, "-o", out_path, (char *)NULL);
        _exit(127);
    }
    /* Establish the group even if the child has not been scheduled yet. */
    if (pid > 0)
        (void)setpgid(pid, pid);
    return pid;
}

static int distcc_run_zcc_env(const char *zcc_bin, const char *cache_dir,
                              const char *sock_path, const char *datadir,
                              const char *home_dir, bool verified,
                              const char *src_path, const char *out_path)
{
    pid_t pid = distcc_start_zcc(zcc_bin, cache_dir, sock_path, datadir,
                                 home_dir, verified, src_path, out_path);
    return pid > 0 ? distcc_wait_child(pid) : -1;
}

static int distcc_run_zcc(const char *zcc_bin, const char *cache_dir,
                          const char *sock_path, bool verified,
                          const char *src_path, const char *out_path)
{
    return distcc_run_zcc_env(zcc_bin, cache_dir, sock_path, NULL, NULL,
                              verified, src_path, out_path);
}

static bool distcc_write_small_src(const char *path)
{
    static const char k_src[] =
        "int zcc_verified_guard_fn(int x) { return x + 19; }\n";
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    ssize_t w = write(fd, k_src, sizeof(k_src) - 1u);
    return close(fd) == 0 && w == (ssize_t)(sizeof(k_src) - 1u);
}

static bool distcc_write_large_src(const char *path)
{
    FILE *src = fopen(path, "w");
    if (!src)
        return false;
    bool ok = true;
    /* The request body must exceed the socket send buffer even if zcc
     * starts writing before the listener accepts and closes the peer. */
    for (size_t i = 0; i < 32768u; i++) {
        if (fputs("extern int distcc_padding;\n", src) == EOF) {
            ok = false;
            break;
        }
    }
    return fclose(src) == 0 && ok;
}

static void distcc_close_first_peer(int listener)
{
    struct pollfd p = { .fd = listener, .events = POLLIN };
    if (poll(&p, 1, 10000) <= 0)
        _exit(1);
    int fd = accept(listener, NULL, NULL);
    if (fd < 0)
        _exit(1);
    /* Shut down first to reject further writes, then drain queued bytes so
     * closing the accepted socket cannot reset a peer with unread data. */
    if (shutdown(fd, SHUT_RDWR) != 0)
        _exit(1);
    char buf[4096];
    ssize_t n;
    do {
        n = read(fd, buf, sizeof(buf));
    } while (n > 0 || (n < 0 && errno == EINTR));
    _exit(close(fd) == 0 && n == 0 ? 0 : 1);
}

static int distcc_wait_child_until(pid_t pid, int64_t deadline)
{
    if (pid <= 0)
        return -1;
    do {
        int status = 0;
        pid_t reaped = waitpid(pid, &status, WNOHANG);
        if (reaped == pid)
            return WIFSIGNALED(status) ? -WTERMSIG(status) : WEXITSTATUS(status);
        if (reaped < 0 && errno != EINTR)
            return -1;
        platform_sleep_ms(10);
    } while (platform_time_monotonic_ms() < deadline);
    if (kill(-pid, SIGKILL) != 0)
        (void)kill(pid, SIGKILL);
    (void)distcc_wait_child(pid);
    return -1;
}

/* A space forces the conservative output-specific cache key. This gives
 * the same compiler workload with 32 independent misses in one cache. */
enum { ZCC_CALLERS = 32, ZCC_EDIT_FIRST = 72, ZCC_FIXED_FIRST = 128 };

static void flight_environment(const char *mode)
{
    unsetenv("ZCC_VERIFIED");
    unsetenv("ZCC_DISABLE");
    unsetenv("ZCC_AUDIT");
    unsetenv("ZCC_STRICT");
    unsetenv("ZCL_DISTCC");
    unsetenv("ZCL_DISTCC_SOCK");
    if (mode && (strstr(mode, ".sock") || !strcmp(mode, "ZCC_AUDIT"))) {
        setenv("ZCL_DISTCC", "1", 1);
        setenv("ZCL_DISTCC_SOCK", !strcmp(mode, "ZCC_AUDIT") ? "a.sock" : mode, 1);
        if (!strcmp(mode, "ZCC_AUDIT"))
            setenv("ZCC_AUDIT", "1", 1);
    } else if (mode)
        setenv(mode, "1", 1);
    setenv("ZCC_LOG", "events", 1);
}

static pid_t flight_start_in(const char *dir, int id, int barrier[2],
                             const char *mode, const char *flag, const char *cache)
{
    pid_t pid = fork();
    if (pid == 0) {
        char cwd[4096], bin[4120], obj[32], dep[32];
        if (setpgid(0, 0) != 0 || !getcwd(cwd, sizeof cwd) || chdir(dir) != 0)
            _exit(126);
        snprintf(bin, sizeof bin, "%s/build/bin/zcc", cwd);
        snprintf(obj, sizeof obj, "%s%d.o", id >= ZCC_FIXED_FIRST ? "fixed " : "", id);
        snprintf(dep, sizeof dep, "%d.d", id);
        flight_environment(mode);
        if (setenv("ZCC_DIR", cache, 1) != 0)
            _exit(126);
        if (barrier) {
            char byte;
            close(barrier[1]);
            if (read(barrier[0], &byte, 1) != 0)
                _exit(126);
            close(barrier[0]);
        }
        if (!strncmp(flag, "-f", 2) || !strncmp(flag, "-save-temps", 11))
            execl(bin, bin, "./counter", flag, "-DADD=1", "-c", "unit.c",
                  "-o", obj, (char *)NULL);
        execl(bin, bin, "./counter", "-std=c23", "-O2", flag, "-MMD", "-MF",
              dep, "-c", "unit.c", "-o", obj, (char *)NULL);
        _exit(127);
    }
    if (pid > 0)
        (void)setpgid(pid, pid);
    return pid;
}

static pid_t flight_start(const char *dir, int id, int barrier[2],
                          const char *mode, const char *flag)
{
    return flight_start_in(dir, id, barrier, mode, flag, "cache");
}

static int flight_calls(const char *dir)
{
    char path[320];
    struct stat st;
    snprintf(path, sizeof path, "%s/calls", dir);
    return stat(path, &st) == 0 ? (int)st.st_size : -1;
}

static bool flight_depfile(const char *dir, int id)
{
    char path[320], target[32], line[512];
    snprintf(path, sizeof path, "%s/%d.d", dir, id);
    snprintf(target, sizeof target, "%s%d.o:", id >= ZCC_FIXED_FIRST ? "fixed\\ " : "", id);
    FILE *dep = fopen(path, "r");
    if (!dep)
        return false;
    bool ok = fgets(line, sizeof line, dep) && !strncmp(line, target, strlen(target)) &&
              !strcmp(line + strlen(target), " unit.c value.h\n") && fgetc(dep) == EOF && feof(dep);
    fclose(dep);
    return ok;
}

static bool flight_object(const char *dir, int id, int reference)
{
    char path[320];
    snprintf(path, sizeof path, "%s/%s%d.o", dir, id >= ZCC_FIXED_FIRST ? "fixed " : "", id);
    FILE *a = fopen(path, "rb");
    snprintf(path, sizeof path, "%s/%d.o", dir, reference);
    FILE *b = fopen(path, "rb");
    bool ok = a && b;
    size_t total = 0;
    while (ok) {
        unsigned char x[4096], y[4096];
        size_t n = fread(x, 1, sizeof x, a);
        ok = fread(y, 1, sizeof y, b) == n && !memcmp(x, y, n);
        total += n;
        if (n < sizeof x) {
            ok = ok && feof(a) && feof(b);
            break;
        }
    }
    if (a) fclose(a);
    if (b) fclose(b);
    return ok && total > 0;
}

static bool flight_output(const char *dir, int id, int reference)
{
    return flight_depfile(dir, id) && flight_object(dir, id, reference);
}

static bool flight_batch(const char *dir, int first, const char *mode, int64_t *ms)
{
    int barrier[2];
    if (pipe(barrier) != 0)
        return false;
    pid_t children[ZCC_CALLERS];
    for (int i = 0; i < ZCC_CALLERS; ++i)
        children[i] = flight_start(dir, first + i, barrier, mode, "-DADD=1");
    close(barrier[0]);
    int64_t start = platform_time_monotonic_ms();
    close(barrier[1]);
    bool ok = true;
    for (int i = 0; i < ZCC_CALLERS; ++i)
        if (distcc_wait_child_until(children[i], start + 30000) != 0)
            ok = false;
    *ms = platform_time_monotonic_ms() - start;
    int reference = first == ZCC_EDIT_FIRST ? first : 0;
    for (int i = 0; i < ZCC_CALLERS; ++i)
        if (!flight_output(dir, first + i, reference))
            ok = false;
    return ok;
}

static bool flight_logged_after(const char *path, off_t offset, const char *event,
                                const char *output)
{
    FILE *log = fopen(path, "r");
    if (!log)
        return false;
    if (offset > 0 && fseeko(log, offset, SEEK_SET) != 0) {
        fclose(log);
        return false;
    }
    bool found = false;
    char line[256];
    while (fgets(line, sizeof line, log))
        if (!strncmp(line, event, strlen(event)) && strstr(line, output))
            found = true;
    fclose(log);
    return found;
}

static bool flight_logged(const char *path, const char *event, const char *output)
{
    return flight_logged_after(path, 0, event, output);
}

static bool flight_mark(const char *dir, const char *name)
{
    char path[320];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    return fd >= 0 && close(fd) == 0;
}

static bool flight_one(const char *dir, int id, const char *mode, const char *flag)
{
    pid_t pid = flight_start(dir, id, NULL, mode, flag);
    return distcc_wait_child_until(pid, platform_time_monotonic_ms() + 15000) == 0;
}

static bool flight_policies(const char *dir)
{
    const char *modes[] = { NULL, "a.sock", "b.sock", "ZCC_AUDIT", "ZCC_STRICT", "ZCC_VERIFIED" };
    enum { count = sizeof modes / sizeof modes[0] };
    int before = flight_calls(dir);
    if (!flight_mark(dir, "parallel"))
        return false;
    pid_t children[count];
    for (int i = 0; i < count; ++i)
        children[i] = flight_start(dir, 104 + i, NULL, modes[i], "-DADD=4");
    /* Both endpoints fall back locally. All policies must reach the
     * backend independently before any can publish. */
    int64_t deadline = platform_time_monotonic_ms() + 10000;
    while (flight_calls(dir) < before + count && platform_time_monotonic_ms() < deadline)
        platform_sleep_ms(10);
    bool ok = flight_calls(dir) == before + count;
    if (!flight_mark(dir, "release"))
        ok = false;
    for (int i = 0; i < count; ++i)
        if (distcc_wait_child_until(children[i], deadline + 5000) != 0 ||
            !flight_output(dir, 104 + i, 104))
            ok = false;
    char path[320];
    snprintf(path, sizeof path, "%s/parallel", dir);
    if (unlink(path) != 0)
        ok = false;
    snprintf(path, sizeof path, "%s/release", dir);
    return unlink(path) == 0 && ok;
}

static bool flight_replay(const char *dir)
{
    int before = flight_calls(dir);

    /* A local hit satisfies distcc. An audit publishes nothing, then
     * the absent socket forces a genuine local compile reusable by both. */
    return flight_one(dir, 114, NULL, "-DADD=5") &&
           flight_one(dir, 115, "a.sock", "-DADD=5") &&
           flight_calls(dir) == before + 1 && flight_output(dir, 115, 114) &&
           flight_one(dir, 116, "ZCC_AUDIT", "-DADD=6") &&
           flight_calls(dir) == before + 2 &&
           flight_one(dir, 110, "a.sock", "-DADD=6") &&
           flight_calls(dir) == before + 3 &&
           flight_one(dir, 111, NULL, "-DADD=6") &&
           flight_calls(dir) == before + 3 && flight_output(dir, 110, 116) &&
           flight_output(dir, 111, 116) &&
           flight_one(dir, 112, "a.sock", "-DADD=6") &&
           flight_calls(dir) == before + 3 && flight_output(dir, 112, 116);
}

static bool flight_reply(const struct vcs_dist_wire_req *req, uint8_t **out,
                         size_t *len, void *ctx)
{
    (void)req;
    uint8_t obj[32768];
    FILE *file = fopen(ctx, "rb");
    if (!file)
        return false;
    size_t n = fread(obj, 1, sizeof obj, file);
    bool complete = n && feof(file) && !ferror(file);
    if (fclose(file) != 0 || !complete)
        return false;
    struct vcs_dist_wire_resp resp = {
        .version = VCS_DIST_WIRE_VERSION, .status = VCS_DIST_STATUS_OK,
        .obj_bytes = obj, .obj_len = (uint32_t)n,
    };
    size_t cap = vcs_dist_wire_resp_encoded_size(resp.obj_len, 0u);
    uint8_t *wire = malloc(cap);
    if (!wire)
        return false;
    if (!vcs_dist_wire_resp_encode(&resp, wire, cap, len)) {
        free(wire);
        return false;
    }
    *out = wire;
    return true;
}

static bool flight_remote(const char *dir)
{
    int before = flight_calls(dir);
    char path[320], object[320];
    const char *sockets[] = { "a.sock", "b.sock" };
    /* Use distinct native objects from earlier compiler runs. Stop both
     * peers before replay so endpoint hits must beat the warm local cache. */
    const int refs[] = { 0, 65 };
    if (flight_output(dir, refs[0], refs[1]))
        return false;
    for (int i = 0; i < 2; ++i) {
        snprintf(path, sizeof path, "%s/%s", dir, sockets[i]);
        snprintf(object, sizeof object, "%s/%d.o", dir, refs[i]);
        if (!mesh_distcc_ipc_start(path, flight_reply, object))
            return false;
        bool ok = flight_one(dir, 117 + i, sockets[i], "-DADD=9");
        mesh_distcc_ipc_stop();
        if (!ok || flight_calls(dir) != before || !flight_output(dir, 117 + i, refs[i]))
            return false;
    }
    return flight_one(dir, 119, NULL, "-DADD=9") && flight_calls(dir) == before + 1 &&
           flight_one(dir, 120, "ZCC_DISABLE", "-DADD=9") && flight_output(dir, 119, 120) &&
           flight_one(dir, 121, "a.sock", "-DADD=9") && flight_output(dir, 121, 117) &&
           flight_one(dir, 122, "b.sock", "-DADD=9") && flight_output(dir, 122, 118) &&
           flight_calls(dir) == before + 2;
}

static bool flight_takeover(const char *dir, const char *flag, bool crash)
{
    char path[320];
    snprintf(path, sizeof path, "%s/hold", dir);
    int64_t deadline = platform_time_monotonic_ms() + 15000;
    pid_t owner = flight_start(dir, 71, NULL, NULL, flag);
    if (owner <= 0)
        return false;
    while (access(path, F_OK) == 0 && platform_time_monotonic_ms() < deadline)
        platform_sleep_ms(10);
    pid_t follower = flight_start(dir, 71, NULL, NULL, flag);
    snprintf(path, sizeof path, "%s/events", dir);
    bool waiting = false;
    while (!waiting && platform_time_monotonic_ms() < deadline) {
        waiting = flight_logged(path, "WAIT ", " 71.o\n");
        if (!waiting)
            platform_sleep_ms(10);
    }
    bool ok = crash ? kill(owner, SIGKILL) == 0 : flight_mark(dir, "release");
    int rc = distcc_wait_child_until(owner, deadline);
    int retry = distcc_wait_child_until(follower, deadline);
    return ok && waiting && rc == (crash ? -SIGKILL : 75) && retry == 0;
}

static bool flight_clean(const char *dir)
{
    char path[320];
    snprintf(path, sizeof path, "%s/cache/tmp", dir);
    DIR *tmp = opendir(path);
    if (!tmp)
        return false;
    struct dirent *entry;
    bool ok = true;
    while ((entry = readdir(tmp)))
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, ".."))
            ok = false;
    closedir(tmp);
    return ok;
}

static bool flight_finish_writer(const char *dir, bool crash)
{
    char path[320];
    if (crash && !flight_mark(dir, "release"))
        return false;
    /* Wait for exit, not just the last write, before triggering a sweep. */
    snprintf(path, sizeof path, "%s/writer", dir);
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return false;
    int64_t deadline = platform_time_monotonic_ms() + 5000;
    while (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        if (platform_time_monotonic_ms() >= deadline) {
            close(fd);
            return false;
        }
        platform_sleep_ms(10);
    }
    close(fd);
    snprintf(path, sizeof path, "%s/finished", dir);
    if (unlink(path) != 0)
        return false;
    snprintf(path, sizeof path, "%s/release", dir);
    return unlink(path) == 0;
}

static bool flight_recovery(const char *dir, bool crash)
{
    const char *flag = crash ? "-DADD=3" : "-DADD=7";
    int before = flight_calls(dir);
    if (!flight_one(dir, 70, "ZCC_DISABLE", flag) || !flight_mark(dir, "hold"))
        return false;
    if (!flight_takeover(dir, flag, crash) || !flight_output(dir, 71, 70) ||
        !flight_finish_writer(dir, crash))
        return false;
    char path[320];
    snprintf(path, sizeof path, "%s/events", dir);
    if (!flight_output(dir, 71, 70) || !flight_one(dir, 113, NULL, flag) ||
        !flight_output(dir, 113, 70) || flight_calls(dir) != before + 3)
        return false;
    /* A fresh miss sweeps the orphan only after both late writes succeeded. */
    return (!crash || flight_one(dir, 109, NULL, "-DADD=12")) && flight_clean(dir) &&
           unlink(path) == 0;
}

static bool flight_consume_side_output(const char *dir, int id, const char *ext)
{
    char path[320];
    struct stat st;
    snprintf(path, sizeof path, "%s/%d.%s", dir, id, ext);
    if (stat(path, &st) != 0) {
        if (strcmp(ext, "i") != 0)
            return false;
        /* Clang -save-temps=obj names the preprocessed file after the source stem. */
        snprintf(path, sizeof path, "%s/unit.%s", dir, ext);
        if (stat(path, &st) != 0)
            return false;
    }
    return st.st_size > 0 && unlink(path) == 0;
}

static bool flight_side_output(const char *dir, int id, const char *flag, const char *ext)
{
    int before = flight_calls(dir);
    for (int i = 0; i < 2; ++i) {
        if (!flight_one(dir, id, i ? "ZCC_VERIFIED" : NULL, flag) ||
            !flight_consume_side_output(dir, id, ext))
            return false;
    }
    return flight_one(dir, id, NULL, flag) && flight_calls(dir) == before + 2 &&
           flight_clean(dir);
}

static bool flight_pair_matches(const char *dir)
{
    char path[320], line[512];
    snprintf(path, sizeof path, "%s/125.d", dir);
    FILE *dep = fopen(path, "r");
    if (!dep)
        return false;
    bool ok = fgets(line, sizeof line, dep) && fgetc(dep) == EOF &&
         ((!strcmp(line, "125.o: unit.c value.h\n") && flight_object(dir, 125, 123)) ||
          (!strcmp(line, "125.o: unit.c value.h extra.h\n") && flight_object(dir, 125, 124)));
    fclose(dep);
    return ok;
}

static bool flight_no_install_locks(const char *dir, const char *root)
{
    char path[320];
    snprintf(path, sizeof path, "%s/%s", dir, root);
    DIR *cache = opendir(path);
    if (!cache)
        return false;
    struct dirent *entry;
    bool ok = true;
    while ((entry = readdir(cache)))
        if (!strncmp(entry->d_name, "install.", 8))
            ok = false;
    closedir(cache);
    return ok;
}

static bool flight_pair(const char *dir)
{
    if (!flight_mark(dir, "extra.h") ||
        !flight_one(dir, 123, "ZCC_DISABLE", "-DADD=10") ||
        !flight_one(dir, 124, "ZCC_DISABLE", "-DADD=11") ||
        flight_object(dir, 123, 124) || !flight_mark(dir, "parallel"))
        return false;
    int before = flight_calls(dir);
    pid_t a = flight_start(dir, 125, NULL, NULL, "-DADD=10");
    pid_t b = flight_start_in(dir, 125, NULL, "a.sock", "-DADD=11", "cache2");
    int64_t deadline = platform_time_monotonic_ms() + 10000;
    while (flight_calls(dir) < before + 2 && platform_time_monotonic_ms() < deadline)
        platform_sleep_ms(10);
    bool ok = flight_calls(dir) == before + 2;
    if (!flight_mark(dir, "release"))
        ok = false;
    int first = distcc_wait_child_until(a, deadline + 5000);
    int second = distcc_wait_child_until(b, deadline + 5000);
    char path[320];
    snprintf(path, sizeof path, "%s/parallel", dir);
    if (unlink(path) != 0)
        ok = false;
    snprintf(path, sizeof path, "%s/release", dir);
    if (unlink(path) != 0 || !ok || first || second)
        return false;
    return flight_pair_matches(dir);
}

static bool flight_symlink_mode_ok(const struct stat *st)
{
#ifdef __APPLE__
    /* Apple Clang writes -o via temp file + rename (replacing the symlink),
     * whereas -MF writes through the symlink. zcc bypass is already proven by
     * the backend call counter increment and BYPASS non-regular output log. */
    return S_ISLNK(st->st_mode) || S_ISREG(st->st_mode);
#else
    return S_ISLNK(st->st_mode);
#endif
}

static bool flight_symlink(const char *dir, const char *name, const char *target)
{
    char path[320], events[320];
    struct stat st, ev_before;
    snprintf(path, sizeof path, "%s/%s", dir, name);
    snprintf(events, sizeof events, "%s/events", dir);
    int before = flight_calls(dir);
    off_t ev_offset = stat(events, &ev_before) == 0 ? ev_before.st_size : 0;
    return unlink(path) == 0 && flight_mark(dir, target) && symlink(target, path) == 0 &&
           flight_one(dir, 1, NULL, "-DADD=13") &&
           flight_calls(dir) == before + 1 &&
           flight_logged_after(events, ev_offset, "BYPASS ", "non-regular output") &&
           lstat(path, &st) == 0 && flight_symlink_mode_ok(&st) &&
           flight_output(dir, 1, 0) &&
           unlink(path) == 0;
}

static bool flight_blocked_stage(const char *dir)
{
    char path[320];
    if (!flight_one(dir, 0, "ZCC_DISABLE", "-DADD=13"))
        return false;
    /* Allow named probe files but deny opendir during stage creation. */
    snprintf(path, sizeof path, "%s/cache/tmp", dir);
    if (chmod(path, 0300) != 0)
        return false;
    bool blocked = access(path, R_OK) != 0;
    bool ok = flight_one(dir, 1, NULL, "-DADD=13");
    if (chmod(path, 0700) != 0 || !ok)
        return false;
    snprintf(path, sizeof path, "%s/events", dir);
    return flight_output(dir, 1, 0) &&
           (!blocked || flight_logged(path, "BYPASS ", "staging unavailable"));
}

static int distcc_test_zcc_flight(void)
{
    int failures = 0;
    char dir[256], path[320];
    test_make_tmpdir(dir, sizeof dir, "distcc", "flight");
    TEST("mesh_distcc zcc: 32 implicit dep targets, policy isolation and killed publisher") {
        snprintf(path, sizeof path, "%s/counter", dir);
        pid_t build = fork();
        if (build == 0) {
            execlp("cc", "cc", "-std=c23", "-x", "c",
                   "tests/harness/src/test_zcc_counter.c.fixture", "-o", path, (char *)NULL);
            _exit(127);
        }
        ASSERT(build > 0 && distcc_wait_child(build) == 0);
        snprintf(path, sizeof path, "%s/unit.c", dir);
        FILE *src = fopen(path, "w");
        ASSERT(src);
        fprintf(src, "#include \"value.h\"\n#if ADD == 11\n#include \"extra.h\"\n#endif\n");
        for (int i = 0; i < 64; ++i)
            fprintf(src, "int f%d(int x) { return x * %d + VALUE + ADD; }\n", i, i);
        ASSERT_EQ(fclose(src), 0);
        snprintf(path, sizeof path, "%s/value.h", dir);
        FILE *header = fopen(path, "w");
        ASSERT(header);
        fprintf(header, "#define VALUE 9\n");
        ASSERT_EQ(fclose(header), 0);
        int64_t baseline, shared, fixed, edited;
        ASSERT(flight_batch(dir, 0, "ZCC_DISABLE", &baseline));
        ASSERT_EQ(flight_calls(dir), 32);
        ASSERT(flight_batch(dir, 32, NULL, &shared));
        ASSERT_EQ(flight_calls(dir), 33);
        ASSERT(flight_batch(dir, ZCC_FIXED_FIRST, NULL, &fixed));
        ASSERT_EQ(flight_calls(dir), 65);
        header = fopen(path, "w");
        ASSERT(header);
        fprintf(header, "#define VALUE 6\n");
        ASSERT_EQ(fclose(header), 0);
        ASSERT(flight_batch(dir, ZCC_EDIT_FIRST, NULL, &edited));
        ASSERT_EQ(flight_calls(dir), 66);
        printf("  zcc 32 callers: disabled 32 compiles %lld ms, fixed 32 compiles %lld ms, "
               "cold shared 1 compile %lld ms, header edit 1 compile %lld ms\n",
               (long long)baseline, (long long)fixed, (long long)shared, (long long)edited);
        const char *modes[] = { "ZCC_VERIFIED", NULL, "ZCC_STRICT", "ZCC_VERIFIED" };
        for (int i = 0; i < 4; ++i) {
            pid_t pid = flight_start(dir, 64 + i, NULL, modes[i], i ? "-DADD=2" : "-DADD=1");
            ASSERT_EQ(distcc_wait_child_until(pid, platform_time_monotonic_ms() + 15000), 0);
            ASSERT_EQ(flight_calls(dir), 67 + i);
            ASSERT(flight_output(dir, 64 + i, i ? 65 : ZCC_EDIT_FIRST));
        }
        ASSERT(flight_one(dir, 68, "ZCC_VERIFIED", "-DADD=8"));
        ASSERT_EQ(flight_calls(dir), 71);
        ASSERT(flight_one(dir, 69, NULL, "-DADD=8"));
        ASSERT_EQ(flight_calls(dir), 72);
        ASSERT(flight_output(dir, 69, 68));
        ASSERT(flight_policies(dir));
        ASSERT(flight_replay(dir));
        ASSERT(flight_remote(dir));
        ASSERT(flight_recovery(dir, true));
        ASSERT(flight_recovery(dir, false));
        ASSERT(flight_pair(dir));
        ASSERT(flight_no_install_locks(dir, "cache"));
        ASSERT(flight_no_install_locks(dir, "cache2"));
        ASSERT(flight_no_install_locks(dir, "."));
        ASSERT(flight_blocked_stage(dir));
        ASSERT(flight_symlink(dir, "1.o", "target.o"));
        ASSERT(flight_symlink(dir, "1.d", "target.d"));
        ASSERT(flight_side_output(dir, 126, "-fstack-usage", "su"));
        ASSERT(flight_side_output(dir, 127, "-save-temps=obj", "i"));
        PASS();
    }
_test_next:
    test_rm_rf_recursive(dir);
    return failures;
}

static int distcc_test_zcc_peer_close(void)
{
    int failures = 0;
    int listener = -1;
    char dir[80], cache[96], src[96], obj[96];
    test_make_tmpdir(dir, sizeof(dir), "distcc", "close");
    TEST("mesh_distcc zcc: immediate peer close falls back with default SIGPIPE") {
        struct sockaddr_un addr = { .sun_family = AF_UNIX };
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/distcc.sock", dir);
        snprintf(cache, sizeof(cache), "%s/cache", dir);
        snprintf(src, sizeof(src), "%s/unit.c", dir);
        snprintf(obj, sizeof(obj), "%s/unit.o", dir);
        ASSERT(distcc_write_large_src(src));
        listener = socket(AF_UNIX, SOCK_STREAM, 0);
        ASSERT(listener >= 0);
        ASSERT(bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0);
        ASSERT(chmod(addr.sun_path, 0600) == 0);
        ASSERT(listen(listener, 1) == 0);
        pid_t server = fork();
        ASSERT(server >= 0);
        if (server == 0) {
            if (setpgid(0, 0) != 0)
                _exit(1);
            distcc_close_first_peer(listener);
        }
        (void)setpgid(server, server);
        (void)close(listener);
        listener = -1;
        pid_t client = distcc_start_zcc("build/bin/zcc", cache, addr.sun_path,
                                        NULL, NULL, false, src, obj);
        int64_t deadline = platform_time_monotonic_ms() + (client > 0 ? 15000 : 0);
        int rc = distcc_wait_child_until(client, deadline);
        int server_rc = distcc_wait_child_until(server, deadline);
        ASSERT_EQ(server_rc, 0);
        ASSERT_EQ(rc, 0);
        struct stat st;
        ASSERT(stat(obj, &st) == 0 && st.st_size > 0);
        PASS();
    }
_test_next:
    if (listener >= 0)
        (void)close(listener);
    test_rm_rf_recursive(dir);
    return failures;
}

static int distcc_test_zcc_verified_guard(void)
{
    int failures = 0;
    TEST("mesh_distcc zcc: ZCC_VERIFIED=1 strictly disables ZCL_DISTCC=1") {
        const char *zcc_bin = "build/bin/zcc";
        ASSERT(access(zcc_bin, X_OK) == 0);
        char dir[256], sock[280], cache1[280], cache2[280];
        char src[280], obj1[280], obj2[280];
        test_make_tmpdir(dir, sizeof(dir), "mesh_distcc", "zcc_guard");
        snprintf(sock, sizeof(sock), "%s/distcc.sock", dir);
        snprintf(cache1, sizeof(cache1), "%s/c1", dir);
        snprintf(cache2, sizeof(cache2), "%s/c2", dir);
        snprintf(src, sizeof(src), "%s/unit.c", dir);
        snprintf(obj1, sizeof(obj1), "%s/unit_verified.o", dir);
        snprintf(obj2, sizeof(obj2), "%s/unit_distcc.o", dir);
        ASSERT(distcc_write_small_src(src));

        atomic_int hits = 0;
        ASSERT(mesh_distcc_ipc_start(sock, distcc_ipc_count_handler, &hits));

        /* Under ZCC_VERIFIED=1, zcc MUST NEVER contact distcc.sock. */
        ASSERT_EQ(distcc_run_zcc(zcc_bin, cache1, sock, true, src, obj1), 0);
        ASSERT_EQ(atomic_load(&hits), 0);
        struct stat st;
        ASSERT(stat(obj1, &st) == 0 && st.st_size > 0);

        /* Without ZCC_VERIFIED, ZCL_DISTCC=1 contacts distcc.sock and falls
         * back transparently to local cc when the daemon replies HOST_BUSY. */
        ASSERT_EQ(distcc_run_zcc(zcc_bin, cache2, sock, false, src, obj2), 0);
        ASSERT_EQ(atomic_load(&hits), 1);
        ASSERT(stat(obj2, &st) == 0 && st.st_size > 0);

        mesh_distcc_ipc_stop();
        PASS();
    }

    TEST("mesh_distcc ipc: overlong datadir skips distcc.sock without failing wire") {
        struct boot_svc_ctx svc = {0};
        struct msg_processor mp = {0};
        struct net_manager nm = { .noise_enabled = true };
        char long_dir[140], short_dir[96], probe_sock[128];
        memset(long_dir, 'a', sizeof(long_dir) - 1u);
        long_dir[0] = '/';
        long_dir[sizeof(long_dir) - 1u] = '\0';
        mp.net_mgr = &nm;
        svc.msg_processor = &mp;
        svc.datadir = long_dir;
        mesh_distcc_wire(&svc);
        test_make_tmpdir(short_dir, sizeof(short_dir), "distcc", "long");
        snprintf(probe_sock, sizeof(probe_sock), "%s/probe.sock", short_dir);
        ASSERT(mesh_distcc_ipc_start(probe_sock, NULL, NULL));
        mesh_distcc_shutdown();
        PASS();
    }
_test_next:
    mesh_distcc_shutdown();
    return failures;
}

static int distcc_test_zcc_auto_sock(void)
{
    int failures = 0;
    const char *zcc_bin = "build/bin/zcc";
    TEST("mesh_distcc zcc: auto-discovers ZCL_DATADIR/distcc.sock and rejects insecure mode") {
        ASSERT(access(zcc_bin, X_OK) == 0);
        char dir[96], dd[120], sock[140], src[140], c1[140], c2[140], c3[140];
        char o1[140], o2[140], o3[140];
        test_make_tmpdir(dir, sizeof(dir), "distcc", "auto_dd");
        snprintf(dd, sizeof(dd), "%s/dd", dir);
        ASSERT(mkdir(dd, 0700) == 0);
        snprintf(sock, sizeof(sock), "%s/distcc.sock", dd);
        snprintf(src, sizeof(src), "%s/u.c", dir);
        snprintf(c1, sizeof(c1), "%s/c1", dir);
        snprintf(c2, sizeof(c2), "%s/c2", dir);
        snprintf(c3, sizeof(c3), "%s/c3", dir);
        snprintf(o1, sizeof(o1), "%s/u1.o", dir);
        snprintf(o2, sizeof(o2), "%s/u2.o", dir);
        snprintf(o3, sizeof(o3), "%s/u3.o", dir);
        ASSERT(distcc_write_small_src(src));

        atomic_int hits = 0;
        ASSERT(mesh_distcc_ipc_start(sock, distcc_ipc_count_handler, &hits));
        ASSERT_EQ(distcc_run_zcc_env(zcc_bin, c1, NULL, dd, dir, false, src, o1), 0);
        ASSERT_EQ(atomic_load(&hits), 1);

        /* ZCC_VERIFIED=1 must still block auto-discovered distcc.sock. */
        ASSERT_EQ(distcc_run_zcc_env(zcc_bin, c2, NULL, dd, dir, true, src, o2), 0);
        ASSERT_EQ(atomic_load(&hits), 1);

        /* Group/world-accessible socket must be refused by auto-discovery. */
        ASSERT(chmod(sock, 0644) == 0);
        ASSERT_EQ(distcc_run_zcc_env(zcc_bin, c3, NULL, dd, dir, false, src, o3), 0);
        ASSERT_EQ(atomic_load(&hits), 1);

        mesh_distcc_ipc_stop();
        PASS();
    }

    TEST("mesh_distcc zcc: auto-discovers HOME/.zclassic-c23/distcc.sock and rejects symlinks") {
        ASSERT(access(zcc_bin, X_OK) == 0);
        char dir[96], home_dd[128], sock[144], real_s[144], src[140];
        char c1[140], c2[140], o1[140], o2[140];
        test_make_tmpdir(dir, sizeof(dir), "distcc", "auto_hm");
        snprintf(home_dd, sizeof(home_dd), "%s/%s", dir, ".zclassic-c23");
        ASSERT(mkdir(home_dd, 0700) == 0);
        snprintf(sock, sizeof(sock), "%s/distcc.sock", home_dd);
        snprintf(real_s, sizeof(real_s), "%s/real.sock", dir);
        snprintf(src, sizeof(src), "%s/u.c", dir);
        snprintf(c1, sizeof(c1), "%s/c1", dir);
        snprintf(c2, sizeof(c2), "%s/c2", dir);
        snprintf(o1, sizeof(o1), "%s/u1.o", dir);
        snprintf(o2, sizeof(o2), "%s/u2.o", dir);
        ASSERT(distcc_write_small_src(src));

        atomic_int hits = 0;
        ASSERT(mesh_distcc_ipc_start(sock, distcc_ipc_count_handler, &hits));
        ASSERT_EQ(distcc_run_zcc_env(zcc_bin, c1, NULL, NULL, dir, false, src, o1), 0);
        ASSERT_EQ(atomic_load(&hits), 1);
        mesh_distcc_ipc_stop();

        /* Symlink at distcc.sock must be refused by lstat check. */
        ASSERT(mesh_distcc_ipc_start(real_s, distcc_ipc_count_handler, &hits));
        ASSERT(symlink(real_s, sock) == 0);
        ASSERT_EQ(distcc_run_zcc_env(zcc_bin, c2, NULL, NULL, dir, false, src, o2), 0);
        ASSERT_EQ(atomic_load(&hits), 1);
        (void)unlink(sock);
        mesh_distcc_ipc_stop();
        PASS();
    }
_test_next:
    mesh_distcc_ipc_stop();
    return failures;
}
struct distcc_capture_req {
    uint8_t flags_sha3[32];
    uint8_t preproc_sha3[32];
    uint32_t flags_len;
    uint32_t preproc_len;
    bool leaked_path;
    bool saw_required_substr;
    const char *forbidden_substr;
    const char *required_substr;
    atomic_int hits;
};

static bool distcc_bytes_contain(const uint8_t *buf, size_t len,
                                 const char *needle)
{
    size_t nlen = needle ? strlen(needle) : 0;
    if (nlen == 0 || nlen > len)
        return false;
    for (size_t i = 0; i + nlen <= len; i++) {
        if (memcmp(buf + i, needle, nlen) == 0)
            return true;
    }
    return false;
}

static bool distcc_ipc_capture_handler(const struct vcs_dist_wire_req *req,
                                       uint8_t **resp_wire_out,
                                       size_t *resp_wire_len_out,
                                       void *ctx)
{
    (void)resp_wire_out;
    (void)resp_wire_len_out;
    struct distcc_capture_req *cap = ctx;
    memcpy(cap->flags_sha3, req->flags_sha3, 32);
    memcpy(cap->preproc_sha3, req->preproc_sha3, 32);
    cap->flags_len = req->flags_len;
    cap->preproc_len = req->preproc_len;
    if (distcc_bytes_contain(req->flags_bytes, req->flags_len,
                             cap->forbidden_substr) ||
        distcc_bytes_contain(req->preproc_bytes, req->preproc_len,
                             cap->forbidden_substr))
        cap->leaked_path = true;
    if (distcc_bytes_contain(req->preproc_bytes, req->preproc_len,
                             cap->required_substr))
        cap->saw_required_substr = true;
    atomic_fetch_add(&cap->hits, 1);
    return false;
}

static int distcc_run_zcc_pmap(const char *zcc_bin, const char *cache_dir,
                               const char *sock_path, const char *wt_dir,
                               const char *repl, const char *inc_dir,
                               const char *src_path, const char *out_path)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        char pmap[320];
        snprintf(pmap, sizeof(pmap), "-ffile-prefix-map=%s=%s", wt_dir, repl);
        (void)setenv("ZCC_DIR", cache_dir, 1);
        (void)setenv("ZCL_DISTCC", "1", 1);
        (void)setenv("ZCL_DISTCC_SOCK", sock_path, 1);
        (void)unsetenv("ZCC_VERIFIED");
        (void)unsetenv("ZCC_DISABLE");
        (void)unsetenv("ZCC_AUDIT");
        execl(zcc_bin, zcc_bin, "cc", "-std=c23", "-O2", "-g1",
              "-I", inc_dir, pmap, "-c", src_path, "-o", out_path, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static bool distcc_write_text(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    size_t len = strlen(text);
    bool ok = fwrite(text, 1, len, f) == len;
    return fclose(f) == 0 && ok;
}

static int distcc_test_zcc_cross_lane_normalize(void)
{
    int failures = 0;
    TEST("mesh_distcc zcc: -ffile-prefix-map normalizes wire flags/preproc across worktrees, preserves sibling dirs and supports growing replacements") {
        const char *zcc_bin = "build/bin/zcc";
        ASSERT(access(zcc_bin, X_OK) == 0);
        char dir[96], wt_a[128], wt_b[128], wt_sib[140], sock[128];
        char src_a[150], src_b[150], sib_h[160], c1[150], c2[150], c3[150];
        char o1[150], o2[150], o3[150];
        test_make_tmpdir(dir, sizeof(dir), "distcc", "norm");
        snprintf(wt_a, sizeof(wt_a), "%s/lane_alpha", dir);
        snprintf(wt_b, sizeof(wt_b), "%s/lane_bravo_longer", dir);
        snprintf(wt_sib, sizeof(wt_sib), "%s/lane_alpha_sibling", dir);
        ASSERT(mkdir(wt_a, 0700) == 0 && mkdir(wt_b, 0700) == 0 &&
               mkdir(wt_sib, 0700) == 0);
        snprintf(sock, sizeof(sock), "%s/distcc.sock", dir);
        snprintf(src_a, sizeof(src_a), "%s/u.c", wt_a);
        snprintf(src_b, sizeof(src_b), "%s/u.c", wt_b);
        snprintf(sib_h, sizeof(sib_h), "%s/sib.h", wt_sib);
        snprintf(c1, sizeof(c1), "%s/c1", dir);
        snprintf(c2, sizeof(c2), "%s/c2", dir);
        snprintf(c3, sizeof(c3), "%s/c3", dir);
        snprintf(o1, sizeof(o1), "%s/u1.o", dir);
        snprintf(o2, sizeof(o2), "%s/u2.o", dir);
        snprintf(o3, sizeof(o3), "%s/u3.o", dir);
        ASSERT(distcc_write_text(sib_h, "#define DISTCC_SIB_VAL 42\n"));
        const char *tu = "#include \"sib.h\"\nint distcc_norm_fn(void) { return DISTCC_SIB_VAL; }\n";
        ASSERT(distcc_write_text(src_a, tu) && distcc_write_text(src_b, tu));

        char forbid_a[140], forbid_b[140];
        snprintf(forbid_a, sizeof(forbid_a), "%s/", wt_a);
        snprintf(forbid_b, sizeof(forbid_b), "%s/", wt_b);
        struct distcc_capture_req cap_a = {
            .forbidden_substr = forbid_a, .required_substr = sib_h
        };
        struct distcc_capture_req cap_b = {
            .forbidden_substr = forbid_b, .required_substr = sib_h
        };
        ASSERT(mesh_distcc_ipc_start(sock, distcc_ipc_capture_handler, &cap_a));
        ASSERT_EQ(distcc_run_zcc_pmap(zcc_bin, c1, sock, wt_a, "/zclassic23",
                                      wt_sib, src_a, o1), 0);
        mesh_distcc_ipc_stop();
        ASSERT_EQ(atomic_load(&cap_a.hits), 1);

        ASSERT(mesh_distcc_ipc_start(sock, distcc_ipc_capture_handler, &cap_b));
        ASSERT_EQ(distcc_run_zcc_pmap(zcc_bin, c2, sock, wt_b, "/zclassic23",
                                      wt_sib, src_b, o2), 0);
        mesh_distcc_ipc_stop();
        ASSERT_EQ(atomic_load(&cap_b.hits), 1);

        ASSERT(!cap_a.leaked_path && !cap_b.leaked_path);
        ASSERT(cap_a.saw_required_substr && cap_b.saw_required_substr);
        ASSERT_EQ(cap_a.flags_len, cap_b.flags_len);
        ASSERT_EQ(cap_a.preproc_len, cap_b.preproc_len);
        ASSERT(memcmp(cap_a.flags_sha3, cap_b.flags_sha3, 32) == 0);
        ASSERT(memcmp(cap_a.preproc_sha3, cap_b.preproc_sha3, 32) == 0);

        /* Growing replacement (<repl> longer than <old>) must also normalize cleanly. */
        const char *long_repl = "/zclassic23_canonical_long_prefix_exceeding_tmp_worktree_path";
        struct distcc_capture_req cap_g = {
            .forbidden_substr = forbid_a, .required_substr = long_repl
        };
        ASSERT(mesh_distcc_ipc_start(sock, distcc_ipc_capture_handler, &cap_g));
        ASSERT_EQ(distcc_run_zcc_pmap(zcc_bin, c3, sock, wt_a, long_repl,
                                      wt_sib, src_a, o3), 0);
        mesh_distcc_ipc_stop();
        ASSERT_EQ(atomic_load(&cap_g.hits), 1);
        ASSERT(!cap_g.leaked_path && cap_g.saw_required_substr);
        PASS();
    }
_test_next:
    mesh_distcc_ipc_stop();
    return failures;
}

static bool distcc_ipc_big_resp_handler(const struct vcs_dist_wire_req *req,
                                        uint8_t **resp_wire_out,
                                        size_t *resp_wire_len_out, void *ctx)
{
    (void)req;
    size_t sz = 2u * 1024u * 1024u;
    uint8_t *buf = zcl_calloc(1, sz, "distcc_big_resp");
    if (!buf) return false;
    *resp_wire_out = buf; *resp_wire_len_out = sz;
    atomic_fetch_add((atomic_int *)ctx, 1);
    return true;
}
static int distcc_ipc_connect_local(const char *sock_path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { (void)close(fd); return -1; }
    return fd;
}
static int distcc_test_local_io_budget_and_stop(void)
{
    int failures = 0;
    char dir[96], sock[128];
    test_make_tmpdir(dir, sizeof(dir), "distcc", "liob");
    snprintf(sock, sizeof(sock), "%s/distcc.sock", dir);
    TEST("mesh_distcc ipc: progressive partial local header aborts at accept deadline") {
        mesh_distcc_test_set_ipc_timeouts(250u, 200u);
        ASSERT(mesh_distcc_ipc_start(sock, distcc_ipc_count_handler, NULL));
        int fd = distcc_ipc_connect_local(sock);
        ASSERT(fd >= 0);
        uint8_t chunk[4] = { 'Z', '2', '3', 'C' };
        bool closed = false;
        for (int i = 0; i < 12; i++) {
#if defined(MSG_NOSIGNAL)
            ssize_t w = send(fd, chunk, sizeof(chunk), MSG_NOSIGNAL);
#else
            ssize_t w = write(fd, chunk, sizeof(chunk));
#endif
            if (w <= 0) { closed = true; break; }
            struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
            if (poll(&p, 1, 70) > 0 && (p.revents & (POLLIN | POLLHUP | POLLERR))) {
                uint8_t tmp[8];
                if (read(fd, tmp, sizeof(tmp)) <= 0) { closed = true; break; }
            }
        }
        (void)close(fd); mesh_distcc_ipc_stop();
        ASSERT(closed);
        PASS();
    }
    TEST("mesh_distcc ipc: blocked partial local read and blocked output cancel promptly on stop") {
        mesh_distcc_test_set_ipc_timeouts(10000u, 8000u);
        atomic_int big_hits = 0;
        ASSERT(mesh_distcc_ipc_start(sock, distcc_ipc_big_resp_handler, &big_hits));
        int fd_read = distcc_ipc_connect_local(sock), fd_write = distcc_ipc_connect_local(sock);
        ASSERT(fd_read >= 0 && fd_write >= 0);
        static const uint8_t partial[4] = { 'Z', '2', '3', 'C' };
        ASSERT_EQ(write(fd_read, partial, sizeof(partial)), (ssize_t)sizeof(partial));
        static const char kf[] = "-std=c23\n", ku[] = "int f(void){return 1;}\n";
        struct vcs_dist_wire_req req = { .version = VCS_DIST_WIRE_VERSION,
            .flags_len = (uint32_t)strlen(kf), .preproc_len = (uint32_t)strlen(ku),
            .flags_bytes = (const uint8_t *)kf, .preproc_bytes = (const uint8_t *)ku };
        uint8_t wire[256]; size_t wlen = 0;
        ASSERT(vcs_dist_wire_req_encode(&req, wire, sizeof(wire), &wlen));
        ASSERT_EQ(write(fd_write, wire, wlen), (ssize_t)wlen);
        for (int i = 0; i < 200 && atomic_load(&big_hits) == 0; i++) (void)poll(NULL, 0, 5);
        ASSERT_EQ(atomic_load(&big_hits), 1);
        int64_t t0 = platform_time_monotonic_ms();
        mesh_distcc_ipc_stop();
        int64_t dt = platform_time_monotonic_ms() - t0;
        (void)close(fd_read); (void)close(fd_write);
        struct stat st;
        ASSERT(dt < 2000 && stat(sock, &st) != 0);
        PASS();
    }
_test_next:
    mesh_distcc_test_set_ipc_timeouts(0, 0); mesh_distcc_ipc_stop();
    return failures;
}
#endif

static int distcc_test_heterogeneous_and_cache_hit(void)
{
    int failures = 0;
    TEST("mesh_distcc adaptive: heterogeneous local obs + cache-hit EWMA separation") {
        mesh_distcc_shutdown();
        uint8_t fast_pk[32], slow_pk[32], warm_pk[32];
        memset(fast_pk, 0x61, 32);
        memset(slow_pk, 0x62, 32);
        memset(warm_pk, 0x63, 32);
        bool would = false;

        /* Slow local (400 ms) + fast remote (60 ms + 40 ms WAN): offload at qdepth=0. */
        mesh_distcc_test_ipc_record_local_obs(120u * 1024u, 400u, 0u);
        mesh_distcc_test_ipc_record_local_obs(120u * 1024u, 400u, 0u);
        mesh_distcc_test_ipc_record_shadow(fast_pk, 120u * 1024u, 16u * 1024u,
                                           100u, 60u, 0u, &would);
        mesh_distcc_test_ipc_record_shadow(fast_pk, 120u * 1024u, 16u * 1024u,
                                           100u, 60u, 0u, &would);
        ASSERT(mesh_distcc_test_ipc_adaptive_should_try(fast_pk, 120u * 1024u,
                                                        0u, 1u));

        /* Warm remote cache hits (remote_compile_ms == 0, 60 ms WAN): offload beats 400 ms local. */
        mesh_distcc_test_ipc_record_shadow(warm_pk, 120u * 1024u, 16u * 1024u,
                                           60u, 0u, 0u, &would);
        mesh_distcc_test_ipc_record_shadow(warm_pk, 120u * 1024u, 16u * 1024u,
                                           60u, 0u, 0u, &would);
        ASSERT(mesh_distcc_test_ipc_adaptive_should_try(warm_pk, 120u * 1024u,
                                                        0u, 1u));

        /* Fast local (40 ms) + slow remote (250 ms + 40 ms WAN): keep local at qdepth=0. */
        mesh_distcc_shutdown();
        mesh_distcc_test_ipc_record_local_obs(120u * 1024u, 40u, 0u);
        mesh_distcc_test_ipc_record_local_obs(120u * 1024u, 40u, 0u);
        mesh_distcc_test_ipc_record_shadow(slow_pk, 120u * 1024u, 16u * 1024u,
                                           290u, 250u, 0u, &would);
        mesh_distcc_test_ipc_record_shadow(slow_pk, 120u * 1024u, 16u * 1024u,
                                           290u, 250u, 0u, &would);
        ASSERT(!mesh_distcc_test_ipc_adaptive_should_try(slow_pk, 120u * 1024u,
                                                         0u, 1u));
        /* One remote cache hit must not poison cold_remote enough to flip fast local. */
        mesh_distcc_test_ipc_record_shadow(slow_pk, 120u * 1024u, 16u * 1024u,
                                           40u, 0u, 0u, &would);
        ASSERT(!mesh_distcc_test_ipc_adaptive_should_try(slow_pk, 120u * 1024u,
                                                         0u, 1u));
        mesh_distcc_shutdown();
        PASS();
    }
_test_next:
    mesh_distcc_shutdown();
    return failures;
}

static int distcc_test_auto_cold_start(void)
{
    int failures = 0;
    TEST("mesh_distcc auto: successful remotes bootstrap local costs per size bucket") {
        mesh_distcc_shutdown();
        const uint8_t slow[32] = {6}, fast[32] = {7}, warm[32] = {8};
        const size_t small = 4096, large = 120u * 1024u;
        for (unsigned i = 0; i < 2; ++i) {
            mesh_distcc_test_ipc_record_shadow(slow, small, 4096, 400, 350, 0, NULL);
            mesh_distcc_test_ipc_record_shadow(fast, large, 4096, 30, 20, 0, NULL);
            mesh_distcc_test_ipc_record_shadow(warm, small, 4096, 400, 350, 0, NULL);
        }
        for (unsigned i = 0; i < 4; ++i)
            mesh_distcc_test_ipc_record_shadow(warm, small, 4096, 10, 0, 0, NULL);
        /* Interleave buckets, cache hits, and forced attempts. Only the eighth
         * and seventeenth automatic requests per bucket should run locally,
         * since ticket 16 is reserved for remote exploration. */
        for (unsigned ticket = 1; ticket <= 17; ++ticket) {
            ASSERT(mesh_distcc_test_ipc_reserve(warm, small, ticket, NULL, false));
            ASSERT(mesh_distcc_test_ipc_reserve(slow, small, ticket, "0", false));
            bool remote = ticket != 8 && ticket != 17;
            ASSERT(mesh_distcc_test_ipc_reserve(slow, small, ticket, NULL, false) == remote);
            ASSERT(mesh_distcc_test_ipc_reserve(fast, large, ticket, NULL, false) == remote);
            if (!remote) {
                mesh_distcc_test_ipc_record_local_obs(small, 200, 0);
                mesh_distcc_test_ipc_record_local_obs(large, 200, 0);
            }
        }
        ASSERT(!mesh_distcc_test_ipc_reserve(slow, small, 18, NULL, false));
        ASSERT(mesh_distcc_test_ipc_reserve(fast, large, 18, NULL, false));
        mesh_distcc_status_t stats = {0};
        mesh_distcc_ipc_get_stats(&stats);
        ASSERT_EQ(stats.local_obs_count, 4u);
        ASSERT_EQ(stats.remote_fail, 0u);
        ASSERT_EQ(stats.dispatched, 65u);
        ASSERT_EQ(stats.active_inflight, 0u);
        PASS();
    }
_test_next:
    mesh_distcc_shutdown();
    return failures;
}

static int distcc_test_auto_placement(void)
{
    int failures = 0;
    TEST("mesh_distcc auto: reserve only calibrated winners and periodic probes") {
        mesh_distcc_shutdown();
        const uint8_t slow[32] = {3}, fast[32] = {4}, other[32] = {5};
        const size_t bytes = 120u * 1024u;
        ASSERT(mesh_distcc_test_ipc_reserve(slow, bytes, 1, NULL, false));
        for (unsigned i = 0; i < 2; ++i) {
            mesh_distcc_test_ipc_record_shadow(slow, bytes, 4096, 400, 350, 0, NULL);
            mesh_distcc_test_ipc_record_shadow(fast, bytes, 4096, 30, 20, 0, NULL);
            mesh_distcc_test_ipc_record_local_obs(4096, 10, 0);
        }
        /* Only forced adaptive mode can use a remote-only estimate. */
        ASSERT(!mesh_distcc_test_ipc_reserve(slow, bytes, 1, "1", false));
        ASSERT(mesh_distcc_test_ipc_reserve(slow, bytes, 1, NULL, false));
        mesh_distcc_test_ipc_record_local_obs(bytes, 200, 0);
        ASSERT(mesh_distcc_test_ipc_reserve(slow, bytes, 1, NULL, false));
        mesh_distcc_test_ipc_record_local_obs(bytes, 200, 0);
        ASSERT(!mesh_distcc_test_ipc_reserve(slow, bytes, 1, "auto", false));
        ASSERT(mesh_distcc_test_ipc_reserve(slow, bytes, 1, NULL, true));
        ASSERT(mesh_distcc_test_ipc_reserve(slow, bytes, 1, "1", true));
        /* Four other remote jobs used to imply a fictitious 800 ms local wait. */
        for (unsigned i = 0; i < 4; ++i)
            mesh_distcc_test_ipc_peer_begin(other);
        unsigned baseline = 0, automatic = 0, winners = 0;
        for (unsigned ticket = 1; ticket <= 16; ++ticket) {
            baseline += mesh_distcc_test_ipc_reserve(slow, bytes, ticket, "0", false);
            automatic += mesh_distcc_test_ipc_reserve(slow, bytes, ticket, NULL, false);
            winners += mesh_distcc_test_ipc_reserve(fast, bytes, ticket, NULL, false);
        }
        ASSERT_EQ(baseline, 16u);
        ASSERT_EQ(automatic, 1u);
        ASSERT_EQ(winners, 16u);
        ASSERT(mesh_distcc_test_ipc_reserve(slow, bytes, 16, NULL, false));
        mesh_distcc_test_ipc_record_local_obs(bytes, 200, 4);
        ASSERT(mesh_distcc_test_ipc_reserve(slow, bytes, 1, NULL, false));
        printf("slow reservations %u/16 -> %u/16, fast %u/16, unrelated inflight 4\n",
               baseline, automatic, winners);
        PASS();
    }
_test_next:
    mesh_distcc_shutdown();
    return failures;
}

static int distcc_test_local_calibration_status(void)
{
    int failures = 0;
    TEST("mesh_distcc status: local observations, bucket EWMAs and resets") {
        mesh_distcc_shutdown();
        mesh_distcc_status_t st;
        const uint32_t idle[] = {0, 0, 0, 0};
        const uint32_t observed[] = {1, 125, 300, 60000};
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.local_obs_count, 0u);
        ASSERT(memcmp(st.local_ewma_ms, idle, sizeof(idle)) == 0);

        mesh_distcc_test_ipc_record_local_obs(1u, 0u, 0u);
        mesh_distcc_test_ipc_record_local_obs(64u * 1024u, 100u, 0u);
        mesh_distcc_test_ipc_record_local_obs(64u * 1024u, 200u, 0u);
        mesh_distcc_test_ipc_record_local_obs(256u * 1024u, 300u, 0u);
        mesh_distcc_test_ipc_record_local_obs(1024u * 1024u, 70000u, 0u);
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.local_obs_count, 5u);
        ASSERT(memcmp(st.local_ewma_ms, observed, sizeof(observed)) == 0);

        mesh_distcc_test_ipc_reset_calibration();
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.local_obs_count, 0u);
        ASSERT(memcmp(st.local_ewma_ms, idle, sizeof(idle)) == 0);
        mesh_distcc_test_ipc_record_local_obs(64u * 1024u, 25u, 0u);
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.local_obs_count, 1u);
        ASSERT_EQ(st.local_ewma_ms[1], 25u);

        mesh_distcc_shutdown();
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.local_obs_count, 0u);
        ASSERT(memcmp(st.local_ewma_ms, idle, sizeof(idle)) == 0);
        PASS();
    }
_test_next:
    mesh_distcc_shutdown();
    return failures;
}

static int distcc_test_peer_calibration_status(void)
{
    int failures = 0;
    TEST("mesh_distcc status: peer cache-hit and cold-compile EWMA extrema") {
        mesh_distcc_shutdown();
        mesh_distcc_status_t st;
        const uint8_t warm_pk[32] = {1}, cold_pk[32] = {2};
        const size_t small = 16u * 1024u, medium = 120u * 1024u;
        mesh_distcc_test_ipc_record_shadow(warm_pk, small, 4096u, 20u, 0u, 0u, NULL);
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.max_peer_hit_ewma_pct, 100u);
        ASSERT_EQ(st.min_peer_cold_ewma_ms, 0u);

        mesh_distcc_test_ipc_record_shadow(warm_pk, small, 4096u, 120u, 100u, 0u, NULL);
        mesh_distcc_test_ipc_record_shadow(warm_pk, medium, 4096u, 100u, 80u, 0u, NULL);
        mesh_distcc_test_ipc_record_shadow(cold_pk, medium, 4096u, 60u, 40u, 0u, NULL);
        mesh_distcc_test_ipc_record_shadow(cold_pk, medium, 4096u, 100u, 80u, 0u, NULL);
        mesh_distcc_test_ipc_record_shadow(cold_pk, medium, 4096u, 20u, 0u, 0u, NULL);
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.max_peer_hit_ewma_pct, 75u);
        ASSERT_EQ(st.min_peer_cold_ewma_ms, 50u);

        mesh_distcc_shutdown();
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.max_peer_hit_ewma_pct, 0u);
        ASSERT_EQ(st.min_peer_cold_ewma_ms, 0u);
        PASS();
    }
_test_next:
    mesh_distcc_shutdown();
    return failures;
}

#if !defined(_WIN32)
extern bool mesh_distcc_test_loopback_client(
    const char *dir, const struct vcs_dist_wire_req *req, bool legacy,
    struct mesh_distcc_remote_result *result);
extern bool mesh_distcc_test_loopback_relay(
    const char *dir, const uint8_t *probe, size_t probe_len,
    const uint8_t *upload, size_t upload_len, uint8_t **reply, size_t *reply_len);

struct distcc_v2_fixture {
    size_t count;
    size_t lengths[2];
    uint32_t versions[2];
};

static bool distcc_v2_fixture_exchange(const uint8_t *wire, size_t len,
                                        uint8_t **reply, size_t *reply_len,
                                        void *ctx)
{
    struct distcc_v2_fixture *f = ctx;
    if (f->count == 2u || len < VCS_DIST_WIRE_REQ_HDR_LEN)
        return false;
    f->lengths[f->count] = len;
    f->versions[f->count++] = zcl_read_u32_le(wire + 8);
    bool dispatched;
    return mesh_distcc_test_request(wire, len, reply, reply_len, &dispatched);
}

static bool distcc_v2_worker_refused(const uint8_t *wire, size_t len)
{
    enum vcs_dist_wire_status status;
    bool dispatched;
    return mesh_distcc_test_request_status(wire, len, &status, &dispatched) &&
           dispatched && status == VCS_DIST_STATUS_MALFORMED;
}

static bool distcc_v2_rejects_invalid_streams(uint8_t *wire, size_t len)
{
    struct mesh_distcc_worker_stats before, after;
    mesh_distcc_worker_get_stats(&before);
    uint32_t payload_len = zcl_read_u32_le(wire + 16);
    uint32_t tu_len = zcl_read_u32_le(wire + 120);
    /* Oversized declaration, output overflow, and short output. */
    const uint32_t bad_lengths[] = {
        VCS_DIST_WIRE_MAX_PREPROC + 1u, tu_len - 1u, tu_len + 1u,
    };
    for (size_t i = 0; i < sizeof(bad_lengths) / sizeof(bad_lengths[0]); i++) {
        zcl_write_u32_le(wire + 120, bad_lengths[i]);
        if (!distcc_v2_worker_refused(wire, len))
            return false;
    }
    zcl_write_u32_le(wire + 120, tu_len);
    /* Corrupt checksum, trailing bytes within the frame, wrong expanded digest. */
    wire[len - 1u] ^= 1u;
    if (!distcc_v2_worker_refused(wire, len))
        return false;
    wire[len - 1u] ^= 1u;
    wire[len] = 0;
    zcl_write_u32_le(wire + 16, payload_len + 1u);
    if (!distcc_v2_worker_refused(wire, len + 1u))
        return false;
    zcl_write_u32_le(wire + 16, payload_len);
    wire[84] ^= 1u;
    if (!distcc_v2_worker_refused(wire, len))
        return false;
    mesh_distcc_worker_get_stats(&after);
    return after.cache_hits == before.cache_hits &&
           after.cache_misses == before.cache_misses;
}

static int distcc_test_v2_worker(void)
{
    int failures = 0;
    char dir[256], cache_dir[320], admit_dir[320];
    test_make_tmpdir(dir, sizeof(dir), "mesh_distcc", "v2");
    snprintf(cache_dir, sizeof(cache_dir), "%s/cache", dir);
    snprintf(admit_dir, sizeof(admit_dir), "%s/admit", dir);
    uint8_t *v1 = NULL, *hit = NULL;
    struct mesh_distcc_remote_result result = {0};
    TEST("mesh_distcc worker: raw and compressed cold parity, RAM and disk probes, invalid streams") {
        static const uint8_t flags[] = "-std=c23\n-O2\n-g0\n-fno-ident\n";
        static const char source[] = "int distcc_v2_fixture(void) { return 23; }\n";
        uint8_t tu[8192], wire[sizeof(tu) + 512u], probe[256];
        memset(tu, ' ', sizeof(tu));
        memcpy(tu, source, sizeof(source) - 1u);
        tu[sizeof(tu) - 1u] = '\n';
        struct vcs_dist_wire_req req = {
            .flags_len = sizeof(flags) - 1u, .flags_bytes = flags,
            .preproc_len = sizeof(tu), .preproc_bytes = tu,
            .toolchain_fp = {0x42, 0x23},
        };
        mesh_distcc_test_set_toolchain_fp(req.toolchain_fp);
        mesh_distcc_test_set_admit_policy(admit_dir, 1u);
        size_t len = 0, v1_len = 0, hit_len = 0, probe_len = 0;
        bool dispatched = false;
        enum vcs_dist_wire_status status;
        struct vcs_dist_wire_resp raw, cached;

        ASSERT(vcs_dist_wire_req_encode(&req, wire, sizeof(wire), &len));
        ASSERT(mesh_distcc_test_request(wire, len, &v1, &v1_len, &dispatched));
        ASSERT(dispatched && vcs_dist_wire_resp_decode(v1, v1_len, &raw));
        ASSERT(raw.status == VCS_DIST_STATUS_OK && raw.obj_len && raw.elapsed_ms);

        mesh_distcc_test_set_verifier_path(NULL);
        mesh_distcc_test_set_cache_dir(cache_dir);
        ASSERT(vcs_dist_wire_mesh_req_encode(&req, VCS_DIST_REQ_CACHE_PROBE,
                                            probe, sizeof(probe), &probe_len));
        ASSERT_EQ(probe_len, VCS_DIST_WIRE_MESH_HDR_LEN + req.flags_len);
        ASSERT(probe_len < 500u && memcmp(probe, "Z23C", 4) == 0);
        ASSERT(!vcs_dist_wire_req_peek_total(probe, probe_len, &len, &status));
        ASSERT_EQ(status, VCS_DIST_STATUS_MALFORMED);
        ASSERT(mesh_distcc_test_request_status(probe, probe_len, &status, &dispatched));
        ASSERT(dispatched && status == VCS_DIST_STATUS_CACHE_MISS);

        ASSERT(vcs_dist_wire_mesh_req_encode(&req, VCS_DIST_REQ_ZLIB,
                                            wire, sizeof(wire), &len));
        ASSERT(len < sizeof(tu) && zcl_read_u32_le(wire + 8) == VCS_DIST_WIRE_MESH_VERSION);
        const uint8_t peer[32] = {0x23};
        struct distcc_v2_fixture fixture = {0};
        mesh_distcc_test_set_exchange(distcc_v2_fixture_exchange, &fixture);
        ASSERT(mesh_distcc_compile_remote(peer, &req, 5000u, &result));
        ASSERT_EQ(fixture.count, (size_t)2);
        ASSERT_EQ(fixture.lengths[0], probe_len);
        ASSERT_EQ(fixture.lengths[1], len);
        ASSERT_EQ(fixture.versions[1], (uint32_t)VCS_DIST_WIRE_MESH_VERSION);
        ASSERT(result.status == VCS_DIST_STATUS_OK && result.elapsed_ms);
        ASSERT_EQ(result.obj_len, raw.obj_len);
        ASSERT(memcmp(result.obj_bytes, raw.obj_bytes, raw.obj_len) == 0);
        struct sha256_ctx sha;
        uint8_t raw_sha256[32], compressed_sha256[32];
        sha256_init(&sha);
        sha256_write(&sha, raw.obj_bytes, raw.obj_len);
        sha256_finalize(&sha, raw_sha256);
        sha256_init(&sha);
        sha256_write(&sha, result.obj_bytes, result.obj_len);
        sha256_finalize(&sha, compressed_sha256);
        ASSERT(memcmp(raw_sha256, compressed_sha256, sizeof(raw_sha256)) == 0);
        mesh_distcc_remote_result_free(&result);

        fixture = (struct distcc_v2_fixture){0};
        ASSERT(mesh_distcc_compile_remote(peer, &req, 5000u, &result));
        ASSERT_EQ(fixture.count, (size_t)1);
        ASSERT_EQ(fixture.lengths[0], probe_len);
        ASSERT(result.elapsed_ms == 0u && result.obj_len == raw.obj_len);
        ASSERT(memcmp(result.obj_bytes, raw.obj_bytes, raw.obj_len) == 0);
        mesh_distcc_remote_result_free(&result);

        for (unsigned i = 0; i < 2u; i++) {
            if (i == 1u)
                mesh_distcc_test_clear_ram_cache();
            ASSERT(mesh_distcc_test_request(probe, probe_len, &hit, &hit_len,
                                              &dispatched));
            ASSERT(dispatched && vcs_dist_wire_resp_decode(hit, hit_len, &cached));
            ASSERT(cached.status == VCS_DIST_STATUS_OK && cached.elapsed_ms == 0u);
            ASSERT_EQ(cached.obj_len, raw.obj_len);
            ASSERT(memcmp(cached.obj_bytes, raw.obj_bytes, raw.obj_len) == 0);
            free(hit);
            hit = NULL;
        }
        const uint8_t other_origin[32] = {2};
        ASSERT(mesh_distcc_test_request_from(probe, probe_len, other_origin,
                                              &hit, &hit_len, &dispatched));
        ASSERT(dispatched && vcs_dist_wire_resp_decode(hit, hit_len, &cached));
        ASSERT(cached.status == VCS_DIST_STATUS_CACHE_MISS && cached.obj_len == 0);
        free(hit);
        hit = NULL;

        ASSERT(distcc_v2_rejects_invalid_streams(wire, len));
        PASS();
    }
_test_next:
    free(v1);
    free(hit);
    mesh_distcc_remote_result_free(&result);
    mesh_distcc_test_set_exchange(NULL, NULL);
    mesh_distcc_test_set_cache_dir(NULL);
    mesh_distcc_test_set_admit_policy(NULL, 0u);
    mesh_distcc_test_set_verifier_path(NULL);
    mesh_distcc_test_clear_toolchain_fp();
    test_rm_rf_recursive(dir);
    return failures;
}

static int distcc_test_v2_loopback(void)
{
    int failures = 0;
    char direct_dir[256], legacy_dir[256], relay_dir[256];
    test_make_tmpdir(direct_dir, sizeof(direct_dir), "mesh_distcc", "v2-direct");
    test_make_tmpdir(legacy_dir, sizeof(legacy_dir), "mesh_distcc", "v2-legacy");
    test_make_tmpdir(relay_dir, sizeof(relay_dir), "mesh_distcc", "v2-relay");
    struct mesh_distcc_remote_result direct = {0}, legacy = {0};
    uint8_t *reply = NULL;
    TEST("mesh_distcc loopback: same-stream v2 miss, v1 fallback, and warm-cache relay miss") {
        static const uint8_t flags[] = "-std=c23\n-O2\n-g0\n-fno-ident\n";
        static const char source[] = "int distcc_loopback_tu(void) { return 23; }\n";
        uint8_t tu[8192], upload[sizeof(tu) + 512u], probe[256];
        memset(tu, ' ', sizeof(tu));
        memcpy(tu, source, sizeof(source) - 1u);
        tu[sizeof(tu) - 1u] = '\n';
        struct vcs_dist_wire_req req = {
            .flags_len = sizeof(flags) - 1u, .flags_bytes = flags,
            .preproc_len = sizeof(tu), .preproc_bytes = tu,
            .toolchain_fp = {0x42, 0x23},
        };
        mesh_distcc_test_set_toolchain_fp(req.toolchain_fp);
        ASSERT(mesh_distcc_test_loopback_client(direct_dir, &req, false, &direct));
        ASSERT(direct.transport_ok && direct.obj_len && direct.elapsed_ms);
        ASSERT(mesh_distcc_test_loopback_client(legacy_dir, &req, true, &legacy));
        ASSERT(legacy.transport_ok && legacy.elapsed_ms);
        ASSERT_EQ(legacy.obj_len, direct.obj_len);
        ASSERT(memcmp(legacy.obj_bytes, direct.obj_bytes, direct.obj_len) == 0);

        size_t probe_len, upload_len, reply_len;
        ASSERT(vcs_dist_wire_mesh_req_encode(&req, VCS_DIST_REQ_CACHE_PROBE,
                                            probe, sizeof(probe), &probe_len));
        ASSERT(vcs_dist_wire_mesh_req_encode(&req, VCS_DIST_REQ_ZLIB,
                                            upload, sizeof(upload), &upload_len));
        ASSERT(upload_len < sizeof(tu));
        ASSERT(mesh_distcc_test_loopback_relay(relay_dir, probe, probe_len,
                                             upload, upload_len, &reply, &reply_len));
        struct vcs_dist_wire_resp relayed;
        ASSERT(vcs_dist_wire_resp_decode(reply, reply_len, &relayed));
        ASSERT_EQ(relayed.status, VCS_DIST_STATUS_OK);
        ASSERT_EQ(relayed.obj_len, legacy.obj_len);
        struct sha256_ctx sha;
        uint8_t expected[32], actual[32];
        sha256_init(&sha);
        sha256_write(&sha, legacy.obj_bytes, legacy.obj_len);
        sha256_finalize(&sha, expected);
        sha256_init(&sha);
        sha256_write(&sha, relayed.obj_bytes, relayed.obj_len);
        sha256_finalize(&sha, actual);
        ASSERT(memcmp(actual, expected, sizeof(actual)) == 0);
        PASS();
    }
_test_next:
    free(reply);
    mesh_distcc_remote_result_free(&legacy);
    mesh_distcc_remote_result_free(&direct);
    mesh_distcc_test_clear_toolchain_fp();
    test_rm_rf_recursive(relay_dir);
    test_rm_rf_recursive(legacy_dir);
    test_rm_rf_recursive(direct_dir);
    return failures;
}

static int distcc_test_worker_validation(void)
{
    int failures = 0;
    TEST("mesh_distcc worker: raw v1 ingress, fail-closed validation and recovery") {
        static const uint8_t flags[] = "-std=c23\n-O2\n";
        static const uint8_t rejected_flags[] = "-include\n";
        static const uint8_t tu[] = "int distcc_fixture(void) { return 23; }\n";
        uint8_t fp[32];
        memset(fp, 0x42, sizeof(fp));
        mesh_distcc_test_set_toolchain_fp(fp);
        mesh_distcc_test_set_verifier_path("/dev/null/z23-distcc-verifier");

        struct vcs_dist_wire_req req = {
            .version = VCS_DIST_WIRE_VERSION,
            .flags_len = sizeof(flags) - 1u,
            .flags_bytes = flags,
            .preproc_len = sizeof(tu) - 1u,
            .preproc_bytes = tu,
        };
        memcpy(req.toolchain_fp, fp, sizeof(fp));
        uint8_t wire[512];
        size_t len = 0;
        enum vcs_dist_wire_status status;
        bool dispatched;
        ASSERT(vcs_dist_wire_req_encode(&req, wire, sizeof(wire), &len));

        wire[0] ^= 1u;
        ASSERT(mesh_distcc_test_request_status(wire, len, &status, &dispatched));
        ASSERT(!dispatched);
        ASSERT_EQ(status, VCS_DIST_STATUS_MALFORMED);
        wire[0] ^= 1u;

        uint8_t trailing[4097] = { 0 };
        memcpy(trailing, wire, len);
        ASSERT(mesh_distcc_test_request_status(trailing, sizeof(trailing),
                                              &status, &dispatched));
        ASSERT(!dispatched);
        ASSERT_EQ(status, VCS_DIST_STATUS_MALFORMED);

        wire[len - 1u] ^= 1u;
        ASSERT(mesh_distcc_test_request_status(wire, len, &status, &dispatched));
        ASSERT(dispatched);
        ASSERT_EQ(status, VCS_DIST_STATUS_MALFORMED);
        wire[len - 1u] ^= 1u;

        zcl_write_u32_le(wire + 16, VCS_DIST_WIRE_MAX_PREPROC + 1u);
        ASSERT(mesh_distcc_test_request_status(wire, len, &status, &dispatched));
        ASSERT(!dispatched);
        ASSERT_EQ(status, VCS_DIST_STATUS_OVERSIZED);

        req.toolchain_fp[0] ^= 1u;
        ASSERT(vcs_dist_wire_req_encode(&req, wire, sizeof(wire), &len));
        ASSERT(mesh_distcc_test_request_status(wire, len, &status, &dispatched));
        ASSERT(dispatched);
        ASSERT_EQ(status, VCS_DIST_STATUS_TOOLCHAIN_MISMATCH);
        req.toolchain_fp[0] ^= 1u;

        req.flags_len = sizeof(rejected_flags) - 1u;
        req.flags_bytes = rejected_flags;
        ASSERT(vcs_dist_wire_req_encode(&req, wire, sizeof(wire), &len));
        ASSERT(mesh_distcc_test_request_status(wire, len, &status, &dispatched));
        ASSERT(dispatched);
        ASSERT_EQ(status, VCS_DIST_STATUS_DISALLOWED_FLAGS);

        struct mesh_distcc_worker_stats before, after;
        mesh_distcc_worker_get_stats(&before);
        ASSERT_EQ(before.cache_misses, UINT64_C(0));
        req.flags_len = sizeof(flags) - 1u;
        req.flags_bytes = flags;
        ASSERT(vcs_dist_wire_req_encode(&req, wire, sizeof(wire), &len));
        ASSERT(mesh_distcc_test_request_status(wire, len, &status, &dispatched));
        ASSERT(dispatched);
        ASSERT_EQ(status, VCS_DIST_STATUS_CONFINEMENT_FAILED);
        mesh_distcc_worker_get_stats(&after);
        ASSERT_EQ(after.cache_misses, UINT64_C(1));
        PASS();
    }
_test_next:
    mesh_distcc_test_set_verifier_path(NULL);
    mesh_distcc_test_clear_toolchain_fp();
    return failures;
}

static int distcc_test_ipc_local_obs_wire(void)
{
    int failures = 0;
    char dir[256], sock[300];
    test_make_tmpdir(dir, sizeof(dir), "mesh_distcc", "obs");
    snprintf(sock, sizeof(sock), "%s/distcc.sock", dir);
    TEST("mesh_distcc ipc: Z23COBS local observation frame updates adaptive offload over AF_UNIX") {
        mesh_distcc_shutdown();
        uint8_t pk[32];
        memset(pk, 0x77, 32);
        bool would = false;
        /* Baseline without local obs: homogeneous 80 ms + 60 ms WAN skips at qdepth=0. */
        mesh_distcc_test_ipc_record_shadow(pk, 120u * 1024u, 16u * 1024u,
                                           140u, 80u, 0u, &would);
        mesh_distcc_test_ipc_record_shadow(pk, 120u * 1024u, 16u * 1024u,
                                           140u, 80u, 0u, &would);
        ASSERT(!mesh_distcc_test_ipc_adaptive_should_try(pk, 120u * 1024u,
                                                         0u, 1u));
        ASSERT(mesh_distcc_ipc_start(sock, distcc_ipc_count_handler, NULL));
        uint8_t pkt[24];
        memset(pkt, 0, sizeof(pkt));
        memcpy(pkt, "Z23COBS", 8u);
        zcl_write_u32_le(pkt + 8u, 120u * 1024u);
        zcl_write_u32_le(pkt + 12u, 500u);
        zcl_write_u32_le(pkt + 16u, 0u);
        for (int k = 0; k < 2; k++) {
            int fd = distcc_ipc_connect_local(sock);
            ASSERT(fd >= 0);
            ASSERT_EQ(write(fd, pkt, sizeof(pkt)), (ssize_t)sizeof(pkt));
            (void)close(fd);
        }
        bool flipped = false;
        for (int i = 0; i < 200; i++) {
            if (mesh_distcc_test_ipc_adaptive_should_try(pk, 120u * 1024u,
                                                         0u, 1u)) {
                flipped = true;
                break;
            }
            (void)poll(NULL, 0, 5);
        }
        ASSERT(flipped);
        mesh_distcc_status_t st;
        mesh_distcc_ipc_get_stats(&st);
        ASSERT_EQ(st.local_obs_count, 2u);
        ASSERT_EQ(st.local_ewma_ms[1], 500u);
        mesh_distcc_ipc_stop();
        PASS();
    }
_test_next:
    mesh_distcc_ipc_stop();
    mesh_distcc_shutdown();
    test_rm_rf_recursive(dir);
    return failures;
}
#endif

static int distcc_test_busy_cooldown(void)
{
    int failures = 0;
    TEST("mesh_distcc: worker busy cooldown doubles to 4000 ms and resets") {
        const uint8_t peer[32] = { 1 };
        const uint8_t other[32] = { 0xff };
        const uint32_t delays[] = { 500, 1000, 2000, 4000, 4000 };
        /* An oversized request observes eligibility without opening a stream. */
        const struct vcs_dist_wire_req req = {
            .preproc_len = VCS_DIST_WIRE_MAX_PREPROC + 1u,
        };
        struct mesh_distcc_remote_result res;
        mesh_distcc_quarantine_reset();
        int64_t now = 10000;
        mesh_distcc_test_set_busy_clock(now);
        for (size_t i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
            mesh_distcc_test_record_busy_result(peer, true);
            mesh_distcc_test_set_busy_clock(now + delays[i] - 1);
            ASSERT(!mesh_distcc_compile_remote(peer, &req, 100u, &res));
            ASSERT_EQ(res.status, VCS_DIST_STATUS_HOST_BUSY);
            ASSERT(!res.transport_ok);
            ASSERT(strcmp(res.error, "peer_busy_cooldown") == 0);
            ASSERT(!mesh_distcc_compile_remote(other, &req, 100u, &res));
            ASSERT_EQ(res.status, VCS_DIST_STATUS_OVERSIZED);
            now += delays[i];
            mesh_distcc_test_set_busy_clock(now);
            ASSERT(!mesh_distcc_compile_remote(peer, &req, 100u, &res));
            ASSERT_EQ(res.status, VCS_DIST_STATUS_OVERSIZED);
            if (i == 0) {
                /* Fill the other 63 slots with peers whose streaks ended. */
                for (uint8_t id = 2; id <= 64; id++) {
                    const uint8_t idle[32] = { id };
                    mesh_distcc_test_record_busy_result(idle, true);
                    mesh_distcc_test_record_busy_result(idle, false);
                }
                mesh_distcc_test_record_busy_result(other, true);
                ASSERT(!mesh_distcc_compile_remote(other, &req, 100u, &res));
                ASSERT_EQ(res.status, VCS_DIST_STATUS_HOST_BUSY);
            }
        }
        mesh_distcc_test_record_busy_result(peer, false);
        mesh_distcc_test_record_busy_result(peer, true);
        mesh_distcc_test_set_busy_clock(now + 499);
        ASSERT(!mesh_distcc_compile_remote(peer, &req, 100u, &res));
        ASSERT_EQ(res.status, VCS_DIST_STATUS_HOST_BUSY);
        mesh_distcc_test_set_busy_clock(now + 500);
        ASSERT(!mesh_distcc_compile_remote(peer, &req, 100u, &res));
        ASSERT_EQ(res.status, VCS_DIST_STATUS_OVERSIZED);
        PASS();
    }
_test_next:
    mesh_distcc_test_set_busy_clock(-1);
    mesh_distcc_quarantine_reset();
    return failures;
}

int test_mesh_distcc(void)
{
    int failures = 0;
    printf("\n=== test_mesh_distcc ===\n");
    failures += distcc_test_wire_req();
    failures += distcc_test_wire_incompressible();
    failures += distcc_test_wire_resp();
    failures += distcc_test_scheduler_and_quarantine();
    failures += distcc_test_heterogeneous_and_cache_hit();
    failures += distcc_test_auto_cold_start();
    failures += distcc_test_auto_placement();
    failures += distcc_test_local_calibration_status();
    failures += distcc_test_peer_calibration_status();
    failures += distcc_test_busy_cooldown();
#if !defined(_WIN32)
    failures += distcc_test_worker_validation();
    failures += distcc_test_v2_worker();
    failures += distcc_test_v2_loopback();
    failures += distcc_test_ipc_local_obs_wire();
    failures += distcc_test_zcc_verified_guard();
    failures += distcc_test_zcc_flight();
    failures += distcc_test_zcc_peer_close();
    failures += distcc_test_zcc_auto_sock();
    failures += distcc_test_zcc_cross_lane_normalize();
    failures += distcc_test_local_io_budget_and_stop();
#endif
    failures += mesh_distcc_test_service_cases();
    failures += mesh_distcc_test_ipc_cases();
    failures += mesh_distcc_test_ipc_hardening_cases();
    if (failures)
        printf("  mesh_distcc: %d FAILURES\n", failures);
    else
        printf("  mesh_distcc: all OK\n");
    return failures;
}
