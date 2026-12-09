/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: unit and integration tests for distributed C23 compilation
 * wire framing, earliest-completion offload scheduler, quarantine table,
 * ZCC_VERIFIED guard, and "c23cc" mesh stream service. */

#include "test/test_core.h"

#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "config/boot_internal.h"
#include "config/mesh_distcc.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "sha3/sha3.h"
#include "vcs/dist_compile_wire.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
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

static int distcc_run_zcc(const char *zcc_bin, const char *cache_dir,
                          const char *sock_path, bool verified,
                          const char *src_path, const char *out_path)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        (void)setenv("ZCC_DIR", cache_dir, 1);
        (void)setenv("ZCL_DISTCC", "1", 1);
        (void)setenv("ZCL_DISTCC_SOCK", sock_path, 1);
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
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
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
#endif

int test_mesh_distcc(void)
{
    int failures = 0;
    printf("\n=== test_mesh_distcc ===\n");
    failures += distcc_test_wire_req();
    failures += distcc_test_wire_resp();
    failures += distcc_test_scheduler_and_quarantine();
#if !defined(_WIN32)
    failures += distcc_test_zcc_verified_guard();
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
