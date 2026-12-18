/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: local toolchain fingerprint discovery and bounded confined
 * single-TU execution via z23-package-verify --zbuild-tu-* for "c23cc". */
// supervisor-ok:bounded-distcc-tu-worker - one-shot confined compile worker capped at MESH_DISTCC_MAX_INFLIGHT and reaped by thread_registry

#include "mesh_distcc_internal.h"

#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "platform/clock.h"
#include "platform/host_admit.h"
#include "platform/logical_cpu.h"
#include "platform/os_proc.h"
#include "platform/temp_directory.h"
#include "sha3/sha3.h"
#include "util/log_macros.h"
#include "util/spawn.h"
#include "util/thread_registry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static zcl_once_t g_worker_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_worker_mu;
static zcl_cond_t g_worker_cv;
static uint32_t g_inflight = 0;
#if !defined(_WIN32) && !defined(__APPLE__)
static bool g_monotonic_cv;
#endif

#if !defined(_WIN32)
static uint64_t g_admit_busy = 0;
static uint64_t g_single_flight_coalesced;
static uint64_t g_flight_generation;
static uint32_t g_compile_active;

/* Each live slot has one reference per attached worker. The published wire
 * stays immutable until the last reference is released. */
struct mdw_flight {
    uint8_t key[32];
    uint8_t origin[32];
    uint32_t version;
    uint32_t refs;
    bool done;
    bool ok;
    uint8_t *wire;
    size_t wire_len;
};
static struct mdw_flight g_flights[MESH_DISTCC_MAX_INFLIGHT];
#endif

#ifdef ZCL_TESTING
static char g_verifier_override[4096];
#if !defined(_WIN32)
static char g_admit_dir_override[4096];
static uint32_t g_admit_max_slots_override = 0;
static bool g_workers_paused;
static bool g_flight_leaders_paused;
static uint32_t g_flight_leader_permits;
#endif
#endif

static void mdw_once_init(void)
{
    zcl_mutex_init(&g_worker_mu);
#if !defined(_WIN32) && !defined(__APPLE__)
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) == 0) {
        g_monotonic_cv = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0 &&
                         pthread_cond_init(&g_worker_cv, &attr) == 0;
        pthread_condattr_destroy(&attr);
    }
    if (g_monotonic_cv)
        return;
    LOG_ERROR("mesh.distcc", "cannot initialize monotonic worker waits");
#endif
    zcl_cond_init(&g_worker_cv);
}

void mesh_distcc_worker_init(void)
{
    (void)zcl_once_call(&g_worker_once, mdw_once_init);
}

static int64_t mdw_wait_clock_ms(void)
{
#if defined(_WIN32)
    return clock_now_monotonic_raw_us() / 1000;
#else
    struct timespec now;
    /* Match the kernel's timed wait even when the application clock is virtual. */
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) // platform-ok: kernel condition wait clock
        return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
#endif
}

static bool mdw_wait_until_locked(int64_t deadline_ms)
{
    int64_t now = mdw_wait_clock_ms();
    int64_t remaining_ms = deadline_ms - now;
    if (now < 0 || remaining_ms <= 0)
        return false;
#if defined(_WIN32)
    return mesh_distcc_cond_wait_ms(&g_worker_cv, &g_worker_mu,
                                     (uint32_t)remaining_ms);
#elif defined(__APPLE__)
    struct timespec remaining = {
        .tv_sec = (time_t)(remaining_ms / 1000),
        .tv_nsec = (long)((remaining_ms % 1000) * 1000000),
    };
    return pthread_cond_timedwait_relative_np(&g_worker_cv, &g_worker_mu,
                                              &remaining) == 0;
#else
    if (g_monotonic_cv) {
        struct timespec deadline = {
            .tv_sec = (time_t)(deadline_ms / 1000),
            .tv_nsec = (long)((deadline_ms % 1000) * 1000000),
        };
        return pthread_cond_timedwait(&g_worker_cv, &g_worker_mu,
                                      &deadline) == 0;
    }
    uint32_t wait_ms = remaining_ms > (int64_t)UINT32_MAX
                           ? UINT32_MAX
                           : (uint32_t)remaining_ms;
    return mesh_distcc_cond_wait_ms(&g_worker_cv, &g_worker_mu, wait_ms);
#endif
}

void mesh_distcc_worker_get_stats(struct mesh_distcc_worker_stats *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    mesh_distcc_cache_get_stats(&out->cache_hits, &out->cache_misses,
                                &out->cache_bytes, &out->cache_entries);
#if !defined(_WIN32)
    mesh_distcc_worker_init();
    zcl_mutex_lock(&g_worker_mu);
    out->admit_busy = g_admit_busy;
    out->single_flight_coalesced = g_single_flight_coalesced;
    zcl_mutex_unlock(&g_worker_mu);
#endif
}

void mesh_distcc_worker_cache_stats(uint64_t *hits_out, uint64_t *misses_out,
                                    uint64_t *bytes_out)
{
    mesh_distcc_cache_get_stats(hits_out, misses_out, bytes_out, NULL);
}

static enum vcs_dist_wire_status mdw_validate_req(
    const struct mesh_distcc_session *s, struct vcs_dist_wire_mesh_req *mesh,
    uint8_t canonical_flags_sha3[32], char driver[ZCL_TOOLCHAIN_PATH_SIZE])
{
    if (!vcs_dist_wire_mesh_req_decode(s->in_buf, s->in_len, mesh))
        return VCS_DIST_STATUS_MALFORMED;
    if (mesh_distcc_server_session_continued(s) &&
        (mesh->mode == VCS_DIST_REQ_CACHE_PROBE ||
         mesh->req.version != VCS_DIST_WIRE_MESH_VERSION))
        return VCS_DIST_STATUS_MALFORMED;
    const struct vcs_dist_wire_req *req = &mesh->req;
    uint8_t local_fp[32];
    if (!mesh_distcc_local_toolchain_fp_with_driver(local_fp, driver))
        return VCS_DIST_STATUS_CONFINEMENT_FAILED;
    if (memcmp(local_fp, req->toolchain_fp, 32) != 0)
        return VCS_DIST_STATUS_TOOLCHAIN_MISMATCH;
    char rows[VCS_DIST_MAX_FLAGS][VCS_DIST_FLAG_MAX_LEN];
    size_t flag_count = 0;
    if (!vcs_dist_flags_parse_file_buf((const char *)req->flags_bytes,
                                       req->flags_len, rows, &flag_count,
                                       canonical_flags_sha3))
        return VCS_DIST_STATUS_DISALLOWED_FLAGS;
    return VCS_DIST_STATUS_OK;
}

#if !defined(_WIN32)
static bool mdw_find_verifier(char out[4096])
{
#ifdef ZCL_TESTING
    zcl_mutex_lock(&g_worker_mu);
    bool have_override = g_verifier_override[0] != '\0';
    if (have_override)
        snprintf(out, 4096, "%s", g_verifier_override);
    zcl_mutex_unlock(&g_worker_mu);
    if (have_override)
        return access(out, X_OK) == 0;
#endif
    char exe[4096];
    char exe_dir[4096];
    exe_dir[0] = '\0';
    if (os_proc_exe_path(exe, sizeof(exe))) {
        char *slash = strrchr(exe, '/');
        if (slash && slash > exe) {
            *slash = '\0';
            snprintf(exe_dir, sizeof(exe_dir), "%s", exe);
        }
    }
    const char *roots[2] = { exe_dir[0] ? exe_dir : ".", "." };
    const char *mids[2] = { "/", "/build/bin/" };
    static const char *const names[2] = {
        "z23-package-verify-dev", "z23-package-verify"
    };
    for (size_t i = 0; i < 2; i++) {
        for (size_t j = 0; j < 2; j++) {
            int n = snprintf(out, 4096, "%s%s%s", roots[i], mids[i], names[j]);
            if (n > 0 && n < 4096 && access(out, X_OK) == 0)
                return true;
        }
    }
    return false;
}

static bool mdw_write_private_file(const char *path, const uint8_t *data,
                                   size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    size_t off = 0;
    bool ok = true;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            ok = false;
            break;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0)
        ok = false;
    return ok;
}

static bool mdw_read_bounded_file(const char *path, size_t max_bytes,
                                  uint8_t **out_buf, size_t *out_len)
{
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > (uint64_t)max_bytes)
        return false;
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = zcl_malloc(sz, "mesh_distcc_obj");
    if (!buf)
        return false;
    FILE *f = fopen(path, "rb");
    if (!f) {
        free(buf);
        return false;
    }
    size_t got = fread(buf, 1, sz, f);
    bool clean = !ferror(f) && got == sz;
    if (fclose(f) != 0)
        clean = false;
    if (!clean) {
        free(buf);
        return false;
    }
    *out_buf = buf;
    *out_len = sz;
    return true;
}

static bool mdw_read_optional_file(const char *path, size_t max_bytes,
                                   uint8_t **out_buf, size_t *out_len)
{
    *out_buf = NULL;
    *out_len = 0;
    struct stat st;
    if (lstat(path, &st) != 0)
        return errno == ENOENT;
    if (!S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size > (uint64_t)max_bytes)
        return false;
    if (st.st_size == 0)
        return true;
    return mdw_read_bounded_file(path, max_bytes, out_buf, out_len);
}

static uint32_t mdw_parse_confinement(const char *diag)
{
    uint32_t mask = 0;
    if (strstr(diag, "landlock=1")) mask |= VCS_DIST_CONFINE_LANDLOCK;
    if (strstr(diag, "seccomp=1"))  mask |= VCS_DIST_CONFINE_SECCOMP;
    if (strstr(diag, "rlimits=1"))  mask |= VCS_DIST_CONFINE_RLIMITS;
    if (strstr(diag, "network=0"))  mask |= VCS_DIST_CONFINE_NO_NET;
    if (strstr(diag, "seatbelt=1")) mask |= VCS_DIST_CONFINE_SEATBELT;
    return mask;
}

static enum vcs_dist_wire_status mdw_classify_error(const char *diag,
                                                    int exit_code)
{
    if (exit_code == 4 || strstr(diag, "landlock-unavailable") ||
        strstr(diag, "seatbelt-unavailable") ||
        strstr(diag, "zbuild-tu-error=sandbox"))
        return VCS_DIST_STATUS_CONFINEMENT_FAILED;
    if (strstr(diag, "flags-not-allowlisted"))
        return VCS_DIST_STATUS_DISALLOWED_FLAGS;
    return VCS_DIST_STATUS_COMPILE_FAILED;
}

static bool mdw_encode_ok_resp(const uint8_t *obj, size_t obj_len,
                               const uint8_t *err, size_t err_len,
                               uint64_t elapsed_ms, uint32_t confinement_mask,
                               const uint8_t *cache_key,
                               uint8_t **wire_out, size_t *wire_len_out)
{
    struct vcs_dist_wire_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.version = VCS_DIST_WIRE_VERSION;
    resp.status = VCS_DIST_STATUS_OK;
    resp.exit_code = 0;
    resp.elapsed_ms = elapsed_ms;
    resp.confinement_mask = confinement_mask;
    resp.obj_len = (uint32_t)obj_len;
    resp.obj_bytes = obj;
    resp.stderr_len = (uint32_t)err_len;
    resp.stderr_bytes = err_len ? err : NULL;
    size_t need = vcs_dist_wire_resp_encoded_size(resp.obj_len,
                                                  resp.stderr_len);
    if (need == 0)
        return false;
    uint8_t *wire = zcl_malloc(need, "mesh_distcc_ok_resp");
    if (!wire)
        return false;
    uint8_t *cached = NULL;
    if (cache_key && confinement_mask && need <= MESH_DISTCC_CACHE_MAX_ITEM_BYTES)
        cached = zcl_malloc(need, "mesh_distcc_ok_resp");
    size_t encoded = 0;
    if (!vcs_dist_wire_resp_encode_with_cache(&resp, wire, need, &encoded, cached)) {
        free(cached);
        free(wire);
        return false;
    }
    *wire_out = wire;
    *wire_len_out = encoded;
    if (cached)
        mesh_distcc_cache_store(cache_key, cached, encoded);
    return true;
}

static void mdw_cleanup_work(const char *work_dir, const char *in_dir,
                             const char *out_dir, const char *unit_i,
                             const char *flags_f, const char *unit_o,
                             const char *err_f)
{
    (void)unlink(err_f);
    (void)unlink(unit_o);
    (void)unlink(unit_i);
    (void)unlink(flags_f);
    (void)rmdir(out_dir);
    (void)rmdir(in_dir);
    (void)rmdir(work_dir);
}

static bool mdw_format_paths(const char *work_dir,
                             char in_dir[640], char out_dir[640],
                             char unit_i[768], char flags_f[768],
                             char unit_o[768], char err_f[768])
{
    int n1 = snprintf(in_dir, 640, "%s/in", work_dir);
    int n2 = snprintf(out_dir, 640, "%s/out", work_dir);
    if (n1 <= 0 || n1 >= 640 || n2 <= 0 || n2 >= 640)
        return false;
    int n3 = snprintf(unit_i, 768, "%s/unit.i", in_dir);
    int n4 = snprintf(flags_f, 768, "%s/flags.txt", in_dir);
    int n5 = snprintf(unit_o, 768, "%s/unit.o", out_dir);
    int n6 = snprintf(err_f, 768, "%s/unit.err", out_dir);
    return n3 > 0 && n3 < 768 && n4 > 0 && n4 < 768 && n5 > 0 && n5 < 768 &&
           n6 > 0 && n6 < 768;
}

static bool mdw_prepare_work(const struct vcs_dist_wire_req *req,
                             char work_dir[PLATFORM_TEMP_PATH_MAX],
                             char in_dir[640], char out_dir[640],
                             char unit_i[768], char flags_f[768],
                             char unit_o[768], char err_f[768])
{
    if (!platform_temp_directory_create("z23cc-", work_dir,
                                        PLATFORM_TEMP_PATH_MAX))
        return false;
    if (!mdw_format_paths(work_dir, in_dir, out_dir, unit_i, flags_f, unit_o,
                          err_f)) {
        (void)rmdir(work_dir);
        return false;
    }
    const uint8_t empty_nl[1] = { '\n' };
    const uint8_t *fbytes = req->flags_len ? req->flags_bytes : empty_nl;
    size_t flen = req->flags_len ? req->flags_len : 1u;
    if (mkdir(in_dir, 0700) != 0 || mkdir(out_dir, 0700) != 0 ||
        !mdw_write_private_file(unit_i, req->preproc_bytes, req->preproc_len) ||
        !mdw_write_private_file(flags_f, fbytes, flen)) {
        mdw_cleanup_work(work_dir, in_dir, out_dir, unit_i, flags_f, unit_o,
                         err_f);
        return false;
    }
    return true;
}

static bool mdw_compute_cache_key(const struct vcs_dist_wire_req *req,
                                  const uint8_t canonical_flags_sha3[32],
                                  uint8_t out_key[32])
{
    memset(out_key, 0, 32u);
    bool fp_nonzero = false;
    for (size_t i = 0; i < 32u; i++) {
        if (req->toolchain_fp[i] != 0)
            fp_nonzero = true;
    }
    if (!fp_nonzero)
        return false;
    struct vcs_dist_compile_key ck;
    memcpy(ck.flags_sha3, canonical_flags_sha3, 32u);
    memcpy(ck.toolchain_fp, req->toolchain_fp, 32u);
    memcpy(ck.preproc_sha3, req->preproc_sha3, 32u);
    return vcs_dist_compile_cache_key(&ck, out_key);
}

static bool mdw_handle_compile_ok(const char *unit_o, const char *err_f,
                                  const char *diag, uint64_t elapsed_ms,
                                  bool have_key, const uint8_t cache_key[32],
                                  uint8_t **wire_out, size_t *wire_len_out)
{
    uint8_t *obj = NULL, *err_bytes = NULL;
    size_t obj_len = 0, err_len = 0;
    bool ok = false;
    if (mdw_read_bounded_file(unit_o, VCS_DIST_WIRE_MAX_OBJECT,
                              &obj, &obj_len) &&
        mdw_read_optional_file(err_f, VCS_DIST_WIRE_MAX_STDERR,
                               &err_bytes, &err_len)) {
        uint32_t mask = mdw_parse_confinement(diag);
        ok = mdw_encode_ok_resp(obj, obj_len, err_bytes, err_len,
                                elapsed_ms, mask, have_key ? cache_key : NULL,
                                wire_out, wire_len_out);
    } else {
        ok = mesh_distcc_encode_status_resp(
            VCS_DIST_STATUS_INTERNAL_ERROR, -1, elapsed_ms,
            (const uint8_t *)"artifact read failed", 20u,
            wire_out, wire_len_out);
    }
    free(obj);
    free(err_bytes);
    return ok;
}

#define MDW_ADMIT_EST_MEM_BYTES     (INT64_C(256) << 20)
#define MDW_ADMIT_RESERVE_MEM_BYTES (INT64_C(512) << 20)
#define MDW_ADMIT_YIELD_PROBE_SLOTS 4u
#define MDW_ADMIT_FALLBACK_SLOTS 8u

/* Yield remote DISTCC_TU slots when local builds or proof lanes are active on
 * this host so local and remote work never oversubscribe CPU/RAM. */
static uint32_t mdw_effective_admit_slots(const char *admit_dir,
                                          uint32_t max_slots)
{
    struct platform_host_admit_snapshot snap;
    if (!platform_host_admit_snapshot(admit_dir, MDW_ADMIT_YIELD_PROBE_SLOTS,
                                      &snap))
        return max_slots;
    if (snap.effective_cpus < max_slots)
        max_slots = snap.effective_cpus;
    uint32_t local_busy = snap.active_slots[PLATFORM_HOST_ADMIT_LOCAL_BUILD] +
                          snap.active_slots[PLATFORM_HOST_ADMIT_PROOF];
    if (local_busy == 0)
        return max_slots;
    if (snap.effective_cpus <= 12u || local_busy >= 2u)
        return 0;
    return max_slots > 2u ? 2u : max_slots;
}

/* With no admission directory, retain the conservative legacy ceiling
 * and use the in-process count as a bound on active compiles. */
static bool mdw_fallback_has_slot(void)
{
    uint32_t cpus = platform_available_cpu_count();
    zcl_mutex_lock(&g_worker_mu);
    bool ok = g_compile_active <= MDW_ADMIT_FALLBACK_SLOTS &&
              g_compile_active <= cpus;
    zcl_mutex_unlock(&g_worker_mu);
    return ok;
}

/* Acquire one non-blocking PLATFORM_HOST_ADMIT_DISTCC_TU slot before spawning
 * a confined compiler. Returns false when unified host compute admission is
 * saturated, yielding to local work, or memory-constrained. */
static bool mdw_try_acquire_host_slot(struct platform_host_admit_lease *lease)
{
    platform_host_admit_lease_init(lease);
    char admit_dir[4096];
    admit_dir[0] = '\0';
    uint32_t max_slots = MESH_DISTCC_MAX_INFLIGHT;
    bool explicit_override = false;
#ifdef ZCL_TESTING
    zcl_mutex_lock(&g_worker_mu);
    if (g_admit_dir_override[0] != '\0') {
        snprintf(admit_dir, sizeof(admit_dir), "%s", g_admit_dir_override);
        explicit_override = true;
    }
    if (g_admit_max_slots_override > 0u)
        max_slots = g_admit_max_slots_override;
    zcl_mutex_unlock(&g_worker_mu);
#endif
    if (!explicit_override &&
        !platform_host_admit_default_dir(admit_dir, sizeof(admit_dir))) {
        return mdw_fallback_has_slot();
    }
    uint32_t eff = mdw_effective_admit_slots(admit_dir, max_slots);
    if (eff == 0)
        return false;
    return platform_host_admit_try_acquire(admit_dir,
                                           PLATFORM_HOST_ADMIT_DISTCC_TU,
                                           eff,
                                           MDW_ADMIT_EST_MEM_BYTES,
                                           MDW_ADMIT_RESERVE_MEM_BYTES,
                                           false, lease);
}

static bool mdw_run_spawn(const char *verifier, const char *unit_i,
                          const char *flags_f, const char *unit_o,
                          const char *err_f, const char *driver, bool have_key,
                          const uint8_t cache_key[32],
                          struct platform_host_admit_lease *lease,
                          uint8_t **wire_out, size_t *wire_len_out)
{
    char arg_in[800], arg_fl[800], arg_out[800], arg_err[800];
    snprintf(arg_in, sizeof(arg_in), "--zbuild-tu-input=%s", unit_i);
    snprintf(arg_fl, sizeof(arg_fl), "--zbuild-tu-flags=%s", flags_f);
    snprintf(arg_out, sizeof(arg_out), "--zbuild-tu-output=%s", unit_o);
    snprintf(arg_err, sizeof(arg_err), "--zbuild-tu-stderr=%s", err_f);
    const char *argv[8] = {
        verifier, arg_in, arg_fl, arg_out, arg_err,
        "--require-full-isolation", NULL, NULL
    };
#if defined(__APPLE__)
    /* Use the driver returned with the fingerprint validated for this request. */
    char arg_cc[sizeof "--zbuild-tu-compiler=" + ZCL_TOOLCHAIN_PATH_SIZE];
    snprintf(arg_cc, sizeof(arg_cc), "--zbuild-tu-compiler=%s", driver);
    argv[6] = arg_cc;
#else
    (void)driver;
#endif

    char *diag = zcl_calloc(1, 32768u, "mesh_distcc_diag");
    if (!diag) {
        platform_host_admit_release(lease);
        return false;
    }
    struct zcl_spawn_binary_observation obs;
    memset(&obs, 0, sizeof(obs));
    int64_t t0 = clock_now_monotonic_ns();
    struct zcl_result res = zcl_spawn_capture_binary_merged(
        argv, diag, 32767u, MESH_DISTCC_COMPILE_TIMEOUT_MS, &obs);
    platform_host_admit_release(lease);
    int64_t dt_ns = clock_now_monotonic_ns() - t0;
    uint64_t elapsed_ms = dt_ns > 0 ? (uint64_t)(dt_ns / INT64_C(1000000)) : 0;
    if (elapsed_ms == 0)
        elapsed_ms = 1u;
    diag[obs.output_len < 32767u ? obs.output_len : 32767u] = '\0';

    bool ok = false;
    if (res.code == 0 && obs.exit_observed && obs.exit_code == 0 &&
        strstr(diag, "zbuild-tu-ok=1") != NULL) {
        ok = mdw_handle_compile_ok(unit_o, err_f, diag, elapsed_ms,
                                   have_key, cache_key, wire_out, wire_len_out);
    } else {
        int code = obs.exit_observed ? obs.exit_code : -1;
        enum vcs_dist_wire_status st = mdw_classify_error(diag, code);
        ok = mesh_distcc_encode_status_resp(st, code, elapsed_ms,
                                            (const uint8_t *)diag,
                                            obs.output_len,
                                            wire_out, wire_len_out);
    }
    free(diag);
    return ok;
}

static void mdw_origin_cache_key(const uint8_t origin[32],
                                 const uint8_t legacy_key[32],
                                 uint8_t out_key[32])
{
    static const uint8_t domain[] = "Z23C per-origin compile cache v2";
    uint8_t input[sizeof(domain) + 64u];
    memcpy(input, domain, sizeof(domain));
    memcpy(input + sizeof(domain), origin, 32u);
    memcpy(input + sizeof(domain) + 32u, legacy_key, 32u);
    zcl_sha3_256(input, sizeof(input), out_key);
}

static struct mdw_flight *mdw_find_flight_locked(const uint8_t key[32],
                                                const uint8_t origin[32],
                                                uint32_t version, bool *leader)
{
    struct mdw_flight *empty = NULL;
    for (size_t i = 0; i < MESH_DISTCC_MAX_INFLIGHT; i++) {
        struct mdw_flight *flight = &g_flights[i];
        if (!flight->refs) {
            empty = flight;
            continue;
        }
        /* Legacy cache keys are unscoped. Flights always enforce origin and
         * protocol equality independently of the persistent cache format. */
        if (!flight->done && flight->version == version &&
            memcmp(flight->key, key, 32u) == 0 &&
            memcmp(flight->origin, origin, 32u) == 0) {
            flight->refs++;
            return flight;
        }
    }
    if (empty) {
        *empty = (struct mdw_flight){.refs = 1u, .version = version};
        memcpy(empty->key, key, 32u);
        memcpy(empty->origin, origin, 32u);
        *leader = true;
    }
    return empty;
}

static uint8_t *mdw_detach_flight_locked(struct mdw_flight *flight)
{
    if (--flight->refs != 0)
        return NULL;
    uint8_t *wire = flight->wire;
    *flight = (struct mdw_flight){0};
    return wire;
}

static bool mdw_copy_flight_response(struct mdw_flight *flight, bool subscriber,
                                     uint8_t **wire_out, size_t *wire_len_out)
{
    /* Our reference keeps this immutable memory alive outside the lock. */
    size_t len = flight->wire_len;
    uint8_t *copy = NULL;
    if (flight->wire && len) {
        copy = zcl_malloc(len, "mesh_distcc_flight_response");
        if (copy)
            memcpy(copy, flight->wire, len);
    }
    zcl_mutex_lock(&g_worker_mu);
    if (copy && subscriber && flight->ok)
        g_single_flight_coalesced++;
    uint8_t *released = mdw_detach_flight_locked(flight);
    zcl_mutex_unlock(&g_worker_mu);
    free(released);
    if (!copy)
        return mesh_distcc_encode_status_resp(VCS_DIST_STATUS_INTERNAL_ERROR,
                                              -1, 0, NULL, 0, wire_out, wire_len_out);
    *wire_out = copy;
    *wire_len_out = len;
    return true;
}

static bool mdw_subscribe(struct mdw_flight *flight,
                          uint8_t **wire_out, size_t *wire_len_out)
{
    int64_t deadline = mdw_wait_clock_ms() + MESH_DISTCC_COMPILE_TIMEOUT_MS;
    zcl_mutex_lock(&g_worker_mu);
    while (!flight->done && mdw_wait_until_locked(deadline)) {}
    bool done = flight->done;
    uint8_t *released = done ? NULL : mdw_detach_flight_locked(flight);
    zcl_mutex_unlock(&g_worker_mu);
    free(released);
    if (done)
        return mdw_copy_flight_response(flight, true, wire_out, wire_len_out);
    return mesh_distcc_encode_status_resp(VCS_DIST_STATUS_HOST_BUSY, -1, 0,
                                          NULL, 0, wire_out, wire_len_out);
}

static bool mdw_publish_flight(struct mdw_flight *flight, bool encoded,
                               uint8_t **wire_out, size_t *wire_len_out)
{
    bool verified = encoded && *wire_out && *wire_len_out >= VCS_DIST_WIRE_RESP_HDR_LEN &&
                    zcl_read_u32_le(*wire_out + 12) == VCS_DIST_STATUS_OK;
    zcl_mutex_lock(&g_worker_mu);
    if (verified)
        g_flight_generation++;
    bool shared = flight->refs > 1u;
    if (shared) {
        flight->wire = *wire_out;
        flight->wire_len = *wire_len_out;
        flight->ok = verified;
        flight->done = true;
    } else {
        *flight = (struct mdw_flight){0};
    }
    zcl_cond_broadcast(&g_worker_cv);
    zcl_mutex_unlock(&g_worker_mu);
    if (!shared)
        return encoded;
    *wire_out = NULL;
    *wire_len_out = 0;
    return mdw_copy_flight_response(flight, false, wire_out, wire_len_out);
}

static bool mdw_execute_compile(const struct vcs_dist_wire_req *req,
                                const uint8_t *cache_key, const char *driver,
                                uint8_t **wire_out, size_t *wire_len_out)
{
    char verifier[4096];
    if (!mdw_find_verifier(verifier))
        return mesh_distcc_encode_status_resp(
            VCS_DIST_STATUS_CONFINEMENT_FAILED, -1, 0,
            (const uint8_t *)"verifier unavailable", 20u,
            wire_out, wire_len_out);

    struct platform_host_admit_lease lease;
    if (!mdw_try_acquire_host_slot(&lease)) {
        zcl_mutex_lock(&g_worker_mu);
        g_admit_busy++;
        zcl_mutex_unlock(&g_worker_mu);
        return mesh_distcc_encode_status_resp(
            VCS_DIST_STATUS_HOST_BUSY, -1, 0,
            (const uint8_t *)"host_admit_busy", 15u,
            wire_out, wire_len_out);
    }

    char work_dir[PLATFORM_TEMP_PATH_MAX];
    char in_dir[640], out_dir[640], unit_i[768], flags_f[768], unit_o[768];
    char err_f[768];
    if (!mdw_prepare_work(req, work_dir, in_dir, out_dir,
                          unit_i, flags_f, unit_o, err_f)) {
        platform_host_admit_release(&lease);
        return mesh_distcc_encode_status_resp(
            VCS_DIST_STATUS_INTERNAL_ERROR, -1, 0,
            (const uint8_t *)"workdir prepare failed", 22u,
            wire_out, wire_len_out);
    }

    bool ok = mdw_run_spawn(verifier, unit_i, flags_f, unit_o, err_f, driver,
                            cache_key != NULL, cache_key, &lease, wire_out,
                            wire_len_out);
    mdw_cleanup_work(work_dir, in_dir, out_dir, unit_i, flags_f, unit_o, err_f);
    return ok;
}

static bool mdw_compile_leader(const struct vcs_dist_wire_req *req,
                               const uint8_t *cache_key, const char *driver,
                               uint8_t **wire_out, size_t *wire_len_out)
{
    zcl_mutex_lock(&g_worker_mu);
#ifdef ZCL_TESTING
    while (g_flight_leaders_paused && g_flight_leader_permits == 0)
        zcl_cond_wait(&g_worker_cv, &g_worker_mu);
    if (g_flight_leaders_paused)
        g_flight_leader_permits--;
#endif
    g_compile_active++;
    zcl_mutex_unlock(&g_worker_mu);
    bool ok = mdw_execute_compile(req, cache_key, driver, wire_out, wire_len_out);
    zcl_mutex_lock(&g_worker_mu);
    g_compile_active--;
    zcl_mutex_unlock(&g_worker_mu);
    return ok;
}

static bool mdw_reuse_legacy(const uint8_t legacy_key[32],
                              const uint8_t cache_key[32],
                              uint8_t **wire_out, size_t *wire_len_out)
{
    /* A full upload proved possession of the TU. It can reuse an older
     * unscoped entry and seed the authenticated origin's next probe. */
    if (!mesh_distcc_cache_lookup_legacy(legacy_key, wire_out, wire_len_out))
        return false;
    uint8_t *copy = zcl_malloc(*wire_len_out, "mesh_distcc_legacy_cache");
    if (copy) {
        memcpy(copy, *wire_out, *wire_len_out);
        mesh_distcc_cache_store(cache_key, copy, *wire_len_out);
    }
    return true;
}

static bool mdw_run_flight(const struct vcs_dist_wire_req *req,
                           const uint8_t cache_key[32], const uint8_t origin[32],
                           uint64_t generation, const char *driver,
                           uint8_t **wire_out, size_t *wire_len_out)
{
    bool leader = false;
    zcl_mutex_lock(&g_worker_mu);
    struct mdw_flight *flight =
        mdw_find_flight_locked(cache_key, origin, req->version, &leader);
    bool cache_advanced = generation != g_flight_generation;
#ifdef ZCL_TESTING
    zcl_cond_broadcast(&g_worker_cv);
#endif
    zcl_mutex_unlock(&g_worker_mu);
    if (!flight)
        return mesh_distcc_encode_status_resp(VCS_DIST_STATUS_HOST_BUSY, -1, 0,
                                              NULL, 0, wire_out, wire_len_out);
    if (!leader)
        return mdw_subscribe(flight, wire_out, wire_len_out);

    /* A previous leader may have populated this origin-scoped v2 cache key
     * between our initial miss and claiming the flight. Only v2 keys carry
     * per-origin scoping; v1 keys never take this generation recheck. */
    bool encoded = cache_advanced &&
                   req->version == VCS_DIST_WIRE_MESH_VERSION &&
                   mesh_distcc_cache_lookup_legacy(cache_key, wire_out, wire_len_out);
    if (!encoded)
        encoded = mdw_compile_leader(req, cache_key, driver, wire_out, wire_len_out);
    return mdw_publish_flight(flight, encoded, wire_out, wire_len_out);
}

static bool mdw_run_confined(const struct vcs_dist_wire_req *req, bool probe,
                             const uint8_t origin[32],
                             const uint8_t canonical_flags_sha3[32],
                             const char *driver,
                             uint8_t **wire_out, size_t *wire_len_out)
{
    if (req->preproc_len == 0)
        return mesh_distcc_encode_status_resp(VCS_DIST_STATUS_MALFORMED, -1, 0,
                                              (const uint8_t *)"empty input",
                                              11u, wire_out, wire_len_out);
    uint8_t cache_key[32], legacy_key[32];
    bool have_key = mdw_compute_cache_key(req, canonical_flags_sha3, legacy_key);
    bool v2 = req->version == VCS_DIST_WIRE_MESH_VERSION;
    zcl_mutex_lock(&g_worker_mu);
    uint64_t generation = g_flight_generation;
    zcl_mutex_unlock(&g_worker_mu);
    if (have_key) {
        if (v2)
            mdw_origin_cache_key(origin, legacy_key, cache_key);
        else
            memcpy(cache_key, legacy_key, sizeof(cache_key));
        if (mesh_distcc_cache_lookup(cache_key, wire_out, wire_len_out))
            return true;
    }
    if (probe)
        return mesh_distcc_encode_status_resp(VCS_DIST_STATUS_CACHE_MISS, 0, 0,
                                              NULL, 0, wire_out, wire_len_out);
    if (!have_key)
        return mdw_compile_leader(req, NULL, driver, wire_out, wire_len_out);
    if (v2 && mdw_reuse_legacy(legacy_key, cache_key, wire_out, wire_len_out))
        return true;
    return mdw_run_flight(req, cache_key, origin, generation, driver,
                          wire_out, wire_len_out);
}

static void *mdw_thread_main(void *arg)
{
#ifdef ZCL_TESTING
    zcl_mutex_lock(&g_worker_mu);
    while (g_workers_paused)
        zcl_cond_wait(&g_worker_cv, &g_worker_mu);
    zcl_mutex_unlock(&g_worker_mu);
#endif
    struct mesh_distcc_session *s = arg;
    struct vcs_dist_wire_mesh_req mesh;
    uint8_t *tu = NULL;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    uint8_t canonical_flags_sha3[32];
#if defined(__APPLE__)
    char driver[ZCL_TOOLCHAIN_PATH_SIZE];
#else
    char *driver = NULL;
#endif
    enum vcs_dist_wire_status status =
        mdw_validate_req(s, &mesh, canonical_flags_sha3, driver);
    if (status == VCS_DIST_STATUS_OK && mesh.mode == VCS_DIST_REQ_ZLIB) {
        tu = zcl_malloc(mesh.req.preproc_len, "mesh_distcc_inflated_tu");
        if (!tu)
            status = VCS_DIST_STATUS_INTERNAL_ERROR;
        else if (!vcs_dist_wire_req_inflate(&mesh, tu, mesh.req.preproc_len))
            status = VCS_DIST_STATUS_MALFORMED;
        else
            mesh.req.preproc_bytes = tu;
    }
    if (status == VCS_DIST_STATUS_OK && mesh.mode == VCS_DIST_REQ_FRESH) {
        /* Placement proofs require an independent compile, outside cache and flight reuse. */
        (void)mdw_compile_leader(&mesh.req, NULL, driver, &wire, &wire_len);
    } else if (status == VCS_DIST_STATUS_OK) {
        (void)mdw_run_confined(&mesh.req, mesh.mode == VCS_DIST_REQ_CACHE_PROBE,
                               mesh_distcc_server_session_origin(s),
                               canonical_flags_sha3, driver, &wire, &wire_len);
    } else {
        const char *msg = vcs_dist_wire_status_string(status);
        (void)mesh_distcc_encode_status_resp(status, -1, 0,
                                             (const uint8_t *)msg, strlen(msg),
                                             &wire, &wire_len);
    }
    free(tu);

    bool wake_stream = false;
    bool via_relay = false;
    zcl_mutex_lock(&s->mu);
    if (!s->stream_gone && wire) {
        free(s->out_buf);
        s->out_buf = wire;
        s->out_len = wire_len;
        s->out_sent = 0;
        s->response_ready = true;
        wake_stream = true;
        via_relay = (s->relay_handle != 0);
        wire = NULL;
    }
    zcl_mutex_unlock(&s->mu);
    free(wire);
    if (wake_stream) {
        if (via_relay)
            mesh_distcc_relay_flush(s, true);
        mesh_stream_request_tick();
    }

    zcl_mutex_lock(&g_worker_mu);
    if (g_inflight > 0)
        g_inflight--;
    zcl_cond_broadcast(&g_worker_cv);
    zcl_mutex_unlock(&g_worker_mu);

    mesh_distcc_session_unref(s);
    return NULL;
}
#endif

static void mdw_set_error_resp(struct mesh_distcc_session *s,
                               enum vcs_dist_wire_status status,
                               const char *msg)
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (!mesh_distcc_encode_status_resp(status, msg ? -1 : 0, 0,
                                        (const uint8_t *)msg, msg ? strlen(msg) : 0,
                                        &wire, &wire_len))
        return;
    zcl_mutex_lock(&s->mu);
    free(s->out_buf);
    s->out_buf = wire;
    s->out_len = wire_len;
    s->out_sent = 0;
    s->response_ready = true;
    zcl_mutex_unlock(&s->mu);
}

static bool mdw_reply_to_relay_probe(struct mesh_distcc_session *s)
{
    if (!s->relay_handle || s->in_len < VCS_DIST_WIRE_MESH_HDR_LEN ||
        zcl_read_u32_le(s->in_buf + 8) != VCS_DIST_WIRE_MESH_VERSION ||
        zcl_read_u32_le(s->in_buf + VCS_DIST_WIRE_REQ_HDR_LEN) !=
            VCS_DIST_REQ_CACHE_PROBE)
        return false;

    /* The relay supplies the origin in its delivery header. A probe must
     * never use that identity to look up an object. */
    struct vcs_dist_wire_mesh_req mesh;
    if (mesh_distcc_server_session_continued(s) ||
        !vcs_dist_wire_mesh_req_decode(s->in_buf, s->in_len, &mesh))
        mdw_set_error_resp(s, VCS_DIST_STATUS_MALFORMED, "malformed");
    else
        mdw_set_error_resp(s, VCS_DIST_STATUS_CACHE_MISS, NULL);
    return true;
}

bool mesh_distcc_worker_dispatch(struct mesh_distcc_session *s)
{
    if (mdw_reply_to_relay_probe(s))
        return false;
    mesh_distcc_worker_init();
#if defined(_WIN32)
    struct vcs_dist_wire_mesh_req mesh;
    uint8_t canonical_flags_sha3[32];
    enum vcs_dist_wire_status status =
        mdw_validate_req(s, &mesh, canonical_flags_sha3, NULL);
    if (status == VCS_DIST_STATUS_OK)
        mdw_set_error_resp(s, VCS_DIST_STATUS_CONFINEMENT_FAILED, "unsupported host");
    else
        mdw_set_error_resp(s, status, vcs_dist_wire_status_string(status));
    return false;
#else
    zcl_mutex_lock(&g_worker_mu);
    if (g_inflight >= MESH_DISTCC_MAX_INFLIGHT) {
        zcl_mutex_unlock(&g_worker_mu);
        mdw_set_error_resp(s, VCS_DIST_STATUS_HOST_BUSY, "host_busy");
        return false;
    }
    g_inflight++;
    zcl_mutex_unlock(&g_worker_mu);

    zcl_mutex_lock(&s->mu);
    s->refcount++;
    s->worker_started = true;
    zcl_mutex_unlock(&s->mu);

    if (thread_registry_spawn("zcl_distcc_tu", mdw_thread_main, s, NULL) != 0) { // thread-supervision-ok:bounded one-shot confined compile worker capped at MESH_DISTCC_MAX_INFLIGHT
        zcl_mutex_lock(&g_worker_mu);
        if (g_inflight > 0)
            g_inflight--;
        zcl_cond_broadcast(&g_worker_cv);
        zcl_mutex_unlock(&g_worker_mu);
        mesh_distcc_session_unref(s);
        mdw_set_error_resp(s, VCS_DIST_STATUS_HOST_BUSY, "thread_spawn");
        return false;
    }
    return true;
#endif
}

bool mesh_distcc_worker_wait_idle(uint32_t timeout_ms)
{
    mesh_distcc_worker_init();
    int64_t deadline_ms = mdw_wait_clock_ms() + (int64_t)timeout_ms;
    zcl_mutex_lock(&g_worker_mu);
    while (g_inflight > 0 && mdw_wait_until_locked(deadline_ms)) {}
    bool idle = g_inflight == 0;
    zcl_mutex_unlock(&g_worker_mu);
    return idle;
}

void mesh_distcc_worker_shutdown(void)
{
    mesh_distcc_worker_init();
#if defined(ZCL_TESTING) && !defined(_WIN32)
    zcl_mutex_lock(&g_worker_mu);
    g_flight_leaders_paused = false;
    g_flight_leader_permits = 0;
    zcl_cond_broadcast(&g_worker_cv);
    zcl_mutex_unlock(&g_worker_mu);
#endif
    bool idle = mesh_distcc_worker_wait_idle(5000u);
    mesh_distcc_cache_clear_all();
    zcl_mutex_lock(&g_worker_mu);
#if !defined(_WIN32)
    g_admit_busy = 0;
    g_single_flight_coalesced = 0;
    bool flights_empty = true;
    for (size_t i = 0; i < MESH_DISTCC_MAX_INFLIGHT; i++)
        flights_empty = flights_empty && g_flights[i].refs == 0;
#endif
#if defined(ZCL_TESTING) && !defined(_WIN32)
    g_admit_dir_override[0] = '\0';
    g_admit_max_slots_override = 0;
#endif
    zcl_mutex_unlock(&g_worker_mu);
    if (!idle)
        LOG_ERROR("mesh.distcc", "compile workers did not drain before shutdown");
#if !defined(_WIN32)
    else if (!flights_empty)
        LOG_ERROR("mesh.distcc", "flight slots still occupied after worker drain");
#endif
}

#ifdef ZCL_TESTING
#if !defined(_WIN32)
void mesh_distcc_test_pause_flight_leaders(bool paused)
{
    mesh_distcc_worker_init();
    zcl_mutex_lock(&g_worker_mu);
    g_flight_leaders_paused = paused;
    g_flight_leader_permits = 0;
    zcl_cond_broadcast(&g_worker_cv);
    zcl_mutex_unlock(&g_worker_mu);
}

void mesh_distcc_test_release_flight_leader(void)
{
    mesh_distcc_worker_init();
    zcl_mutex_lock(&g_worker_mu);
    g_flight_leader_permits++;
    zcl_cond_broadcast(&g_worker_cv);
    zcl_mutex_unlock(&g_worker_mu);
}

static bool mdw_flights_match_locked(uint32_t leaders, uint32_t subscribers)
{
    uint32_t active = 0, waiting = 0;
    for (size_t i = 0; i < MESH_DISTCC_MAX_INFLIGHT; i++) {
        if (g_flights[i].refs) {
            active++;
            waiting += g_flights[i].refs - 1u;
        }
    }
    return active == leaders && waiting == subscribers;
}

bool mesh_distcc_test_wait_flights(uint32_t leaders, uint32_t subscribers,
                                    uint32_t timeout_ms)
{
    mesh_distcc_worker_init();
    int64_t deadline = mdw_wait_clock_ms() + timeout_ms;
    zcl_mutex_lock(&g_worker_mu);
    bool match = mdw_flights_match_locked(leaders, subscribers);
    while (!match && mdw_wait_until_locked(deadline))
        match = mdw_flights_match_locked(leaders, subscribers);
    zcl_mutex_unlock(&g_worker_mu);
    return match;
}

void mesh_distcc_test_pause_workers(bool paused)
{
    mesh_distcc_worker_init();
    zcl_mutex_lock(&g_worker_mu);
    g_workers_paused = paused;
    zcl_cond_broadcast(&g_worker_cv);
    zcl_mutex_unlock(&g_worker_mu);
}
#endif

void mesh_distcc_test_set_verifier_path(const char *path)
{
    mesh_distcc_worker_init();
    mesh_distcc_cache_clear_all();
    zcl_mutex_lock(&g_worker_mu);
    if (path)
        snprintf(g_verifier_override, sizeof(g_verifier_override), "%s", path);
    else
        g_verifier_override[0] = '\0';
#if !defined(_WIN32)
    g_admit_busy = 0;
#endif
    zcl_mutex_unlock(&g_worker_mu);
}

void mesh_distcc_test_set_cache_dir(const char *dir)
{
    mesh_distcc_cache_set_dir(dir);
}

void mesh_distcc_test_clear_ram_cache(void)
{
    mesh_distcc_cache_clear_ram();
}

void mesh_distcc_test_set_admit_policy(const char *admit_dir,
                                       uint32_t max_slots)
{
#if !defined(_WIN32)
    mesh_distcc_worker_init();
    zcl_mutex_lock(&g_worker_mu);
    if (admit_dir)
        snprintf(g_admit_dir_override, sizeof(g_admit_dir_override), "%s",
                 admit_dir);
    else
        g_admit_dir_override[0] = '\0';
    g_admit_max_slots_override = max_slots;
    zcl_mutex_unlock(&g_worker_mu);
#else
    (void)admit_dir;
    (void)max_slots;
#endif
}
#endif
