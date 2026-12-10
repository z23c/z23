/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: local toolchain fingerprint discovery and bounded confined
 * single-TU execution via z23-package-verify --zbuild-tu-* for "c23cc". */
// supervisor-ok:bounded-distcc-tu-worker - one-shot confined compile worker capped at MESH_DISTCC_MAX_INFLIGHT and reaped by thread_registry

#include "mesh_distcc_internal.h"

#include "base/safe_alloc.h"
#include "platform/clock.h"
#include "platform/host_admit.h"
#include "platform/os_proc.h"
#include "platform/temp_directory.h"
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

#if !defined(_WIN32)
#define MDW_CACHE_MAX_ENTRIES    256u
#define MDW_CACHE_MAX_BYTES      (64u * 1024u * 1024u)
#define MDW_CACHE_MAX_ITEM_BYTES (4u * 1024u * 1024u)

struct mdw_cache_slot {
    bool used;
    uint8_t key[32];
    uint8_t *wire;
    size_t wire_len;
    uint64_t last_use;
};

static struct mdw_cache_slot g_cache[MDW_CACHE_MAX_ENTRIES];
static size_t g_cache_bytes = 0;
static uint32_t g_cache_entries = 0;
static uint64_t g_cache_clock = 0;
static uint64_t g_cache_hits = 0;
static uint64_t g_cache_misses = 0;
static uint64_t g_admit_busy = 0;
#endif

#ifdef ZCL_TESTING
static char g_verifier_override[4096];
#if !defined(_WIN32)
static char g_admit_dir_override[4096];
static uint32_t g_admit_max_slots_override = 0;
#endif
#endif

static void mdw_once_init(void)
{
    zcl_mutex_init(&g_worker_mu);
    zcl_cond_init(&g_worker_cv);
}

static void mdw_cache_clear_locked(void)
{
#if !defined(_WIN32)
    for (size_t i = 0; i < MDW_CACHE_MAX_ENTRIES; i++) {
        free(g_cache[i].wire);
        g_cache[i].wire = NULL;
        g_cache[i].wire_len = 0;
        g_cache[i].used = false;
        g_cache[i].last_use = 0;
    }
    g_cache_bytes = 0;
    g_cache_entries = 0;
    g_cache_clock = 0;
    g_cache_hits = 0;
    g_cache_misses = 0;
    g_admit_busy = 0;
#endif
}

void mesh_distcc_worker_init(void)
{
    (void)zcl_once_call(&g_worker_once, mdw_once_init);
}

void mesh_distcc_worker_get_stats(struct mesh_distcc_worker_stats *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
#if !defined(_WIN32)
    mesh_distcc_worker_init();
    zcl_mutex_lock(&g_worker_mu);
    out->cache_hits = g_cache_hits;
    out->cache_misses = g_cache_misses;
    out->cache_bytes = (uint64_t)g_cache_bytes;
    out->admit_busy = g_admit_busy;
    out->cache_entries = g_cache_entries;
    zcl_mutex_unlock(&g_worker_mu);
#endif
}

void mesh_distcc_worker_cache_stats(uint64_t *hits_out, uint64_t *misses_out,
                                    uint64_t *bytes_out)
{
    if (hits_out)
        *hits_out = 0;
    if (misses_out)
        *misses_out = 0;
    if (bytes_out)
        *bytes_out = 0;
#if !defined(_WIN32)
    mesh_distcc_worker_init();
    zcl_mutex_lock(&g_worker_mu);
    if (hits_out)
        *hits_out = g_cache_hits;
    if (misses_out)
        *misses_out = g_cache_misses;
    if (bytes_out)
        *bytes_out = (uint64_t)g_cache_bytes;
    zcl_mutex_unlock(&g_worker_mu);
#endif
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
    size_t encoded = 0;
    if (!vcs_dist_wire_resp_encode(&resp, wire, need, &encoded)) {
        free(wire);
        return false;
    }
    *wire_out = wire;
    *wire_len_out = encoded;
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
    char rows[VCS_DIST_MAX_FLAGS][VCS_DIST_FLAG_MAX_LEN];
    size_t flag_count = 0;
    struct vcs_dist_compile_key ck;
    if (!vcs_dist_flags_parse_file_buf((const char *)req->flags_bytes,
                                       req->flags_len, rows, &flag_count,
                                       ck.flags_sha3))
        return false;
    memcpy(ck.toolchain_fp, req->toolchain_fp, 32u);
    memcpy(ck.preproc_sha3, req->preproc_sha3, 32u);
    return vcs_dist_compile_cache_key(&ck, out_key);
}

static bool mdw_cache_lookup(const uint8_t key[32], uint8_t **wire_out,
                             size_t *wire_len_out)
{
    *wire_out = NULL;
    *wire_len_out = 0;
    zcl_mutex_lock(&g_worker_mu);
    for (size_t i = 0; i < MDW_CACHE_MAX_ENTRIES; i++) {
        if (!g_cache[i].used || memcmp(g_cache[i].key, key, 32u) != 0)
            continue;
        uint8_t *copy = zcl_malloc(g_cache[i].wire_len,
                                   "mesh_distcc_cache_hit");
        if (!copy) {
            zcl_mutex_unlock(&g_worker_mu);
            return false;
        }
        memcpy(copy, g_cache[i].wire, g_cache[i].wire_len);
        g_cache[i].last_use = ++g_cache_clock;
        g_cache_hits++;
        *wire_out = copy;
        *wire_len_out = g_cache[i].wire_len;
        zcl_mutex_unlock(&g_worker_mu);
        return true;
    }
    g_cache_misses++;
    zcl_mutex_unlock(&g_worker_mu);
    return false;
}

static size_t mdw_cache_pick_victim_locked(void)
{
    size_t victim = 0;
    bool have = false;
    for (size_t i = 0; i < MDW_CACHE_MAX_ENTRIES; i++) {
        if (!g_cache[i].used)
            continue;
        if (!have || g_cache[i].last_use < g_cache[victim].last_use) {
            victim = i;
            have = true;
        }
    }
    return victim;
}

static size_t mdw_cache_evict_one_locked(void)
{
    size_t v = mdw_cache_pick_victim_locked();
    if (!g_cache[v].used)
        return v;
    if (g_cache_bytes >= g_cache[v].wire_len)
        g_cache_bytes -= g_cache[v].wire_len;
    else
        g_cache_bytes = 0;
    free(g_cache[v].wire);
    g_cache[v].wire = NULL;
    g_cache[v].wire_len = 0;
    g_cache[v].used = false;
    g_cache[v].last_use = 0;
    if (g_cache_entries > 0)
        g_cache_entries--;
    return v;
}

/* Takes ownership of wire on store; frees wire if skipped or already cached. */
static void mdw_cache_store(const uint8_t key[32], uint8_t *wire,
                            size_t wire_len)
{
    if (!wire || wire_len == 0 || wire_len > MDW_CACHE_MAX_ITEM_BYTES) {
        free(wire);
        return;
    }
    zcl_mutex_lock(&g_worker_mu);
    size_t empty = MDW_CACHE_MAX_ENTRIES;
    for (size_t i = 0; i < MDW_CACHE_MAX_ENTRIES; i++) {
        if (g_cache[i].used && memcmp(g_cache[i].key, key, 32u) == 0) {
            g_cache[i].last_use = ++g_cache_clock;
            zcl_mutex_unlock(&g_worker_mu);
            free(wire);
            return;
        }
        if (!g_cache[i].used && empty == MDW_CACHE_MAX_ENTRIES)
            empty = i;
    }
    while (g_cache_bytes + wire_len > MDW_CACHE_MAX_BYTES && g_cache_bytes > 0)
        (void)mdw_cache_evict_one_locked();
    if (empty == MDW_CACHE_MAX_ENTRIES) {
        for (size_t i = 0; i < MDW_CACHE_MAX_ENTRIES; i++) {
            if (!g_cache[i].used) {
                empty = i;
                break;
            }
        }
    }
    if (empty == MDW_CACHE_MAX_ENTRIES)
        empty = mdw_cache_evict_one_locked();
    g_cache[empty].used = true;
    memcpy(g_cache[empty].key, key, 32u);
    g_cache[empty].wire = wire;
    g_cache[empty].wire_len = wire_len;
    g_cache[empty].last_use = ++g_cache_clock;
    g_cache_bytes += wire_len;
    g_cache_entries++;
    zcl_mutex_unlock(&g_worker_mu);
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
                                elapsed_ms, mask, wire_out, wire_len_out);
        if (ok && have_key && mask != 0 &&
            *wire_len_out <= MDW_CACHE_MAX_ITEM_BYTES) {
            uint8_t *cw = NULL;
            size_t clen = 0;
            if (mdw_encode_ok_resp(obj, obj_len, err_bytes, err_len,
                                   0u, mask, &cw, &clen))
                mdw_cache_store(cache_key, cw, clen);
        }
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

/* Acquire one non-blocking PLATFORM_HOST_ADMIT_DISTCC_TU slot before spawning
 * a confined compiler. Returns false when unified host compute admission is
 * saturated or memory-constrained so the caller replies HOST_BUSY immediately. */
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
        /* Intentional fallback for HOME-less/read-only containers: rely on
         * the in-process g_inflight < MESH_DISTCC_MAX_INFLIGHT cap. */
        return true;
    }
    return platform_host_admit_try_acquire(admit_dir,
                                           PLATFORM_HOST_ADMIT_DISTCC_TU,
                                           max_slots,
                                           MDW_ADMIT_EST_MEM_BYTES,
                                           MDW_ADMIT_RESERVE_MEM_BYTES,
                                           false, lease);
}

static bool mdw_run_spawn(const char *verifier, const char *unit_i,
                          const char *flags_f, const char *unit_o,
                          const char *err_f, bool have_key,
                          const uint8_t cache_key[32],
                          struct platform_host_admit_lease *lease,
                          uint8_t **wire_out, size_t *wire_len_out)
{
    char arg_in[800], arg_fl[800], arg_out[800], arg_err[800];
    snprintf(arg_in, sizeof(arg_in), "--zbuild-tu-input=%s", unit_i);
    snprintf(arg_fl, sizeof(arg_fl), "--zbuild-tu-flags=%s", flags_f);
    snprintf(arg_out, sizeof(arg_out), "--zbuild-tu-output=%s", unit_o);
    snprintf(arg_err, sizeof(arg_err), "--zbuild-tu-stderr=%s", err_f);
    const char *argv[7] = {
        verifier, arg_in, arg_fl, arg_out, arg_err,
        "--require-full-isolation", NULL
    };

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

static bool mdw_run_confined(const struct vcs_dist_wire_req *req,
                             uint8_t **wire_out, size_t *wire_len_out)
{
    if (req->preproc_len == 0)
        return mesh_distcc_encode_status_resp(VCS_DIST_STATUS_MALFORMED, -1, 0,
                                              (const uint8_t *)"empty input",
                                              11u, wire_out, wire_len_out);
    uint8_t cache_key[32];
    bool have_key = mdw_compute_cache_key(req, cache_key);
    if (have_key && mdw_cache_lookup(cache_key, wire_out, wire_len_out))
        return true;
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

    bool ok = mdw_run_spawn(verifier, unit_i, flags_f, unit_o, err_f,
                            have_key, cache_key, &lease, wire_out,
                            wire_len_out);
    mdw_cleanup_work(work_dir, in_dir, out_dir, unit_i, flags_f, unit_o, err_f);
    return ok;
}

static void *mdw_thread_main(void *arg)
{
    struct mesh_distcc_session *s = arg;
    struct vcs_dist_wire_req req;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_dist_wire_req_decode(s->in_buf, s->in_len, &req))
        (void)mdw_run_confined(&req, &wire, &wire_len);
    else
        (void)mesh_distcc_encode_status_resp(VCS_DIST_STATUS_MALFORMED, -1, 0,
                                             NULL, 0, &wire, &wire_len);

    bool wake_stream = false;
    zcl_mutex_lock(&s->mu);
    if (!s->stream_gone && wire) {
        free(s->out_buf);
        s->out_buf = wire;
        s->out_len = wire_len;
        s->out_sent = 0;
        s->response_ready = true;
        wake_stream = true;
        wire = NULL;
    }
    zcl_mutex_unlock(&s->mu);
    free(wire);
    if (wake_stream)
        mesh_stream_request_tick();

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
    if (!mesh_distcc_encode_status_resp(status, -1, 0,
                                        (const uint8_t *)msg, strlen(msg),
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

bool mesh_distcc_worker_dispatch(struct mesh_distcc_session *s)
{
    mesh_distcc_worker_init();
#if defined(_WIN32)
    mdw_set_error_resp(s, VCS_DIST_STATUS_CONFINEMENT_FAILED, "unsupported host");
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
    int64_t deadline_ms = platform_time_monotonic_ms() + (int64_t)timeout_ms;
    zcl_mutex_lock(&g_worker_mu);
    while (g_inflight > 0) {
        int64_t now_ms = platform_time_monotonic_ms();
        if (now_ms >= deadline_ms) {
            zcl_mutex_unlock(&g_worker_mu);
            return false;
        }
        uint32_t rem = (uint32_t)(deadline_ms - now_ms);
        (void)mesh_distcc_cond_wait_ms(&g_worker_cv, &g_worker_mu, rem);
    }
    zcl_mutex_unlock(&g_worker_mu);
    return true;
}

void mesh_distcc_worker_shutdown(void)
{
    (void)mesh_distcc_worker_wait_idle(5000u);
    mesh_distcc_worker_init();
    zcl_mutex_lock(&g_worker_mu);
    mdw_cache_clear_locked();
#if defined(ZCL_TESTING) && !defined(_WIN32)
    g_admit_dir_override[0] = '\0';
    g_admit_max_slots_override = 0;
#endif
    zcl_mutex_unlock(&g_worker_mu);
}

#ifdef ZCL_TESTING
void mesh_distcc_test_set_verifier_path(const char *path)
{
    mesh_distcc_worker_init();
    zcl_mutex_lock(&g_worker_mu);
    if (path)
        snprintf(g_verifier_override, sizeof(g_verifier_override), "%s", path);
    else
        g_verifier_override[0] = '\0';
    mdw_cache_clear_locked();
    zcl_mutex_unlock(&g_worker_mu);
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
