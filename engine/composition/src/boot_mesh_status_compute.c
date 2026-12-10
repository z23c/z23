/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Live compute snapshot and capsule block for boot_mesh_status.c.
 * The responder advertises cores, load, spare cores, RAM, C23 readiness and
 * local AI CLIs inside the signed ZMSTAT capsule. All probes go through
 * platform seams (os_proc, hw_profile, mesh_observation platform tokens) or
 * access(X_OK) PATH checks for AI tools. The P2P path never spawns a
 * subprocess. A supervisor can verify the compiler separately. The
 * block is shed first, never displacing identity/chain/sync facts. */

#include "config/boot_mesh_status_compute.h"
#include "config/mesh_distcc.h"

#include "base/hex.h"
#include "json/json.h"
#include "platform/disk_space.h"
#include "platform/os_proc.h"
#include "platform/time_compat.h"
#include "services/mesh_observation.h"
#include "util/hw_profile.h"
#include "util/log_macros.h"
#include "util/spawn.h"
#include "util/sync.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

/* The local AI CLIs this node can offer a paired peer, probed by name on
 * PATH. Short lowercase tokens, at most MESH_STATUS_COMPUTE_AI_MAX. */
static const char *const k_compute_ai_clis[] = {
    "opencode", "codex", "claude", "ollama", "agy"
};

#if defined(_WIN32)
/* Windows has no execute bit and PATH entries use semicolons. */
#define COMPUTE_PATH_SEP ';'
static int compute_path_reachable(const char *candidate)
{
    return access(candidate, 0) == 0;
}
#else
#define COMPUTE_PATH_SEP ':'
static int compute_path_reachable(const char *candidate)
{
    return access(candidate, X_OK) == 0;
}
#endif

/* One PATH entry plus `name` (plus ".exe" on Windows) exists and is
 * executable. Oversized or empty (relative) entries are skipped exactly as
 * a shell would. */
static bool compute_path_probe(const char *dir, size_t dir_len,
                               const char *name)
{
    if (dir_len == 0 || dir_len > 2048)
        return false;
    char candidate[2200];
    int n = snprintf(candidate, sizeof(candidate), "%.*s/%s",
                     (int)dir_len, dir, name);
    if (n <= 0 || (size_t)n >= sizeof(candidate))
        return false;
    if (compute_path_reachable(candidate))
        return true;
#if defined(_WIN32)
    n = snprintf(candidate, sizeof(candidate), "%.*s/%s.exe",
                 (int)dir_len, dir, name);
    return n > 0 && (size_t)n < sizeof(candidate) &&
           compute_path_reachable(candidate);
#else
    return false;
#endif
}

/* True iff `name` appears in PATH as an executable. Pure PATH walk with
 * bounded per-entry probes; no subprocess is ever spawned. */
static bool compute_path_has(const char *name)
{
    const char *path = getenv("PATH");
    if (!path || !name || !name[0])
        return false;
    const char *entry = path;
    while (*entry) {
        const char *end = strchr(entry, COMPUTE_PATH_SEP);
        size_t len = end ? (size_t)(end - entry) : strlen(entry);
        if (compute_path_probe(entry, len, name))
            return true;
        if (!end)
            break;
        entry = end + 1;
    }
    return false;
}

/* Compile-time platform tokens (mesh_observation vocabulary) joined into
 * the canonical "linux-x86_64"-style spelling. An unnamed target stays
 * honest: "unknown", never a guess. */
static void compute_probe_arch(struct mesh_status_compute *out)
{
    const char *os = mesh_obs_platform_os();
    const char *arch = mesh_obs_platform_arch();
    if (strcmp(arch, "unknown") != 0) {
        int n = snprintf(out->arch, sizeof(out->arch), "%s-%s", os, arch);
        if (n > 0 && (size_t)n < sizeof(out->arch))
            return;
    }
    memcpy(out->arch, "unknown", sizeof("unknown"));
}

/* Cores and load through the measured-topology and loadavg seams; spare
 * cores can only be claimed when both are known. */
static void compute_probe_cpu(struct mesh_status_compute *out)
{
    int cores = hw_profile_online_cores();
    out->cpu_cores = cores > 0 ? (int32_t)cores : 0;
#if !defined(_WIN32)
    int64_t load = os_proc_load1_centi();
    out->load1_centi = load >= 0 && load <= 100000000 ? (int32_t)load : -1;
    if (out->cpu_cores > 0 && out->load1_centi >= 0) {
        int64_t spare = (int64_t)out->cpu_cores * 100 - out->load1_centi;
        out->spare_cores_centi = spare > 0 ? (int32_t)spare : 0;
    } else {
        out->spare_cores_centi = -1;
    }
#endif
}

#if defined(_WIN32)
struct compute_cpu_sample {
    uint64_t idle;
    uint64_t kernel;
    uint64_t user;
    int64_t ms;
    bool valid;
};

/* Accessed under the compute cache lock. Kernel time includes idle time. */
static struct compute_cpu_sample g_compute_cpu;

static uint64_t compute_filetime(FILETIME stamp)
{
    return ((uint64_t)stamp.dwHighDateTime << 32) | stamp.dwLowDateTime;
}

static int32_t compute_cpu_spare(const struct compute_cpu_sample *before,
                                 const struct compute_cpu_sample *after,
                                 int32_t cores)
{
    if (cores <= 0 ||
        after->idle < before->idle || after->kernel < before->kernel ||
        after->user < before->user)
        return -1;
    uint64_t idle = after->idle - before->idle;
    uint64_t kernel = after->kernel - before->kernel;
    uint64_t user = after->user - before->user;
    if (idle > kernel || kernel > UINT64_MAX - user || kernel + user == 0)
        return -1;
    const double idle_fraction = (double)idle / (double)(kernel + user);
    /* The checked counters bound the rounded result to [0, cores * 100]. */
    return (int32_t)(cores * 100 * idle_fraction + 0.5);
}

static void compute_probe_windows_spare(struct mesh_status_compute *out,
                                        int64_t now)
{
    /* On larger hosts GetSystemTimes only covers the caller's processor
     * group, so it cannot support a host-wide capacity estimate. */
    if (out->cpu_cores > 64)
        return;
    if (g_compute_cpu.valid && now >= g_compute_cpu.ms &&
        now - g_compute_cpu.ms < 100)
        return;
    out->spare_cores_centi = -1;
    FILETIME idle, kernel, user;
    if (!GetSystemTimes(&idle, &kernel, &user)) {
        g_compute_cpu.valid = false;
        return;
    }
    const struct compute_cpu_sample sample = {
        .idle = compute_filetime(idle), .kernel = compute_filetime(kernel),
        .user = compute_filetime(user), .ms = now, .valid = true,
    };
    if (g_compute_cpu.valid && now >= g_compute_cpu.ms)
        out->spare_cores_centi = compute_cpu_spare(&g_compute_cpu, &sample,
                                                  out->cpu_cores);
    g_compute_cpu = sample;
}
#endif

/* Whole-machine RAM (MemTotal/MemAvailable semantics) in MiB, -1 unknown. */
static int32_t compute_mib(int64_t bytes)
{
    if (bytes <= 0 || bytes > (int64_t)INT32_MAX * 1024 * 1024)
        return -1;
    return (int32_t)(bytes / (1024 * 1024));
}

static void compute_probe_ram(struct mesh_status_compute *out)
{
    out->ram_total_mib = -1;
    out->ram_avail_mib = -1;
    struct os_proc_mem mem;
    if (os_proc_mem_read(&mem)) {
        out->ram_total_mib = compute_mib(mem.sys_total_bytes);
        out->ram_avail_mib = compute_mib(mem.sys_avail_bytes);
    }
}

static void compute_probe_ai(struct mesh_status_compute *out)
{
    out->ai_count = 0;
    for (size_t i = 0; i < sizeof(k_compute_ai_clis) /
                           sizeof(k_compute_ai_clis[0]); i++) {
        if (out->ai_count >= MESH_STATUS_COMPUTE_AI_MAX)
            break;
        if (compute_path_has(k_compute_ai_clis[i])) {
            int n = snprintf(out->ai_drivers[out->ai_count],
                             sizeof(out->ai_drivers[0]), "%s",
                             k_compute_ai_clis[i]);
            if (n <= 0 || (size_t)n >= sizeof(out->ai_drivers[0]))
                continue;
            out->ai_count++;
        }
    }
}

/* The one full probe: bounded pseudo-file reads and PATH checks only. */
static void mesh_status_compute_read(struct mesh_status_compute *out)
{
    memset(out, 0, sizeof(*out));
    out->load1_centi = -1;
    out->spare_cores_centi = -1;
    out->ram_total_mib = -1;
    out->ram_avail_mib = -1;
    out->disk_free_mib = -1;
    compute_probe_arch(out);
    compute_probe_cpu(out);
    compute_probe_ram(out);
    compute_probe_ai(out);
}

/* Cache: the responder path copies this under a short mutex; the TTL keeps
 * topology, RAM, AI and disk probes on the five-second cadence. */
#define COMPUTE_WORKSPACE_PATH_MAX 4096u
#define COMPUTE_TOOLCHAIN_RETRY_MS INT64_C(60000)
static zcl_mutex_t g_compute_lock;
static zcl_once_t g_compute_once = ZCL_ONCE_INIT;
static struct mesh_status_compute g_compute_cache;
static int64_t g_compute_last_ms;
static bool g_compute_forced;
static char g_compute_workspace[COMPUTE_WORKSPACE_PATH_MAX];
static uint64_t g_compute_generation;
static struct {
    uint8_t toolchain_fp[MESH_STATUS_COMPUTE_TOOLCHAIN_FP_BYTES];
    bool toolchain_fp_valid;
    bool toolchain_verified_c23;
    bool refreshing;
    bool attempted;
    int64_t last_attempt_ms;
} g_compute_toolchain;

static void compute_lock_init(void)
{
    zcl_mutex_init(&g_compute_lock);
}

static void compute_lock(void)
{
    (void)zcl_once_call(&g_compute_once, compute_lock_init);
    zcl_mutex_lock(&g_compute_lock);
}

void mesh_status_compute_set_workspace_path(const char *path)
{
    size_t length = path ? strlen(path) : 0;
    if (length >= sizeof(g_compute_workspace))
        length = 0;
    compute_lock();
    if (length > 0)
        memcpy(g_compute_workspace, path, length);
    g_compute_workspace[length] = '\0';
    g_compute_last_ms = 0;
    g_compute_forced = false;
    g_compute_generation++;
    zcl_mutex_unlock(&g_compute_lock);
}

static bool compute_has_c23_version(const char *macros)
{
    static const char define[] = "#define __STDC_VERSION__ ";
    const char *line = macros;
    while (line) {
        if (strncmp(line, define, sizeof(define) - 1u) == 0) {
            const char *value = line + sizeof(define) - 1u;
            const char *suffix = value + strspn(value, "0123456789");
            return suffix - value == 6 && memcmp(value, "202311", 6) >= 0 &&
                   *suffix == 'L' && strcspn(suffix, "\r\n") == 1;
        }
        line = strchr(line, '\n');
        if (line)
            line++;
    }
    return false;
}

static bool compute_verify_c23(const char *driver)
{
    if (!driver[0])
        return false;
    /* Spawn capture supplies empty stdin on both platforms. */
    const char *const argv[] = {driver, "-std=c23", "-x", "c", "-E", "-dM", "-", NULL};
    char macros[32768];
    struct zcl_spawn_evidence evidence;
    return zcl_spawn_capture_evidence(argv, macros, sizeof(macros), 5000,
                                      &evidence) == 0 &&
           evidence.exit_observed && evidence.stdout_complete &&
           !evidence.stdout_truncated && compute_has_c23_version(macros);
}

static bool compute_refresh_toolchain(int64_t now,
                                      bool (*verify)(const char *driver))
{
    compute_lock();
    bool valid = g_compute_toolchain.toolchain_fp_valid;
    bool cooling_down = g_compute_toolchain.attempted &&
        now >= g_compute_toolchain.last_attempt_ms &&
        now - g_compute_toolchain.last_attempt_ms < COMPUTE_TOOLCHAIN_RETRY_MS;
    if (g_compute_toolchain.toolchain_verified_c23 ||
        g_compute_toolchain.refreshing || cooling_down) {
        zcl_mutex_unlock(&g_compute_lock);
        return valid;
    }
    g_compute_toolchain.refreshing = true;
    g_compute_toolchain.attempted = true;
    g_compute_toolchain.last_attempt_ms = now;
    zcl_mutex_unlock(&g_compute_lock);

    uint8_t fp[MESH_STATUS_COMPUTE_TOOLCHAIN_FP_BYTES];
    char driver[ZCL_TOOLCHAIN_PATH_SIZE];
    valid = mesh_distcc_local_toolchain_fp_with_driver(fp, driver);
    bool verified = valid && verify(driver);

    compute_lock();
    if (valid)
        memcpy(g_compute_toolchain.toolchain_fp, fp, sizeof(fp));
    g_compute_toolchain.toolchain_verified_c23 = verified;
    g_compute_toolchain.toolchain_fp_valid = valid;
    g_compute_toolchain.refreshing = false;
    zcl_mutex_unlock(&g_compute_lock);
    return valid;
}

bool mesh_status_compute_refresh_toolchain(void)
{
    return compute_refresh_toolchain(platform_time_monotonic_ms(),
                                     compute_verify_c23);
}

#ifdef ZCL_TESTING
bool mesh_status_compute_test_refresh_toolchain(
    int64_t now, bool (*verify)(const char *driver))
{
    return compute_refresh_toolchain(now, verify);
}

void mesh_status_compute_test_reset_toolchain(void)
{
    compute_lock();
    memset(&g_compute_toolchain, 0, sizeof(g_compute_toolchain));
    zcl_mutex_unlock(&g_compute_lock);
}
#endif

void mesh_status_compute_cache_set(
    const struct mesh_status_compute *snapshot, int64_t now_mono_ms)
{
    if (!snapshot)
        return;
    compute_lock();
    g_compute_cache = *snapshot;
    g_compute_last_ms = now_mono_ms;
    g_compute_forced = true;
    g_compute_generation++;
    zcl_mutex_unlock(&g_compute_lock);
}

void mesh_status_compute_cache_reset(void)
{
    compute_lock();
    g_compute_last_ms = 0;
    g_compute_forced = false;
    g_compute_generation++;
#if defined(_WIN32)
    g_compute_cpu.valid = false;
#endif
    zcl_mutex_unlock(&g_compute_lock);
}

static bool compute_cache_fresh(int64_t now)
{
    return g_compute_last_ms > 0 && now >= g_compute_last_ms &&
           (uint64_t)(now - g_compute_last_ms) < MESH_STATUS_COMPUTE_REFRESH_MS;
}

/* Called with the lock held and returns with it held. Discard a disk
 * result if the configured workspace changed while the probe ran. */
static void compute_refresh_sample(struct mesh_status_compute *out, int64_t now)
{
    char path[COMPUTE_WORKSPACE_PATH_MAX];
    memcpy(path, g_compute_workspace, sizeof(path));
    uint64_t generation = g_compute_generation;
    zcl_mutex_unlock(&g_compute_lock);
    mesh_status_compute_read(out);
    uint64_t bytes;
    if (path[0] && platform_disk_space_available(path, &bytes))
        out->disk_free_mib = (int64_t)(bytes / (1024u * 1024u));

    compute_lock();
    if (compute_cache_fresh(platform_time_monotonic_ms())) {
        *out = g_compute_cache;
        return;
    }
    if (generation != g_compute_generation) {
        out->disk_free_mib = -1;
        return;
    }
#if defined(_WIN32)
    compute_probe_windows_spare(out, platform_time_monotonic_ms());
#endif
    g_compute_cache = *out;
    g_compute_last_ms = now;
    g_compute_forced = false;
}

void mesh_status_compute_snapshot(struct mesh_status_compute *out)
{
    if (!out)
        return;
    int64_t now = platform_time_monotonic_ms();
    compute_lock();
    if (!compute_cache_fresh(now))
        compute_refresh_sample(out, now);
    else
        *out = g_compute_cache;
    if (!g_compute_forced) {
#if defined(_WIN32)
        if (out->spare_cores_centi < 0 && g_compute_cpu.valid &&
            compute_cache_fresh(platform_time_monotonic_ms())) {
            compute_probe_windows_spare(out, platform_time_monotonic_ms());
            g_compute_cache.spare_cores_centi = out->spare_cores_centi;
        }
#endif
        memcpy(out->toolchain_fp, g_compute_toolchain.toolchain_fp,
               sizeof(out->toolchain_fp));
        out->toolchain_fp_valid = g_compute_toolchain.toolchain_fp_valid;
        out->toolchain_verified_c23 = g_compute_toolchain.toolchain_verified_c23;
        out->c23_ready = out->toolchain_verified_c23;
    }
    zcl_mutex_unlock(&g_compute_lock);
}

/* Render the block with at most `drivers` AI rows into a json_value. */
static bool compute_json_ai(const struct mesh_status_compute *c,
                            size_t drivers, struct json_value *out)
{
    struct json_value list;
    json_init(&list);
    json_set_array(&list);
    bool ok = true;
    for (size_t i = 0; ok && i < drivers; i++) {
        struct json_value row;
        json_init(&row);
        json_set_str(&row, c->ai_drivers[i]);
        ok = json_push_back(&list, &row);
        json_free(&row);
    }
    ok = ok && json_push_kv(out, "ai_drivers", &list);
    json_free(&list);
    return ok;
}

static bool compute_json_toolchain(const struct mesh_status_compute *c,
                                   struct json_value *out)
{
    if (c->toolchain_fp_valid) {
        char hex[2 * MESH_STATUS_COMPUTE_TOOLCHAIN_FP_BYTES + 1];
        zcl_hex_encode(c->toolchain_fp, sizeof(c->toolchain_fp), hex);
        if (!json_push_kv_str(out, "toolchain_fp", hex))
            return false;
    }
    return json_push_kv_bool(out, "c23_ready", c->toolchain_verified_c23);
}

static bool compute_json_scalars(const struct mesh_status_compute *c,
                                 struct json_value *out)
{
    if (!json_push_kv_str(out, "arch", c->arch))
        return false;
    if (c->cpu_cores > 0 && !json_push_kv_int(out, "cpu_cores", c->cpu_cores))
        return false;
    if (c->load1_centi >= 0 &&
        !json_push_kv_int(out, "load1_centi", c->load1_centi))
        return false;
    if (c->spare_cores_centi >= 0 &&
        !json_push_kv_int(out, "spare_cores_centi", c->spare_cores_centi))
        return false;
    if (c->ram_total_mib >= 0 &&
        !json_push_kv_int(out, "ram_total_mib", c->ram_total_mib))
        return false;
    if (c->ram_avail_mib >= 0 &&
        !json_push_kv_int(out, "ram_avail_mib", c->ram_avail_mib))
        return false;
    if (c->disk_free_mib >= 0 &&
        !json_push_kv_int(out, "disk_free_mib", c->disk_free_mib))
        return false;
    return compute_json_toolchain(c, out);
}

static bool compute_json(const struct mesh_status_compute *c, size_t drivers,
                         struct json_value *out)
{
    size_t avail = c->ai_count > MESH_STATUS_COMPUTE_AI_MAX
        ? MESH_STATUS_COMPUTE_AI_MAX : c->ai_count;
    size_t emit = drivers > avail ? avail : drivers;
    json_set_object(out);
    if (!compute_json_scalars(c, out))
        return false;
    if (!compute_json_ai(c, emit, out))
        return false;
    /* Always emitted (like the plugins block's truncated flag): the shed
     * loop drops rows one at a time and the reader can always tell a
     * complete list from a budget-truncated one. */
    return json_push_kv_bool(out, "ai_truncated", emit < avail);
}

bool mesh_status_capsule_with_compute(
    const char *base, size_t base_len,
    const struct mesh_status_compute *compute,
    uint8_t out[MESH_STATUS_CAPSULE_MAX], size_t *out_len)
{
    *out_len = 0;
    if (!base || base_len < 2 || base_len > MESH_STATUS_CAPSULE_MAX ||
        base[base_len - 1] != '}')
        LOG_FAIL("net.mesh_status", "capsule base is not a JSON object");
    memcpy(out, base, base_len);
    *out_len = base_len;
    if (!compute)
        return true;
    static const char key[] = ",\"compute\":";
    bool empty_base = base_len == 2; /* "{}" takes no leading comma */
    size_t lead = empty_base ? sizeof(key) - 2 : sizeof(key) - 1;
    char local[MESH_STATUS_CAPSULE_MAX + 1];
    size_t max_drivers = compute->ai_count > MESH_STATUS_COMPUTE_AI_MAX
        ? MESH_STATUS_COMPUTE_AI_MAX : compute->ai_count;
    for (size_t drivers = max_drivers;; drivers--) {
        struct json_value obj;
        json_init(&obj);
        size_t n = 0;
        if (compute_json(compute, drivers, &obj)) {
            n = json_write(&obj, local, sizeof(local));
            if (n >= sizeof(local))
                n = 0;
        }
        json_free(&obj);
        if (n != 0 && base_len - 1 + lead + n + 1 <= MESH_STATUS_CAPSULE_MAX) {
            size_t off = base_len - 1;
            memcpy(out + off, key + (empty_base ? 1 : 0), lead);
            off += lead;
            memcpy(out + off, local, n);
            off += n;
            out[off++] = '}';
            *out_len = off;
            return true;
        }
        if (drivers == 0)
            break;
    }
    return true; /* nothing fits: the old capsule, byte for byte */
}
