/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Live compute snapshot and capsule block for boot_mesh_status.c.
 * The responder advertises cores, load, spare cores, RAM, C23 readiness and
 * local AI CLIs inside the signed ZMSTAT capsule. All probes go through
 * platform seams (os_proc, hw_profile, mesh_observation platform tokens) or
 * pure access(X_OK) PATH checks -- zero subprocesses, zero sockets -- and
 * are cached behind a 5 s monotonic TTL so the P2P message path normally
 * copies memory under a short mutex. The block is shed first, never
 * displacing identity/chain/sync facts. */

#include "config/boot_mesh_status_compute.h"

#include "json/json.h"
#include "platform/os_proc.h"
#include "platform/time_compat.h"
#include "services/mesh_observation.h"
#include "util/hw_profile.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

/* The local AI CLIs this node can offer a paired peer, probed by name on
 * PATH. Short lowercase tokens, at most MESH_STATUS_COMPUTE_AI_MAX. */
static const char *const k_compute_ai_clis[] = {
    "opencode", "codex", "claude", "ollama", "agy"
};

/* The C23 toolchain this checkout builds with, probed the same way. */
static const char *const k_compute_c23[] = {"cc", "gcc", "clang"};

#if defined(_WIN32)
/* Windows has no execute bit: an existing .exe on PATH is the honest
 * readiness signal, and PATH entries are semicolon-separated. */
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
    if (strcmp(arch, "unknown") == 0)
        (void)snprintf(out->arch, sizeof(out->arch), "%s", arch);
    else
        (void)snprintf(out->arch, sizeof(out->arch), "%s-%s", os, arch);
}

/* Cores and load through the measured-topology and loadavg seams; spare
 * cores can only be claimed when both are known. */
static void compute_probe_cpu(struct mesh_status_compute *out)
{
    int cores = hw_profile_online_cores();
    int64_t load = os_proc_load1_centi();
    out->cpu_cores = cores > 0 ? (int32_t)cores : 0;
    out->load1_centi = load >= 0 && load <= 100000000 ? (int32_t)load : -1;
    if (out->cpu_cores > 0 && out->load1_centi >= 0) {
        int64_t spare = (int64_t)out->cpu_cores * 100 - out->load1_centi;
        out->spare_cores_centi = spare > 0 ? (int32_t)spare : 0;
    } else {
        out->spare_cores_centi = -1;
    }
}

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

static void compute_probe_tools(struct mesh_status_compute *out)
{
    out->c23_ready = false;
    for (size_t i = 0; !out->c23_ready && i < sizeof(k_compute_c23) /
                                       sizeof(k_compute_c23[0]); i++)
        out->c23_ready = compute_path_has(k_compute_c23[i]);
    out->ai_count = 0;
    for (size_t i = 0; i < sizeof(k_compute_ai_clis) /
                           sizeof(k_compute_ai_clis[0]); i++) {
        if (out->ai_count >= MESH_STATUS_COMPUTE_AI_MAX)
            break;
        if (compute_path_has(k_compute_ai_clis[i])) {
            (void)snprintf(out->ai_drivers[out->ai_count],
                           sizeof(out->ai_drivers[0]), "%s",
                           k_compute_ai_clis[i]);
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
    compute_probe_arch(out);
    compute_probe_cpu(out);
    compute_probe_ram(out);
    compute_probe_tools(out);
}

/* Cache: the responder path copies this under a short mutex; the TTL keeps
 * real probes to at most one per MESH_STATUS_COMPUTE_REFRESH_MS. */
static zcl_mutex_t g_compute_lock;
static zcl_once_t g_compute_once = ZCL_ONCE_INIT;
static struct mesh_status_compute g_compute_cache;
static int64_t g_compute_last_ms;

static void compute_lock_init(void)
{
    zcl_mutex_init(&g_compute_lock);
}

static void compute_lock(void)
{
    (void)zcl_once_call(&g_compute_once, compute_lock_init);
    zcl_mutex_lock(&g_compute_lock);
}

void mesh_status_compute_cache_set(
    const struct mesh_status_compute *snapshot, int64_t now_mono_ms)
{
    if (!snapshot)
        return;
    compute_lock();
    g_compute_cache = *snapshot;
    g_compute_last_ms = now_mono_ms;
    zcl_mutex_unlock(&g_compute_lock);
}

void mesh_status_compute_cache_reset(void)
{
    compute_lock();
    memset(&g_compute_cache, 0, sizeof(g_compute_cache));
    g_compute_last_ms = 0;
    zcl_mutex_unlock(&g_compute_lock);
}

void mesh_status_compute_snapshot(struct mesh_status_compute *out)
{
    if (!out)
        return;
    int64_t now = platform_time_monotonic_ms();
    compute_lock();
    struct mesh_status_compute cached = g_compute_cache;
    int64_t last = g_compute_last_ms;
    zcl_mutex_unlock(&g_compute_lock);
    if (last != 0 && now >= last &&
        (uint64_t)(now - last) < MESH_STATUS_COMPUTE_REFRESH_MS) {
        *out = cached;
        return;
    }
    struct mesh_status_compute fresh;
    mesh_status_compute_read(&fresh);
    mesh_status_compute_cache_set(&fresh, now);
    *out = fresh;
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
    return json_push_kv_bool(out, "c23_ready", c->c23_ready);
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
