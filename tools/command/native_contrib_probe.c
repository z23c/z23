/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: host inventory and safe PATH lookup for driver probes. */
#include "command/native_contrib_probe.h"
#include "command/native_contrib_driver.h"
#include "command/native_contrib_spawn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#ifndef ALL_PROCESSOR_GROUPS
#define ALL_PROCESSOR_GROUPS 0xffff
#endif
#else
#include <sys/stat.h>
#include <sys/statvfs.h>
#if defined(__APPLE__)
#include <sys/sysctl.h>
#else
#include <unistd.h>
#endif
#endif

#if defined(_WIN32)
#include <sys/stat.h>
#endif

static const char *host_os(void)
{
#if defined(_WIN32)
    return "windows";
#elif defined(__APPLE__)
    return "macos";
#elif defined(__linux__)
    return "linux";
#else
    return "unknown";
#endif
}

static const char *host_arch(void)
{
#if defined(__x86_64__) || defined(_M_X64)
    return "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
    return "aarch64";
#elif defined(__i386__) || defined(_M_IX86)
    return "i386";
#else
    return "unknown";
#endif
}

static int cpu_count(void)
{
#if defined(_WIN32)
    DWORD n = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    if (n == 0) return 1;
    return (int)n;
#elif defined(__APPLE__)
    int v = 0;
    size_t n = sizeof v;
    if (sysctlbyname("hw.logicalcpu", &v, &n, NULL, 0) != 0 || v < 1) return 1;
    return v;
#else
    long v = sysconf(_SC_NPROCESSORS_ONLN);
    if (v < 1) return 1;
    return (int)v;
#endif
}

#if defined(__linux__)
static int is_digit(char c)
{
    return c >= '0' && c <= '9';
}

static int kb_field(const char *text, const char *key)
{
    const char *p = strstr(text, key);
    int v = 0;
    if (!p) return -1;
    p += strlen(key);
    while (*p == ' ' || *p == '\t') p++;
    if (!is_digit(*p)) return -1;
    while (is_digit(*p)) {
        if (v > 200000000) return -1;
        v = v * 10 + (*p - '0');
        p++;
    }
    return v;
}

static int read_meminfo(char *buf, size_t cap)
{
    FILE *f;
    size_t n;
    if (!buf || cap < 2) return -1;
    f = fopen("/proc/meminfo", "r");
    if (!f) return -1;
    n = fread(buf, 1, cap - 1, f);
    if (fclose(f) != 0) return -1;
    buf[n] = '\0';
    return (int)n;
}
#endif

static void ram_mb(int *total, int *avail)
{
#if defined(_WIN32)
    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof ms;
    if (!GlobalMemoryStatusEx(&ms)) {
        *total = 0;
        *avail = 0;
        return;
    }
    *total = (int)(ms.ullTotalPhys / (1024u * 1024u));
    *avail = (int)(ms.ullAvailPhys / (1024u * 1024u));
#elif defined(__APPLE__)
    uint64_t tot = 0;
    uint64_t av = 0;
    size_t n = sizeof tot;
    if (sysctlbyname("hw.memsize", &tot, &n, NULL, 0) != 0) tot = 0;
    n = sizeof av;
    if (sysctlbyname("hw.usermem", &av, &n, NULL, 0) != 0) av = tot;
    *total = (int)(tot / (1024u * 1024u));
    *avail = (int)(av / (1024u * 1024u));
#else
    char buf[8192];
    int tot_kb;
    int av_kb;
    *total = 0;
    *avail = 0;
    if (read_meminfo(buf, sizeof buf) < 0) return;
    tot_kb = kb_field(buf, "MemTotal:");
    av_kb = kb_field(buf, "MemAvailable:");
    if (av_kb < 0) av_kb = kb_field(buf, "MemFree:");
    if (tot_kb > 0) *total = tot_kb / 1024;
    if (av_kb > 0) *avail = av_kb / 1024;
#endif
}

#if !defined(_WIN32)
static uint64_t blocks_bytes(uint64_t fr, uint64_t n)
{
    if (fr == 0 || n == 0) return 0;
    if (n > UINT64_MAX / fr) return UINT64_MAX;
    return fr * n;
}
#endif

static int disk_gb(void)
{
#if defined(_WIN32)
    ULARGE_INTEGER freeb;
    if (!GetDiskFreeSpaceExW(L".", &freeb, NULL, NULL)) return 0;
    return (int)(freeb.QuadPart / (1024ull * 1024ull * 1024ull));
#else
    struct statvfs st;
    uint64_t fr;
    uint64_t bytes;
    if (statvfs(".", &st) != 0) return 0;
    fr = st.f_frsize ? (uint64_t)st.f_frsize : (uint64_t)st.f_bsize;
    bytes = blocks_bytes(fr, (uint64_t)st.f_bavail);
    return (int)(bytes / (1024ull * 1024ull * 1024ull));
#endif
}

static int name_ok(const char *name)
{
    if (!name || !name[0]) return 0;
    if (strchr(name, '/') != NULL) return 0;
    if (strchr(name, '\\') != NULL) return 0;
    return 1;
}

static int join_bin(char *out, size_t cap, const char *dir, size_t dlen,
                    const char *name)
{
    size_t nlen = strlen(name);
    size_t slash;
    if (nlen >= cap || dlen >= cap) return -1;
    slash = (dlen > 0 && dir[dlen - 1] != '/') ? 1u : 0u;
    if (dlen + slash >= cap) return -1;
    if (nlen + 1 > cap - dlen - slash) return -1;
    memcpy(out, dir, dlen);
    if (slash) out[dlen] = '/';
    memcpy(out + dlen + slash, name, nlen + 1);
    return 0;
}

static int accept_path(const char *path, char *out, size_t cap)
{
    struct stat st;
    size_t n;
    if (!path || !out || cap == 0) return ZCL_CONTRIB_RESOLVE_BAD_ARG;
    if (stat(path, &st) != 0) return ZCL_CONTRIB_RESOLVE_MISSING;
    if (!S_ISREG(st.st_mode)) return ZCL_CONTRIB_RESOLVE_NOT_REGULAR;
#if !defined(_WIN32)
    if ((st.st_mode & (mode_t)S_IWOTH) != 0)
        return ZCL_CONTRIB_RESOLVE_WORLD_WRITABLE;
#endif
    n = strlen(path);
    if (n + 1 > cap) return ZCL_CONTRIB_RESOLVE_BAD_ARG;
    memcpy(out, path, n + 1);
    return ZCL_CONTRIB_RESOLVE_OK;
}

static int search_one(const char *dir, size_t dlen, const char *name,
                      char *out, size_t cap, int *worse)
{
    char full[512];
    const char *use = dir;
    size_t n = dlen;
    int c;
    if (dlen == 0) {
        use = ".";
        n = 1;
    }
    if (join_bin(full, sizeof full, use, n, name) != 0) return 0;
    c = accept_path(full, out, cap);
    if (c == ZCL_CONTRIB_RESOLVE_OK) return 1;
    if (c != ZCL_CONTRIB_RESOLVE_MISSING && *worse == ZCL_CONTRIB_RESOLVE_MISSING)
        *worse = c;
    return 0;
}

static char path_sep(void)
{
#if defined(_WIN32)
    return ';';
#else
    return ':';
#endif
}

static int walk_path(const char *name, const char *path, char *out, size_t cap)
{
    const char *p = path;
    int worse = ZCL_CONTRIB_RESOLVE_MISSING;
    if (!p || !p[0]) return ZCL_CONTRIB_RESOLVE_MISSING;
    while (*p) {
        const char *col = strchr(p, path_sep());
        size_t dlen = col ? (size_t)(col - p) : strlen(p);
        if (search_one(p, dlen, name, out, cap, &worse))
            return ZCL_CONTRIB_RESOLVE_OK;
        if (!col) break;
        p = col + 1;
        if (*p == '\0') {
            if (search_one(p, 0, name, out, cap, &worse))
                return ZCL_CONTRIB_RESOLVE_OK;
            break;
        }
    }
    return worse;
}

int zcl_contrib_probe_resolve(const char *name, const char *override_path,
                              const char *search_path, char *out, size_t cap)
{
    if (!out || cap == 0) return ZCL_CONTRIB_RESOLVE_BAD_ARG;
    out[0] = '\0';
    if (override_path && override_path[0])
        return accept_path(override_path, out, cap);
    if (!name_ok(name)) return ZCL_CONTRIB_RESOLVE_BAD_ARG;
    if (!search_path) search_path = getenv("PATH");
    return walk_path(name, search_path, out, cap);
}

enum zcl_contrib_compute_mode zcl_contrib_recommend_mode(int cores,
                                                        int avail_ram_mb,
                                                        bool c23_ok)
{
    if (cores < 8 || avail_ram_mb < 8192 || !c23_ok)
        return ZCL_COMPUTE_PATCH_ONLY_OFFLOAD;
    return ZCL_COMPUTE_LOCAL_VERIFY;
}

static int tool_ok(const char *name)
{
    char path[256];
    return zcl_contrib_probe_resolve(name, NULL, NULL, path, sizeof path) ==
           ZCL_CONTRIB_RESOLVE_OK;
}

static int compiler_ok(void)
{
    if (tool_ok("cc")) return 1;
    if (tool_ok("gcc")) return 1;
    if (tool_ok("clang")) return 1;
    return 0;
}

static void fill_one(struct zcl_contrib_driver_probe *d, const char *id)
{
    const char *env = zcl_contrib_driver_auth_env(id);
    const char *tag = zcl_contrib_driver_auth_tag(id);
    const char *val;
    char path[256];
    memset(d, 0, sizeof *d);
    if (id) snprintf(d->id, sizeof d->id, "%s", id);
    if (tag) snprintf(d->auth_source, sizeof d->auth_source, "%s", tag);
    if (id && zcl_contrib_probe_resolve(id, NULL, NULL, path, sizeof path) ==
                  ZCL_CONTRIB_RESOLVE_OK) {
        d->installed = true;
        snprintf(d->resolved_path, sizeof d->resolved_path, "%s", path);
    }
    val = env ? getenv(env) : NULL;
    if (val && val[0]) d->auth_ready = true;
}

static void pick_preferred(struct zcl_contrib_probe_result *r)
{
    size_t i;
    r->preferred_driver[0] = '\0';
    for (i = 0; i < (size_t)r->driver_count; i++) {
        if (r->drivers[i].installed && r->drivers[i].auth_ready) {
            memcpy(r->preferred_driver, r->drivers[i].id, sizeof r->preferred_driver);
            return;
        }
    }
    for (i = 0; i < (size_t)r->driver_count; i++) {
        if (r->drivers[i].installed) {
            memcpy(r->preferred_driver, r->drivers[i].id, sizeof r->preferred_driver);
            return;
        }
    }
}

static void fill_drivers(struct zcl_contrib_probe_result *r)
{
    size_t n = zcl_contrib_driver_count();
    size_t i;
    if (n > 7) n = 7;
    r->driver_count = (int)n;
    for (i = 0; i < n; i++) fill_one(&r->drivers[i], zcl_contrib_driver_id_at(i));
    pick_preferred(r);
}

void zcl_contrib_probe_host(struct zcl_contrib_probe_result *out)
{
    int cores, total = 0, avail = 0;
    if (!out) return;
    memset(out, 0, sizeof *out);
    out->probed_at_unix = (int64_t)time(NULL); // platform-ok: host probe wall unix stamp
    snprintf(out->os, sizeof out->os, "%s", host_os());
    snprintf(out->arch, sizeof out->arch, "%s", host_arch());
    cores = cpu_count();
    ram_mb(&total, &avail);
    out->cpu_logical_cores = cores;
    out->ram_total_mb = total;
    out->ram_avail_mb = avail;
    out->disk_free_gb = disk_gb();
    out->c23_compiler_ok = compiler_ok() != 0;
    out->git_ok = tool_ok("git") != 0;
    out->make_ok = tool_ok("make") != 0;
    out->recommended_mode =
        zcl_contrib_recommend_mode(cores, avail, out->c23_compiler_ok);
    fill_drivers(out);
}

static void copy_version(char *dst, size_t cap, const char *src)
{
    size_t j = 0;
    if (!dst || cap == 0) return;
    if (!src) src = "";
    while (*src && *src != '\n' && *src != '\r' && j + 1 < cap) {
        unsigned char c = (unsigned char)*src;
        if (c >= 0x20 && c <= 0x7E) dst[j++] = (char)c;
        src++;
    }
    dst[j] = '\0';
}

int zcl_contrib_probe_version(const char *resolved_path, int timeout_ms,
                              char *version, size_t version_cap, int *probe_ms,
                              bool *timed_out)
{
    char *argv[3];
    struct zcl_contrib_capture cap;
    if (version && version_cap) version[0] = '\0';
    if (timed_out) *timed_out = false;
    if (probe_ms) *probe_ms = 0;
    if (!resolved_path || !resolved_path[0]) return -1;
    argv[0] = (char *)resolved_path;
    argv[1] = "--version";
    argv[2] = NULL;
    if (zcl_contrib_spawn_capture(resolved_path, argv, NULL, timeout_ms, &cap) != 0)
        return -1;
    zcl_contrib_driver_scrub_secrets(cap.out_buf, sizeof cap.out_buf);
    if (timed_out) *timed_out = cap.timed_out;
    if (probe_ms) *probe_ms = cap.elapsed_ms;
    if (version && version_cap) copy_version(version, version_cap, cap.out_buf);
    return 0;
}
