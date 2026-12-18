/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pre-claim volunteer host guard. Decides quiet hours, battery,
 *          host load and the local-verify RAM/disk downgrade from one
 *          bounded, subprocess-free, cross-platform host sample. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1 /* getloadavg */
#endif

#include "command/native_contrib_host_guard.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <stdlib.h>
#include <sys/statvfs.h>
#include <unistd.h>
#endif

#if defined(__linux__)
#include <dirent.h>
#endif

/* --- quiet-hours window --- */

static int chg_digit(char c)
{
    if (c < '0' || c > '9') return -1;
    return c - '0';
}

static bool chg_two_digits(const char *p, int hi, int *out)
{
    int a = chg_digit(p[0]);
    int b = chg_digit(p[1]);
    if (a < 0 || b < 0) return false;
    if (a * 10 + b > hi) return false;
    *out = a * 10 + b;
    return true;
}

/* "HH:MM" at p: two digits, a colon, two digits. */
static bool chg_hhmm_at(const char *p, int *out)
{
    int h = 0;
    int m = 0;
    if (p[2] != ':') return false;
    if (!chg_two_digits(p, 23, &h)) return false;
    if (!chg_two_digits(p + 3, 59, &m)) return false;
    *out = h * 60 + m;
    return true;
}

bool zcl_contrib_host_quiet_hours_parse(const char *spec,
                                        int *start_min, int *end_min)
{
    int s = 0;
    int e = 0;
    if (!spec) return false;
    if (strlen(spec) != 11) return false;
    if (spec[5] != '-') return false;
    if (!chg_hhmm_at(spec, &s)) return false;
    if (!chg_hhmm_at(spec + 6, &e)) return false;
    if (s == e) return false;
    if (start_min) *start_min = s;
    if (end_min) *end_min = e;
    return true;
}

const char *zcl_contrib_host_yield_name(enum zcl_contrib_host_yield_kind kind)
{
    switch (kind) {
    case ZCL_CHG_QUIET_HOURS: return "quiet_hours";
    case ZCL_CHG_ON_BATTERY: return "on_battery";
    case ZCL_CHG_HIGH_LOAD: return "host_load_high";
    case ZCL_CHG_LOW_MEMORY: return "low_memory";
    default: return "ok";
    }
}

/* Is minute inside the window? A same-day window is start <= m < end;
 * the midnight wrap ("23:00-06:30") is m >= start || m < end. The spec
 * is copied out of the fixed cfg field first, so a policy string that
 * fills all 16 bytes without a NUL can never run strlen off the field. */
static bool chg_in_window(const struct zcl_contrib_host_guard_cfg *cfg,
                          int minute)
{
    char spec[sizeof cfg->quiet_hours_local + 1];
    int s = 0;
    int e = 0;
    memcpy(spec, cfg->quiet_hours_local, sizeof cfg->quiet_hours_local);
    spec[sizeof cfg->quiet_hours_local] = '\0';
    if (!spec[0]) return false;
    if (minute < 0 || minute > 1439) return false;
    if (!zcl_contrib_host_quiet_hours_parse(spec, &s, &e)) return false;
    if (s < e) return minute >= s && minute < e;
    return minute >= s || minute < e;
}

/* --- verdict --- */

static int chg_min_or(int configured, int fallback)
{
    return configured > 0 ? configured : fallback;
}

static enum zcl_contrib_host_yield_kind chg_yield_kind(
    const struct zcl_contrib_host_guard_cfg *cfg,
    const struct zcl_contrib_host_snapshot *snap)
{
    if (chg_in_window(cfg, snap->local_minute_of_day))
        return ZCL_CHG_QUIET_HOURS;
    if (!cfg->allow_on_battery && snap->on_battery == 1)
        return ZCL_CHG_ON_BATTERY;
    if (cfg->max_host_load_pct >= 1 && snap->host_load_pct >= 0 &&
        (long long)snap->host_load_pct >
            (long long)cfg->max_host_load_pct * 10LL)
        return ZCL_CHG_HIGH_LOAD;
    return ZCL_CHG_ALLOW;
}

void zcl_contrib_host_guard_eval(const struct zcl_contrib_host_guard_cfg *cfg,
                                 const struct zcl_contrib_host_snapshot *snap,
                                 struct zcl_contrib_host_guard_verdict *out)
{
    int min_ram;
    int min_disk;
    if (!out) return;
    memset(out, 0, sizeof *out);
    if (!cfg || !snap) {
        snprintf(out->reason, sizeof out->reason, "bad_args");
        return;
    }
    min_ram = chg_min_or(cfg->min_local_verify_ram_mb, 2048);
    min_disk = chg_min_or(cfg->min_local_verify_disk_gb, 4);
    out->yield_kind = chg_yield_kind(cfg, snap);
    out->allow = out->yield_kind == ZCL_CHG_ALLOW;
    snprintf(out->reason, sizeof out->reason, "%s",
             zcl_contrib_host_yield_name(out->yield_kind));
    if (out->allow && cfg->want_local_verify &&
        ((snap->ram_avail_mb >= 0 && snap->ram_avail_mb < min_ram) ||
         (snap->disk_free_gb >= 0 && snap->disk_free_gb < min_disk))) {
        out->downgrade_to_offload = true;
        out->yield_kind = ZCL_CHG_LOW_MEMORY;
        snprintf(out->reason, sizeof out->reason,
                 "downgrade_patch_only_offload");
    }
}

/* --- live snapshot --- */

#if defined(_WIN32)
static int chg_local_minute(void)
{
    time_t now = time(NULL); // platform-ok: guard needs the local wall minute
    struct tm broken;
    if (localtime_s(&broken, &now) != 0) return -1;
    if (broken.tm_hour < 0 || broken.tm_hour > 23) return -1;
    if (broken.tm_min < 0 || broken.tm_min > 59) return -1;
    return broken.tm_hour * 60 + broken.tm_min;
}
#else
static int chg_local_minute(void)
{
    time_t now = time(NULL); // platform-ok: guard needs the local wall minute
    struct tm broken;
    if (localtime_r(&now, &broken) == NULL) return -1;
    if (broken.tm_hour < 0 || broken.tm_hour > 23) return -1;
    if (broken.tm_min < 0 || broken.tm_min > 59) return -1;
    return broken.tm_hour * 60 + broken.tm_min;
}
#endif

#if defined(__linux__)
/* One bounded walk: any supply reporting "Discharging" means battery; a
 * readable supply that is not discharging means AC; no readable supply
 * at all (a desktop without battery sysfs) stays unknown and fails open. */
static int chg_battery_state(void)
{
    static const char root[] = "/sys/class/power_supply";
    DIR *dir = opendir(root);
    struct dirent *ent;
    int state = -1;
    if (!dir) return -1;
    while ((ent = readdir(dir)) != NULL) {
        char path[96];
        char buf[32];
        FILE *f;
        size_t n;
        if (ent->d_name[0] == '.') continue;
        if (snprintf(path, sizeof path, "%s/%.32s/status",
                     root, ent->d_name) >= (int)sizeof path) continue;
        f = fopen(path, "r");
        if (!f) continue;
        n = fread(buf, 1, sizeof buf - 1, f);
        if (fclose(f) != 0) continue;
        if (n == 0) continue; /* an empty status file answers nothing */
        buf[n] = '\0';
        if (strncmp(buf, "Discharging", 11) == 0) {
            state = 1;
            break;
        }
        state = 0;
    }
    closedir(dir);
    return state;
}
#elif defined(_WIN32)
static int chg_battery_state(void)
{
    SYSTEM_POWER_STATUS power;
    if (!GetSystemPowerStatus(&power)) return -1;
    if (power.ACLineStatus == 0) return 1;
    if (power.ACLineStatus == 1) return 0;
    return -1;
}
#else
/* macOS has no one-call battery answer without IOKit; fail open. */
static int chg_battery_state(void)
{
    return -1;
}
#endif

#if defined(_WIN32)
static int chg_load_pct(void)
{
    /* No cheap whole-host load gauge on Windows; the load screen stays off. */
    return -1;
}
#else
static int chg_load_pct(void)
{
    double load[3];
    long cores;
    int pct;
    if (getloadavg(load, 3) < 1) return -1;
    if (!(load[0] >= 0.0) || load[0] > 100000.0) return -1;
    cores = sysconf(_SC_NPROCESSORS_ONLN);
    if (cores < 1) return -1;
    pct = (int)(load[0] * 1000.0 / (double)cores);
    if (pct < 0) pct = 0;
    if (pct > 1000) pct = 1000;
    return pct;
}
#endif

#if defined(__linux__)
/* One /proc/meminfo value in KiB for the given key, or -1. */
static int chg_meminfo_kb(const char *buf, const char *key)
{
    const char *p = strstr(buf, key);
    int v = 0;
    if (!p) return -1;
    p += strlen(key);
    while (*p == ' ' || *p == '\t') p++;
    if (chg_digit(*p) < 0) return -1;
    while (chg_digit(*p) >= 0) {
        if (v > 200000000) return -1;
        v = v * 10 + (*p - '0');
        p++;
    }
    return v;
}

static int chg_ram_avail_mb(void)
{
    char buf[8192];
    FILE *f = fopen("/proc/meminfo", "r");
    size_t n;
    int kb;
    if (!f) return -1;
    n = fread(buf, 1, sizeof buf - 1, f);
    if (fclose(f) != 0) return -1;
    buf[n] = '\0';
    kb = chg_meminfo_kb(buf, "MemAvailable:");
    if (kb < 0) kb = chg_meminfo_kb(buf, "MemFree:");
    if (kb < 0) return -1;
    return kb / 1024;
}
#elif defined(_WIN32)
static int chg_ram_avail_mb(void)
{
    MEMORYSTATUSEX mem;
    uint64_t mb;
    mem.dwLength = sizeof mem;
    if (!GlobalMemoryStatusEx(&mem)) return -1;
    mb = mem.ullAvailPhys / (1024ull * 1024ull);
    if (mb > (uint64_t)INT_MAX) return INT_MAX; /* keep the >= 0 contract */
    return (int)mb;
}
#else
static int chg_ram_avail_mb(void)
{
    return -1; /* macOS: no one-call answer; the RAM downgrade stays off */
}
#endif

#if !defined(_WIN32)
static uint64_t chg_blocks_bytes(uint64_t fr, uint64_t blocks)
{
    if (fr == 0 || blocks == 0) return 0;
    if (blocks > UINT64_MAX / fr) return UINT64_MAX;
    return fr * blocks;
}

static int chg_disk_free_gb(const char *path)
{
    struct statvfs st;
    uint64_t fr;
    uint64_t gb;
    if (!path || !path[0]) path = ".";
    if (statvfs(path, &st) != 0) return -1;
    fr = st.f_frsize ? (uint64_t)st.f_frsize : (uint64_t)st.f_bsize;
    gb = chg_blocks_bytes(fr, (uint64_t)st.f_bavail) /
         (1024ull * 1024ull * 1024ull);
    if (gb > (uint64_t)INT_MAX) return INT_MAX; /* keep the >= 0 contract */
    return (int)gb;
}
#else
static int chg_disk_free_gb(const char *path)
{
    ULARGE_INTEGER free_bytes;
    uint64_t gb;
    if (!GetDiskFreeSpaceExA((path && path[0]) ? path : ".",
                             &free_bytes, NULL, NULL)) return -1;
    gb = (uint64_t)free_bytes.QuadPart / (1024ull * 1024ull * 1024ull);
    if (gb > (uint64_t)INT_MAX) return INT_MAX; /* keep the >= 0 contract */
    return (int)gb;
}
#endif

void zcl_contrib_host_guard_sample(const char *probe_path,
                                   struct zcl_contrib_host_snapshot *out)
{
    if (!out) return;
    memset(out, 0, sizeof *out);
    out->local_minute_of_day = chg_local_minute();
    out->on_battery = chg_battery_state();
    out->host_load_pct = chg_load_pct();
    out->ram_avail_mb = chg_ram_avail_mb();
    out->disk_free_gb = chg_disk_free_gb(probe_path);
}
