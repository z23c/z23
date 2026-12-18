/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: Private per-TU cache and scan interfaces for the Windows seam gate. */
#ifndef ZCL_WINDOWS_PLATFORM_SEAM_CACHE_H
#define ZCL_WINDOWS_PLATFORM_SEAM_CACHE_H

#include "gate_windows_cross_syntax_priv.h"
#include <stdint.h>

#define WPS_GATE "check-windows-platform-seam"
#define WPS_SEAM "platform/modules/platform/src"
#define WPS_BASE "tools/lint/windows_platform_seam_baseline.txt"
#define WPS_CC_DEF "x86_64-w64-mingw32-gcc"

#define WPS_DIAG_RE \
    "^[A-Za-z0-9_./-]+\\.[ch]:[0-9]+:[0-9]+: (fatal error|error|warning): .*$"

enum {
    WPS_FLAGS = 64, WPS_FLAG = 128,
    WPS_INCS = 128, WPS_INC = 512, WPS_INCARG = 520,
    WPS_EXEMPT = 32, WPS_EX = 300,
    WPS_SRCS = 64, WPS_SRC = 300,
    WPS_SITES = 1024, WPS_SITE = 512,
    WPS_BASES = 256, WPS_BPATH = 300,
    WPS_ROWS = 64, WPS_ROW = 384,
    WPS_PATH = 1024, WPS_LINE = 4096, WPS_TEXT = 32768,
    WPS_OUTBUF = 65536, WPS_ARGV = 256,
    WPS_SRC_FLOOR = 8, WPS_INC_FLOOR = 15, WPS_DEPTH = 4,
};

struct wps_env {
    const struct lint_changed *changed;
    int *compiler_calls;
    char cc[128];
    char flags[WPS_FLAGS][WPS_FLAG];
    int nflags;
    char incs[WPS_INCS][WPS_INC];
    char incargs[WPS_INCS][WPS_INCARG];
    int nincs;
    char exempt[WPS_EXEMPT][WPS_EX];
    int nexempt;
    char srcs[WPS_SRCS][WPS_SRC];
    int nsrcs;
    char sites[WPS_SITES][WPS_SITE];
    int nsites;
    int counts[WPS_SRCS];
};

struct wps_process {
    pid_t pid;
    int outfd;
    int execfd;
    int devnull;
};

struct wps_cache {
    struct wcs_sha_memo memo;
    int fd;
    char root[WCS_PATH];
    char scratch[WCS_PATH];
    char salt[WCS_SHA];
    char external_roots[16 * WCS_PATH];
    size_t external_used;
    int64_t started_us;
    char static_digests[512][WCS_SHA];
};

typedef int (*wps_cache_probe_fn)(char *const argv[], int devnull,
                                  char *out, size_t cap, int *status);

void wps_cache_open(struct wps_cache *cache, const char *cc,
                    char *const flags[], const char *diagnostics,
                    wps_cache_probe_fn probe);
void wps_cache_close(struct wps_cache *cache);
int wps_cache_hit(struct wps_cache *cache, const char *src);
void wps_cache_store(struct wps_cache *cache, const char *src,
                     const char *depfile);

int wps_fail(const char *fmt, ...);
int wps_pathov(void);
int wps_spawn_start(char *const argv[], int devnull, struct wps_process *process);
int wps_spawn_finish(struct wps_process *process, char *out, size_t cap, int *status);
int wps_spawn(char *const argv[], int devnull, char *out, size_t cap, int *status);
int wps_scan_cached(const char *root, struct wps_env *e, FILE *err);

struct lint_changed;
int wps_check_root_count(const char *root, const struct lint_changed *changed,
                         FILE *out, FILE *err, int mode, int *compiler_calls);

#endif
