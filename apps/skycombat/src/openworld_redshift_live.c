/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: background C23 watcher/compiler, atomic .live publisher, undo, and status JSON for Redshift. */
#if !defined(_WIN32)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#endif

#include "sky_combat/openworld_redshift_live.h"
#include "base/hex.h"
#include "sha3/sha3.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <direct.h>
#include <share.h>
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include "pe_load.h"
#else
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <link.h>
#endif
#endif

enum {
    RS_LIVE_MAX_SRC_BYTES = 512u * 1024u,
    RS_LIVE_MAX_IMAGE_BYTES = 16u * 1024u * 1024u,
    RS_LIVE_DIAG_BUF = 4096u,
    RS_LIVE_COMPILE_TIMEOUT_MS = 15000u,
    RS_LIVE_KEEP_GENS = 4u,
    RS_LIVE_RETIRE_CAP = 32u,
};

struct rs_staged_mod {
    void *handle;
    rs_live_flight_rules_fn fn;
    uint64_t gen;
    char sha3[OW_LIVE_SHA3_HEX_CAP];
    char bin_path[RS_LIVE_PATH_CAP];
    double compile_ms;
    double validate_ms;
    uint64_t save_us;
};

struct rs_retired_mod {
    void *handle;
    char bin_path[RS_LIVE_PATH_CAP];
};

struct rs_live_sync {
#if defined(_WIN32)
    CRITICAL_SECTION mu;
#else
    pthread_mutex_t mu;
#endif
    bool stop_requested;
    bool compiling;
    bool has_compile_result;
    bool compile_ok;
    bool staged_ready;
    uint64_t last_published_gen;
    uint64_t edit_seq;
    uint64_t published_edit_us;
    double last_compile_ms;
    uint64_t compile_ok_count;
    uint64_t compile_err_count;
    uint64_t stale_discard_count;
    uint64_t reject_count;
    int error_line;
    char error_file[128];
    char error_msg[RS_LIVE_ERR_CAP];
    char status_note[128];
    struct rs_staged_mod staged;
    struct rs_retired_mod retire_q[RS_LIVE_RETIRE_CAP];
    uint32_t retire_head;
    uint32_t retire_tail;
    uint32_t retire_count;
};

static void rs_sync_lock(struct rs_live_sync *sy)
{
#if defined(_WIN32)
    EnterCriticalSection(&sy->mu);
#else
    (void)pthread_mutex_lock(&sy->mu);
#endif
}

static void rs_sync_unlock(struct rs_live_sync *sy)
{
#if defined(_WIN32)
    LeaveCriticalSection(&sy->mu);
#else
    (void)pthread_mutex_unlock(&sy->mu);
#endif
}

uint64_t rs_live_now_us(void)
{
#if defined(_WIN32)
    LARGE_INTEGER freq, now;
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0 ||
        !QueryPerformanceCounter(&now))
        return 0;
    return (uint64_t)((now.QuadPart * 1000000ll) / freq.QuadPart);
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) // platform-ok: standalone live timing
        return 0;
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
#endif
}

double rs_live_rss_mb(void)
{
#if defined(_WIN32)
    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)))
        return (double)pmc.WorkingSetSize / (1024.0 * 1024.0);
    return 0.0;
#elif defined(__APPLE__)
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0)
        return (double)ru.ru_maxrss / (1024.0 * 1024.0);
    return 0.0;
#else
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) == 0)
        return (double)ru.ru_maxrss / 1024.0;
    return 0.0;
#endif
}

#if defined(_WIN32)
static uint32_t rs_win_thread_count(void)
{
    DWORD pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;
    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    uint32_t count = 0;
    if (Thread32First(snap, &te)) {
        do {
            size_t min_sz = offsetof(THREADENTRY32, th32OwnerProcessID) +
                            sizeof(te.th32OwnerProcessID);
            if ((size_t)te.dwSize >= min_sz && te.th32OwnerProcessID == pid)
                count++;
            te.dwSize = sizeof(te);
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return count;
}

void rs_live_proc_telemetry(struct rs_proc_telemetry *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    HANDLE proc = GetCurrentProcess();
    PROCESS_MEMORY_COUNTERS_EX pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = (DWORD)sizeof(pmc);
    if (GetProcessMemoryInfo(proc, (PROCESS_MEMORY_COUNTERS *)(void *)&pmc,
                             (DWORD)sizeof(pmc))) {
        out->rss_mb = (double)pmc.WorkingSetSize / (1024.0 * 1024.0);
        out->private_mb = (double)pmc.PrivateUsage / (1024.0 * 1024.0);
    }
    DWORD hcount = 0;
    if (GetProcessHandleCount(proc, &hcount))
        out->handle_count = (uint32_t)hcount;
    out->thread_count = rs_win_thread_count();
}
#else
static uint32_t rs_linux_fd_count(void)
{
    DIR *dir = opendir("/proc/self/fd");
    if (!dir)
        return 0;
    uint32_t count = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] != '.')
            count++;
    }
    (void)closedir(dir);
    return count > 0 ? count - 1u : 0u;
}

static void rs_linux_parse_status(struct rs_proc_telemetry *out)
{
    FILE *f = fopen("/proc/self/status", "rb");
    if (!f)
        return;
    char line[256];
    while (fgets(line, (int)sizeof(line), f)) {
        unsigned long long val = 0;
        if (sscanf(line, "VmRSS: %llu", &val) == 1)
            out->rss_mb = (double)val / 1024.0;
        else if (sscanf(line, "VmData: %llu", &val) == 1)
            out->private_mb = (double)val / 1024.0;
        else if (sscanf(line, "Threads: %llu", &val) == 1)
            out->thread_count = (uint32_t)val;
    }
    (void)fclose(f);
}

void rs_live_proc_telemetry(struct rs_proc_telemetry *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    rs_linux_parse_status(out);
    if (out->rss_mb <= 0.0)
        out->rss_mb = rs_live_rss_mb();
    out->handle_count = rs_linux_fd_count();
}
#endif

static bool rs_file_exists(const char *path)
{
    if (!path || !path[0])
        return false;
#if defined(_WIN32)
    DWORD attr = GetFileAttributesA(path);
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
#else
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
#endif
}

static bool rs_dir_exists(const char *path)
{
    if (!path || !path[0])
        return false;
#if defined(_WIN32)
    DWORD attr = GetFileAttributesA(path);
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
#else
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
#endif
}

static bool rs_mkdir_p(const char *path)
{
    if (!path || !path[0])
        return false;
    char tmp[RS_LIVE_PATH_CAP];
    size_t len = strlen(path);
    if (len >= sizeof(tmp))
        return false;
    memcpy(tmp, path, len + 1u);
    for (size_t i = 1; i <= len; ++i) {
        if (tmp[i] != '/' && tmp[i] != '\\' && tmp[i] != '\0')
            continue;
        if (i == 2 && tmp[1] == ':')
            continue;
        char saved = tmp[i];
        tmp[i] = '\0';
        if (tmp[0] && !rs_dir_exists(tmp)) {
#if defined(_WIN32)
            (void)_mkdir(tmp);
#else
            (void)mkdir(tmp, 0755);
#endif
        }
        tmp[i] = saved;
    }
    return rs_dir_exists(path);
}

static bool rs_read_file(const char *path, uint8_t **out_buf, size_t *out_len,
                         size_t max_bytes)
{
    *out_buf = NULL;
    *out_len = 0;
#if defined(_WIN32)
    FILE *f = _fsopen(path, "rb", _SH_DENYNO);
#else
    FILE *f = fopen(path, "rb");
#endif
    if (!f)
        return false;
    if (fseek(f, 0, SEEK_END) != 0) {
        (void)fclose(f);
        return false;
    }
    long sz = ftell(f);
    if (sz <= 0 || (size_t)sz > max_bytes || fseek(f, 0, SEEK_SET) != 0) {
        (void)fclose(f);
        return false;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1u);
    if (!buf) {
        (void)fclose(f);
        return false;
    }
    size_t got = fread(buf, 1, (size_t)sz, f);
    bool ok = fclose(f) == 0 && got == (size_t)sz;
    if (!ok) {
        free(buf);
        return false;
    }
    buf[got] = 0;
    *out_buf = buf;
    *out_len = got;
    return true;
}

static bool rs_write_file_atomic(const char *path, const void *data, size_t len)
{
    char tmp[RS_LIVE_PATH_CAP + 32u];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%" PRIu64, path, rs_live_now_us());
    if (n <= 0 || (size_t)n >= sizeof(tmp))
        return false;
    FILE *f = fopen(tmp, "wb");
    if (!f)
        return false;
    size_t wrote = len ? fwrite(data, 1, len, f) : 0;
    int flush_rc = fflush(f);
    int close_rc = fclose(f);
    bool ok = wrote == len && flush_rc == 0 && close_rc == 0;
    if (!ok) {
        (void)remove(tmp);
        return false;
    }
#if defined(_WIN32)
    bool moved = false;
    for (int attempt = 0; attempt < 8 && !moved; ++attempt) {
        if (MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) {
            moved = true;
        } else {
            Sleep(1);
        }
    }
    if (!moved) {
        (void)remove(tmp);
        return false;
    }
#else
    if (rename(tmp, path) != 0) {
        (void)remove(tmp);
        return false;
    }
#endif
    return true;
}

static void rs_copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap)
        n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool rs_join_path(char *dst, size_t cap, const char *a, const char *b)
{
    size_t alen = strlen(a);
    size_t blen = strlen(b);
    if (alen + 1u + blen >= cap)
        return false;
    memcpy(dst, a, alen);
    dst[alen] = '/';
    memcpy(dst + alen + 1u, b, blen + 1u);
    return true;
}

static bool rs_exe_dir(char out[RS_LIVE_PATH_CAP])
{
    out[0] = '\0';
#if defined(_WIN32)
    DWORD n = GetModuleFileNameA(NULL, out, RS_LIVE_PATH_CAP);
    if (n == 0 || n >= RS_LIVE_PATH_CAP)
        return false;
    char *sep = strrchr(out, '\\');
    char *sep2 = strrchr(out, '/');
    if (sep2 && (!sep || sep2 > sep))
        sep = sep2;
    if (!sep)
        return false;
    *sep = '\0';
    return true;
#else
    ssize_t n = readlink("/proc/self/exe", out, RS_LIVE_PATH_CAP - 1u);
    if (n <= 0)
        return false;
    out[n] = '\0';
    char *sep = strrchr(out, '/');
    if (!sep)
        return false;
    *sep = '\0';
    return true;
#endif
}

static bool rs_find_default_source(char out[RS_LIVE_PATH_CAP])
{
    static const char *const k_rel[] = {
        "examples/live/flight_rules.c",
        "apps/skycombat/examples/live/flight_rules.c",
    };
    for (size_t i = 0; i < sizeof(k_rel) / sizeof(k_rel[0]); ++i) {
        if (rs_file_exists(k_rel[i])) {
            rs_copy_str(out, RS_LIVE_PATH_CAP, k_rel[i]);
            return true;
        }
    }
    char exedir[RS_LIVE_PATH_CAP];
    if (rs_exe_dir(exedir)) {
        for (size_t i = 0; i < sizeof(k_rel) / sizeof(k_rel[0]); ++i) {
            if (rs_join_path(out, RS_LIVE_PATH_CAP, exedir, k_rel[i]) &&
                rs_file_exists(out))
                return true;
        }
    }
    return false;
}

static bool rs_find_include_dir(char out[RS_LIVE_PATH_CAP])
{
    static const char *const k_rel[] = {
        "include",
        "apps/skycombat/include",
    };
    for (size_t i = 0; i < sizeof(k_rel) / sizeof(k_rel[0]); ++i) {
        char probe[RS_LIVE_PATH_CAP];
        if (rs_join_path(probe, sizeof(probe), k_rel[i],
                         "sky_combat/rs_live_rules.h") &&
            rs_file_exists(probe)) {
            rs_copy_str(out, RS_LIVE_PATH_CAP, k_rel[i]);
            return true;
        }
    }
    char exedir[RS_LIVE_PATH_CAP];
    if (rs_exe_dir(exedir)) {
        for (size_t i = 0; i < sizeof(k_rel) / sizeof(k_rel[0]); ++i) {
            char dir[RS_LIVE_PATH_CAP], probe[RS_LIVE_PATH_CAP];
            if (rs_join_path(dir, sizeof(dir), exedir, k_rel[i]) &&
                rs_join_path(probe, sizeof(probe), dir,
                             "sky_combat/rs_live_rules.h") &&
                rs_file_exists(probe)) {
                rs_copy_str(out, RS_LIVE_PATH_CAP, dir);
                return true;
            }
        }
    }
    return false;
}

static bool rs_find_compiler(char out[RS_LIVE_PATH_CAP], bool *is_clang_out)
{
    *is_clang_out = true;
    const char *env_cc = getenv("Z23_REDSHIFT_CC");
    if (env_cc && env_cc[0] && rs_file_exists(env_cc)) {
        rs_copy_str(out, RS_LIVE_PATH_CAP, env_cc);
        *is_clang_out = strstr(env_cc, "clang") != NULL;
        return true;
    }
#if defined(_WIN32)
    static const char *const k_names[] = {"clang.exe", "gcc.exe"};
    for (size_t i = 0; i < sizeof(k_names) / sizeof(k_names[0]); ++i) {
        DWORD n = SearchPathA(NULL, k_names[i], NULL, RS_LIVE_PATH_CAP, out, NULL);
        if (n > 0 && n < RS_LIVE_PATH_CAP) {
            *is_clang_out = (i == 0);
            return true;
        }
    }
    static const char *const k_paths[] = {
        "C:\\msys64\\ucrt64\\bin\\clang.exe",
        "C:\\Program Files\\LLVM\\bin\\clang.exe",
        "C:\\msys64\\mingw64\\bin\\clang.exe",
        "C:\\msys64\\ucrt64\\bin\\gcc.exe",
    };
    for (size_t i = 0; i < sizeof(k_paths) / sizeof(k_paths[0]); ++i) {
        if (rs_file_exists(k_paths[i])) {
            rs_copy_str(out, RS_LIVE_PATH_CAP, k_paths[i]);
            *is_clang_out = strstr(k_paths[i], "clang") != NULL;
            return true;
        }
    }
    return false;
#else
    static const char *const k_paths[] = {
        "/usr/bin/clang", "/usr/local/bin/clang", "/usr/bin/cc", "/usr/bin/gcc",
    };
    for (size_t i = 0; i < sizeof(k_paths) / sizeof(k_paths[0]); ++i) {
        if (rs_file_exists(k_paths[i])) {
            rs_copy_str(out, RS_LIVE_PATH_CAP, k_paths[i]);
            *is_clang_out = strstr(k_paths[i], "clang") != NULL;
            return true;
        }
    }
    return false;
#endif
}

static void rs_diag_extract_loc(const char *p, const char *err,
                                char file_out[128], int *line_out)
{
    const char *c1 = NULL;
    for (const char *q = p; q < err; ++q) {
        if (*q == ':' && q[1] >= '0' && q[1] <= '9') {
            c1 = q;
            break;
        }
    }
    if (!c1)
        return;
    const char *base = p;
    for (const char *q = p; q < c1; ++q)
        if (*q == '/' || *q == '\\')
            base = q + 1;
    size_t flen = (size_t)(c1 - base);
    if (flen >= 128u)
        flen = 127u;
    memcpy(file_out, base, flen);
    file_out[flen] = '\0';
    *line_out = atoi(c1 + 1);
}

static void rs_diag_copy_trimmed(const char *start, const char *nl,
                                 char msg_out[RS_LIVE_ERR_CAP])
{
    while (*start == ' ' || *start == '\t')
        ++start;
    size_t mlen = nl ? (size_t)(nl - start) : strlen(start);
    while (mlen > 0 && (start[mlen - 1] == '\r' || start[mlen - 1] == ' '))
        --mlen;
    if (mlen >= RS_LIVE_ERR_CAP)
        mlen = RS_LIVE_ERR_CAP - 1u;
    memcpy(msg_out, start, mlen);
    msg_out[mlen] = '\0';
}

static void rs_parse_diag(const char *raw, char file_out[128], int *line_out,
                          char msg_out[RS_LIVE_ERR_CAP])
{
    file_out[0] = '\0';
    *line_out = 0;
    msg_out[0] = '\0';
    if (!raw || !raw[0]) {
        rs_copy_str(msg_out, RS_LIVE_ERR_CAP, "Compilation failed");
        return;
    }
    for (const char *p = raw; *p;) {
        const char *nl = strchr(p, '\n');
        const char *err = strstr(p, "error:");
        if (err && (!nl || err < nl)) {
            rs_diag_extract_loc(p, err, file_out, line_out);
            rs_diag_copy_trimmed(err + 6, nl, msg_out);
            return;
        }
        if (!nl)
            break;
        p = nl + 1;
    }
    rs_diag_copy_trimmed(raw, strchr(raw, '\n'), msg_out);
}

static bool rs_stop_requested(const struct rs_live_ctrl *ctrl)
{
    struct rs_live_sync *sy = (struct rs_live_sync *)ctrl->sync_opaque;
    if (!sy)
        return false;
    rs_sync_lock(sy);
    bool stop = sy->stop_requested;
    rs_sync_unlock(sy);
    return stop;
}

#if defined(_WIN32)
static bool rs_append_win_arg(char *buf, size_t cap, size_t *pos, const char *arg)
{
    bool need_q = (arg[0] == '\0') || strpbrk(arg, " \t\"") != NULL;
    if (*pos > 0 && *pos + 1u < cap)
        buf[(*pos)++] = ' ';
    if (need_q && *pos + 1u < cap)
        buf[(*pos)++] = '"';
    for (const char *p = arg; *p; ++p) {
        if (*pos + 2u >= cap)
            return false;
        if (*p == '"')
            buf[(*pos)++] = '\\';
        buf[(*pos)++] = *p;
    }
    if (need_q && *pos + 1u < cap)
        buf[(*pos)++] = '"';
    buf[*pos] = '\0';
    return true;
}

static bool rs_join_win_argv(char cmd[4096], const char *const *argv, int argc)
{
    size_t pos = 0;
    cmd[0] = '\0';
    for (int i = 0; i < argc; ++i) {
        if (!rs_append_win_arg(cmd, 4096u, &pos, argv[i]))
            return false;
    }
    return true;
}

static bool rs_find_win_lld(const char *compiler_path, char out[RS_LIVE_PATH_CAP])
{
    out[0] = '\0';
    if (compiler_path && compiler_path[0]) {
        const char *sep = strrchr(compiler_path, '\\');
        const char *sep2 = strrchr(compiler_path, '/');
        if (sep2 && (!sep || sep2 > sep))
            sep = sep2;
        if (sep) {
            size_t dlen = (size_t)(sep - compiler_path);
            if (dlen + 12u < RS_LIVE_PATH_CAP) {
                memcpy(out, compiler_path, dlen);
                out[dlen] = '\\';
                memcpy(out + dlen + 1u, "ld.lld.exe", 11u);
                if (rs_file_exists(out))
                    return true;
            }
        }
    }
    DWORD n = SearchPathA(NULL, "ld.lld.exe", NULL, RS_LIVE_PATH_CAP, out, NULL);
    if (n > 0 && n < RS_LIVE_PATH_CAP)
        return true;
    out[0] = '\0';
    return false;
}

static bool rs_build_win_obj_cmd(const struct rs_live_ctrl *ctrl,
                                 const char *src_path, const char *out_obj,
                                 char cmd[4096])
{
    char inc_arg[RS_LIVE_PATH_CAP + 4u];
    if (snprintf(inc_arg, sizeof(inc_arg), "-I%s", ctrl->include_dir) >=
        (int)sizeof(inc_arg))
        return false;
    const char *argv[32];
    int argc = 0;
    argv[argc++] = ctrl->compiler_path;
    argv[argc++] = "--target=x86_64-w64-mingw32";
    argv[argc++] = "-std=c23";
    argv[argc++] = "-O0";
    argv[argc++] = "-fno-asynchronous-unwind-tables";
    argv[argc++] = "-fno-unwind-tables";
    argv[argc++] = "-fno-ident";
    argv[argc++] = "-g0";
    argv[argc++] = "-fno-lto";
    argv[argc++] = "-fno-builtin";
    argv[argc++] = "-Wall";
    argv[argc++] = "-Wextra";
    argv[argc++] = "-Werror";
    argv[argc++] = "-pedantic";
    argv[argc++] = "-c";
    argv[argc++] = inc_arg;
    if (ctrl->has_pch && ctrl->pch_path[0]) {
        argv[argc++] = "-include-pch";
        argv[argc++] = ctrl->pch_path;
    }
    argv[argc++] = src_path;
    argv[argc++] = "-o";
    argv[argc++] = out_obj;
    return rs_join_win_argv(cmd, argv, argc);
}

static bool rs_build_win_lld_cmd(const struct rs_live_ctrl *ctrl,
                                 const char *in_obj, const char *out_bin,
                                 char cmd[4096])
{
    const char *argv[] = {
        ctrl->linker_path,
        "-m",
        "i386pep",
        "--shared",
        "--export-all-symbols",
        "--require-defined=zgm_module_manifest",
        "--entry=zgm_dll_entry",
        "--no-insert-timestamp",
        "--build-id=none",
        in_obj,
        "-o",
        out_bin,
    };
    return rs_join_win_argv(cmd, argv, (int)(sizeof(argv) / sizeof(argv[0])));
}

static bool rs_build_win_cmd(const struct rs_live_ctrl *ctrl,
                             const char *src_path, const char *out_bin,
                             char cmd[4096])
{
    char inc_arg[RS_LIVE_PATH_CAP + 4u];
    if (snprintf(inc_arg, sizeof(inc_arg), "-I%s", ctrl->include_dir) >=
        (int)sizeof(inc_arg))
        return false;
    const char *argv[36];
    int argc = 0;
    argv[argc++] = ctrl->compiler_path;
    if (ctrl->compiler_is_clang)
        argv[argc++] = "--target=x86_64-w64-mingw32";
    argv[argc++] = "-std=c23";
    argv[argc++] = "-O0";
    argv[argc++] = "-fno-asynchronous-unwind-tables";
    argv[argc++] = "-fno-unwind-tables";
    argv[argc++] = "-fno-ident";
    argv[argc++] = "-g0";
    argv[argc++] = "-fno-lto";
    argv[argc++] = "-fno-builtin";
    argv[argc++] = "-Wall";
    argv[argc++] = "-Wextra";
    argv[argc++] = "-Werror";
    argv[argc++] = "-pedantic";
    argv[argc++] = "-shared";
    argv[argc++] = "-nostdlib";
    if (ctrl->compiler_is_clang)
        argv[argc++] = "-fuse-ld=lld";
    argv[argc++] = "-Wl,--export-all-symbols";
    argv[argc++] = "-Wl,--require-defined,zgm_module_manifest";
    argv[argc++] = "-Wl,--entry=zgm_dll_entry,--no-insert-timestamp,--build-id=none";
    argv[argc++] = inc_arg;
    if (ctrl->compiler_is_clang && ctrl->has_pch && ctrl->pch_path[0]) {
        argv[argc++] = "-include-pch";
        argv[argc++] = ctrl->pch_path;
    }
    argv[argc++] = src_path;
    argv[argc++] = "-o";
    argv[argc++] = out_bin;
    return rs_join_win_argv(cmd, argv, argc);
}

static void rs_drain_win_pipe(HANDLE rpipe, char diag[RS_LIVE_DIAG_BUF],
                              size_t *used)
{
    DWORD avail = 0;
    while (PeekNamedPipe(rpipe, NULL, 0, NULL, &avail, NULL) && avail > 0) {
        char tmp[512];
        DWORD want = avail < sizeof(tmp) ? avail : (DWORD)sizeof(tmp);
        DWORD got = 0;
        if (!ReadFile(rpipe, tmp, want, &got, NULL) || got == 0)
            break;
        size_t room = RS_LIVE_DIAG_BUF - 1u - *used;
        size_t cp = got < room ? (size_t)got : room;
        if (cp > 0) {
            memcpy(diag + *used, tmp, cp);
            *used += cp;
            diag[*used] = '\0';
        }
    }
}

static bool rs_spawn_win_proc(const struct rs_live_ctrl *ctrl,
                              const char *exe_path, char cmd[4096],
                              char diag[RS_LIVE_DIAG_BUF],
                              uint64_t *elapsed_us_out)
{
    SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, TRUE};
    HANDLE rpipe = NULL, wpipe = NULL;
    if (!CreatePipe(&rpipe, &wpipe, &sa, 0))
        return false;
    (void)SetHandleInformation(rpipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = wpipe;
    si.hStdError = wpipe;

    uint64_t t0 = rs_live_now_us();
    BOOL ok = CreateProcessA(exe_path, cmd, NULL, NULL, TRUE,
                             CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(wpipe);
    if (!ok) {
        CloseHandle(rpipe);
        rs_copy_str(diag, RS_LIVE_DIAG_BUF, "Failed to launch C23 compiler");
        return false;
    }

    size_t used = 0;
    bool finished = false;
    while (!finished) {
        finished = WaitForSingleObject(pi.hProcess, 25) == WAIT_OBJECT_0;
        rs_drain_win_pipe(rpipe, diag, &used);
        if (!finished && (rs_stop_requested(ctrl) ||
                          (rs_live_now_us() - t0) / 1000u > RS_LIVE_COMPILE_TIMEOUT_MS)) {
            TerminateProcess(pi.hProcess, 124);
            (void)WaitForSingleObject(pi.hProcess, 1000);
            rs_copy_str(diag, RS_LIVE_DIAG_BUF, "Compiler interrupted or timed out");
            break;
        }
    }
    DWORD exit_code = 1;
    (void)GetExitCodeProcess(pi.hProcess, &exit_code);
    uint64_t t1 = rs_live_now_us();
    *elapsed_us_out = t1 >= t0 ? (t1 - t0) : 0;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rpipe);
    return finished && exit_code == 0;
}

static bool rs_run_compiler(const struct rs_live_ctrl *ctrl, const char *src_path,
                            const char *out_bin, char diag[RS_LIVE_DIAG_BUF],
                            uint64_t *compile_us_out)
{
    diag[0] = '\0';
    *compile_us_out = 0;
    char cmd[4096];
    if (ctrl->compiler_is_clang && ctrl->has_lld) {
        char obj_path[RS_LIVE_PATH_CAP];
        if (snprintf(obj_path, sizeof(obj_path), "%s/flight_rules.build.o",
                     ctrl->publish_dir) >= (int)sizeof(obj_path))
            return false;
        uint64_t obj_us = 0, link_us = 0;
        if (!rs_build_win_obj_cmd(ctrl, src_path, obj_path, cmd) ||
            !rs_spawn_win_proc(ctrl, ctrl->compiler_path, cmd, diag, &obj_us)) {
            *compile_us_out = obj_us;
            (void)remove(obj_path);
            return false;
        }
        bool linked = rs_build_win_lld_cmd(ctrl, obj_path, out_bin, cmd) &&
                      rs_spawn_win_proc(ctrl, ctrl->linker_path, cmd, diag, &link_us);
        (void)remove(obj_path);
        *compile_us_out = obj_us + link_us;
        return linked;
    }
    if (!rs_build_win_cmd(ctrl, src_path, out_bin, cmd))
        return false;
    return rs_spawn_win_proc(ctrl, ctrl->compiler_path, cmd, diag, compile_us_out);
}
#else
static void rs_drain_posix_pipe(int fd, char diag[RS_LIVE_DIAG_BUF])
{
    size_t used = 0;
    for (;;) {
        char tmp[512];
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        size_t room = RS_LIVE_DIAG_BUF - 1u - used;
        size_t cp = (size_t)n < room ? (size_t)n : room;
        if (cp > 0) {
            memcpy(diag + used, tmp, cp);
            used += cp;
            diag[used] = '\0';
        }
    }
}

static bool rs_run_compiler(const struct rs_live_ctrl *ctrl, const char *src_path,
                            const char *out_bin, char diag[RS_LIVE_DIAG_BUF],
                            uint64_t *compile_us_out)
{
    diag[0] = '\0';
    *compile_us_out = 0;
    char inc_arg[RS_LIVE_PATH_CAP + 4u];
    if (snprintf(inc_arg, sizeof(inc_arg), "-I%s", ctrl->include_dir) >=
        (int)sizeof(inc_arg))
        return false;
    int pipefd[2];
    if (pipe(pipefd) != 0)
        return false;
    uint64_t t0 = rs_live_now_us();
    pid_t pid = fork();
    if (pid == 0) {
        (void)close(pipefd[0]);
        (void)dup2(pipefd[1], STDOUT_FILENO);
        (void)dup2(pipefd[1], STDERR_FILENO);
        (void)close(pipefd[1]);
        char *argv[] = {
            (char *)ctrl->compiler_path, "-std=c23", "-O0",
            "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
            "-fno-ident", "-g0", "-fno-lto", "-fPIC", "-shared",
            "-Wall", "-Wextra", "-Werror", "-pedantic", inc_arg,
            (char *)src_path, "-o", (char *)out_bin, NULL,
        };
        execv(ctrl->compiler_path, argv);
        _exit(127);
    }
    (void)close(pipefd[1]);
    if (pid < 0) {
        (void)close(pipefd[0]);
        return false;
    }
    rs_drain_posix_pipe(pipefd[0], diag);
    (void)close(pipefd[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    uint64_t t1 = rs_live_now_us();
    *compile_us_out = t1 >= t0 ? (t1 - t0) : 0;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
#endif

static void rs_build_pch(struct rs_live_ctrl *ctrl)
{
    ctrl->has_pch = false;
    ctrl->pch_path[0] = '\0';
#if defined(_WIN32)
    if (!ctrl->compiler_is_clang || !ctrl->include_dir[0])
        return;
    char hdr[RS_LIVE_PATH_CAP], inc_arg[RS_LIVE_PATH_CAP + 4u];
    if (!rs_join_path(hdr, sizeof(hdr), ctrl->include_dir,
                      "sky_combat/rs_live_rules.h") ||
        !rs_join_path(ctrl->pch_path, sizeof(ctrl->pch_path), ctrl->publish_dir,
                      "rs_live_rules.h.pch") ||
        snprintf(inc_arg, sizeof(inc_arg), "-I%s", ctrl->include_dir) >=
            (int)sizeof(inc_arg))
        return;
    const char *argv[] = {
        ctrl->compiler_path, "--target=x86_64-w64-mingw32", "-std=c23", "-O0",
        "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-fno-ident",
        "-g0", "-fno-lto", "-fno-builtin", "-Wall", "-Wextra", "-Werror",
        "-pedantic", inc_arg, "-x", "c-header", hdr, "-o", ctrl->pch_path,
    };
    char cmd[4096];
    size_t pos = 0;
    cmd[0] = '\0';
    for (size_t i = 0; i < sizeof(argv) / sizeof(argv[0]); ++i) {
        if (!rs_append_win_arg(cmd, sizeof(cmd), &pos, argv[i]))
            return;
    }
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessA(ctrl->compiler_path, cmd, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return;
    DWORD wr = WaitForSingleObject(pi.hProcess, RS_LIVE_COMPILE_TIMEOUT_MS);
    DWORD ec = 1;
    if (wr == WAIT_OBJECT_0)
        (void)GetExitCodeProcess(pi.hProcess, &ec);
    else
        TerminateProcess(pi.hProcess, 124);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    ctrl->has_pch = (wr == WAIT_OBJECT_0 && ec == 0 && rs_file_exists(ctrl->pch_path));
#else
    (void)ctrl;
#endif
}

static void rs_prune_old_gens(const struct rs_live_ctrl *ctrl, uint64_t gen)
{
    if (gen <= RS_LIVE_KEEP_GENS)
        return;
    uint64_t drop = gen - RS_LIVE_KEEP_GENS;
#if defined(_WIN32)
    const char *ext = "dll";
#else
    const char *ext = "so";
#endif
    char path[RS_LIVE_PATH_CAP];
    if (snprintf(path, sizeof(path), "%s/flight_rules.g%" PRIu64 ".%s",
                 ctrl->publish_dir, drop, ext) < (int)sizeof(path))
        (void)remove(path);
}

static bool rs_publish_binary(struct rs_live_ctrl *ctrl, const char *bin_path,
                              uint64_t gen, char sha_hex[OW_LIVE_SHA3_HEX_CAP])
{
    uint8_t *buf = NULL;
    size_t len = 0;
    if (!rs_read_file(bin_path, &buf, &len, 16u * 1024u * 1024u))
        return false;
    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    sha3_256(buf, len, digest);
    free(buf);
    zcl_hex_encode(digest, SHA3_256_OUTPUT_SIZE, sha_hex);

    const char *leaf = strrchr(bin_path, '/');
    const char *leaf2 = strrchr(bin_path, '\\');
    if (leaf2 && (!leaf || leaf2 > leaf))
        leaf = leaf2;
    leaf = leaf ? leaf + 1 : bin_path;

    char body[RS_LIVE_PATH_CAP + 128u];
    int n = snprintf(body, sizeof(body), "%s\n%s\n%" PRIu64 "\n", leaf, sha_hex,
                     gen);
    if (n <= 0 || (size_t)n >= sizeof(body))
        return false;
    char live_path[RS_LIVE_PATH_CAP];
    if (!rs_join_path(live_path, sizeof(live_path), ctrl->publish_dir,
                      "flight_rules.live"))
        return false;
    return rs_write_file_atomic(live_path, body, (size_t)n);
}

static void rs_save_valid_backups(const struct rs_live_ctrl *ctrl,
                                  const uint8_t *src, size_t len)
{
    uint8_t *prev = NULL;
    size_t prev_len = 0;
    if (rs_read_file(ctrl->last_valid_path, &prev, &prev_len,
                     RS_LIVE_MAX_SRC_BYTES)) {
        if (prev_len != len || memcmp(prev, src, len) != 0)
            (void)rs_write_file_atomic(ctrl->prev_valid_path, prev, prev_len);
        free(prev);
    }
    (void)rs_write_file_atomic(ctrl->last_valid_path, src, len);
}

static bool rs_hash_file(const char *path,
                         unsigned char digest[SHA3_256_OUTPUT_SIZE],
                         uint8_t **bytes_out, size_t *len_out);

static void rs_clear_compiling(struct rs_live_sync *sy)
{
    if (!sy)
        return;
    rs_sync_lock(sy);
    sy->compiling = false;
    rs_sync_unlock(sy);
}

static bool rs_is_source_stale(const struct rs_live_ctrl *ctrl,
                               const uint8_t *src_bytes, size_t src_len)
{
    if (!ctrl->running || !ctrl->source_path[0])
        return false;
    unsigned char disk_hash[SHA3_256_OUTPUT_SIZE], src_hash[SHA3_256_OUTPUT_SIZE];
    uint8_t *disk_bytes = NULL;
    size_t disk_len = 0;
    sha3_256(src_bytes, src_len, src_hash);
    if (!rs_hash_file(ctrl->source_path, disk_hash, &disk_bytes, &disk_len))
        return false;
    free(disk_bytes);
    return memcmp(disk_hash, src_hash, sizeof(disk_hash)) != 0;
}

static bool rs_verify_build_manifest(const struct zgm_build_manifest *m,
                                     const unsigned char measured[32])
{
    if (!m || m->abi_version != ZGM_BUILD_ABI_V1 || m->size != sizeof(*m) ||
        !m->bind_image)
        return false;
    unsigned char bound[32] = {0};
    m->bind_image(measured, bound);
    return memcmp(bound, measured, sizeof(bound)) == 0;
}

static void rs_close_module_handle(void *handle, const char *bin_path)
{
    if (!handle) {
        if (bin_path && bin_path[0])
            (void)remove(bin_path);
        return;
    }
#if defined(_WIN32)
    struct sky_pe_module pe = {0};
    pe.handle = handle;
    if (bin_path && bin_path[0])
        rs_copy_str(pe.path, sizeof(pe.path), bin_path);
    (void)sky_pe_unload_shadow(&pe, true);
#else
    (void)dlclose(handle);
    if (bin_path && bin_path[0])
        (void)remove(bin_path);
#endif
}

static void rs_drain_retired(struct rs_live_sync *sy)
{
    if (!sy)
        return;
    for (;;) {
        struct rs_retired_mod item = {0};
        rs_sync_lock(sy);
        if (sy->retire_count == 0) {
            rs_sync_unlock(sy);
            return;
        }
        item = sy->retire_q[sy->retire_head];
        memset(&sy->retire_q[sy->retire_head], 0, sizeof(sy->retire_q[0]));
        sy->retire_head = (sy->retire_head + 1u) % RS_LIVE_RETIRE_CAP;
        sy->retire_count--;
        rs_sync_unlock(sy);
        rs_close_module_handle(item.handle, item.bin_path);
    }
}

static void rs_retire_push_locked(struct rs_live_sync *sy, void *handle,
                                  const char *bin_path,
                                  struct rs_retired_mod *overflow_out)
{
    if (!handle)
        return;
    if (sy->retire_count >= RS_LIVE_RETIRE_CAP) {
        overflow_out->handle = handle;
        rs_copy_str(overflow_out->bin_path, sizeof(overflow_out->bin_path),
                    bin_path);
        return;
    }
    struct rs_retired_mod *slot = &sy->retire_q[sy->retire_tail];
    slot->handle = handle;
    rs_copy_str(slot->bin_path, sizeof(slot->bin_path), bin_path);
    sy->retire_tail = (sy->retire_tail + 1u) % RS_LIVE_RETIRE_CAP;
    sy->retire_count++;
}

#if !defined(_WIN32) && defined(__linux__)
static bool rs_posix_sym_owned(void *handle, const void *sym)
{
    struct link_map *lm = NULL;
    void *extra = NULL;
    Dl_info info;
    if (!handle || !sym || dlinfo(handle, RTLD_DI_LINKMAP, &lm) != 0 || !lm)
        return false;
    if (!dladdr1(sym, &info, &extra, RTLD_DL_LINKMAP) || !extra)
        return false;
    return extra == (void *)lm && info.dli_saddr == sym;
}
#endif

static bool rs_load_validated_binary(const char *bin_path,
                                     const char *expect_sha_hex,
                                     void **handle_out,
                                     rs_live_flight_rules_fn *fn_out,
                                     double *validate_ms_out)
{
    *handle_out = NULL;
    *fn_out = NULL;
    *validate_ms_out = 0.0;
    uint64_t t0 = rs_live_now_us();

    uint8_t *buf = NULL;
    size_t len = 0;
    if (!rs_read_file(bin_path, &buf, &len, RS_LIVE_MAX_IMAGE_BYTES))
        return false;
    unsigned char measured[SHA3_256_OUTPUT_SIZE];
    char measured_hex[OW_LIVE_SHA3_HEX_CAP];
    sha3_256(buf, len, measured);
    free(buf);
    zcl_hex_encode(measured, SHA3_256_OUTPUT_SIZE, measured_hex);
    if (strcmp(measured_hex, expect_sha_hex) != 0)
        return false;

#if defined(_WIN32)
    struct sky_pe_module pe = {0};
    if (sky_pe_load_shadow(bin_path, ZGM_BUILD_SYMBOL,
                           SKY_PE_REQUIRE_ZERO_IMPORTS, &pe) != SKY_PE_OK)
        return false;
    const struct zgm_build_manifest *m = NULL;
    static_assert(sizeof(m) == sizeof(pe.entry), "Win64 pointer size");
    memcpy(&m, &pe.entry, sizeof(m));
    FARPROC fp = rs_verify_build_manifest(m, measured)
                     ? GetProcAddress((HMODULE)pe.handle, RS_LIVE_RULES_SYMBOL)
                     : NULL;
    if (!fp) {
        (void)sky_pe_unload_shadow(&pe, true);
        return false;
    }
    rs_live_flight_rules_fn rfn = NULL;
    static_assert(sizeof(rfn) == sizeof(fp), "Win64 FARPROC size");
    memcpy(&rfn, &fp, sizeof(rfn));
    *handle_out = pe.handle;
    *fn_out = rfn;
#else
    void *handle = dlopen(bin_path, RTLD_NOW | RTLD_LOCAL);
    if (!handle)
        return false;
    const struct zgm_build_manifest *m =
        (const struct zgm_build_manifest *)dlsym(handle, ZGM_BUILD_SYMBOL);
#ifdef __linux__
    bool m_owned = rs_posix_sym_owned(handle, m);
#else
    bool m_owned = true;
#endif
    void *sym = (m_owned && rs_verify_build_manifest(m, measured))
                    ? dlsym(handle, RS_LIVE_RULES_SYMBOL)
                    : NULL;
#ifdef __linux__
    if (sym && !rs_posix_sym_owned(handle, sym))
        sym = NULL;
#endif
    if (!sym) {
        (void)dlclose(handle);
        return false;
    }
    rs_live_flight_rules_fn rfn = NULL;
    static_assert(sizeof(rfn) == sizeof(sym), "POSIX dlsym pointer size");
    memcpy(&rfn, &sym, sizeof(rfn));
    *handle_out = handle;
    *fn_out = rfn;
#endif
    uint64_t t1 = rs_live_now_us();
    *validate_ms_out = (double)(t1 >= t0 ? (t1 - t0) : 0) / 1000.0;
    return true;
}

static void rs_record_compile_error(struct rs_live_sync *sy, const char *diag,
                                    uint64_t comp_us)
{
    char efile[128], emsg[RS_LIVE_ERR_CAP];
    int eline = 0;
    rs_parse_diag(diag, efile, &eline, emsg);
    if (!efile[0])
        rs_copy_str(efile, sizeof(efile), "flight_rules.c");
    rs_sync_lock(sy);
    sy->compiling = false;
    sy->has_compile_result = true;
    sy->compile_ok = false;
    sy->last_compile_ms = (double)comp_us / 1000.0;
    sy->compile_err_count++;
    sy->error_line = eline;
    rs_copy_str(sy->error_file, sizeof(sy->error_file), efile);
    rs_copy_str(sy->error_msg, sizeof(sy->error_msg), emsg);
    rs_copy_str(sy->status_note, sizeof(sy->status_note),
                "Compile error — keeping last valid rules");
    rs_sync_unlock(sy);
}

static void rs_record_stage_failure(struct rs_live_sync *sy, const char *msg)
{
    rs_sync_lock(sy);
    sy->compiling = false;
    sy->has_compile_result = true;
    sy->compile_ok = false;
    sy->compile_err_count++;
    sy->reject_count++;
    rs_copy_str(sy->error_msg, sizeof(sy->error_msg), msg);
    rs_sync_unlock(sy);
}

static bool rs_stage_ready_mod(struct rs_live_sync *sy,
                               const struct rs_staged_mod *cand)
{
    struct rs_retired_mod replaced = {0};
    bool accepted = false;
    rs_sync_lock(sy);
    sy->compiling = false;
    sy->has_compile_result = true;
    if (cand->gen > sy->last_published_gen) {
        if (sy->staged_ready) {
            replaced.handle = sy->staged.handle;
            rs_copy_str(replaced.bin_path, sizeof(replaced.bin_path),
                        sy->staged.bin_path);
        }
        sy->staged = *cand;
        sy->staged_ready = true;
        sy->last_published_gen = cand->gen;
        sy->published_edit_us = cand->save_us;
        sy->last_compile_ms = cand->compile_ms;
        sy->compile_ok = true;
        sy->compile_ok_count++;
        sy->error_line = 0;
        sy->error_file[0] = '\0';
        sy->error_msg[0] = '\0';
        rs_copy_str(sy->status_note, sizeof(sy->status_note),
                    "Hot-swapped C23 generation");
        accepted = true;
    } else {
        sy->stale_discard_count++;
    }
    rs_sync_unlock(sy);
    if (replaced.handle)
        rs_close_module_handle(replaced.handle, replaced.bin_path);
    if (!accepted)
        rs_close_module_handle(cand->handle, cand->bin_path);
    return accepted;
}

static bool rs_compile_and_publish(struct rs_live_ctrl *ctrl,
                                   const uint8_t *src_bytes, size_t src_len,
                                   uint64_t edit_detect_us,
                                   uint64_t *compile_us_out)
{
    struct rs_live_sync *sy = (struct rs_live_sync *)ctrl->sync_opaque;
    rs_drain_retired(sy);
    char snap_src[RS_LIVE_PATH_CAP], out_bin[RS_LIVE_PATH_CAP];
    uint64_t gen = ++ctrl->next_gen;
#if defined(_WIN32)
    const char *ext = "dll";
#else
    const char *ext = "so";
#endif
    if (snprintf(snap_src, sizeof(snap_src), "%s/flight_rules.build.c",
                 ctrl->publish_dir) >= (int)sizeof(snap_src) ||
        snprintf(out_bin, sizeof(out_bin), "%s/flight_rules.g%" PRIu64 ".%s",
                 ctrl->publish_dir, gen, ext) >= (int)sizeof(out_bin) ||
        !rs_write_file_atomic(snap_src, src_bytes, src_len)) {
        rs_clear_compiling(sy);
        return false;
    }

    char diag[RS_LIVE_DIAG_BUF];
    uint64_t comp_us = 0;
    bool ok = rs_run_compiler(ctrl, snap_src, out_bin, diag, &comp_us);
    if (compile_us_out)
        *compile_us_out = comp_us;
    if (!ok) {
        (void)remove(out_bin);
        rs_record_compile_error(sy, diag, comp_us);
        return false;
    }
    if (rs_is_source_stale(ctrl, src_bytes, src_len)) {
        (void)remove(out_bin);
        rs_sync_lock(sy);
        sy->compiling = false;
        sy->stale_discard_count++;
        rs_sync_unlock(sy);
        return false;
    }

    char sha_hex[OW_LIVE_SHA3_HEX_CAP];
    if (!rs_publish_binary(ctrl, out_bin, gen, sha_hex)) {
        (void)remove(out_bin);
        rs_record_stage_failure(sy, "Failed to publish compiled module");
        return false;
    }

    struct rs_staged_mod cand = {0};
    if (!rs_load_validated_binary(out_bin, sha_hex, &cand.handle, &cand.fn,
                                  &cand.validate_ms)) {
        (void)remove(out_bin);
        rs_record_stage_failure(sy, "Off-thread PE/manifest validation failed");
        return false;
    }
    cand.gen = gen;
    memcpy(cand.sha3, sha_hex, sizeof(cand.sha3));
    rs_copy_str(cand.bin_path, sizeof(cand.bin_path), out_bin);
    cand.compile_ms = (double)comp_us / 1000.0;
    cand.save_us = edit_detect_us;

    bool staged = rs_stage_ready_mod(sy, &cand);
    if (staged) {
        rs_prune_old_gens(ctrl, gen);
        rs_save_valid_backups(ctrl, src_bytes, src_len);
    }
    return staged;
}

static bool rs_hash_file(const char *path, unsigned char digest[SHA3_256_OUTPUT_SIZE],
                         uint8_t **bytes_out, size_t *len_out)
{
    if (!rs_read_file(path, bytes_out, len_out, RS_LIVE_MAX_SRC_BYTES))
        return false;
    sha3_256(*bytes_out, *len_out, digest);
    return true;
}

#if defined(_WIN32)
static void rs_parent_dir(const char *path, char out[RS_LIVE_PATH_CAP])
{
    if (!path || !path[0]) {
        rs_copy_str(out, RS_LIVE_PATH_CAP, ".");
        return;
    }
    const char *sep = strrchr(path, '/');
    const char *sep2 = strrchr(path, '\\');
    if (sep2 && (!sep || sep2 > sep))
        sep = sep2;
    if (!sep) {
        rs_copy_str(out, RS_LIVE_PATH_CAP, ".");
        return;
    }
    size_t len = (size_t)(sep - path);
    if (len == 0) {
        rs_copy_str(out, RS_LIVE_PATH_CAP, "/");
        return;
    }
    if (len >= RS_LIVE_PATH_CAP)
        len = RS_LIVE_PATH_CAP - 1u;
    memcpy(out, path, len);
    out[len] = '\0';
}
#endif

static void rs_watcher_wait(void *notif_handle)
{
#if defined(_WIN32)
    HANDLE h = (HANDLE)notif_handle;
    if (h != INVALID_HANDLE_VALUE) {
        if (WaitForSingleObject(h, 4) == WAIT_OBJECT_0)
            (void)FindNextChangeNotification(h);
        return;
    }
    Sleep(2);
#else
    (void)notif_handle;
    struct timespec ts = {0, 2000000L};
    (void)nanosleep(&ts, NULL);
#endif
}

static void rs_watcher_loop(struct rs_live_ctrl *ctrl)
{
    struct rs_live_sync *sy = (struct rs_live_sync *)ctrl->sync_opaque;
    unsigned char last_hash[SHA3_256_OUTPUT_SIZE] = {0};
    bool has_last = false;
    void *notif = NULL;
#if defined(_WIN32)
    char src_dir[RS_LIVE_PATH_CAP];
    rs_parent_dir(ctrl->source_path, src_dir);
    HANDLE h_notif = FindFirstChangeNotificationA(
        src_dir, FALSE,
        FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_FILE_NAME |
            FILE_NOTIFY_CHANGE_SIZE);
    notif = (void *)h_notif;
#endif

    for (;;) {
        rs_drain_retired(sy);
        if (rs_stop_requested(ctrl))
            break;

        unsigned char cur_hash[SHA3_256_OUTPUT_SIZE];
        uint8_t *bytes = NULL;
        size_t len = 0;
        if (!rs_hash_file(ctrl->source_path, cur_hash, &bytes, &len)) {
            rs_watcher_wait(notif);
            continue;
        }
        if (has_last && memcmp(cur_hash, last_hash, sizeof(cur_hash)) == 0) {
            free(bytes);
            rs_watcher_wait(notif);
            continue;
        }
        uint64_t detect_us = rs_live_now_us();
        memcpy(last_hash, cur_hash, sizeof(last_hash));
        has_last = true;

        rs_sync_lock(sy);
        sy->compiling = true;
        sy->edit_seq++;
        rs_sync_unlock(sy);

        (void)rs_compile_and_publish(ctrl, bytes, len, detect_us, NULL);
        free(bytes);
    }

#if defined(_WIN32)
    if ((HANDLE)notif != INVALID_HANDLE_VALUE)
        (void)FindCloseChangeNotification((HANDLE)notif);
#endif
    rs_drain_retired(sy);
}

#if defined(_WIN32)
static DWORD WINAPI rs_watcher_entry(LPVOID param)
{
    rs_watcher_loop((struct rs_live_ctrl *)param);
    return 0;
}
#else
static void *rs_watcher_entry(void *param)
{
    rs_watcher_loop((struct rs_live_ctrl *)param);
    return NULL;
}
#endif

static void rs_json_escape(char *dst, size_t cap, const char *src)
{
    size_t pos = 0;
    for (const char *p = src ? src : ""; *p && pos + 2u < cap; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            dst[pos++] = '\\';
            dst[pos++] = (char)c;
        } else if (c >= 0x20u && c < 0x7fu) {
            dst[pos++] = (char)c;
        } else {
            dst[pos++] = ' ';
        }
    }
    dst[pos] = '\0';
}

static void rs_write_status_json(const struct rs_live_ctrl *ctrl,
                                 const struct rs_session *s)
{
    char rname[128], efile[256], emsg[512];
    rs_json_escape(rname, sizeof(rname), ctrl->metrics.rule_name);
    rs_json_escape(efile, sizeof(efile), ctrl->metrics.error_file);
    rs_json_escape(emsg, sizeof(emsg), ctrl->metrics.error_msg);

    char buf[2048];
    int n = snprintf(
        buf, sizeof(buf),
        "{\"schema\":\"zcl.rs_live_status.v1\","
        "\"active_generation\":%" PRIu64 ","
        "\"compile_ms\":%.3f,"
        "\"validate_ms\":%.3f,"
        "\"activate_ms\":%.3f,"
        "\"save_to_screen_ms\":%.3f,"
        "\"reload_stall_ms\":%.3f,"
        "\"gpu_ms\":%.3f,"
        "\"fps\":%.2f,"
        "\"score\":%d,"
        "\"combo\":%d,"
        "\"rings_cleared\":%d,"
        "\"rule_name\":\"%s\","
        "\"compiler_ready\":%s,"
        "\"error_active\":%s,"
        "\"error_file\":\"%s\","
        "\"error_line\":%d,"
        "\"error_msg\":\"%s\","
        "\"swap_count\":%" PRIu64 ","
        "\"reject_count\":%" PRIu64 "}\n",
        ctrl->metrics.active_generation, ctrl->metrics.compile_ms,
        ctrl->metrics.validate_ms, ctrl->metrics.activate_ms,
        ctrl->metrics.save_to_screen_ms, ctrl->metrics.reload_stall_ms,
        ctrl->metrics.gpu_ms, ctrl->metrics.fps, s ? s->score : 0,
        s ? s->combo : 0, s ? s->rings_cleared : 0, rname,
        ctrl->metrics.compiler_ready ? "true" : "false",
        ctrl->metrics.error_active ? "true" : "false", efile,
        ctrl->metrics.error_line, emsg, ctrl->host.swap_count,
        ctrl->host.reject_count);
    if (n > 0 && (size_t)n < sizeof(buf))
        (void)rs_write_file_atomic(ctrl->status_json_path, buf, (size_t)n);
}

static void rs_append_gen_event(const struct rs_live_ctrl *ctrl,
                                const struct rs_live_gen_record *rec)
{
    FILE *f = fopen(ctrl->events_log_path, "ab");
    if (!f)
        return;
    (void)fprintf(f,
                  "{\"gen\":%" PRIu64 ",\"tick\":%d,\"compile_ms\":%.3f,"
                  "\"validate_ms\":%.3f,\"activate_ms\":%.3f,"
                  "\"save_to_screen_ms\":%.3f,\"sha3\":\"%s\"}\n",
                  rec->generation, rec->tick, rec->compile_ms,
                  rec->validate_ms, rec->activate_ms, rec->save_to_screen_ms,
                  rec->sha3_prefix);
    (void)fclose(f);
}

static void rs_init_paths(struct rs_live_ctrl *ctrl,
                          const struct rs_launch_opts *opts)
{
    if (opts->live_source && opts->live_source[0])
        rs_copy_str(ctrl->source_path, sizeof(ctrl->source_path),
                    opts->live_source);
    else
        (void)rs_find_default_source(ctrl->source_path);
    (void)rs_find_include_dir(ctrl->include_dir);
    (void)rs_join_path(ctrl->last_valid_path, sizeof(ctrl->last_valid_path),
                       ctrl->publish_dir, "flight_rules.last-valid.c");
    (void)rs_join_path(ctrl->prev_valid_path, sizeof(ctrl->prev_valid_path),
                       ctrl->publish_dir, "flight_rules.prev-valid.c");
    (void)rs_join_path(ctrl->status_json_path, sizeof(ctrl->status_json_path),
                       ctrl->publish_dir, "flight_rules.status.json");
    (void)rs_join_path(ctrl->events_log_path, sizeof(ctrl->events_log_path),
                       ctrl->publish_dir, "flight_rules.events.jsonl");
}

static void rs_start_watcher_thread(struct rs_live_ctrl *ctrl)
{
    ctrl->running = true;
#if defined(_WIN32)
    HANDLE th = CreateThread(NULL, 0, rs_watcher_entry, ctrl, 0, NULL);
    ctrl->thread_opaque = (void *)th;
    if (!th)
        ctrl->running = false;
#else
    pthread_t *th = (pthread_t *)malloc(sizeof(pthread_t));
    if (th && pthread_create(th, NULL, rs_watcher_entry, ctrl) == 0) {
        ctrl->thread_opaque = (void *)th;
    } else {
        free(th);
        ctrl->running = false;
    }
#endif
}

static bool rs_init_sync_and_compiler(struct rs_live_ctrl *ctrl,
                                      const struct rs_launch_opts *opts)
{
    ctrl->metrics.compiler_ready =
        rs_find_compiler(ctrl->compiler_path, &ctrl->compiler_is_clang) &&
        ctrl->include_dir[0] != '\0';
#if defined(_WIN32)
    if (ctrl->metrics.compiler_ready && ctrl->compiler_is_clang)
        ctrl->has_lld = rs_find_win_lld(ctrl->compiler_path, ctrl->linker_path);
#endif
    rs_copy_str(ctrl->metrics.compiler_path, sizeof(ctrl->metrics.compiler_path),
                ctrl->compiler_path);
    rs_copy_str(ctrl->metrics.rule_name, sizeof(ctrl->metrics.rule_name),
                ctrl->active_rules.rule_name);

    struct rs_live_sync *sy =
        (struct rs_live_sync *)calloc(1, sizeof(struct rs_live_sync));
    if (!sy)
        return false;
#if defined(_WIN32)
    InitializeCriticalSection(&sy->mu);
#else
    (void)pthread_mutex_init(&sy->mu, NULL);
#endif
    ctrl->sync_opaque = sy;

    if (!ctrl->metrics.compiler_ready) {
        rs_copy_str(ctrl->metrics.status_note, sizeof(ctrl->metrics.status_note),
                    "C23 compiler not found — install LLVM clang or MSYS2 clang");
        return true;
    }
    rs_build_pch(ctrl);
    if (!opts->live_bench_mode && ctrl->source_path[0]) {
        /* Clear any stale .live pointer from a prior session before watcher starts. */
        (void)remove(ctrl->host.live_path);
        rs_start_watcher_thread(ctrl);
    }
    return true;
}

bool rs_live_ctrl_init(struct rs_live_ctrl *ctrl, const struct rs_launch_opts *opts)
{
    if (!ctrl || !opts)
        return false;
    memset(ctrl, 0, sizeof(*ctrl));
    rs_live_output_defaults(&ctrl->active_rules);
    ctrl->enabled = opts->live_mode || opts->live_bench_mode;
    if (!ctrl->enabled)
        return true;

    ctrl->overlay_visible = true;
    const char *pub = opts->live_dir ? opts->live_dir : "build/live-redshift";
    rs_copy_str(ctrl->publish_dir, sizeof(ctrl->publish_dir), pub);
    if (!rs_mkdir_p(ctrl->publish_dir)) {
        fprintf(stderr, "Redshift Live: cannot create publish dir %s\n",
                ctrl->publish_dir);
        ctrl->enabled = false;
        return false;
    }
    rs_init_paths(ctrl, opts);

    if (!ow_live_host_init_redshift(&ctrl->host, ctrl->publish_dir,
                                    "flight_rules")) {
        fprintf(stderr, "Redshift Live: failed to init hot-link host in %s\n",
                ctrl->publish_dir);
        ctrl->enabled = false;
        return false;
    }
    if (!rs_init_sync_and_compiler(ctrl, opts)) {
        ow_live_host_shutdown(&ctrl->host);
        ctrl->enabled = false;
        return false;
    }
    rs_write_status_json(ctrl, NULL);
    return true;
}

void rs_live_ctrl_shutdown(struct rs_live_ctrl *ctrl)
{
    if (!ctrl)
        return;
    struct rs_live_sync *sy = (struct rs_live_sync *)ctrl->sync_opaque;
    if (sy && ctrl->running) {
        rs_sync_lock(sy);
        sy->stop_requested = true;
        rs_sync_unlock(sy);
#if defined(_WIN32)
        if (ctrl->thread_opaque) {
            (void)WaitForSingleObject((HANDLE)ctrl->thread_opaque, INFINITE);
            CloseHandle((HANDLE)ctrl->thread_opaque);
            ctrl->thread_opaque = NULL;
        }
#else
        if (ctrl->thread_opaque) {
            pthread_t *th = (pthread_t *)ctrl->thread_opaque;
            (void)pthread_join(*th, NULL);
            free(th);
            ctrl->thread_opaque = NULL;
        }
#endif
        ctrl->running = false;
    }
    if (sy) {
        rs_drain_retired(sy);
        if (sy->staged_ready) {
            rs_close_module_handle(sy->staged.handle, sy->staged.bin_path);
            memset(&sy->staged, 0, sizeof(sy->staged));
            sy->staged_ready = false;
        }
    }
    if (ctrl->active_handle) {
        rs_close_module_handle(ctrl->active_handle, ctrl->active_bin_path);
        ctrl->active_handle = NULL;
        ctrl->active_fn = NULL;
        ctrl->active_bin_path[0] = '\0';
        ctrl->host.active = false;
        ctrl->host.on_redshift_rules = NULL;
    }
    ow_live_host_shutdown(&ctrl->host);
    if (sy) {
#if defined(_WIN32)
        DeleteCriticalSection(&sy->mu);
#else
        (void)pthread_mutex_destroy(&sy->mu);
#endif
        free(sy);
        ctrl->sync_opaque = NULL;
    }
    ctrl->enabled = false;
}

static void rs_sync_metrics_locked(struct rs_live_ctrl *ctrl,
                                   struct rs_live_sync *sy)
{
    ctrl->metrics.compiling = sy->compiling;
    if (sy->published_edit_us)
        ctrl->pending_edit_us = sy->published_edit_us;
    if (sy->last_compile_ms > 0.0)
        ctrl->metrics.compile_ms = sy->last_compile_ms;
    ctrl->host.reject_count = sy->reject_count;
    if (!sy->has_compile_result)
        return;
    ctrl->metrics.compile_ok_count = sy->compile_ok_count;
    ctrl->metrics.compile_err_count = sy->compile_err_count;
    ctrl->metrics.stale_discard_count = sy->stale_discard_count;
    ctrl->metrics.error_active = !sy->compile_ok;
    ctrl->metrics.error_line = sy->error_line;
    rs_copy_str(ctrl->metrics.error_file, sizeof(ctrl->metrics.error_file),
                sy->error_file);
    rs_copy_str(ctrl->metrics.error_msg, sizeof(ctrl->metrics.error_msg),
                sy->error_msg);
    rs_copy_str(ctrl->metrics.status_note, sizeof(ctrl->metrics.status_note),
                sy->status_note);
    sy->has_compile_result = false;
    ctrl->status_dirty = true;
}

static bool rs_swap_staged_locked(struct rs_live_ctrl *ctrl,
                                  struct rs_live_sync *sy,
                                  struct rs_retired_mod *overflow_out)
{
    if (!sy->staged_ready)
        return false;
    struct rs_staged_mod next = sy->staged;
    memset(&sy->staged, 0, sizeof(sy->staged));
    sy->staged_ready = false;
    if (ctrl->host.active && next.gen <= ctrl->host.active_generation) {
        rs_retire_push_locked(sy, next.handle, next.bin_path, overflow_out);
        ctrl->metrics.stale_discard_count++;
        return false;
    }
    if (ctrl->active_handle)
        rs_retire_push_locked(sy, ctrl->active_handle, ctrl->active_bin_path,
                              overflow_out);
    ctrl->active_handle = next.handle;
    ctrl->active_fn = next.fn;
    rs_copy_str(ctrl->active_bin_path, sizeof(ctrl->active_bin_path),
                next.bin_path);
    ctrl->host.active = true;
    ctrl->host.active_generation = next.gen;
    ctrl->host.on_redshift_rules = next.fn;
    memcpy(ctrl->host.active_sha3, next.sha3, sizeof(ctrl->host.active_sha3));
    ctrl->host.swap_count++;
    ctrl->metrics.active_generation = next.gen;
    ctrl->metrics.compile_ms = next.compile_ms;
    ctrl->metrics.validate_ms = next.validate_ms;
    ctrl->pending_edit_us = next.save_us;
    return true;
}

static bool rs_poll_external_fallback(struct rs_live_ctrl *ctrl,
                                      double *stall_ms_out)
{
    uint64_t t0 = rs_live_now_us();
    bool swapped = ow_live_host_poll(&ctrl->host);
    uint64_t t1 = rs_live_now_us();
    if (!swapped)
        return false;
    double poll_ms = (double)(t1 >= t0 ? (t1 - t0) : 0) / 1000.0;
    ctrl->metrics.active_generation = ctrl->host.active_generation;
    ctrl->metrics.validate_ms = (double)ctrl->host.last_validate_us / 1000.0;
    ctrl->metrics.activate_ms = (double)ctrl->host.last_activate_us / 1000.0;
    ctrl->metrics.reload_stall_ms = poll_ms;
    if (stall_ms_out)
        *stall_ms_out = poll_ms;
    if (ctrl->pending_edit_us == 0)
        ctrl->pending_edit_us = t0;
    return true;
}

bool rs_live_ctrl_poll_frame(struct rs_live_ctrl *ctrl, struct rs_session *s,
                             double *stall_ms_out)
{
    if (stall_ms_out)
        *stall_ms_out = 0.0;
    if (!ctrl || !ctrl->enabled)
        return false;

    struct rs_live_sync *sy = (struct rs_live_sync *)ctrl->sync_opaque;
    struct rs_retired_mod overflow = {0};
    bool swapped = false;
    uint64_t t0 = rs_live_now_us();
    if (sy) {
        rs_sync_lock(sy);
        rs_sync_metrics_locked(ctrl, sy);
        swapped = rs_swap_staged_locked(ctrl, sy, &overflow);
        rs_sync_unlock(sy);
    }
    uint64_t t1 = rs_live_now_us();
    if (overflow.handle)
        rs_close_module_handle(overflow.handle, overflow.bin_path);

    if (swapped) {
        double activate_ms = (double)(t1 >= t0 ? (t1 - t0) : 0) / 1000.0;
        ctrl->metrics.activate_ms = activate_ms;
        ctrl->metrics.reload_stall_ms = activate_ms;
        if (stall_ms_out)
            *stall_ms_out = activate_ms;
        if (ctrl->pending_edit_us == 0)
            ctrl->pending_edit_us = t0;
    } else if (ctrl->external_only) {
        swapped = rs_poll_external_fallback(ctrl, stall_ms_out);
    }

    if (swapped) {
        ctrl->awaiting_first_present = true;
        ctrl->status_dirty = true;
        if (s)
            rs_live_ctrl_eval_frame(ctrl, s);
    }
    return swapped;
}

void rs_live_ctrl_mark_presented(struct rs_live_ctrl *ctrl,
                                 const struct rs_session *s,
                                 double gpu_ms, double fps)
{
    if (!ctrl || !ctrl->enabled)
        return;
    ctrl->metrics.gpu_ms = gpu_ms;
    ctrl->metrics.fps = fps;
    uint64_t now = rs_live_now_us();
    bool write_now = ctrl->status_dirty;
    if (ctrl->awaiting_first_present) {
        ctrl->awaiting_first_present = false;
        ctrl->metrics.save_to_screen_ms =
            now >= ctrl->pending_edit_us
                ? (double)(now - ctrl->pending_edit_us) / 1000.0
                : 0.0;
        if (ctrl->gen_log_count < RS_LIVE_GEN_LOG_CAP) {
            struct rs_live_gen_record *rec =
                &ctrl->gen_log[ctrl->gen_log_count++];
            rec->generation = ctrl->metrics.active_generation;
            rec->tick = s ? s->tick : 0;
            rec->compile_ms = ctrl->metrics.compile_ms;
            rec->validate_ms = ctrl->metrics.validate_ms;
            rec->activate_ms = ctrl->metrics.activate_ms;
            rec->save_to_screen_ms = ctrl->metrics.save_to_screen_ms;
            memcpy(rec->sha3_prefix, ctrl->host.active_sha3, 16u);
            rec->sha3_prefix[16] = '\0';
            rs_append_gen_event(ctrl, rec);
        }
        write_now = true;
    } else if (now >= ctrl->last_status_write_us + 250000ull) {
        write_now = true;
    }
    if (write_now) {
        ctrl->status_dirty = false;
        rs_write_status_json(ctrl, s);
        ctrl->last_status_write_us = now;
    }
}

static struct rs_live_input rs_make_input(const struct rs_live_ctrl *ctrl,
                                          const struct rs_session *s,
                                          bool ring_crossed, int ring_index,
                                          float offset_m, float radius_m)
{
    struct rs_live_input in = {
        .abi_version = RS_LIVE_RULES_ABI_V1,
        .struct_size = (uint32_t)sizeof(in),
        .tick = (uint64_t)(s->tick >= 0 ? s->tick : 0),
        .generation = ctrl->host.active_generation,
        .time_sec = (float)s->tick / (float)RS_SIM_HZ,
        .dt = 1.0f / (float)RS_RENDER_FPS,
        .speed_mps = s->pilot.speed,
        .altitude_m = s->pilot.pos.y,
        .roll_rad = s->pilot.roll,
        .load_g = s->pilot.load,
        .throttle = s->cmd_power,
        .boosting = s->boosting,
        .manual = s->manual,
        .ring_crossed = ring_crossed,
        .ring_index = ring_index,
        .ring_offset_m = offset_m,
        .ring_radius_m = radius_m,
        .ring_center_ratio = radius_m > 0.01f ? offset_m / radius_m : 1.0f,
        .current_score = s->score,
        .current_combo = s->combo,
        .rings_cleared = s->rings_cleared,
    };
    return in;
}

static void rs_apply_rules_to_session(const struct rs_live_output *out,
                                      struct rs_session *s)
{
    s->live_rules_active = true;
    s->live_trail_rgb = rs_v3(out->trail_rgb[0], out->trail_rgb[1], out->trail_rgb[2]);
    s->live_trail_intensity = out->trail_intensity;
    s->live_trail_width = out->trail_width_scale;
    s->live_trail_always_on = out->trail_always_on;
    s->live_exhaust_rgb =
        rs_v3(out->exhaust_rgb[0], out->exhaust_rgb[1], out->exhaust_rgb[2]);
    s->live_exhaust_intensity = out->exhaust_intensity;
    s->live_boost_flame = out->boost_flame_intensity;
    s->live_sun_warmth = out->sun_warmth;
    s->live_haze_scale = out->haze_scale;
    s->live_cloud_tint =
        rs_v3(out->cloud_tint_rgb[0], out->cloud_tint_rgb[1], out->cloud_tint_rgb[2]);
    s->live_bloom_scale = out->bloom_scale;
    s->live_roll_scale = out->roll_rate_scale;
    s->live_pitch_scale = out->pitch_rate_scale;
    s->live_thrust_scale = out->thrust_scale;
    s->live_boost_power_scale = out->boost_power_scale;
    s->live_rival_speed_scale = out->rival_speed_scale;
    s->live_rival_agility_scale = out->rival_agility_scale;
}

void rs_live_ctrl_eval_frame(struct rs_live_ctrl *ctrl, struct rs_session *s)
{
    if (!ctrl || !s || !ctrl->enabled || !ctrl->host.active)
        return;
    float rad = (s->next_ring >= 0 && s->next_ring < s->ring_count)
                    ? s->rings[s->next_ring].radius
                    : 14.0f;
    struct rs_live_input in = rs_make_input(ctrl, s, false, s->next_ring, 0.0f, rad);
    struct rs_live_output out;
    if (ow_live_host_step_redshift(&ctrl->host, &in, &out)) {
        ctrl->active_rules = out;
        rs_copy_str(ctrl->metrics.rule_name, sizeof(ctrl->metrics.rule_name),
                    out.rule_name);
        rs_apply_rules_to_session(&out, s);
    }
}

void rs_live_ctrl_eval_ring_crossing(struct rs_live_ctrl *ctrl,
                                     struct rs_session *s,
                                     int ring_index, float offset_m,
                                     float radius_m)
{
    if (!s)
        return;
    int speed_bonus = (int)(5.0f * fmaxf(0.0f, s->pilot.speed - 48.0f));
    int points = 250 + speed_bonus;
    int next_combo = s->combo + 1;
    struct rs_vec3 burst_rgb = rs_v3(0.65f, 0.95f, 0.71f);
    float burst_strength = 1.0f;
    char callout[RS_LIVE_LABEL_CAP] = "RING CLEARED!";

    if (ctrl && ctrl->enabled && ctrl->host.active) {
        struct rs_live_input in =
            rs_make_input(ctrl, s, true, ring_index, offset_m, radius_m);
        struct rs_live_output out;
        if (ow_live_host_step_redshift(&ctrl->host, &in, &out)) {
            points = out.ring_points;
            next_combo = out.next_combo;
            burst_rgb = rs_v3(out.ring_burst_rgb[0], out.ring_burst_rgb[1],
                              out.ring_burst_rgb[2]);
            burst_strength = out.ring_burst_intensity;
            rs_copy_str(callout, sizeof(callout), out.ring_callout);
        }
    }

    s->score += points;
    s->combo = next_combo;
    s->last_ring_points = points;
    s->ring_burst_timer = 1.35f;
    s->ring_burst_strength = burst_strength;
    s->ring_burst_rgb = burst_rgb;
    if (ring_index >= 0 && ring_index < s->ring_count)
        s->ring_burst_pos = s->rings[ring_index].pos;
    else
        s->ring_burst_pos = s->pilot.pos;
    rs_copy_str(s->ring_callout, sizeof(s->ring_callout), callout);
}

bool rs_live_write_file_atomic(const char *path, const void *data, size_t len)
{
    return rs_write_file_atomic(path, data, len);
}

bool rs_live_ctrl_undo(struct rs_live_ctrl *ctrl)
{
    if (!ctrl || !ctrl->enabled || !ctrl->source_path[0])
        return false;
    const char *backup = ctrl->metrics.error_active ? ctrl->last_valid_path
                                                    : ctrl->prev_valid_path;
    if (!rs_file_exists(backup))
        backup = ctrl->last_valid_path;
    uint8_t *bytes = NULL;
    size_t len = 0;
    if (!rs_read_file(backup, &bytes, &len, RS_LIVE_MAX_SRC_BYTES))
        return false;
    bool ok = rs_write_file_atomic(ctrl->source_path, bytes, len);
    free(bytes);
    if (ok) {
        ctrl->metrics.undo_count++;
        rs_copy_str(ctrl->metrics.status_note, sizeof(ctrl->metrics.status_note),
                    "Undo: restored last valid C23 source");
    }
    return ok;
}

bool rs_live_ctrl_compile_once(struct rs_live_ctrl *ctrl,
                               const char *source_bytes, size_t source_len,
                               uint64_t *compile_us_out,
                               bool *compiled_ok_out)
{
    if (compiled_ok_out)
        *compiled_ok_out = false;
    if (!ctrl || !ctrl->enabled || !ctrl->metrics.compiler_ready ||
        !source_bytes || source_len == 0)
        return false;
    uint64_t t0 = rs_live_now_us();
    bool ok = rs_compile_and_publish(ctrl, (const uint8_t *)source_bytes,
                                     source_len, t0, compile_us_out);
    if (compiled_ok_out)
        *compiled_ok_out = ok;
    return true;
}
