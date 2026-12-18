/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: 60 Hz verified live binary-object hot-linker for z23-openworld. */
#if !defined(_WIN32)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#endif

#include "sky_combat/openworld_live_mod.h"
#include "base/hex.h"
#include "sha3/sha3.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <share.h>
#include "pe_load.h"
#else
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <link.h>
#endif
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

enum {
    OW_LIVE_MAX_IMAGE_BYTES = 16u * 1024u * 1024u,
    OW_LIVE_SHADOW_ATTEMPTS = 16,
};

static uint64_t ow_live_now_us(void)
{
#if defined(_WIN32)
    LARGE_INTEGER freq, now;
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0 ||
        !QueryPerformanceCounter(&now))
        return 0;
    return (uint64_t)((now.QuadPart * 1000000ll) / freq.QuadPart);
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) // platform-ok: standalone live hot-linker timing
        return 0;
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
#endif
}

static bool ow_live_valid_module_name(const char *name)
{
    if (!name || !name[0] || name[0] == '-')
        return false;
    size_t len = 0;
    for (; name[len]; ++len) {
        unsigned char c = (unsigned char)name[len];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok || len + 1u >= OW_LIVE_MODULE_NAME_CAP)
            return false;
    }
    return len > 0;
}

static bool ow_live_has_bad_path_chars(const char *path)
{
    if (!path || !path[0])
        return true;
    for (const char *p = path; *p; ++p) {
        if ((unsigned char)*p < 0x20u || (unsigned char)*p == 0x7fu)
            return true;
    }
    const char *p = path;
    while (*p) {
        const char *sep = p;
        while (*sep && *sep != '/' && *sep != '\\')
            ++sep;
        size_t seg_len = (size_t)(sep - p);
        if (seg_len == 2u && p[0] == '.' && p[1] == '.')
            return true;
        if (!*sep)
            break;
        p = sep + 1;
    }
    return false;
}

static bool ow_live_is_abs_path(const char *path)
{
    if (!path || !path[0])
        return false;
#if defined(_WIN32)
    if ((path[0] == '\\' && path[1] == '\\') || path[0] == '/' ||
        path[0] == '\\')
        return true;
    return ((path[0] >= 'A' && path[0] <= 'Z') ||
            (path[0] >= 'a' && path[0] <= 'z')) &&
           path[1] == ':' && (path[2] == '\\' || path[2] == '/');
#else
    return path[0] == '/';
#endif
}

static bool ow_live_is_lower_hex64(const char *s)
{
    if (!s || strlen(s) != 64u)
        return false;
    for (size_t i = 0; i < 64u; ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok)
            return false;
    }
    return true;
}

static bool ow_live_parse_u64(const char *s, uint64_t *out)
{
    if (!s || s[0] < '1' || s[0] > '9')
        return false;
    char *end = NULL;
    errno = 0;
    uintmax_t val = strtoumax(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || val == 0 || val > UINT64_MAX)
        return false;
    *out = (uint64_t)val;
    return true;
}

struct ow_live_stat_sig {
    int64_t mtime_sec;
    int64_t mtime_nsec;
    uint64_t ino;
    uint64_t size;
};

static bool ow_live_stat_live_file(const char *path,
                                   struct ow_live_stat_sig *sig)
{
#if defined(_WIN32)
    HANDLE h = CreateFileA(
        path, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    BY_HANDLE_FILE_INFORMATION info;
    bool ok = GetFileInformationByHandle(h, &info) != 0 &&
              GetFileType(h) == FILE_TYPE_DISK;
    CloseHandle(h);
    if (!ok || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
        return false;
    uint64_t t100 =
        ((uint64_t)info.ftLastWriteTime.dwHighDateTime << 32) |
        (uint64_t)info.ftLastWriteTime.dwLowDateTime;
    sig->mtime_sec = (int64_t)(t100 / 10000000ull);
    sig->mtime_nsec = (int64_t)((t100 % 10000000ull) * 100ull);
    sig->ino = ((uint64_t)info.nFileIndexHigh << 32) |
               (uint64_t)info.nFileIndexLow;
    sig->size = ((uint64_t)info.nFileSizeHigh << 32) |
                (uint64_t)info.nFileSizeLow;
    return true;
#else
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return false;
    sig->mtime_sec = (int64_t)st.st_mtim.tv_sec;
    sig->mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
    sig->ino = (uint64_t)st.st_ino;
    sig->size = st.st_size >= 0 ? (uint64_t)st.st_size : 0u;
    return true;
#endif
}

static bool ow_live_next_line(const char **cursor, const char *end, char *dst,
                              size_t dst_cap)
{
    const char *p = *cursor;
    if (p >= end)
        return false;
    const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
    if (!nl)
        return false;
    size_t len = (size_t)(nl - p);
    if (len > 0u && p[len - 1u] == '\r')
        --len;
    if (len == 0u || len >= dst_cap)
        return false;
    memcpy(dst, p, len);
    dst[len] = '\0';
    *cursor = nl + 1;
    return true;
}

static bool ow_live_read_pointer(const char *live_path,
                                 char pub_out[OW_LIVE_PATH_CAP],
                                 char sha_out[OW_LIVE_SHA3_HEX_CAP],
                                 uint64_t *gen_out)
{
#if defined(_WIN32)
    FILE *f = _fsopen(live_path, "rb", _SH_DENYNO);
#else
    FILE *f = fopen(live_path, "rb");
#endif
    if (!f)
        return false;
    char buf[OW_LIVE_PATH_CAP + 128u];
    size_t n = fread(buf, 1, sizeof(buf), f);
    bool ok = feof(f) != 0 && ferror(f) == 0;
    if (fclose(f) != 0 || !ok || n == 0u || n >= sizeof(buf))
        return false;
    if (memchr(buf, '\0', n) != NULL)
        return false;

    const char *cur = buf;
    const char *end = buf + n;
    char sha_line[OW_LIVE_SHA3_HEX_CAP];
    char gen_line[32];
    if (!ow_live_next_line(&cur, end, pub_out, OW_LIVE_PATH_CAP) ||
        !ow_live_next_line(&cur, end, sha_line, sizeof(sha_line)) ||
        !ow_live_next_line(&cur, end, gen_line, sizeof(gen_line)) ||
        cur != end)
        return false;
    if (!ow_live_is_lower_hex64(sha_line) ||
        !ow_live_parse_u64(gen_line, gen_out))
        return false;
    memcpy(sha_out, sha_line, OW_LIVE_SHA3_HEX_CAP);
    return true;
}

static bool ow_live_join_candidate(const char *dir, const char *candidate,
                                   char joined[OW_LIVE_PATH_CAP])
{
    if (ow_live_is_abs_path(candidate)) {
        size_t clen = strlen(candidate);
        if (clen >= OW_LIVE_PATH_CAP)
            return false;
        memcpy(joined, candidate, clen + 1u);
        return true;
    }
    int n = snprintf(joined, OW_LIVE_PATH_CAP, "%s/%s", dir, candidate);
    return n > 0 && (size_t)n < OW_LIVE_PATH_CAP;
}

#if defined(_WIN32)
static bool ow_live_strip_ext_drive(char path[OW_LIVE_PATH_CAP])
{
    if (memcmp(path, "\\\\?\\", 4u) == 0 &&
        ((path[4] >= 'A' && path[4] <= 'Z') ||
         (path[4] >= 'a' && path[4] <= 'z')) &&
        path[5] == ':' &&
        (path[6] == '\\' || path[6] == '/' || path[6] == '\0')) {
        size_t rem = strlen(path + 4u);
        memmove(path, path + 4u, rem + 1u);
    }
    return path[0] != '\0';
}

static bool ow_live_final_path_win32(const char *path, bool want_dir,
                                     char out[OW_LIVE_PATH_CAP])
{
    HANDLE h = CreateFileA(
        path, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    BY_HANDLE_FILE_INFORMATION info;
    bool ok = GetFileInformationByHandle(h, &info) != 0;
    if (ok) {
        bool is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        ok = want_dir ? is_dir : (!is_dir && GetFileType(h) == FILE_TYPE_DISK);
    }
    DWORD len = ok ? GetFinalPathNameByHandleA(h, out, OW_LIVE_PATH_CAP,
                                               VOLUME_NAME_DOS)
                   : 0u;
    CloseHandle(h);
    return ok && len > 0u && len < OW_LIVE_PATH_CAP;
}

static bool ow_live_path_within(const char *dir_abs, size_t dlen,
                                const char *cand_abs, size_t clen)
{
    return clen > dlen + 1u && _strnicmp(cand_abs, dir_abs, dlen) == 0 &&
           (cand_abs[dlen] == '\\' || cand_abs[dlen] == '/');
}

static bool ow_live_resolve_platform(const char *dir, const char *joined,
                                     char dir_out[OW_LIVE_PATH_CAP],
                                     char resolved_out[OW_LIVE_PATH_CAP])
{
    char dir_abs[OW_LIVE_PATH_CAP], cand_abs[OW_LIVE_PATH_CAP];
    if (!ow_live_final_path_win32(dir, true, dir_abs) ||
        !ow_live_final_path_win32(joined, false, cand_abs))
        return false;
    size_t dlen = strlen(dir_abs);
    size_t clen = strlen(cand_abs);
    while (dlen > 1u &&
           (dir_abs[dlen - 1u] == '\\' || dir_abs[dlen - 1u] == '/'))
        dir_abs[--dlen] = '\0';
    if (!ow_live_path_within(dir_abs, dlen, cand_abs, clen))
        return false;
    memcpy(dir_out, dir_abs, dlen + 1u);
    memcpy(resolved_out, cand_abs, clen + 1u);
    return ow_live_strip_ext_drive(dir_out) &&
           ow_live_strip_ext_drive(resolved_out);
}
#else
static bool ow_live_path_within(const char *dir_abs, size_t dlen,
                                const char *cand_abs, size_t clen)
{
    if (dlen == 1u && dir_abs[0] == '/')
        return clen > 1u && cand_abs[0] == '/';
    return clen > dlen + 1u && memcmp(cand_abs, dir_abs, dlen) == 0 &&
           cand_abs[dlen] == '/';
}

static bool ow_live_resolve_platform(const char *dir, const char *joined,
                                     char dir_out[OW_LIVE_PATH_CAP],
                                     char resolved_out[OW_LIVE_PATH_CAP])
{
    char dir_abs[PATH_MAX], cand_abs[PATH_MAX];
    if (!realpath(dir, dir_abs) || !realpath(joined, cand_abs))
        return false;
    size_t dlen = strlen(dir_abs);
    size_t clen = strlen(cand_abs);
    while (dlen > 1u && dir_abs[dlen - 1u] == '/')
        dir_abs[--dlen] = '\0';
    if (dlen >= OW_LIVE_PATH_CAP || clen >= OW_LIVE_PATH_CAP ||
        !ow_live_path_within(dir_abs, dlen, cand_abs, clen))
        return false;
    memcpy(dir_out, dir_abs, dlen + 1u);
    memcpy(resolved_out, cand_abs, clen + 1u);
    return true;
}
#endif

static bool ow_live_resolve_contained(const char *dir, const char *candidate,
                                      char dir_out[OW_LIVE_PATH_CAP],
                                      char resolved_out[OW_LIVE_PATH_CAP])
{
    char joined[OW_LIVE_PATH_CAP];
    if (ow_live_has_bad_path_chars(dir) ||
        ow_live_has_bad_path_chars(candidate) ||
        !ow_live_join_candidate(dir, candidate, joined))
        return false;
    return ow_live_resolve_platform(dir, joined, dir_out, resolved_out);
}

static bool ow_live_verify_manifest(const struct zgm_build_manifest *m,
                                    const unsigned char measured[32])
{
    if (!m || m->abi_version != ZGM_BUILD_ABI_V1 || m->size != sizeof(*m) ||
        !m->bind_image)
        return false;
    unsigned char bound[32] = {0};
    m->bind_image(measured, bound);
    return memcmp(bound, measured, sizeof(bound)) == 0;
}

#if defined(_WIN32)
static bool ow_live_read_file_bounded(const char *path, uint8_t **bytes_out,
                                      size_t *len_out)
{
    *bytes_out = NULL;
    *len_out = 0;
    HANDLE h = CreateFileA(
        path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL);
    if (h == INVALID_HANDLE_VALUE)
        return false;
    BY_HANDLE_FILE_INFORMATION info;
    bool meta_ok =
        GetFileInformationByHandle(h, &info) != 0 &&
        GetFileType(h) == FILE_TYPE_DISK &&
        (info.dwFileAttributes &
         (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
    uint64_t fsize = ((uint64_t)info.nFileSizeHigh << 32) |
                     (uint64_t)info.nFileSizeLow;
    if (!meta_ok || fsize == 0u || fsize > OW_LIVE_MAX_IMAGE_BYTES) {
        CloseHandle(h);
        return false;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)fsize);
    if (!buf) {
        CloseHandle(h);
        return false;
    }
    size_t got = 0;
    bool ok = true;
    while (got < (size_t)fsize) {
        DWORD chunk = (DWORD)((size_t)fsize - got);
        DWORD n = 0;
        if (!ReadFile(h, buf + got, chunk, &n, NULL) || n == 0u) {
            ok = false;
            break;
        }
        got += (size_t)n;
    }
    if (ok) {
        uint8_t probe = 0;
        DWORD pn = 0;
        if (!ReadFile(h, &probe, 1u, &pn, NULL) || pn != 0u)
            ok = false;
    }
    CloseHandle(h);
    if (!ok) {
        free(buf);
        return false;
    }
    *bytes_out = buf;
    *len_out = (size_t)fsize;
    return true;
}

static bool ow_live_stage_pe_win32(struct ow_live_host *host,
                                   const char *dir_abs,
                                   const unsigned char measured[SHA3_256_OUTPUT_SIZE],
                                   const uint8_t *buf, size_t len,
                                   char shadow_out[OW_LIVE_PATH_CAP])
{
    char shadow_dir[OW_LIVE_PATH_CAP];
    int dn = snprintf(shadow_dir, sizeof(shadow_dir), "%s\\.ow_shadow",
                      dir_abs);
    if (dn <= 0 || (size_t)dn >= sizeof(shadow_dir))
        return false;
    if (!CreateDirectoryA(shadow_dir, NULL) &&
        GetLastError() != ERROR_ALREADY_EXISTS)
        return false;
    DWORD attr = GetFileAttributesA(shadow_dir);
    if (attr == INVALID_FILE_ATTRIBUTES ||
        (attr & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        return false;

    char shadow_mod[32];
    (void)snprintf(shadow_mod, sizeof(shadow_mod), "ow_%lu_%llx",
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64());
    enum sky_pe_verdict sv = SKY_PE_ERR_EXISTS;
    for (int i = 0; i < OW_LIVE_SHADOW_ATTEMPTS && sv == SKY_PE_ERR_EXISTS;
         ++i) {
        host->shadow_seq++;
        struct sky_pe_stage stage = {
            .dir = shadow_dir,
            .module = shadow_mod,
            .symbol = ZGM_BUILD_SYMBOL,
            .generation = host->shadow_seq,
            .digest = measured,
            .bytes = buf,
            .length = len,
            .flags = SKY_PE_REQUIRE_ZERO_IMPORTS,
        };
        sv = sky_pe_stage_shadow(&stage, shadow_out, OW_LIVE_PATH_CAP);
    }
    return sv == SKY_PE_OK;
}

static bool ow_live_stage_and_load(
    struct ow_live_host *host, const char *dir_abs, const char *resolved_path,
    const char *expect_sha, unsigned char measured[SHA3_256_OUTPUT_SIZE],
    char measured_hex[OW_LIVE_SHA3_HEX_CAP], void **handle_out,
    ow_live_on_frame_fn *fn_out, rs_live_flight_rules_fn *rs_fn_out,
    char shadow_out[OW_LIVE_PATH_CAP], uint64_t *validate_us_out)
{
    *handle_out = NULL;
    *fn_out = NULL;
    *rs_fn_out = NULL;
    shadow_out[0] = '\0';
    uint64_t t0 = ow_live_now_us();

    uint8_t *buf = NULL;
    size_t len = 0;
    if (!ow_live_read_file_bounded(resolved_path, &buf, &len))
        return false;
    sha3_256(buf, len, measured);
    zcl_hex_encode(measured, SHA3_256_OUTPUT_SIZE, measured_hex);
    bool staged = strcmp(measured_hex, expect_sha) == 0 &&
                  ow_live_stage_pe_win32(host, dir_abs, measured, buf, len,
                                         shadow_out);
    free(buf);
    if (!staged) {
        shadow_out[0] = '\0';
        return false;
    }

    struct sky_pe_module pe = {0};
    if (sky_pe_load_shadow(shadow_out, ZGM_BUILD_SYMBOL,
                           SKY_PE_REQUIRE_ZERO_IMPORTS, &pe) != SKY_PE_OK) {
        (void)DeleteFileA(shadow_out);
        shadow_out[0] = '\0';
        return false;
    }
    const struct zgm_build_manifest *m = NULL;
    static_assert(sizeof(m) == sizeof(pe.entry), "Win64 pointer size");
    memcpy(&m, &pe.entry, sizeof(m));
    bool manifest_ok = ow_live_verify_manifest(m, measured);
    uint64_t t1 = ow_live_now_us();
    *validate_us_out = t1 >= t0 ? (t1 - t0) : 0;
    const char *sym_name =
        host->require_redshift_rules ? RS_LIVE_RULES_SYMBOL : OW_LIVE_SYMBOL;
    FARPROC fp = manifest_ok ? GetProcAddress((HMODULE)pe.handle, sym_name)
                             : NULL;
    if (!fp) {
        (void)sky_pe_unload_shadow(&pe, true);
        shadow_out[0] = '\0';
        return false;
    }
    if (host->require_redshift_rules) {
        rs_live_flight_rules_fn rfn = NULL;
        static_assert(sizeof(rfn) == sizeof(fp), "Win64 FARPROC size");
        memcpy(&rfn, &fp, sizeof(rfn));
        *rs_fn_out = rfn;
    } else {
        ow_live_on_frame_fn fn = NULL;
        static_assert(sizeof(fn) == sizeof(fp), "Win64 FARPROC size");
        memcpy(&fn, &fp, sizeof(fn));
        *fn_out = fn;
    }
    *handle_out = pe.handle;
    return true;
}
#else
#ifdef __linux__
static bool ow_live_sym_owned(void *handle, const void *sym)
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

static bool ow_live_read_exact_fd(int fd, uint8_t *buf, size_t fsize)
{
    size_t got = 0;
    while (got < fsize) {
        ssize_t n = read(fd, buf + got, fsize - got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        got += (size_t)n;
    }
    uint8_t probe = 0;
    ssize_t pn;
    do {
        pn = read(fd, &probe, 1u);
    } while (pn < 0 && errno == EINTR);
    return pn == 0;
}

static bool ow_live_read_file_bounded(const char *path, uint8_t **bytes_out,
                                      size_t *len_out)
{
    *bytes_out = NULL;
    *len_out = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return false;
    struct stat st;
    bool meta_ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                   st.st_size > 0 &&
                   (uint64_t)st.st_size <= OW_LIVE_MAX_IMAGE_BYTES;
    if (!meta_ok) {
        (void)close(fd);
        return false;
    }
    size_t fsize = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(fsize);
    bool ok = buf != NULL && ow_live_read_exact_fd(fd, buf, fsize);
    (void)close(fd);
    if (!ok) {
        free(buf);
        return false;
    }
    *bytes_out = buf;
    *len_out = fsize;
    return true;
}

static bool ow_live_write_shadow_posix(struct ow_live_host *host,
                                       const char *dir_abs, const uint8_t *buf,
                                       size_t len,
                                       char shadow_out[OW_LIVE_PATH_CAP])
{
    int sfd = -1;
    for (int i = 0; i < OW_LIVE_SHADOW_ATTEMPTS; ++i) {
        host->shadow_seq++;
        int n = snprintf(shadow_out, OW_LIVE_PATH_CAP,
                         "%s/.ow_shadow_%ld_%" PRIu64 ".so", dir_abs,
                         (long)getpid(), host->shadow_seq);
        if (n <= 0 || (size_t)n >= OW_LIVE_PATH_CAP)
            return false;
        sfd = open(shadow_out,
                   O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0700);
        if (sfd >= 0)
            break;
        if (errno != EEXIST)
            return false;
    }
    if (sfd < 0)
        return false;
    size_t sent = 0;
    bool ok = true;
    while (sent < len) {
        ssize_t n = write(sfd, buf + sent, len - sent);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            ok = false;
            break;
        }
        sent += (size_t)n;
    }
    if (close(sfd) != 0)
        ok = false;
    if (!ok) {
        (void)unlink(shadow_out);
        shadow_out[0] = '\0';
    }
    return ok;
}

static bool ow_live_stage_and_load(
    struct ow_live_host *host, const char *dir_abs, const char *resolved_path,
    const char *expect_sha, unsigned char measured[SHA3_256_OUTPUT_SIZE],
    char measured_hex[OW_LIVE_SHA3_HEX_CAP], void **handle_out,
    ow_live_on_frame_fn *fn_out, rs_live_flight_rules_fn *rs_fn_out,
    char shadow_out[OW_LIVE_PATH_CAP], uint64_t *validate_us_out)
{
    *handle_out = NULL;
    *fn_out = NULL;
    *rs_fn_out = NULL;
    shadow_out[0] = '\0';
    uint64_t t0 = ow_live_now_us();

    uint8_t *buf = NULL;
    size_t len = 0;
    if (!ow_live_read_file_bounded(resolved_path, &buf, &len))
        return false;
    sha3_256(buf, len, measured);
    zcl_hex_encode(measured, SHA3_256_OUTPUT_SIZE, measured_hex);
    if (strcmp(measured_hex, expect_sha) != 0) {
        free(buf);
        return false;
    }
    bool staged =
        ow_live_write_shadow_posix(host, dir_abs, buf, len, shadow_out);
    free(buf);
    if (!staged)
        return false;

    void *handle = dlopen(shadow_out, RTLD_NOW | RTLD_LOCAL);
    (void)unlink(shadow_out);
    shadow_out[0] = '\0';
    if (!handle)
        return false;

    const struct zgm_build_manifest *m =
        (const struct zgm_build_manifest *)dlsym(handle, ZGM_BUILD_SYMBOL);
#ifdef __linux__
    if (!ow_live_sym_owned(handle, m)) {
        (void)dlclose(handle);
        return false;
    }
#endif
    if (!ow_live_verify_manifest(m, measured)) {
        (void)dlclose(handle);
        return false;
    }
    uint64_t t1 = ow_live_now_us();
    *validate_us_out = t1 >= t0 ? (t1 - t0) : 0;
    const char *sym_name =
        host->require_redshift_rules ? RS_LIVE_RULES_SYMBOL : OW_LIVE_SYMBOL;
    void *sym = dlsym(handle, sym_name);
#ifdef __linux__
    if (!ow_live_sym_owned(handle, sym)) {
        (void)dlclose(handle);
        return false;
    }
#endif
    if (!sym) {
        (void)dlclose(handle);
        return false;
    }
    if (host->require_redshift_rules) {
        rs_live_flight_rules_fn rfn = NULL;
        static_assert(sizeof(rfn) == sizeof(sym),
                      "POSIX dlsym function pointer size");
        memcpy(&rfn, &sym, sizeof(rfn));
        *rs_fn_out = rfn;
    } else {
        ow_live_on_frame_fn fn = NULL;
        static_assert(sizeof(fn) == sizeof(sym),
                      "POSIX dlsym function pointer size");
        memcpy(&fn, &sym, sizeof(fn));
        *fn_out = fn;
    }
    *handle_out = handle;
    return true;
}
#endif

static void ow_live_close_handle(void *handle, const char *shadow_path)
{
    if (!handle)
        return;
#if defined(_WIN32)
    struct sky_pe_module pe = {0};
    pe.handle = handle;
    if (shadow_path && shadow_path[0]) {
        size_t len = strlen(shadow_path);
        if (len < sizeof(pe.path))
            memcpy(pe.path, shadow_path, len + 1u);
    }
    (void)sky_pe_unload_shadow(&pe, true);
#else
    (void)shadow_path;
    (void)dlclose(handle);
#endif
}

bool ow_live_host_init(struct ow_live_host *host, const char *dir,
                       const char *module_name)
{
    if (!host)
        return false;
    memset(host, 0, sizeof(*host));
    if (!dir || !dir[0] || ow_live_has_bad_path_chars(dir) ||
        !ow_live_valid_module_name(module_name))
        return false;
    size_t dlen = strlen(dir);
    size_t mlen = strlen(module_name);
    if (dlen >= sizeof(host->dir) || mlen >= sizeof(host->module_name))
        return false;
    memcpy(host->dir, dir, dlen + 1u);
    memcpy(host->module_name, module_name, mlen + 1u);
    int n = snprintf(host->live_path, sizeof(host->live_path), "%s/%s.live",
                     host->dir, host->module_name);
    if (n <= 0 || (size_t)n >= sizeof(host->live_path)) {
        memset(host, 0, sizeof(*host));
        return false;
    }
    return true;
}

bool ow_live_host_init_redshift(struct ow_live_host *host, const char *dir,
                                const char *module_name)
{
    if (!ow_live_host_init(host, dir, module_name))
        return false;
    host->require_redshift_rules = true;
    host->enforce_monotonic_gen = true;
    return true;
}

static bool ow_live_stat_changed(struct ow_live_host *host)
{
    struct ow_live_stat_sig sig;
    if (!ow_live_stat_live_file(host->live_path, &sig))
        return false;
    if (host->has_stat && sig.mtime_sec == host->last_mtime_sec &&
        sig.mtime_nsec == host->last_mtime_nsec && sig.ino == host->last_ino &&
        sig.size == host->last_size)
        return false;
    host->has_stat = true;
    host->last_mtime_sec = sig.mtime_sec;
    host->last_mtime_nsec = sig.mtime_nsec;
    host->last_ino = sig.ino;
    host->last_size = sig.size;
    return true;
}

static bool ow_live_already_active(const struct ow_live_host *host,
                                   uint64_t gen, const char *resolved,
                                   const char *expect_sha)
{
    return host->active && gen == host->active_generation &&
           strcmp(resolved, host->active_path) == 0 &&
           strcmp(expect_sha, host->active_sha3) == 0;
}

static void ow_live_commit_swap(struct ow_live_host *host, void *next_handle,
                                ow_live_on_frame_fn next_fn,
                                rs_live_flight_rules_fn next_rs_fn,
                                const char resolved[OW_LIVE_PATH_CAP],
                                const char shadow_path[OW_LIVE_PATH_CAP],
                                const char measured_hex[OW_LIVE_SHA3_HEX_CAP],
                                uint64_t gen)
{
    void *old_handle = host->handle;
    char old_shadow[OW_LIVE_PATH_CAP];
    memcpy(old_shadow, host->shadow_path, sizeof(old_shadow));
    host->handle = next_handle;
    host->on_frame = next_fn;
    host->on_redshift_rules = next_rs_fn;
    memcpy(host->active_path, resolved, sizeof(host->active_path));
    memcpy(host->shadow_path, shadow_path, sizeof(host->shadow_path));
    memcpy(host->active_sha3, measured_hex, sizeof(host->active_sha3));
    host->active_generation = gen;
    host->active = true;
    host->swap_count++;
    if (old_handle)
        ow_live_close_handle(old_handle, old_shadow);
}

bool ow_live_host_poll(struct ow_live_host *host)
{
    if (!host || !host->live_path[0] || !ow_live_stat_changed(host))
        return false;

    char pub_path[OW_LIVE_PATH_CAP] = {0};
    char expect_sha[OW_LIVE_SHA3_HEX_CAP] = {0};
    char dir_abs[OW_LIVE_PATH_CAP] = {0};
    char resolved[OW_LIVE_PATH_CAP] = {0};
    uint64_t gen = 0;
    if (!ow_live_read_pointer(host->live_path, pub_path, expect_sha, &gen) ||
        !ow_live_resolve_contained(host->dir, pub_path, dir_abs, resolved)) {
        host->has_stat = false;
        host->reject_count++;
        return false;
    }
    if (ow_live_already_active(host, gen, resolved, expect_sha))
        return false;
    if (host->enforce_monotonic_gen && host->active &&
        gen <= host->active_generation) {
        host->stale_reject_count++;
        host->reject_count++;
        return false;
    }

    unsigned char measured[SHA3_256_OUTPUT_SIZE];
    char measured_hex[OW_LIVE_SHA3_HEX_CAP];
    char next_shadow[OW_LIVE_PATH_CAP] = {0};
    void *next_handle = NULL;
    ow_live_on_frame_fn next_fn = NULL;
    rs_live_flight_rules_fn next_rs_fn = NULL;
    uint64_t validate_us = 0;
    if (!ow_live_stage_and_load(host, dir_abs, resolved, expect_sha, measured,
                                measured_hex, &next_handle, &next_fn,
                                &next_rs_fn, next_shadow, &validate_us)) {
        host->reject_count++;
        return false;
    }

    uint64_t act0 = ow_live_now_us();
    ow_live_commit_swap(host, next_handle, next_fn, next_rs_fn, resolved,
                        next_shadow, measured_hex, gen);
    uint64_t act1 = ow_live_now_us();
    host->last_validate_us = validate_us;
    host->last_activate_us = act1 >= act0 ? (act1 - act0) : 0;
    return true;
}

static float ow_live_clamp_finite(float v, float lo, float hi, float dflt)
{
    if (!isfinite(v))
        return dflt;
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
}

bool ow_live_host_step(struct ow_live_host *host,
                       struct ow_live_frame_state *frame_state)
{
    if (!host || !frame_state || !host->active || !host->on_frame)
        return false;
    frame_state->generation = host->active_generation;
    host->on_frame(frame_state);
    frame_state->banner_text[OW_LIVE_BANNER_CAP - 1u] = '\0';
    for (size_t i = 0; i < OW_LIVE_BANNER_CAP && frame_state->banner_text[i];
         ++i) {
        unsigned char c = (unsigned char)frame_state->banner_text[i];
        if (c < 0x20u || c == 0x7fu)
            frame_state->banner_text[i] = ' ';
    }
    frame_state->speed_scale =
        ow_live_clamp_finite(frame_state->speed_scale, 0.25f, 4.0f, 1.0f);
    frame_state->snow_boost =
        ow_live_clamp_finite(frame_state->snow_boost, 0.0f, 1.0f, 0.0f);
    frame_state->generation = host->active_generation;
    host->last_state = *frame_state;
    return true;
}

static void ow_live_sanitize_text(char *buf, size_t cap)
{
    if (!buf || cap == 0)
        return;
    buf[cap - 1u] = '\0';
    for (size_t i = 0; i < cap && buf[i]; ++i) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x20u || c == 0x7fu)
            buf[i] = ' ';
    }
}

void rs_live_output_defaults(struct rs_live_output *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    out->abi_version = RS_LIVE_RULES_ABI_V1;
    out->struct_size = (uint32_t)sizeof(*out);
    out->trail_rgb[0] = 231.0f / 255.0f;
    out->trail_rgb[1] = 241.0f / 255.0f;
    out->trail_rgb[2] = 1.0f;
    out->trail_intensity = 1.0f;
    out->trail_width_scale = 1.0f;
    out->trail_always_on = 0.0f;
    out->ring_points = 250;
    out->next_combo = 1;
    out->ring_burst_intensity = 1.0f;
    out->ring_burst_rgb[0] = 0.65f;
    out->ring_burst_rgb[1] = 0.95f;
    out->ring_burst_rgb[2] = 0.71f;
    rs_live_set_text(out->ring_callout, "RING CLEARED!");
    out->exhaust_rgb[0] = 116.0f / 255.0f;
    out->exhaust_rgb[1] = 112.0f / 255.0f;
    out->exhaust_rgb[2] = 108.0f / 255.0f;
    out->exhaust_intensity = 1.0f;
    out->boost_flame_intensity = 0.5f;
    out->sun_warmth = 0.0f;
    out->haze_scale = 1.0f;
    out->cloud_tint_rgb[0] = 1.0f;
    out->cloud_tint_rgb[1] = 1.0f;
    out->cloud_tint_rgb[2] = 1.0f;
    out->bloom_scale = 1.0f;
    out->roll_rate_scale = 1.0f;
    out->pitch_rate_scale = 1.0f;
    out->thrust_scale = 1.0f;
    out->boost_power_scale = 1.0f;
    out->rival_speed_scale = 1.0f;
    out->rival_agility_scale = 1.0f;
    rs_live_set_text(out->rule_name, "STOCK RULES");
}

static void rs_live_clamp_rgb(float rgb[3], float d0, float d1, float d2)
{
    rgb[0] = ow_live_clamp_finite(rgb[0], 0.0f, 2.0f, d0);
    rgb[1] = ow_live_clamp_finite(rgb[1], 0.0f, 2.0f, d1);
    rgb[2] = ow_live_clamp_finite(rgb[2], 0.0f, 2.0f, d2);
}

bool ow_live_host_step_redshift(struct ow_live_host *host,
                                const struct rs_live_input *in,
                                struct rs_live_output *out)
{
    if (!out)
        return false;
    rs_live_output_defaults(out);
    if (!host || !in || !host->active || !host->on_redshift_rules)
        return false;
    host->on_redshift_rules(in, out);
    if (out->abi_version != RS_LIVE_RULES_ABI_V1 ||
        out->struct_size != (uint32_t)sizeof(*out)) {
        rs_live_output_defaults(out);
        return false;
    }
    rs_live_clamp_rgb(out->trail_rgb, 231.0f / 255.0f, 241.0f / 255.0f, 1.0f);
    out->trail_intensity =
        ow_live_clamp_finite(out->trail_intensity, 0.0f, 3.0f, 1.0f);
    out->trail_width_scale =
        ow_live_clamp_finite(out->trail_width_scale, 0.4f, 3.0f, 1.0f);
    out->trail_always_on =
        ow_live_clamp_finite(out->trail_always_on, 0.0f, 1.0f, 0.0f);
    if (out->ring_points < 0)
        out->ring_points = 0;
    if (out->ring_points > 10000)
        out->ring_points = 10000;
    if (out->next_combo < 0)
        out->next_combo = 0;
    if (out->next_combo > 999)
        out->next_combo = 999;
    out->ring_burst_intensity =
        ow_live_clamp_finite(out->ring_burst_intensity, 0.0f, 3.0f, 1.0f);
    rs_live_clamp_rgb(out->ring_burst_rgb, 0.65f, 0.95f, 0.71f);
    rs_live_clamp_rgb(out->exhaust_rgb, 116.0f / 255.0f, 112.0f / 255.0f,
                      108.0f / 255.0f);
    out->exhaust_intensity =
        ow_live_clamp_finite(out->exhaust_intensity, 0.0f, 3.0f, 1.0f);
    out->boost_flame_intensity =
        ow_live_clamp_finite(out->boost_flame_intensity, 0.0f, 3.0f, 0.5f);
    out->sun_warmth = ow_live_clamp_finite(out->sun_warmth, -0.5f, 1.0f, 0.0f);
    out->haze_scale = ow_live_clamp_finite(out->haze_scale, 0.2f, 2.5f, 1.0f);
    rs_live_clamp_rgb(out->cloud_tint_rgb, 1.0f, 1.0f, 1.0f);
    out->bloom_scale = ow_live_clamp_finite(out->bloom_scale, 0.2f, 2.5f, 1.0f);
    out->roll_rate_scale =
        ow_live_clamp_finite(out->roll_rate_scale, 0.5f, 2.0f, 1.0f);
    out->pitch_rate_scale =
        ow_live_clamp_finite(out->pitch_rate_scale, 0.5f, 2.0f, 1.0f);
    out->thrust_scale =
        ow_live_clamp_finite(out->thrust_scale, 0.6f, 1.8f, 1.0f);
    out->boost_power_scale =
        ow_live_clamp_finite(out->boost_power_scale, 0.6f, 2.0f, 1.0f);
    out->rival_speed_scale =
        ow_live_clamp_finite(out->rival_speed_scale, 0.6f, 1.6f, 1.0f);
    out->rival_agility_scale =
        ow_live_clamp_finite(out->rival_agility_scale, 0.5f, 1.8f, 1.0f);
    ow_live_sanitize_text(out->ring_callout, sizeof(out->ring_callout));
    ow_live_sanitize_text(out->rule_name, sizeof(out->rule_name));
    return true;
}

void ow_live_host_shutdown(struct ow_live_host *host)
{
    if (!host)
        return;
    void *old_handle = host->handle;
    char old_shadow[OW_LIVE_PATH_CAP];
    memcpy(old_shadow, host->shadow_path, sizeof(old_shadow));
    host->handle = NULL;
    host->on_frame = NULL;
    host->on_redshift_rules = NULL;
    host->active = false;
    host->active_generation = 0;
    host->active_path[0] = '\0';
    host->shadow_path[0] = '\0';
    host->active_sha3[0] = '\0';
    if (old_handle)
        ow_live_close_handle(old_handle, old_shadow);
}
