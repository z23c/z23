/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Purpose: stage immutable PE shadow generations and load them on Windows only after admission. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "pe_load.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#define PE_SEPARATOR "\\"
#else
#include <errno.h>
#include <unistd.h>
#define PE_SEPARATOR "/"
#endif

#if defined(_WIN32)
/* UTF-8 to an absolute UTF-16 path: LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR needs one. */
static bool wide_path(const char *path, wchar_t full[SKY_PE_PATH_MAX])
{
    wchar_t wide[SKY_PE_PATH_MAX];
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, (int)SKY_PE_PATH_MAX);
    if (n <= 0) return false;
    DWORD m = GetFullPathNameW(wide, SKY_PE_PATH_MAX, full, NULL);
    return m > 0 && m < SKY_PE_PATH_MAX;
}
/* create: a new file nobody else may open; else: a reader that denies writers. */
static enum sky_pe_verdict host_open(const char *path, bool create, FILE **out)
{
    wchar_t full[SKY_PE_PATH_MAX];
    if (!wide_path(path, full)) return SKY_PE_ERR_PATH;
    HANDLE h = CreateFileW(full, create ? GENERIC_WRITE : GENERIC_READ, create ? 0 : FILE_SHARE_READ,
                           NULL, create ? CREATE_NEW : OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_EXISTS ? SKY_PE_ERR_EXISTS : SKY_PE_ERR_IO;
    int fd = _open_osfhandle((intptr_t)h, (create ? _O_WRONLY : _O_RDONLY) | _O_BINARY);
    if (fd < 0) { CloseHandle(h); return SKY_PE_ERR_IO; }
    *out = _fdopen(fd, create ? "wb" : "rb");
    if (!*out) { _close(fd); return SKY_PE_ERR_IO; }
    return SKY_PE_OK;
}
static void host_remove(const char *path)
{
    wchar_t full[SKY_PE_PATH_MAX];
    if (wide_path(path, full)) (void)DeleteFileW(full);
}
static enum sky_pe_verdict host_publish(const char *tmp, const char *final)
{
    wchar_t from[SKY_PE_PATH_MAX], to[SKY_PE_PATH_MAX];
    if (!wide_path(tmp, from) || !wide_path(final, to)) return SKY_PE_ERR_PATH;
    if (MoveFileExW(from, to, MOVEFILE_WRITE_THROUGH)) return SKY_PE_OK;
    DWORD e = GetLastError();
    return e == ERROR_ALREADY_EXISTS || e == ERROR_FILE_EXISTS ? SKY_PE_ERR_EXISTS : SKY_PE_ERR_IO;
}
static enum sky_pe_verdict host_load(const char *path, const char *symbol, struct sky_pe_module *out)
{
    wchar_t full[SKY_PE_PATH_MAX];
    if (!wide_path(path, full)) return SKY_PE_ERR_PATH;
    HMODULE module = LoadLibraryExW(full, NULL,
                                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module) return SKY_PE_ERR_LOAD;
    FARPROC entry = GetProcAddress(module, symbol);
    if (!entry) { (void)FreeLibrary(module); return SKY_PE_ERR_SYMBOL; }
    out->handle = (void *)module;
    out->entry = (sky_pe_entry_fn)entry;
    return SKY_PE_OK;
}
static enum sky_pe_verdict host_unload(struct sky_pe_module *module)
{
    if (!FreeLibrary((HMODULE)module->handle)) return SKY_PE_ERR_UNLOAD;
    host_remove(module->path);
    return SKY_PE_OK;
}
#else
static enum sky_pe_verdict host_open(const char *path, bool create, FILE **out)
{
    errno = 0;
    *out = fopen(path, create ? "wbx" : "rb");
    if (*out) return SKY_PE_OK;
    return errno == EEXIST ? SKY_PE_ERR_EXISTS : SKY_PE_ERR_IO;
}
static void host_remove(const char *path) { (void)remove(path); }
/* link() never replaces an existing name, unlike rename(). */
static enum sky_pe_verdict host_publish(const char *tmp, const char *final)
{
    if (link(tmp, final)) return errno == EEXIST ? SKY_PE_ERR_EXISTS : SKY_PE_ERR_IO;
    (void)unlink(tmp); /* published; a stale temp is removed by the next stager */
    return SKY_PE_OK;
}
static enum sky_pe_verdict host_load(const char *path, const char *symbol, struct sky_pe_module *out)
{
    (void)path; (void)symbol; (void)out;
    return SKY_PE_ERR_UNSUPPORTED_HOST;
}
static enum sky_pe_verdict host_unload(struct sky_pe_module *module)
{
    (void)module;
    return SKY_PE_ERR_UNSUPPORTED_HOST;
}
#endif

static bool module_name_ok(const char *m)
{
    size_t n = 0;
    for (; m[n]; ++n) {
        unsigned c = (unsigned char)m[n];
        bool word = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (n >= SKY_PE_MODULE_NAME_MAX || !(word || c == '_' || c == '-')) return false;
    }
    return n > 0;
}
static const char *separator(const char *dir)
{
    char last = dir[strlen(dir) - 1];
    return last == '/' || last == '\\' ? "" : PE_SEPARATOR;
}
enum sky_pe_verdict sky_pe_shadow_path(char *out, size_t cap, const char *dir,
                                       const char *module, uint64_t generation,
                                       const uint8_t digest[32])
{
    if (!out || !cap) return SKY_PE_ERR_ARGUMENT;
    out[0] = '\0';
    if (!dir || !*dir || !module || !digest || !generation) return SKY_PE_ERR_ARGUMENT;
    if (!module_name_ok(module)) return SKY_PE_ERR_MODULE_NAME;
    int w = snprintf(out, cap, "%s%s%s_gen%" PRIu64 "_%02x%02x%02x%02x.dll", dir, separator(dir),
                     module, generation, digest[0], digest[1], digest[2], digest[3]);
    /* Room remains for the ".tmp" staging suffix within SKY_PE_PATH_MAX. */
    if (w < 0 || (size_t)w >= cap || (size_t)w + 4u >= SKY_PE_PATH_MAX) {
        out[0] = '\0';
        return SKY_PE_ERR_PATH;
    }
    return SKY_PE_OK;
}

static enum sky_pe_verdict write_new(const char *path, const uint8_t *bytes, size_t length)
{
    FILE *f = NULL;
    enum sky_pe_verdict v = host_open(path, true, &f);
    if (v != SKY_PE_OK) return v;
    bool ok = fwrite(bytes, 1, length, f) == length;
    ok = fflush(f) == 0 && ok;
    ok = fclose(f) == 0 && ok;
    if (ok) return SKY_PE_OK;
    host_remove(path);
    return SKY_PE_ERR_IO;
}
enum sky_pe_verdict sky_pe_stage_shadow(const struct sky_pe_stage *stage, char *path, size_t cap)
{
    if (path && cap) path[0] = '\0';
    if (!stage || !path || !stage->bytes) return SKY_PE_ERR_ARGUMENT;
    char final[SKY_PE_PATH_MAX], tmp[SKY_PE_PATH_MAX + 8u];
    enum sky_pe_verdict v = sky_pe_shadow_path(final, sizeof(final), stage->dir, stage->module,
                                               stage->generation, stage->digest);
    if (v != SKY_PE_OK) return v;
    if (strlen(final) >= cap) return SKY_PE_ERR_PATH;
    v = sky_pe_validate(stage->bytes, stage->length, stage->symbol, stage->flags, NULL);
    if (v != SKY_PE_OK) return v;
    (void)snprintf(tmp, sizeof(tmp), "%s.tmp", final);
    host_remove(tmp); /* a crashed earlier stager's leftover; the name is ours */
    v = write_new(tmp, stage->bytes, stage->length);
    if (v == SKY_PE_OK) v = host_publish(tmp, final);
    if (v != SKY_PE_OK) {
        host_remove(tmp);
        return v;
    }
    memcpy(path, final, strlen(final) + 1);
    return SKY_PE_OK;
}

/* Reads at most SKY_PE_MAX_BYTES + 1 so validation can refuse an oversize file. */
static enum sky_pe_verdict read_all(FILE *f, uint8_t **out, size_t *length)
{
    size_t cap = 0, n = 0;
    uint8_t *buf = NULL;
    for (;;) {
        if (n == cap) {
            size_t next = cap ? cap * 2u : 65536u;
            if (next > SKY_PE_MAX_BYTES + 1u) next = SKY_PE_MAX_BYTES + 1u;
            if (next == cap) break;
            uint8_t *grown = realloc(buf, next);
            if (!grown) { free(buf); return SKY_PE_ERR_IO; }
            buf = grown;
            cap = next;
        }
        size_t got = fread(buf + n, 1, cap - n, f);
        n += got;
        if (!got) break;
    }
    if (ferror(f)) { free(buf); return SKY_PE_ERR_IO; }
    *out = buf;
    *length = n;
    return SKY_PE_OK;
}
enum sky_pe_verdict sky_pe_load_shadow(const char *path, const char *symbol, unsigned flags,
                                       struct sky_pe_module *out)
{
    if (out) memset(out, 0, sizeof(*out));
    if (!path || !out || !*path || strlen(path) >= SKY_PE_PATH_MAX) return SKY_PE_ERR_ARGUMENT;
    if (!symbol) symbol = SKY_PE_DEFAULT_ENTRY;
    FILE *f = NULL;
    enum sky_pe_verdict v = host_open(path, false, &f);
    if (v != SKY_PE_OK) return v;
    uint8_t *bytes = NULL;
    size_t length = 0;
    v = read_all(f, &bytes, &length);
    if (v == SKY_PE_OK) v = sky_pe_validate(bytes, length, symbol, flags, NULL);
    free(bytes);
    /* The admitted bytes stay write-denied (Windows) until the loader maps them. */
    if (v == SKY_PE_OK) v = host_load(path, symbol, out);
    (void)fclose(f);
    if (v != SKY_PE_OK) return v;
    memcpy(out->path, path, strlen(path) + 1);
    return SKY_PE_OK;
}
enum sky_pe_verdict sky_pe_unload_shadow(struct sky_pe_module *module, bool drain_fenced)
{
    if (!module || !module->handle) return SKY_PE_ERR_ARGUMENT;
    if (!drain_fenced) return SKY_PE_ERR_FENCE;
    enum sky_pe_verdict v = host_unload(module);
    if (v == SKY_PE_OK) memset(module, 0, sizeof(*module));
    return v;
}
