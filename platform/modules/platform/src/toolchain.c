/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: portable discovery of the canonical native C toolchain.
 *
 * Platform specifics (GCC on Linux and Windows, Apple Clang on Darwin) live here; the
 * rest of the tree consumes a neutral descriptor. */
/* realpath() is declared in <stdlib.h> only under a POSIX feature-test
 * macro. Without one, glibc still supplies it through the fortify inline,
 * which is enabled only when optimising — so the omission is invisible at
 * -O1 and up and only shows as an implicit declaration at -O0. The guard
 * must precede every include, or the first header pulled in fixes the
 * feature set before this is seen. */
#if !defined(_WIN32) && !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 700
#endif


#include "platform/toolchain.h"

#include "util/safe_alloc.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include "platform/windows_path.h"
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#if defined(__APPLE__) && !defined(ZCL_MACOS_DEPLOYMENT_TARGET)
#define ZCL_MACOS_DEPLOYMENT_TARGET "14.0"
#endif

static bool tc_copy_string(char *dst, size_t dst_cap, const char *src)
{
    if (!dst || dst_cap == 0 || !src)
        return false;
    size_t n = strlen(src);
    if (n >= dst_cap)
        return false;
    memcpy(dst, src, n + 1);
    return true;
}

#if defined(__linux__) || defined(__APPLE__) || defined(_WIN32)
static bool tc_query(platform_toolchain_query_fn query_fn, void *query_ctx,
                     const char *compiler, const char *arg,
                     char *out, size_t cap)
{
    out[0] = '\0';
    const char *const argv[] = { compiler, arg, NULL };
    if (!query_fn(query_ctx, argv, out, cap))
        return false;
#if defined(_WIN32)
    if (!memchr(out, 0, cap))
        return false;
    size_t len = strcspn(out, "\r\n");
    const char *eol = out + len;
    if (len == 0 || len == cap - 1 ||
        (*eol && strcmp(eol, "\r\n") != 0 && strcmp(eol, "\n") != 0))
        return false;
    for (size_t i = 0; i < len; i++)
        if ((unsigned char)out[i] < 32 || out[i] == 127 || out[i] == '"')
            return false;
    out[len] = '\0';
#else
    out[strcspn(out, "\r\n")] = '\0';
#endif
    return out[0] != '\0';
}

static bool tc_path_has_separator(const char *path)
{
    return path && (strchr(path, '/') || strchr(path, '\\'));
}
#endif

#if defined(__linux__) || defined(__APPLE__)
static bool tc_resolve_tool(const char *candidate, char *out, size_t cap)
{
    if (!candidate || !out || cap == 0)
        return false;
#if !defined(_WIN32)
    char canonical[PATH_MAX];
    if (!realpath(candidate, canonical))
        return false;
    candidate = canonical;
#endif
    return tc_copy_string(out, cap, candidate);
}
#endif

#if defined(__APPLE__)
static bool tc_macos_sdk_path(platform_toolchain_query_fn query_fn,
                              void *query_ctx, char *out, size_t cap)
{
    static const char *const argv[] = { "xcrun", "--show-sdk-path", NULL };
    if (!query_fn(query_ctx, argv, out, cap))
        return false;
    out[strcspn(out, "\r\n")] = '\0';
    if (out[0] == '\0')
        return false;
    /* Accept only absolute paths. */
    if (out[0] != '/')
        return false;
    return true;
}

static bool tc_macos_sdk_file(const char *sdk, const char *name,
                              char *out, size_t cap)
{
    int n = snprintf(out, cap, "%s/usr/lib/%s", sdk, name);
    return n > 0 && (size_t)n < cap && access(out, F_OK) == 0;
}
#endif

bool platform_toolchain_canonical_target(char *out, size_t cap)
{
    if (!out || cap == 0)
        return false;
#if defined(__linux__)
    return tc_copy_string(out, cap, "linux-x86_64-v3");
#elif defined(__APPLE__)
#if defined(__arm64__) || defined(__aarch64__)
    return tc_copy_string(out, cap, "darwin-arm64");
#elif defined(__x86_64__)
    return tc_copy_string(out, cap, "darwin-x86_64");
#else
    return tc_copy_string(out, cap, "darwin");
#endif
#elif defined(_WIN32)
#if defined(_M_X64) || defined(__x86_64__)
    return tc_copy_string(out, cap, "windows-x86_64");
#else
    return tc_copy_string(out, cap, "windows");
#endif
#else
    return tc_copy_string(out, cap, "unknown");
#endif
}

const char *platform_toolchain_canonical_target_string(void)
{
    static _Thread_local char buf[ZCL_TOOLCHAIN_TARGET_SIZE];
    if (!platform_toolchain_canonical_target(buf, sizeof(buf)))
        return "unknown";
    return buf;
}

bool platform_toolchain_architecture_flag(char *out, size_t cap)
{
    if (!out || cap == 0)
        return false;
    out[0] = '\0';
#if defined(__linux__)
    return tc_copy_string(out, cap, "-march=x86-64-v3");
#elif defined(__APPLE__)
#if defined(__arm64__) || defined(__aarch64__)
    return tc_copy_string(out, cap, "-march=armv8-a");
#elif defined(__x86_64__)
    return tc_copy_string(out, cap, "-march=x86-64");
#else
    return true;
#endif
#else
    return true;
#endif
}

bool platform_toolchain_commons_architecture_flag(char *out, size_t cap)
{
    if (!out || cap == 0)
        return false;
    out[0] = '\0';
#if defined(__linux__)
    return tc_copy_string(out, cap, "-march=x86-64 -mtune=generic");
#elif defined(__APPLE__)
#if defined(__arm64__) || defined(__aarch64__)
    return tc_copy_string(out, cap, "-march=armv8-a");
#elif defined(__x86_64__)
    return tc_copy_string(out, cap, "-march=x86-64");
#else
    return true;
#endif
#else
    return true;
#endif
}

bool platform_toolchain_commons_deployment_flag(char *out, size_t cap)
{
    if (!out || cap == 0)
        return false;
    out[0] = '\0';
#if defined(__APPLE__)
    int n = snprintf(out, cap, "-mmacosx-version-min=%s",
                     ZCL_MACOS_DEPLOYMENT_TARGET);
    return n > 0 && (size_t)n < cap;
#else
    return true;
#endif
}

const char *platform_toolchain_commons_feature_macros(void)
{
#if defined(__APPLE__)
    return "-D_DARWIN_C_SOURCE";
#else
    return "";
#endif
}

const struct platform_toolchain_commons_gc *platform_toolchain_commons_gc(void)
{
#if defined(__linux__)
    static const struct platform_toolchain_commons_gc policy = {
        .compile_flags = {"-ffunction-sections", "-fdata-sections"},
        .compile_count = 2u, .link_flag = "-Wl,--gc-sections",
        .identity = "gc=elf2",
        /* Explicit bounds prevent GNU start/stop synthesis from rooting all
         * LLVM ASan records. Each record remains associated with its global's
         * COMDAT group. Other registration sections retain normal semantics. */
        .sanitizer_metadata_script =
            "SECTIONS { asan_globals : {\n"
            "__start_asan_globals = .;\n"
            "*(asan_globals)\n"
            "__stop_asan_globals = .;\n"
            "} }\nINSERT AFTER .data;\n",
    };
    return &policy;
#elif defined(__APPLE__)
    static const struct platform_toolchain_commons_gc policy = {
        .compile_flags = {"-fno-common", NULL},
        .compile_count = 1u, .link_flag = "-Wl,-dead_strip",
        .identity = "gc=macho1",
    };
    return &policy;
#else
    return NULL;
#endif
}

const char *platform_toolchain_commons_flags_quick(void)
{
    static _Thread_local char buf[256];
    char arch[128];
    char deployment[64];
    if (!platform_toolchain_commons_architecture_flag(arch, sizeof(arch)))
        arch[0] = '\0';
    if (!platform_toolchain_commons_deployment_flag(
            deployment, sizeof(deployment)))
        deployment[0] = '\0';
#if defined(__linux__)
    /* The policy marker binds the fixed compile/link change without widening
     * the receipt's 255-byte flags field or changing its wire grammar. */
    (void)snprintf(buf, sizeof(buf),
                   "-std=c23 -O1 -march=x86-64 -mtune=generic "
                   "-fno-omit-frame-pointer -D_POSIX_C_SOURCE=200809L "
                   "-ffile-prefix-map=SOURCE=. -c;%s",
                   platform_toolchain_commons_gc()->identity);
#elif defined(__APPLE__)
    (void)snprintf(buf, sizeof(buf),
                   "-std=c23 -O1 %s %s "
                   "-fno-omit-frame-pointer "
                   "-D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE "
                   "-ffile-prefix-map=SOURCE=. -c;%s",
                   arch[0] ? arch : "", deployment,
                   platform_toolchain_commons_gc()->identity);
#else
    buf[0] = '\0';
#endif
    return buf;
}

const char *platform_toolchain_commons_flags_standard_base(void)
{
    static _Thread_local char buf[256];
    char arch[128];
    char deployment[64];
    if (!platform_toolchain_commons_architecture_flag(arch, sizeof(arch)))
        arch[0] = '\0';
    if (!platform_toolchain_commons_deployment_flag(
            deployment, sizeof(deployment)))
        deployment[0] = '\0';
#if defined(__linux__)
    (void)snprintf(buf, sizeof(buf),
                   "-std=c23 -O1 -march=x86-64 -mtune=generic "
                   "-fno-omit-frame-pointer -D_POSIX_C_SOURCE=200809L "
                   "-ffile-prefix-map=SOURCE=. -Wall -Wextra -Werror;%s",
                   platform_toolchain_commons_gc()->identity);
#elif defined(__APPLE__)
    (void)snprintf(buf, sizeof(buf),
                   "-std=c23 -O1 %s %s "
                   "-fno-omit-frame-pointer "
                   "-D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE "
                   "-ffile-prefix-map=SOURCE=. -Wall -Wextra -Werror;%s",
                   arch[0] ? arch : "", deployment,
                   platform_toolchain_commons_gc()->identity);
#else
    buf[0] = '\0';
#endif
    return buf;
}

const char *platform_toolchain_commons_flags_standard(void)
{
    static _Thread_local char buf[320];
#if defined(__APPLE__)
    (void)snprintf(buf, sizeof(buf),
                   "%s;asan,ubsan=clean;sanitizer_pie=off;sanitizer_aslr=on",
                   platform_toolchain_commons_flags_standard_base());
#else
    (void)snprintf(buf, sizeof(buf),
                   "%s;asan,ubsan=clean;sanitizer_pie=off;sanitizer_aslr=off",
                   platform_toolchain_commons_flags_standard_base());
#endif
    return buf;
}

const char *platform_toolchain_archive_flags(void)
{
#if defined(__linux__)
    return "rcsD";
#elif defined(__APPLE__)
    return "rcs";
#else
    return "rcs";
#endif
}

bool platform_toolchain_prepare_archive_objects(const char *const paths[],
                                                size_t count)
{
#if defined(__APPLE__)
    for (size_t i = 0; i < count; i++) {
        if (!paths[i])
            return false;
        struct timespec times[2] = {{0, 0}, {0, 0}};
        if (utimensat(AT_FDCWD, paths[i], times, 0) != 0)
            return false;
    }
#else
    (void)paths;
    (void)count;
#endif
    return true;
}

#if defined(__APPLE__)
/* Reads the decimal member size in hdr[48..57]; false on malformed or
 * overflowing text. */
static bool tc_archive_parse_member_size(const char *hdr,
                                         unsigned long long *member_size)
{
    bool saw_digit = false;
    bool saw_padding = false;
    for (size_t i = 0; i < 10; i++) {
        unsigned char ch = (unsigned char)hdr[48 + i];
        if (ch >= '0' && ch <= '9' && !saw_padding) {
            unsigned digit = (unsigned)(ch - '0');
            if (*member_size > (ULLONG_MAX - digit) / 10)
                return false;
            *member_size = *member_size * 10 + digit;
            saw_digit = true;
        } else if (ch == ' ' && saw_digit) {
            saw_padding = true;
        } else {
            return false;
        }
    }
    return true;
}

/* Normalizes the header of the member at *off and advances *off past its
 * payload and pad byte. False on a malformed or truncated member. */
static bool tc_normalize_archive_member(char *buf, ssize_t total, off_t *off)
{
    if (total - *off < 60)
        return false;
    char *hdr = buf + *off;
    if (hdr[58] != '`' || hdr[59] != '\n')
        return false;
    unsigned long long member_size = 0;
    if (!tc_archive_parse_member_size(hdr, &member_size))
        return false;
    *off += 60;
    if (member_size > (unsigned long long)(total - *off))
        return false;
    /* date field starts at offset 16 and is 12 bytes. */
    memset(hdr + 16, ' ', 12);
    hdr[16] = '0';
    memcpy(hdr + 40, "100644  ", 8);
    off_t payload_size = (off_t)member_size;
    *off += payload_size;
    if (payload_size % 2 != 0) {
        if (*off >= total)
            return false;
        (*off)++;
    }
    return true;
}

/* Rewinds fd to the start and writes the buffer back over the original. */
static bool tc_normalize_write_image(int fd, char *buf, ssize_t total)
{
    if (lseek(fd, 0, SEEK_SET) != 0)
        return false;
    off_t written = 0;
    while (written < total) {
        ssize_t w = write(fd, buf + written, (size_t)(total - written));
        if (w <= 0)
            return false;
        written += w;
    }
    return true;
}
#endif

bool platform_toolchain_normalize_archive(const char *path)
{
#if defined(__APPLE__)
    if (!path)
        return false;
    int fd = open(path, O_RDWR);
    if (fd < 0)
        return false;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return false;
    }
    static const char magic[] = "!<arch>\n";
    if (st.st_size < (off_t)(sizeof(magic) - 1)) {
        close(fd);
        return false;
    }
    char *buf = zcl_malloc((size_t)st.st_size, "archive-normalize");
    if (!buf) {
        close(fd);
        return false;
    }
    ssize_t total = 0;
    while (total < st.st_size) {
        ssize_t got = read(fd, buf + total, (size_t)(st.st_size - total));
        if (got <= 0) {
            free(buf);
            close(fd);
            return false;
        }
        total += got;
    }
    if ((size_t)total < sizeof(magic) - 1 ||
        memcmp(buf, magic, sizeof(magic) - 1) != 0) {
        free(buf);
        close(fd);
        return false;
    }
    /* Zero the 12-byte modification-time field and normalize the 8-byte
     * mode field in every member header. Apple ar otherwise copies the mode
     * from its input object, so a read-only cached object and an identical
     * freshly compiled object produce different archive bytes.
     * Header layout: name[16] date[12] uid[6] gid[6] mode[8] size[10] `\n[2]. */
    off_t off = (off_t)(sizeof(magic) - 1);
    while (off < total) {
        if (!tc_normalize_archive_member(buf, total, &off)) {
            free(buf);
            close(fd);
            return false;
        }
    }
    if (!tc_normalize_write_image(fd, buf, total)) {
        free(buf);
        close(fd);
        return false;
    }
    free(buf);
    close(fd);
    return true;
#else
    (void)path;
    return true;
#endif
}

const char *platform_toolchain_linker_group_start(void)
{
#if defined(__linux__)
    return "-Wl,--start-group";
#else
    return NULL;
#endif
}

const char *platform_toolchain_linker_group_end(void)
{
#if defined(__linux__)
    return "-Wl,--end-group";
#else
    return NULL;
#endif
}

#if defined(__linux__)
/* Link-dimension tools whose bytes can alter linked output: the driver's
 * link wrapper, the LTO codegen backend (links under -flto run it), and
 * the linker itself. A probe that fails, or a bare-name answer the ld
 * fallback cannot resolve, refuses the capture — a linker fact is never
 * silently dropped from the identity. */
static bool tc_capture_link_files(platform_toolchain_query_fn query_fn,
                                  void *query_ctx, const char *compiler,
                                  struct platform_toolchain_descriptor *out)
{
    static const char *const link_args[ZCL_TOOLCHAIN_LINK_COUNT] = {
        "-print-prog-name=collect2",
        "-print-prog-name=lto1",
        "-print-prog-name=ld",
    };
    for (size_t i = 0; i < ZCL_TOOLCHAIN_LINK_COUNT; i++) {
        if (!tc_query(query_fn, query_ctx, compiler, link_args[i],
                      out->link_files[i], sizeof(out->link_files[i])))
            return false;
        if (!tc_path_has_separator(out->link_files[i])) {
            if (i != ZCL_TOOLCHAIN_LINK_COUNT - 1 ||
                !tc_resolve_tool("/usr/bin/ld", out->link_files[i],
                                 sizeof(out->link_files[i])))
                return false;
        }
    }
    out->link_file_count = ZCL_TOOLCHAIN_LINK_COUNT;
    return true;
}
#elif defined(__APPLE__)
/* Apple Clang links by exec'ing ld directly: no collect2 wrapper and no
 * separate LTO backend (libLTO lives inside the clang backend already
 * captured as compiler_backend). The linker alone is the link dimension. */
static bool tc_capture_link_files(platform_toolchain_query_fn query_fn,
                                  void *query_ctx, const char *compiler,
                                  struct platform_toolchain_descriptor *out)
{
    if (!tc_query(query_fn, query_ctx, compiler, "-print-prog-name=ld",
                  out->link_files[0], sizeof(out->link_files[0])) ||
        !tc_path_has_separator(out->link_files[0]))
        return false;
    out->link_file_count = 1;
    return true;
}
#endif

#if defined(__linux__)
static bool tc_capture_runtime_files(platform_toolchain_query_fn query_fn,
                                     void *query_ctx, const char *compiler,
                                     struct platform_toolchain_descriptor *out)
{
    static const char *const sysroot_args[ZCL_TOOLCHAIN_SYSROOT_COUNT] = {
        "-print-file-name=crt1.o",
        "-print-file-name=crti.o",
        "-print-file-name=crtn.o",
    };
    for (size_t i = 0; i < ZCL_TOOLCHAIN_SYSROOT_COUNT; i++) {
        if (!tc_query(query_fn, query_ctx, compiler, sysroot_args[i],
                      out->sysroot_files[i],
                      sizeof(out->sysroot_files[i])) ||
            !tc_path_has_separator(out->sysroot_files[i]))
            return false;
    }

    static const char *const abi_args[ZCL_TOOLCHAIN_ABI_COUNT] = {
        "-print-libgcc-file-name",
        "-print-file-name=crtbegin.o",
        "-print-file-name=libc.so.6",
    };
    for (size_t i = 0; i < ZCL_TOOLCHAIN_ABI_COUNT; i++) {
        if (!tc_query(query_fn, query_ctx, compiler, abi_args[i],
                      out->abi_files[i], sizeof(out->abi_files[i])) ||
            !tc_path_has_separator(out->abi_files[i]))
            return false;
    }
    return true;
}
#elif defined(__APPLE__)
static bool tc_capture_runtime_files(platform_toolchain_query_fn query_fn,
                                     void *query_ctx, const char *compiler,
                                     struct platform_toolchain_descriptor *out)
{
    char sdk[PATH_MAX];
    if (!tc_macos_sdk_path(query_fn, query_ctx, sdk, sizeof(sdk)))
        return false;

    static const char *const sysroot_names[ZCL_TOOLCHAIN_SYSROOT_COUNT] = {
        "crt1.o", "dylib1.o", "bundle1.o",
    };
    for (size_t i = 0; i < ZCL_TOOLCHAIN_SYSROOT_COUNT; i++) {
        if (!tc_macos_sdk_file(sdk, sysroot_names[i],
                               out->sysroot_files[i],
                               sizeof(out->sysroot_files[i])))
            return false;
    }

    /* ABI/runtime: compiler runtime from the driver, plus SDK text-based stubs
     * that pin the libc/libc++ interface this binary was linked against. */
    if (!tc_query(query_fn, query_ctx, compiler, "-print-libgcc-file-name",
                  out->abi_files[0], sizeof(out->abi_files[0])) ||
        !tc_path_has_separator(out->abi_files[0]))
        return false;
    static const char *const abi_sdk_names[ZCL_TOOLCHAIN_ABI_COUNT - 1] = {
        "libSystem.tbd", "libc++.tbd",
    };
    for (size_t i = 0; i < ZCL_TOOLCHAIN_ABI_COUNT - 1; i++) {
        if (!tc_macos_sdk_file(sdk, abi_sdk_names[i],
                               out->abi_files[i + 1],
                               sizeof(out->abi_files[i + 1])))
            return false;
    }
    return true;
}
#endif

#if defined(__linux__)
static bool tc_capture_descriptor_linux(
    platform_toolchain_query_fn query_fn,
    void *query_ctx,
    struct platform_toolchain_descriptor *out)
{
    const char *compiler = "/usr/bin/cc";
    if (!tc_resolve_tool(compiler, out->compiler_driver,
                         sizeof(out->compiler_driver)))
        return false;

    if (!tc_query(query_fn, query_ctx, compiler,
                  "-print-prog-name=cc1", out->compiler_backend,
                  sizeof(out->compiler_backend)) ||
        !tc_path_has_separator(out->compiler_backend))
        return false;

    if (!tc_query(query_fn, query_ctx, compiler,
                  "-print-prog-name=as", out->assembler,
                  sizeof(out->assembler)))
        return false;
    if (!tc_path_has_separator(out->assembler)) {
        if (!tc_resolve_tool("/usr/bin/as", out->assembler,
                             sizeof(out->assembler)))
            return false;
    }

    if (!tc_capture_runtime_files(query_fn, query_ctx, compiler, out))
        return false;

    if (!tc_capture_link_files(query_fn, query_ctx, compiler, out))
        return false;

    if (!tc_query(query_fn, query_ctx, compiler, "-dumpmachine",
                  out->host_triple, sizeof(out->host_triple)))
        return false;
    if (!tc_query(query_fn, query_ctx, compiler, "-dumpfullversion",
                  out->full_version, sizeof(out->full_version)))
        return false;
    if (!tc_query(query_fn, query_ctx, compiler, "-dumpversion",
                  out->short_version, sizeof(out->short_version)))
        return false;

    return true;
}
#elif defined(__APPLE__)
static bool tc_capture_descriptor_apple(
    platform_toolchain_query_fn query_fn,
    void *query_ctx,
    struct platform_toolchain_descriptor *out)
{
    const char *compiler = "/usr/bin/cc";
    if (!tc_copy_string(out->platform_contract,
                        sizeof(out->platform_contract),
                        "macos-min=" ZCL_MACOS_DEPLOYMENT_TARGET))
        return false;
    if (!tc_resolve_tool(compiler, out->compiler_driver,
                         sizeof(out->compiler_driver)))
        return false;

    /* Apple Clang is integrated; the "backend" is the clang binary itself. */
    if (!tc_query(query_fn, query_ctx, compiler, "-print-prog-name=clang",
                  out->compiler_backend, sizeof(out->compiler_backend)) ||
        !tc_path_has_separator(out->compiler_backend))
        return false;

    if (!tc_query(query_fn, query_ctx, compiler, "-print-prog-name=as",
                  out->assembler, sizeof(out->assembler)) ||
        !tc_path_has_separator(out->assembler))
        return false;

    if (!tc_capture_link_files(query_fn, query_ctx, compiler, out))
        return false;

    if (!tc_capture_runtime_files(query_fn, query_ctx, compiler, out))
        return false;

    if (!tc_query(query_fn, query_ctx, compiler, "-dumpmachine",
                  out->host_triple, sizeof(out->host_triple)))
        return false;

    /* Apple Clang does not support -dumpfullversion.  Use the same version
     * string for both slots; the short version still distinguishes releases. */
    if (!tc_query(query_fn, query_ctx, compiler, "--version",
                  out->full_version, sizeof(out->full_version)))
        return false;
    if (!tc_query(query_fn, query_ctx, compiler, "-dumpversion",
                  out->short_version, sizeof(out->short_version)))
        return false;

    return true;
}
#endif

#if defined(_WIN32)
static bool tc_windows_executable_name(const char *name,
                                      wchar_t out[ZCL_TOOLCHAIN_PATH_SIZE])
{
    out[0] = L'\0';
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, -1,
                                out, ZCL_TOOLCHAIN_PATH_SIZE);
    if (n <= 1)
        return false;
    if (n >= 5 && _wcsicmp(out + n - 5, L".exe") == 0)
        return true;
    if (n + 4 > ZCL_TOOLCHAIN_PATH_SIZE)
        return false;
    wmemcpy(out + n - 1, L".exe", 5);
    return true;
}

static DWORD tc_windows_search(const wchar_t *name, const wchar_t *driver_dir,
                               wchar_t out[ZCL_TOOLCHAIN_PATH_SIZE])
{
    out[0] = L'\0';
    DWORD n = 0;
    if (driver_dir)
        n = SearchPathW(driver_dir, name, NULL, ZCL_TOOLCHAIN_PATH_SIZE, out, NULL);
    if (n)
        return n;

    /* Restrict bare names to PATH. A compiler in the current directory or
     * beside the node takes precedence only if explicitly listed in PATH. */
    wchar_t path[32768];
    n = GetEnvironmentVariableW(L"PATH", path, (DWORD)(sizeof(path) / sizeof(*path)));
    if (!n || n >= sizeof(path) / sizeof(*path))
        return 0;
    return SearchPathW(path, name, NULL, ZCL_TOOLCHAIN_PATH_SIZE, out, NULL);
}

static bool tc_windows_resolve(const char *candidate, const wchar_t *driver_dir,
                               char *out, size_t cap, wchar_t **leaf,
                               wchar_t full[ZCL_TOOLCHAIN_PATH_SIZE])
{
    out[0] = '\0';
    *leaf = NULL;
    full[0] = L'\0';
    wchar_t name[ZCL_TOOLCHAIN_PATH_SIZE], found[ZCL_TOOLCHAIN_PATH_SIZE];
    if (!tc_windows_executable_name(candidate, name))
        return false;
    const wchar_t *path = name;
    if (!tc_path_has_separator(candidate) && !strchr(candidate, ':')) {
        DWORD n = tc_windows_search(name, driver_dir, found);
        if (!n || n >= ZCL_TOOLCHAIN_PATH_SIZE)
            return false;
        path = found;
    }
    DWORD binary_type = 0;
    DWORD n = GetFullPathNameW(path, ZCL_TOOLCHAIN_PATH_SIZE, full, leaf);
    return n > 0 && n < ZCL_TOOLCHAIN_PATH_SIZE && *leaf &&
           GetBinaryTypeW(full, &binary_type) &&
           (binary_type == SCS_32BIT_BINARY || binary_type == SCS_64BIT_BINARY) &&
           platform_windows_copy_utf8(full, out, cap);
}

static bool tc_windows_component(platform_toolchain_query_fn query_fn,
                                 void *ctx, const char *driver,
                                 const wchar_t *driver_dir, const char *arg,
                                 const wchar_t *required_leaf, char *out)
{
    out[0] = '\0';
    char answer[ZCL_TOOLCHAIN_PATH_SIZE];
    wchar_t full[ZCL_TOOLCHAIN_PATH_SIZE], *leaf;
    return tc_query(query_fn, ctx, driver, arg, answer, sizeof(answer)) &&
           tc_windows_resolve(answer, driver_dir, out, ZCL_TOOLCHAIN_PATH_SIZE,
                              &leaf, full) &&
           (!required_leaf || _wcsicmp(leaf, required_leaf) == 0);
}

static bool tc_windows_gcc_backend(platform_toolchain_query_fn query_fn,
                                    void *ctx, const char *backend)
{
    /* An integrated frontend can print a bare cc1 or be renamed to cc1.exe.
     * Ask the resolved frontend to emit assembly for empty stdin, with the
     * GCC identity directive. No source or object needs to be written. */
    const char *const argv[] = { backend, "-quiet", "-fident", "-o", "-", "-", NULL };
    char assembly[1024] = {0};
    return query_fn(ctx, argv, assembly, sizeof(assembly)) &&
           memchr(assembly, 0, sizeof(assembly)) &&
           strstr(assembly, "\t.ident\t\"GCC: ") != NULL;
}

static bool tc_windows_version(const char *version)
{
    const char *digits = "0123456789";
    for (;;) {
        size_t n = strspn(version, digits);
        if (!n)
            return false;
        version += n;
        if (*version != '.')
            return *version == '\0';
        version++;
    }
}

static bool tc_capture_descriptor_windows(platform_toolchain_query_fn query_fn,
                                           void *ctx,
                                           struct platform_toolchain_descriptor *out)
{
    wchar_t driver_dir[ZCL_TOOLCHAIN_PATH_SIZE], *leaf;
    if (!tc_windows_resolve("gcc", NULL, out->compiler_driver,
                            sizeof(out->compiler_driver), &leaf, driver_dir))
        return false;
    *leaf = L'\0';
    const char *driver = out->compiler_driver;
    if (!tc_windows_component(query_fn, ctx, driver, driver_dir,
                               "-print-prog-name=cc1", L"cc1.exe", out->compiler_backend) ||
        !tc_windows_component(query_fn, ctx, driver, driver_dir,
                               "-print-prog-name=as", NULL, out->assembler) ||
        !tc_windows_gcc_backend(query_fn, ctx, out->compiler_backend))
        return false;

    return tc_query(query_fn, ctx, driver, "-dumpmachine",
                    out->host_triple, sizeof(out->host_triple)) &&
           strspn(out->host_triple, "abcdefghijklmnopqrstuvwxyz"
                  "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.") == strlen(out->host_triple) &&
           tc_query(query_fn, ctx, driver, "-dumpfullversion",
                    out->full_version, sizeof(out->full_version)) &&
           tc_windows_version(out->full_version) &&
           tc_query(query_fn, ctx, driver, "-dumpversion",
                    out->short_version, sizeof(out->short_version)) &&
           tc_windows_version(out->short_version);
}
#endif

bool platform_toolchain_capture_descriptor(
    platform_toolchain_query_fn query_fn,
    void *query_ctx,
    struct platform_toolchain_descriptor *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));

    if (!query_fn || !platform_toolchain_canonical_target(
            out->target, sizeof(out->target)))
        return false;

#if defined(__linux__)
    return tc_capture_descriptor_linux(query_fn, query_ctx, out);
#elif defined(__APPLE__)
    return tc_capture_descriptor_apple(query_fn, query_ctx, out);
#elif defined(_WIN32)
    return tc_capture_descriptor_windows(query_fn, query_ctx, out);
#else
    (void)query_fn;
    (void)query_ctx;
    return false;
#endif
}
