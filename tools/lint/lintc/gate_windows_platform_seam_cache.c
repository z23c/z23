/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: MinGW worker sweep and per-TU cache for clean seam compiles.
 * The compiler sweep owns the verdict when cache verification fails. */

#define _XOPEN_SOURCE 700
#include "lintc_storage.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <regex.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "base/hex.h"
#include "platform/time_compat.h"
#include "lintc.h"
#include "lintc_read_regular.h"
#include "lintc_scan.h"
#include "lintc_text.h"
#include "zsha256/zsha256.h"
#include "gate_windows_platform_seam_cache.h"

#define WPS_CACHE_VERSION "tu-result-cache/v4/windows-platform-seam"
#define WPS_ENTRY_VERSION "tu-result-cache-entry/v4/windows-platform-seam"
enum { WPS_CACHE_OUTPUT = 65536 };

static void wps_hash_field(zsha256_ctx *hash, const char *field)
{
    zsha256_update(hash, (const uint8_t *)field, strlen(field) + 1);
}

static void wps_hash_finish(zsha256_ctx *hash, char out[WCS_SHA])
{
    uint8_t bytes[ZSHA256_DIGEST_LEN];
    zsha256_final(hash, bytes);
    zcl_hex_encode(bytes, sizeof bytes, out);
}

static int wps_hash_file(zsha256_ctx *hash, const char *path)
{
    char real[PATH_MAX], sha[WCS_SHA];
    if (!realpath(path, real) || wcs_sha_file(real, sha) || strlen(sha) != 64)
        return -1;
    wps_hash_field(hash, sha);
    return 0;
}

static int wps_cc_path(const char *cc, char out[WCS_PATH])
{
    if (strchr(cc, '/'))
        return wcs_copy(out, WCS_PATH, cc);
    const char *p = getenv("PATH");
    if (!p)
        return -1;
    for (;;) {
        size_t len = strcspn(p, ":");
        struct stat st;
        if (ovf(snprintf(out, WCS_PATH, "%.*s/%s", (int)(len ? len : 1),
                         len ? p : ".", cc), WCS_PATH))
            return -1;
        if (!stat(out, &st) && S_ISREG(st.st_mode) && !access(out, X_OK))
            return 0;
        if (!p[len])
            return -1;
        p += len + 1;
    }
}

static int wps_cache_env(zsha256_ctx *hash)
{
    static const char *const disable[] = {
        "ZCL_NO_TU_CACHE", "ZCC_DISABLE",
    };
    static const char *const unsupported[] = {
        "DEPENDENCIES_OUTPUT", "SUNPRO_DEPENDENCIES", "GCC_EXEC_PREFIX",
        "COMPILER_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
    };
    static const char *const bound[] = {
        "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH",
        "LC_ALL", "LC_MESSAGES", "LC_CTYPE", "LANG", "LANGUAGE",
        "SOURCE_DATE_EPOCH", "GCC_COMPARE_DEBUG", "GCC_COLORS",
    };
    for (size_t i = 0; i < sizeof disable / sizeof *disable; i++)
        if (!strcmp(env_or(disable[i], ""), "1"))
            return -1;
    if (!strcmp(env_or("ZCL_LINT_TU_CACHE", ""), "0"))
        return -1;
    for (size_t i = 0; i < sizeof unsupported / sizeof *unsupported; i++)
        if (getenv(unsupported[i]))
            return -1;
    for (size_t i = 0; i < sizeof bound / sizeof *bound; i++) {
        const char *value = getenv(bound[i]);
        wps_hash_field(hash, value ? "set" : "unset");
        wps_hash_field(hash, value ? value : "");
    }
    return 0;
}

static int wps_note_external_root(struct wps_cache *cache, const char *path)
{
    size_t n = strlen(path) + 1;
    if (n <= 2)
        return -1;
    for (size_t i = 0; i < cache->external_used;) {
        const char *root = cache->external_roots + i;
        size_t len = strlen(root);
        if (!strncmp(path, root, len) && (!path[len] || path[len] == '/'))
            return 0;
        i += len + 1;
    }
    if (n > sizeof cache->external_roots - cache->external_used)
        return -1;
    memcpy(cache->external_roots + cache->external_used, path, n);
    cache->external_used += n;
    return 0;
}

static int wps_layout_dir(struct wps_cache *cache, zsha256_ctx *hash,
                           const char *path, unsigned depth);

/* GCC can canonicalize a system header through a symlink before resolving
 * its quoted includes. Walk the target's directory for shadowing as well. */
static int wps_layout_link(struct wps_cache *cache, zsha256_ctx *hash,
                            const char *path, struct stat *st)
{
    char link[WCS_PATH], real[PATH_MAX];
    ssize_t n = readlink(path, link, sizeof link - 1);
    if (n < 0 || (size_t)n == sizeof link - 1 || stat(path, st))
        return -1;
    link[n] = '\0';
    wps_hash_field(hash, "link");
    wps_hash_field(hash, link);
    if (path[0] != '/')
        return 0;
    if (!realpath(path, real))
        return -1;
    if (S_ISREG(st->st_mode))
        *strrchr(real, '/') = '\0';
    return real[0] ? wps_note_external_root(cache, real) : -1;
}

/* Hash all names in effective search directories, including extensionless
 * headers and negative __has_include changes. Record the symlink spelling
 * and walk through directory aliases to see names reachable through them. */
static int wps_layout_child(struct wps_cache *cache, zsha256_ctx *hash,
                            const char *dir, const struct dirent *entry,
                            unsigned depth)
{
    const char *name = entry->d_name;
    char path[WCS_PATH];
    struct stat st = {0};
    int typed = 0;
#if defined(_DIRENT_HAVE_D_TYPE) && defined(DT_DIR) && defined(DT_REG)
    if (entry->d_type == DT_DIR) {
        st.st_mode = S_IFDIR;
        typed = 1;
    } else if (entry->d_type == DT_REG) {
        st.st_mode = S_IFREG;
        typed = 1;
    }
#endif
    if (ovf(snprintf(path, sizeof path, "%s/%s", dir, name), sizeof path) ||
        (!typed && lstat(path, &st)))
        return -1;
    wps_hash_field(hash, name);
    if (S_ISLNK(st.st_mode) && wps_layout_link(cache, hash, path, &st))
        return -1;
    /* GCC can choose either a .gch file or a candidate inside a .gch
     * directory without listing the PCH inputs in a normal depfile. */
    size_t n = strlen(name);
    if (n >= 4 && !strcmp(name + n - 4, ".gch"))
        return -1;
    if (S_ISDIR(st.st_mode))
        return wps_layout_dir(cache, hash, path, depth + 1);
    if (!S_ISREG(st.st_mode))
        return -1;
    wps_hash_field(hash, "file");
    return 0;
}

static int wps_layout_dir(struct wps_cache *cache, zsha256_ctx *hash,
                           const char *path, unsigned depth)
{
    struct dirent **names;
    int n = depth <= 32 ? lint_scan_names(path, &names) : -1;
    if (n < 0)
        return -1;
    wps_hash_field(hash, "directory");
    int bad = 0;
    for (int i = 0; i < n; i++) {
        const char *name = names[i]->d_name;
        if (!bad && strcmp(name, ".") && strcmp(name, ".."))
            bad = wps_layout_child(cache, hash, path, names[i], depth);
        free(names[i]);
    }
    free(names);
    wps_hash_field(hash, "end-directory");
    return bad;
}

static int wps_external_layouts(struct wps_cache *cache, zsha256_ctx *hash)
{
    for (size_t i = 0; i < cache->external_used;) {
        const char *root = cache->external_roots + i;
        wps_hash_field(hash, root);
        if (wps_layout_dir(cache, hash, root, 0))
            return -1;
        i += strlen(root) + 1;
    }
    return 0;
}

static int wps_layout_search_root(struct wps_cache *cache, zsha256_ctx *hash,
                                  const char *path)
{
    if (path[0] != '/')
        return wps_layout_dir(cache, hash, path, 0);
    char real[PATH_MAX];
    if (!realpath(path, real) || !strcmp(real, "/"))
        return -1;
    return wps_note_external_root(cache, path) || wps_note_external_root(cache, real);
}

static int wps_search_layout(struct wps_cache *cache, zsha256_ctx *hash,
                             char *output)
{
    char *start = strstr(output, "#include <...> search starts here:\n");
    if (!start)
        return -1;
    start = strchr(start, '\n') + 1;
    for (char *line = start, *end; (end = strchr(line, '\n')); line = end + 1) {
        *end = '\0';
        if (!strcmp(line, "End of search list."))
            return wps_external_layouts(cache, hash);
        if (line[0] != ' ' || !line[1])
            return -1;
        wps_hash_field(hash, line + 1);
        if (wps_layout_search_root(cache, hash, line + 1))
            return -1;
    }
    return -1;
}

static int wps_native_compiler(const char *path)
{
    char real[PATH_MAX];
    FILE *f = realpath(path, real) ? lintc_read_regular(real) : NULL;
    if (!f)
        return 0;
    unsigned char magic[4];
    size_t n = fread(magic, 1, sizeof magic, f);
    fclose(f);
    if (n != sizeof magic)
        return 0;
    return !memcmp(magic, "\177ELF", 4) ||
           !memcmp(magic, "\317\372\355\376", 4) ||
           !memcmp(magic, "\312\376\272\276", 4);
}

static int wps_compiler_identity(zsha256_ctx *hash, const char *cc,
                                  wps_cache_probe_fn probe)
{
    char ccpath[WCS_PATH], output[WCS_PATH];
    int status = 0;
    char *frontend[] = {(char *)cc, "-print-prog-name=cc1", NULL};
    wps_hash_field(hash, cc);
    if (wps_cc_path(cc, ccpath) || !wps_native_compiler(ccpath) ||
        wps_hash_file(hash, ccpath) ||
        probe(frontend, 0, output, sizeof output, &status) || status)
        return -1;
    char *end = strchr(output, '\n');
    if (!end || end[1])
        return -1;
    *end = '\0';
    return output[0] == '/' ? wps_hash_file(hash, output) : -1;
}

static int wps_toolchain(struct wps_cache *cache, zsha256_ctx *hash,
                          const char *cc, char *const flags[],
                          wps_cache_probe_fn probe)
{
    char output[WPS_CACHE_OUTPUT];
    int status = 0;
    if (wps_compiler_identity(hash, cc, probe))
        return -1;
    char *argv[256] = {(char *)cc, "-E", "-v", "-x", "c"};
    size_t n = 5;
    for (size_t i = 0; flags[i]; i++) {
        wps_hash_field(hash, flags[i]);
        if (strncmp(flags[i], "-I", 2) && strncmp(flags[i], "-D", 2) &&
            strcmp(flags[i], "-std=c2x") && strcmp(flags[i], "-fsyntax-only"))
            return -1;
        argv[n++] = flags[i];
    }
    argv[n] = "/dev/null";
    static const char builtin[] = "Using built-in specs.\n";
    if (probe(argv, 0, output, sizeof output, &status) || status ||
        strncmp(output, builtin, sizeof builtin - 1))
        return -1;
    return wps_search_layout(cache, hash, output);
}

static int wps_policy(zsha256_ctx *hash)
{
    static const char *const files[] = {
        "tools/lint/lintc/gate_windows_platform_seam.c",
        "tools/lint/lintc/gate_windows_platform_seam_cache.c",
        "tools/lint/lintc/gate_windows_platform_seam_cache.h",
        "tools/lint/lintc/gate_windows_cross_syntax_digest.c",
        "tools/lint/lintc/gate_windows_cross_syntax_priv.h",
    };
    if (wps_hash_file(hash, "Makefile") || wps_hash_file(hash, WPS_BASE))
        return -1;
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        struct stat st;
        if (lstat(files[i], &st) && errno == ENOENT)
            wps_hash_field(hash, "absent");
        else if (wps_hash_file(hash, files[i]))
            return -1;
    }
    return 0;
}

static int wps_cache_directory(void)
{
    char path[WCS_PATH];
    const char *base = env_or("ZCL_LINT_TU_CACHE_DIR", getenv("ZCL_TU_CACHE_DIR"));
    const char *suffix = "";
    if (!base || !*base) {
        base = getenv("XDG_CACHE_HOME");
        suffix = "/z23/lint-tu";
        if (!base || base[0] != '/') {
            base = getenv("HOME");
            suffix = "/.cache/z23/lint-tu";
        }
    }
    if (!base || ovf(snprintf(path, sizeof path, "%s%s/%s",
                             base, suffix, WPS_GATE), sizeof path) ||
        wcs_mkdirs_p(path))
        return -1;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd >= 0 && (fstat(fd, &st) || st.st_uid != geteuid() ||
                   (st.st_mode & 022))) {
        close(fd);
        return -1;
    }
    return fd;
}

void wps_cache_open(struct wps_cache *cache, const char *cc,
                    char *const flags[], const char *diagnostics,
                    wps_cache_probe_fn probe)
{
    zsha256_ctx hash;
    char layout[WCS_SHA], real[PATH_MAX];
    *cache = (struct wps_cache){.fd = -1};
    zsha256_init(&hash);
    wps_hash_field(&hash, WPS_CACHE_VERSION);
    wps_hash_field(&hash, diagnostics);
    if (wps_cache_env(&hash) || !realpath(".", real) ||
        wcs_copy(cache->root, sizeof cache->root, real) ||
        wps_policy(&hash) ||
        wcs_include_layout_digest(".", layout) ||
        wps_layout_dir(cache, &hash, WPS_SEAM, 0) ||
        wps_toolchain(cache, &hash, cc, flags, probe))
        return;
    wps_hash_field(&hash, layout);
    wps_hash_finish(&hash, cache->salt);
    cache->fd = wps_cache_directory();
    if (cache->fd < 0)
        return;
    if (lct_scratch_dir(cache->scratch, sizeof cache->scratch, "wps")) {
        cache->scratch[0] = '\0';
        wps_cache_close(cache);
    } else if (wcs_sha_memo_init(&cache->memo, 512) ||
               (cache->started_us = platform_time_realtime_us()) <= 0) {
        wps_cache_close(cache);
    }
}

void wps_cache_close(struct wps_cache *cache)
{
    if (cache->fd >= 0) {
        close(cache->fd);
        if (cache->scratch[0])
            (void)rmdir(cache->scratch);
        wcs_sha_memo_free(&cache->memo);
        cache->fd = -1;
    }
}

static int wps_entry_key(struct wps_cache *cache, const char *src,
                         char key[WCS_SHA])
{
    char sha[WCS_SHA];
    if (cache->fd < 0 || wcs_sha_memo_get(&cache->memo, src, sha))
        return -1;
    zsha256_ctx hash;
    zsha256_init(&hash);
    wps_hash_field(&hash, cache->salt);
    wps_hash_field(&hash, src);
    wps_hash_field(&hash, sha);
    wps_hash_finish(&hash, key);
    return 0;
}

static int wps_dep_stable(const char *path, int64_t started_us)
{
    struct stat st;
    if (stat(path, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        access(path, R_OK))
        return 0;
#if defined(__APPLE__)
    struct timespec changed = st.st_ctimespec;
#else
    struct timespec changed = st.st_ctim;
#endif
    return changed.tv_sec < started_us / 1000000 ||
           (changed.tv_sec == started_us / 1000000 &&
            changed.tv_nsec / 1000 < started_us % 1000000);
}

static int wps_dynamic_tokens(const char *line, unsigned *pragma)
{
    static const char *const names[] = {
        "__has_include", "__has_embed", "__TIME__", "__DATE__", "__TIMESTAMP__",
    };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (strstr(line, names[i]))
            return 1;
    if (strstr(line, "pragma") || strstr(line, "Pragma") || strstr(line, "PRAGMA"))
        *pragma |= 1;
    if (strstr(line, "once"))
        *pragma |= 2;
    return *pragma == 3 || strstr(line, "\"once\"") ||
           (strstr(line, "embed") && (strchr(line, '#') || strstr(line, "%:")));
}

/* Strip physical line continuations and retain enough of the prior
 * logical line to recognize tokens split across any number of splices. */
static int wps_splice(char *line, size_t *len)
{
    size_t n = *len;
    if (!n || line[n - 1] != '\n')
        return 0;
    for (n--; n && strchr(" \t\r\f\v", line[n - 1]); n--)
        ;
    if (n && line[n - 1] == '\\')
        n--;
    else if (n >= 3 && !memcmp(line + n - 3, "?" "?/", 3))
        n -= 3;
    else
        return 0;
    line[n] = '\0';
    *len = n;
    return 1;
}

/* GCC depfiles record successful includes, but can omit inputs used for
 * conditional lookup or volatile predefined macros. Decline these closures. */
static int wps_static_input(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    char *line = NULL;
    size_t cap = 0;
    char tail[32] = "";
    unsigned pragma = 0;
    int clean = 1;
    ssize_t n;
    while ((n = getline(&line, &cap, f)) >= 0) {
        size_t len = (size_t)n;
        int splice = wps_splice(line, &len);
        char joined[2 * sizeof tail];
        (void)snprintf(joined, sizeof joined, "%s%.*s", tail, (int)sizeof tail, line);
        if (wps_dynamic_tokens(line, &pragma) || wps_dynamic_tokens(joined, &pragma)) {
            clean = 0;
            break;
        }
        if (!splice)
            pragma = 0;
        tail[0] = '\0';
        if (splice) {
            const char *suffix = len < sizeof tail ? joined : line;
            size_t end = strlen(suffix);
            size_t from = end < sizeof tail ? 0 : end - sizeof tail + 1;
            strcpy(tail, suffix + from);
        }
    }
    clean = clean && feof(f) && !ferror(f);
    free(line);
    fclose(f);
    return clean;
}

static int wps_dep_path_covered(const struct wps_cache *cache, const char *path)
{
    if (path[0] != '/')
        return wcs_rel_path_safe(path);
    for (size_t i = 0; i < cache->external_used;) {
        const char *root = cache->external_roots + i;
        size_t n = strlen(root);
        if (!strncmp(path, root, n) && path[n] == '/' &&
            wcs_rel_path_safe(path + n + 1))
            return 1;
        i += n + 1;
    }
    return 0;
}

static int wps_static_digest(struct wps_cache *cache, const char *path,
                              const char *sha)
{
    size_t slot = ((unsigned char)sha[0] * 31u + (unsigned char)sha[1]) %
                  (sizeof cache->static_digests / sizeof cache->static_digests[0]);
    char *known = cache->static_digests[slot];
    if (!strcmp(known, sha))
        return 1;
    if (!wps_static_input(path) || !wps_dep_stable(path, cache->started_us))
        return 0;
    memcpy(known, sha, WCS_SHA);
    return 1;
}

/* Keep GCC's actual lookup spelling as well as its canonical identity.
 * An external symlink or a disappearing lexical component must miss even
 * when the old canonical target still exists. */
static int wps_hash_dep(struct wps_cache *cache, zsha256_ctx *hash,
                        const char *path, int writing)
{
    char canonical[WCS_PATH], absolute[WCS_PATH], sha[WCS_SHA], tag;
    if (!wps_dep_path_covered(cache, path) ||
        wcs_dep_canonicalize(path, cache->root, &tag, canonical) ||
        tag != (path[0] == '/' ? 'A' : 'R') ||
        wcs_dep_resolve(tag, canonical, cache->root, absolute))
        return -1;
    if (!wps_dep_stable(absolute, cache->started_us) ||
        wcs_sha_memo_get(&cache->memo, absolute, sha) ||
        (writing && !wps_static_digest(cache, absolute, sha)))
        return -1;
    wps_hash_field(hash, path);
    wps_hash_field(hash, canonical);
    wps_hash_field(hash, sha);
    return 0;
}

static FILE *wps_entry_open(int dir, const char *key)
{
    int fd = openat(dir, key, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat st;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
        st.st_uid == geteuid() && !(st.st_mode & 022) &&
        st.st_size > 0 && st.st_size <= WCS_DEPFILE_MAX) {
        FILE *entry = fdopen(fd, "r");
        if (entry)
            return entry;
    }
    close(fd);
    return NULL;
}

static int wps_entry_line(FILE *entry, char line[WCS_PATH + 1])
{
    if (!fgets(line, WCS_PATH + 1, entry))
        return -1;
    char *end = strchr(line, '\n');
    if (!end)
        return -1;
    *end = '\0';
    return 0;
}

static int wps_entry_verify(struct wps_cache *cache, FILE *entry,
                            const char *key, const char *src)
{
    char line[WCS_PATH + 1], digest[WCS_SHA];
    if (wps_entry_line(entry, line) || strcmp(line, WPS_ENTRY_VERSION))
        return 0;
    zsha256_ctx hash;
    zsha256_init(&hash);
    wps_hash_field(&hash, key);
    size_t count = 0;
    while (!wps_entry_line(entry, line)) {
        if (line[0] == '=') {
            wps_hash_finish(&hash, digest);
            return count > 0 && !strcmp(line + 1, digest) &&
                   fgetc(entry) == EOF && !ferror(entry);
        }
        if ((count == 0 && strcmp(line, src)) ||
            wps_hash_dep(cache, &hash, line, 0))
            return 0;
        count++;
    }
    return 0;
}

int wps_cache_hit(struct wps_cache *cache, const char *src)
{
    char key[WCS_SHA];
    if (wps_entry_key(cache, src, key))
        return 0;
    FILE *entry = wps_entry_open(cache->fd, key);
    if (!entry)
        return 0;
    int hit = wps_entry_verify(cache, entry, key, src);
    fclose(entry);
    return hit;
}

static int wps_entry_write(struct wps_cache *cache, FILE *entry, const char *key,
                           const struct wcs_dep_list *deps)
{
    zsha256_ctx hash;
    char digest[WCS_SHA];
    zsha256_init(&hash);
    wps_hash_field(&hash, key);
    if (fprintf(entry, "%s\n", WPS_ENTRY_VERSION) < 0)
        return -1;
    for (size_t i = 0; i < deps->count; i++) {
        const char *path = deps->paths[i];
        if (wps_hash_dep(cache, &hash, path, 1) ||
            fprintf(entry, "%s\n", path) < 0)
            return -1;
    }
    wps_hash_finish(&hash, digest);
    return fprintf(entry, "=%s\n", digest) < 0 ? -1 : 0;
}

static void wps_entry_publish(struct wps_cache *cache, const char *key,
                              const struct wcs_dep_list *deps)
{
    char temp[WCS_SHA + 32];
    const char *name = strrchr(cache->scratch, '/') + 1;
    if (ovf(snprintf(temp, sizeof temp, ".%s.%s", name, key), sizeof temp))
        return;
    int fd = openat(cache->fd, temp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        return;
    FILE *entry = fdopen(fd, "w");
    if (entry) {
        int bad = wps_entry_write(cache, entry, key, deps);
        if (!fclose(entry) && !bad)
            (void)renameat(cache->fd, temp, cache->fd, key);
    } else {
        close(fd);
    }
    (void)unlinkat(cache->fd, temp, 0);
}

static int wps_depfile_complete(const char *path)
{
    FILE *f = lintc_read_regular(path);
    if (!f)
        return 0;
    char target[5], end[2];
    int ok = fread(target, 1, sizeof target, f) == sizeof target &&
             !memcmp(target, "wps: ", sizeof target) &&
             !fseek(f, -2, SEEK_END) && fread(end, 1, sizeof end, f) == sizeof end &&
             end[0] != '\\' && end[1] == '\n';
    fclose(f);
    return ok;
}

void wps_cache_store(struct wps_cache *cache, const char *src,
                     const char *depfile)
{
    char key[WCS_SHA];
    struct wcs_dep_list deps = {0};
    if (wps_entry_key(cache, src, key) || !wps_depfile_complete(depfile) ||
        wcs_depfile_parse(depfile, &deps))
        return;
    for (size_t i = 0; i < deps.count; i++) {
        if (strcmp(deps.paths[i], src))
            continue;
        char first[WCS_PATH];
        strcpy(first, deps.paths[0]);
        strcpy(deps.paths[0], src);
        strcpy(deps.paths[i], first);
        wps_entry_publish(cache, key, &deps);
        break;
    }
    wcs_dep_list_free(&deps);
}
/* ── the scan ─────────────────────────────────────────────────────── */

static int wps_seen(const struct wps_env *e, int start, const char *ln)
{
    int j;
    for (j = start; j < e->nsites; j++)
        if (strcmp(e->sites[j], ln) == 0)
            return 1;
    return 0;
}

static int wps_extract_sites(const char *out, const regex_t *re,
                             struct wps_env *e, int i, FILE *err)
{
    int start = e->nsites;
    const char *p = out;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        char ln[WPS_SITE];
        if (n >= WPS_SITE) {
            fprintf(err, "%s: diagnostic line exceeds %d\n", WPS_GATE,
                    WPS_SITE);
            return 2;
        }
        memcpy(ln, p, n);
        ln[n] = '\0';
        if (regexec(re, ln, 0, NULL, 0) == 0 && !wps_seen(e, start, ln)) {
            if (e->nsites >= WPS_SITES) {
                fprintf(err, "%s: diagnostic sites exceed %d\n", WPS_GATE,
                        WPS_SITES);
                return 2;
            }
            strcpy(e->sites[e->nsites], ln);
            e->nsites++;
            e->counts[i]++;
        }
        if (!nl)
            break;
        p = nl + 1;
    }
    return 0;
}

static int wps_compile_flags(struct wps_env *e, char *argv[])
{
    int k = 0, j;
    for (j = 0; j < e->nflags; j++)
        argv[k++] = e->flags[j];
    for (j = 0; j < e->nincs; j++)
        argv[k++] = e->incargs[j];
    argv[k] = NULL;
    return k;
}

static int wps_compile_start(const char *root, struct wps_env *e, int i,
                             struct wps_process *process, char *depfile)
{
    static char *argv[WPS_ARGV];
    static char path[WPS_PATH];
    argv[0] = e->cc;
    int k = 1 + wps_compile_flags(e, argv + 1);
    if (ovf(snprintf(path, sizeof path, "%s%s%s", strcmp(root, ".") ? root : "",
                     strcmp(root, ".") ? "/" : "", e->srcs[i]),
            sizeof path))
        return wps_pathov();
    if (depfile[0]) {
        argv[k++] = "-MD";
        argv[k++] = "-MF";
        argv[k++] = depfile;
        argv[k++] = "-MT";
        argv[k++] = "wps";
    }
    argv[k++] = path;
    argv[k] = NULL;
    int rc = wps_spawn_start(argv, 0, process);
    if (!rc && e->compiler_calls)
        (*e->compiler_calls)++;
    return rc;
}

/* Keep enough compiler jobs in flight to hide the tail of the syntax scan. */
enum { WPS_JOBS_MAX = 32, WPS_RC_READ = 3, WPS_RC_OVF = 4 };
enum { WPS_DONE = 1, WPS_DONE_CLEAN };
struct wps_slot {
    struct wps_process process;
    int source, active, status, instrumented;
    size_t len;
};

static int wps_job_limit(int nsrcs)
{
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    int lim = n < 4 ? 4 : (n > WPS_JOBS_MAX ? WPS_JOBS_MAX : (int)n);
    return nsrcs < lim ? (nsrcs > 0 ? nsrcs : 1) : lim;
}

static int wps_slot_finish(struct wps_slot *s, int rd_err)
{
    int rc = wps_spawn_finish(&s->process, NULL, 0, &s->status);
    s->active = 0;
    return rd_err ? rd_err : rc;
}

static int wps_slot_read(struct wps_slot *s, char *buf, int *done_rc)
{
    char tmp[4096];
    ssize_t r;
    do { r = read(s->process.outfd, tmp, sizeof tmp); } while (r < 0 && errno == EINTR);
    if (r < 0) { *done_rc = wps_slot_finish(s, WPS_RC_READ); return 1; }
    if (r == 0) { buf[s->len] = '\0'; *done_rc = wps_slot_finish(s, 0); return 1; }
    if (s->len + (size_t)r >= WPS_OUTBUF) { *done_rc = wps_slot_finish(s, WPS_RC_OVF); return 1; }
    memcpy(buf + s->len, tmp, (size_t)r);
    s->len += (size_t)r;
    return 0;
}

static int wps_retry_compile(const char *root, struct wps_env *e,
                              struct wps_slot *slot, char *out)
{
    char no_depfile[] = "";
    if (wps_compile_start(root, e, slot->source, &slot->process, no_depfile))
        return 2;
    slot->instrumented = 0;
    slot->len = 0;
    slot->active = 1;
    out[0] = '\0';
    return 0;
}

static int wps_poll_slot(const char *root, struct wps_env *e,
                         struct wps_slot *s, char *out, int *done, int *rc,
                         int *active)
{
    int drc = 0;
    if (!wps_slot_read(s, out, &drc))
        return 0;
    /* Dependency-output I/O can cause an otherwise successful GCC job to
     * fail. Grade a failed instrumented run with the original argv. */
    if (s->instrumented && (drc || s->status || s->len)) {
        drc = wps_retry_compile(root, e, s, out);
        if (!drc)
            return 0;
    }
    *rc = drc;
    *done = (drc || s->status || s->len || !s->instrumented)
        ? WPS_DONE : WPS_DONE_CLEAN;
    (*active)--;
    return drc != 0;
}

static int wps_poll_step(const char *root, struct wps_env *e,
                         struct wps_slot jobs[WPS_JOBS_MAX], int nslots,
                         char outs[WPS_SRCS][WPS_OUTBUF], int src_rc[WPS_SRCS],
                         int src_done[WPS_SRCS], int *active)
{
    struct pollfd pfds[WPS_JOBS_MAX];
    int map[WPS_JOBS_MAX], nfds = 0, pr, bad = 0;
    for (int k = 0; k < nslots; k++)
        if (jobs[k].active) {
            pfds[nfds] = (struct pollfd){ .fd = jobs[k].process.outfd, .events = POLLIN };
            map[nfds++] = k;
        }
    do { pr = poll(pfds, (nfds_t)nfds, -1); } while (pr < 0 && errno == EINTR);
    if (pr < 0) return wps_fail("poll failed: %s", strerror(errno));
    for (int m = 0; m < nfds; m++) {
        if (!pfds[m].revents) continue;
        struct wps_slot *s = &jobs[map[m]];
        int i = s->source;
        bad |= wps_poll_slot(root, e, s, outs[i], &src_done[i], &src_rc[i],
                             active);
    }
    return bad ? -1 : 0;
}

static void wps_depfile(const struct wps_cache *cache, int i,
                         char path[WPS_PATH])
{
    if (cache->fd < 0 ||
        ovf(snprintf(path, WPS_PATH, "%s/%d.d", cache->scratch, i), WPS_PATH))
        path[0] = '\0';
}

static int wps_launch_slots(const char *root, struct wps_env *e, int lim,
                            struct wps_slot jobs[WPS_JOBS_MAX],
                            char outs[WPS_SRCS][WPS_OUTBUF], int *next, int *active,
                            struct wps_cache *cache, int src_done[WPS_SRCS])
{
    for (int k = 0; *next < e->nsrcs && k < lim;) {
        if (jobs[k].active) {
            k++;
            continue;
        }
        int i = *next;
        outs[i][0] = '\0';
        if (wps_cache_hit(cache, e->srcs[i])) {
            src_done[i] = WPS_DONE;
        } else {
            char depfile[WPS_PATH];
            wps_depfile(cache, i, depfile);
            if (wps_compile_start(root, e, i, &jobs[k].process, depfile) != 0)
                return 2;
            jobs[k].source = i;
            jobs[k].len = 0;
            jobs[k].instrumented = depfile[0] != '\0';
            jobs[k++].active = 1;
            (*active)++;
        }
        (*next)++;
    }
    return 0;
}

static int wps_report_src_err(const struct wps_env *e, int rc)
{
    if (rc == 1) fprintf(stderr, "%s: compiler '%s' disappeared mid-run\n", WPS_GATE, e->cc);
    else if (rc == WPS_RC_READ) (void)wps_fail("read error on child output");
    else if (rc == WPS_RC_OVF) (void)wps_fail("child output over %zu bytes", (size_t)WPS_OUTBUF);
    return 2;
}

static int wps_extract_all(struct wps_env *e, int count, char outs[WPS_SRCS][WPS_OUTBUF],
                           const int src_rc[WPS_SRCS], const int src_done[WPS_SRCS],
                           const regex_t *re, FILE *err)
{
    int result = 0;
    for (int i = 0; result == 0 && i < count; i++)
        result = (!src_done[i] || src_rc[i] != 0) ? wps_report_src_err(e, src_rc[i])
                                                  : wps_extract_sites(outs[i], re, e, i, err);
    return result;
}

static void wps_cache_finish_scan(struct wps_cache *cache, const struct wps_env *e,
                                  const int done[WPS_SRCS], int publish)
{
    if (cache->fd < 0)
        return;
    for (int i = 0; i < e->nsrcs; i++) {
        char depfile[WPS_PATH];
        wps_depfile(cache, i, depfile);
        if (!depfile[0])
            continue;
        if (publish && done[i] == WPS_DONE_CLEAN)
            wps_cache_store(cache, e->srcs[i], depfile);
        (void)unlink(depfile);
    }
}

static int wps_scan(const char *root, struct wps_env *e, FILE *err,
                    struct wps_cache *cache)
{
    static struct wps_slot jobs[WPS_JOBS_MAX];
    LINT_ARRAY(outs, char, WPS_SRCS, [WPS_OUTBUF]);
    int src_rc[WPS_SRCS] = {0}, src_done[WPS_SRCS] = {0}, r;
    regex_t re;
    int lim = wps_job_limit(e->nsrcs), next = 0, active = 0, result = 0, stop = 0;
    if ((r = regcomp(&re, WPS_DIAG_RE, REG_EXTENDED)) != 0) return reg_fail(&re, r);
    memset(jobs, 0, sizeof jobs);
    while ((!stop && next < e->nsrcs) || active > 0) {
        if (!stop && wps_launch_slots(root, e, lim, jobs, outs, &next, &active,
                                      cache, src_done) != 0) {
            result = 2; stop = 1;
        }
        if (active == 0) break;
        int pr = wps_poll_step(root, e, jobs, lim, outs, src_rc, src_done, &active);
        if (pr > 0) {
            result = pr; stop = 1;
            for (int k = 0; k < lim; k++)
                if (jobs[k].active) { (void)wps_slot_finish(&jobs[k], 0); active--; }
        } else if (pr < 0) stop = 1;
    }
    if (result == 0)
        result = wps_extract_all(e, next, outs, src_rc, src_done, &re, err);
    regfree(&re);
    wps_cache_finish_scan(cache, e, src_done, result == 0);
    return result;
}

int wps_scan_cached(const char *root, struct wps_env *e, FILE *err)
{
    struct wps_cache cache = {.fd = -1};
    if (e->nsrcs && !strcmp(root, ".")) {
        char *flags[WPS_ARGV];
        (void)wps_compile_flags(e, flags);
        wps_cache_open(&cache, e->cc, flags, WPS_DIAG_RE, wps_spawn);
    }
    int rc = wps_scan(root, e, err, &cache);
    wps_cache_close(&cache);
    return rc;
}
