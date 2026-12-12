/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: sha256 and the include-set digest that salts the
 * check-windows-cross-syntax result cache. Split out of
 * gate_windows_cross_syntax_cache.c to keep each file under 800 lines. The
 * digest walks the include roots and hashes every header or source the
 * windows compile can reach, so editing any of them changes the salt.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "lintc.h"
#include "base/hex.h"
#include "zsha256/zsha256.h"
#include "gate_windows_cross_syntax_priv.h"
#if defined(_WIN32)
#include "lintc_read_regular.h"
#include "lintc_scan.h"
#include "platform/directory_compat.h"
#include "platform/path_compat.h"
enum { DG_PATH = WCS_PATH };
#else
enum { DG_PATH = PATH_MAX };
#endif

/* ── sha256 ─────────────────────────────────────────────────────────── */

struct wcs_sha {
    zsha256_ctx c;
};

static void sha_init(struct wcs_sha *s) { zsha256_init(&s->c); }

static void sha_update(struct wcs_sha *s, const uint8_t *p, size_t n)
{
    zsha256_update(&s->c, p, n);
}

static void sha_final(struct wcs_sha *s, char out[WCS_SHA])
{
    uint8_t d[ZSHA256_DIGEST_LEN];
    zsha256_final(&s->c, d);
    zcl_hex_encode(d, sizeof d, out);
}

void wcs_sha_str(const char *d, size_t n, char out[WCS_SHA])
{
    struct wcs_sha s;
    sha_init(&s);
    sha_update(&s, (const uint8_t *)d, n);
    sha_final(&s, out);
}

#if defined(_WIN32)
/* Keep the supplied root spelling in the digest, with native separators
 * normalized. Refuse drive-relative, device, stream and parent aliases. */
static int dg_windows_path(const char *path, char out[WCS_PATH])
{
    if (!lint_path_spelling_ok(path) || !zcl_windows_path_utf8_valid(path) ||
        platform_path_separator(path[0]) || wcs_copy(out, WCS_PATH, path))
        return -1;
    for (char *p = out; *p; p++)
        if (*p == '\\') *p = '/';
    const char *part = out + (platform_path_drive_absolute(out) ? 3 : 0);
    if (!*part || strchr(part, ':')) return -1;
    while (*part) {
        size_t n = strcspn(part, "/");
        if (!n || (n == 2 && !memcmp(part, "..", 2))) return -1;
        part += n;
        if (*part) part++;
    }
    return 0;
}

/* Recheck ancestors before each read. A junction or refused component
 * disables reuse, even if the final file appears to be regular. */
static FILE *dg_windows_read(const char *path, int *missing)
{
    char name[WCS_PATH];
    *missing = 0;
    if (dg_windows_path(path, name)) return NULL;
    char *part = name + (platform_path_drive_absolute(name) ? 3 : 0);
    enum lint_path_kind kind;
    for (char *end; (end = strchr(part, '/')) != NULL; part = end + 1) {
        *end = '\0';
        int rc = lint_path_classify(name, &kind);
        *end = '/';
        if (rc || kind != LINT_PATH_DIRECTORY) {
            *missing = rc && errno == ENOENT;
            return NULL;
        }
    }
    FILE *f = lintc_read_regular(name);
    if (!f) *missing = lint_path_classify(name, &kind) && errno == ENOENT;
    return f;
}
#endif

/* -1 real error; 0 ok. A vanished path is the only tolerated omission. */
static int sha_file_ex(const char *path, char out[WCS_SHA], int *enoent)
{
    static char buf[65536];
    *enoent = 0;
    strcpy(out, "absent");
#if defined(_WIN32)
    FILE *f = dg_windows_read(path, enoent);
    if (!f) return *enoent ? 0 : -1;
#else
    struct stat st;
    if (stat(path, &st) != 0) {
        *enoent = (errno == ENOENT);
        return *enoent ? 0 : -1;
    }
    if (!S_ISREG(st.st_mode)) { errno = EINVAL; return -1; }
    FILE *f = fopen(path, "rb");
    if (!f) { *enoent = (errno == ENOENT); return *enoent ? 0 : -1; }
#endif
    struct wcs_sha s;
    sha_init(&s);
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0)
        sha_update(&s, (const uint8_t *)buf, n);
    int failed = ferror(f);
    if (fclose(f) != 0) failed = 1;
    if (failed) return -1;
    sha_final(&s, out);
    return 0;
}

int wcs_sha_file(const char *path, char out[WCS_SHA])
{
    int en;
    return sha_file_ex(path, out, &en);
}


/* ── include-set digest ─────────────────────────────────────────────── */

enum { DG_MAX = 16384, DG_INCL = 512 };
static char dg_paths[DG_MAX][WCS_PATH];
static int dg_n;
static char dg_root[DG_PATH];
#if defined(_WIN32)
static size_t dg_prefix;
#endif

static int dg_ext_ok(const char *p)
{
#if defined(_WIN32)
    const char *dot = strrchr(p, '.');
    return dot && (!_stricmp(dot, ".c") || !_stricmp(dot, ".h") ||
                   !_stricmp(dot, ".inc") || !_stricmp(dot, ".def"));
#else
    size_t n = strlen(p);
    if (n < 2 || p[n - 1] != 'c' || p[n - 2] != '.') {
        if (n >= 2 && p[n - 1] == 'h' && p[n - 2] == '.') return 1;
        if (n >= 4 && strcmp(p + n - 4, ".inc") == 0) return 1;
        if (n >= 4 && strcmp(p + n - 4, ".def") == 0) return 1;
        return 0;
    }
    return 1;
#endif
}

static const char *const dg_pruned[] = { ".git", "build", "test-tmp",
    ".claude", ".cache", "vendor/tor", NULL };


#if !defined(_WIN32)
/* A target outside the scanned tree, or under a pruned subtree, may include
 * dependencies the digest cannot see. Disable caching for that traversal. */
static bool dg_symlink_in_scope(const char *path, char target[PATH_MAX])
{
    if (!realpath(path, target)) return false;
    size_t n = strlen(dg_root);
    if (strncmp(target, dg_root, n) != 0 ||
        (n > 1 && target[n] != '/')) return false;
    const char *rel = target + n;
    if (n == 1 && dg_root[0] == '/') rel = target + 1;
    else rel++;
    if (lint_path_is_excluded(rel)) return false;
    for (size_t i = 0; dg_pruned[i]; i++) {
        size_t len = strlen(dg_pruned[i]);
        if (strncmp(rel, dg_pruned[i], len) == 0 &&
            (rel[len] == '/' || rel[len] == '\0')) return false;
    }
    return true;
}
#endif


/* Manual recursion keeps pruning portable; only vanished entries are skipped. */
static int dg_scan(const char *dir, int depth);

static int dg_record_path(const char *p)
{
    if (dg_n >= DG_MAX) {
        fprintf(stderr, "%s: include-set digest exceeds %d files; the "
                "cache key would be incomplete\n", k_wcs_gate, DG_MAX);
        return -1;
    }
    if (wcs_copy(dg_paths[dg_n], WCS_PATH, p)) {
        fprintf(stderr, "%s: digest path exceeds %d bytes\n", k_wcs_gate,
                WCS_PATH);
        return -1;
    }
    dg_n++;
    return 0;
}

#if defined(_WIN32)
static int dg_entry(const char *p, int depth)
{
    if (wcs_name_in(p + dg_prefix, dg_pruned)) return 0;
    enum lint_path_kind kind;
    if (lint_path_classify(p, &kind)) return -1;
    if (kind == LINT_PATH_DIRECTORY) return dg_scan(p, depth + 1);
    if (kind != LINT_PATH_REGULAR) return -1;
    if (!dg_ext_ok(p)) return 0;
    return dg_record_path(p);
}
#else
static int dg_entry(const char *p, int depth)
{
    struct stat st;
    const char *rel = p[0] == '.' && p[1] == '/' ? p + 2 : p;
    if (wcs_name_in(rel, dg_pruned)) return 0;
    if (lstat(p, &st) != 0) return errno == ENOENT ? 0 : -1;
    if (S_ISLNK(st.st_mode)) {
        char target[PATH_MAX];
        if (!dg_symlink_in_scope(p, target) || stat(target, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
    } else if (S_ISDIR(st.st_mode)) {
        return dg_scan(p, depth + 1);
    }
    if (!S_ISREG(st.st_mode) || !dg_ext_ok(p)) return 0;
    return dg_record_path(p);
}
#endif

#if defined(_WIN32)
static int dg_scan(const char *dir, int depth)
{
    if (depth > 64) return -1;
    /* Keep reparse entries visible. Omitting them would make the digest
     * look complete while hiding inputs reachable by the compiler. */
    struct dirent **names;
    int n = lint_scan_names(dir, &names);
    if (n < 0) return -1;
    int rc = 0;
    for (int i = 0; i < n; i++) {
        const char *name = names[i]->d_name;
        if (!rc && strcmp(name, ".") && strcmp(name, "..")) {
            char p[WCS_PATH];
            rc = ovf(snprintf(p, sizeof p, "%s/%s", dir, name), sizeof p)
                ? -1 : dg_entry(p, depth);
        }
        free(names[i]);
    }
    free(names);
    return rc;
}
#else
static int dg_scan(const char *dir, int depth)
{
    if (depth > 64) return -1;
    DIR *d = opendir(dir);
    if (!d) return errno == ENOENT ? 0 : -1;
    struct dirent *de;
    int rc = 0;
    while (rc == 0) {
        errno = 0;
        de = readdir(d);
        if (!de) { if (errno != 0) rc = -1; break; }
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char p[WCS_PATH];
        if (ovf(snprintf(p, sizeof p, "%s/%s", dir, de->d_name), sizeof p))
            rc = -1;
        else
            rc = dg_entry(p, depth);
    }
    if (closedir(d) != 0) rc = -1;
    return rc;
}
#endif

/* Collects basenames named by an include "...c" anywhere in the tree. */
/* Matches the script's regex #[[:space:]]*include[[:space:]]*"[^"]*\.c" at s
 * (s points at the '#'); on a match, name/len give the quoted path.
 * A Windows filename alias returns -1 to refuse an incomplete cache key. */
static int dg_incl_name(const char *s, const char **name, size_t *len)
{
    const char *p = s + 1;
    while (isspace((unsigned char)*p)) p++;
    if (strncmp(p, "include", 7) != 0) return 0;
    p += 7;
    while (isspace((unsigned char)*p)) p++;
    if (*p != '"') return 0;
    const char *q = strchr(p + 1, '"');
#if defined(_WIN32)
    /* Win32 may strip trailing dots or spaces before opening an include. */
    if (q && q > p + 1 && (q[-1] == '.' || q[-1] == ' ')) return -1;
#endif
    if (!q || q - (p + 1) < 2 || q[-2] != '.') return 0;
#if defined(_WIN32)
    if (q[-1] != 'c' && q[-1] != 'C') return 0;
#else
    if (q[-1] != 'c') return 0;
#endif
    *name = p + 1;
    *len = (size_t)(q - (p + 1));
    return 1;
}

/* Adds the basename of one included .c; -1 when the table or name is full. */
static int dg_incl_add(char incl[DG_INCL][256], int *nincl, const char *name,
                       size_t len)
{
    const char *bn = name, *end = name + len;
    for (const char *c = name; c < end; c++)
#if defined(_WIN32)
        if (platform_path_separator(*c)) bn = c + 1;
#else
        if (*c == '/') bn = c + 1;
#endif
    char base[256];
    size_t bl = (size_t)(end - bn);
    if (bl >= sizeof base) {
        fprintf(stderr, "%s: included basename exceeds %d bytes\n", k_wcs_gate,
                (int)sizeof base - 1);
        return -1;
    }
    memcpy(base, bn, bl);
    base[bl] = '\0';
    for (int j = 0; j < *nincl; j++)
        if (strcmp(incl[j], base) == 0) return 0;
    if (*nincl >= DG_INCL) {
        fprintf(stderr, "%s: included .c basenames exceed %d; the cache key "
                "would be incomplete\n", k_wcs_gate, DG_INCL);
        return -1;
    }
    if (wcs_copy(incl[*nincl], 256, base)) return -1;
    (*nincl)++;
    return 0;
}

static int dg_scan_includes_file(FILE *f, const char *path,
                                 char incl[DG_INCL][256], int *nincl)
{
    static char line[WCS_SRCLINE];
    int rc = 0;
#if defined(_WIN32)
    uint64_t consumed = 0;
#endif
    while (rc == 0 && fgets(line, sizeof line, f)) {
        size_t raw = strlen(line);
#if defined(_WIN32)
        /* A NUL in an unterminated last record must not hide an include. */
        consumed += raw;
        if (!raw || (line[raw - 1] != '\n' && feof(f) &&
                     (uint64_t)ftell(f) != consumed)) return -1;
#endif
        if (raw && line[raw - 1] != '\n' && !feof(f)) {
            fprintf(stderr, "%s: source line exceeds %d bytes in %s\n",
                    k_wcs_gate, WCS_SRCLINE, path);
            rc = -1;
            break;
        }
        for (const char *h = strchr(line, '#'); h && rc == 0;
             h = strchr(h + 1, '#')) {
            const char *name = NULL;
            size_t len = 0;
            int match = dg_incl_name(h, &name, &len);
            if (match < 0) return -1;
            if (match) rc = dg_incl_add(incl, nincl, name, len);
        }
    }
    if (ferror(f)) rc = -1;
    return rc;
}

/* Collects basenames named by an include "...c" anywhere in the tree. */
/* A stable source snapshot is required across collection, hashing and compile.
 * Resolve links again before each read, validate scope, then open that target. */
static int dg_read_path(const char *path, char target[DG_PATH], bool *link)
{
#if defined(_WIN32)
    *link = false;
    return wcs_copy(target, DG_PATH, path);
#else
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    *link = S_ISLNK(st.st_mode);
    if (*link) {
        if (!dg_symlink_in_scope(path, target) || stat(target, &st) != 0 || !S_ISREG(st.st_mode))
            return -1;
    } else if (!S_ISREG(st.st_mode) ||
               snprintf(target, PATH_MAX, "%s", path) >= PATH_MAX) return -1;
    return 0;
#endif
}


static int dg_incl_scan(char incl[DG_INCL][256], int *nincl)
{
    for (int i = 0; i < dg_n; i++) {
        if (!dg_ext_ok(dg_paths[i])) continue;
        char target[DG_PATH];
        bool link;
        if (dg_read_path(dg_paths[i], target, &link) != 0) return -1;
#if defined(_WIN32)
        int missing;
        FILE *f = dg_windows_read(target, &missing);
#else
        FILE *f = fopen(target, "r");
#endif
        if (!f) return -1;
        int rc = dg_scan_includes_file(f, dg_paths[i], incl, nincl);
        if (fclose(f) != 0) rc = -1;
        if (rc != 0) return -1;
    }
    return 0;
}

static int dg_is_header(const char *p)
{
    const char *dot = strrchr(p, '.');
#if defined(_WIN32)
    return dot && _stricmp(dot, ".c") != 0;
#else
    return dot && (!strcmp(dot, ".h") || !strcmp(dot, ".inc") ||
                   !strcmp(dot, ".def"));
#endif
}

static int dg_bad_path(const char *p)
{
    for (const char *c = p; *c; c++)
        if (*c == '\\' || isspace((unsigned char)*c)) return 1;
    return 0;
}

static int dg_cmp(const void *a, const void *b)
{
    const int *x = a, *y = b;
    return strcmp(dg_paths[*x], dg_paths[*y]);
}

static int dg_mark_keep(char incl[DG_INCL][256], int nincl, char *keep)
{
#if defined(_WIN32)
    /* A bytewise case fold can miss an included UTF-8 basename on NTFS.
     * Compare by ordinal Windows spelling, hash the actual on-disk names. */
    static wchar_t wanted[DG_INCL][256];
    for (int j = 0; j < nincl; j++)
        if (strchr(incl[j], '~') || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                incl[j], -1, wanted[j], 256))
            return -1;
#endif
    int nkeep = 0;
    for (int i = 0; i < dg_n; i++) {
        int w = dg_is_header(dg_paths[i]);
        if (!w) {
            const char *bn = strrchr(dg_paths[i], '/');
            bn = bn ? bn + 1 : dg_paths[i];
#if defined(_WIN32)
            wchar_t base[256];
            if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bn, -1, base, 256))
                return -1;
            for (int j = 0; j < nincl && !w; j++) {
                int result = CompareStringOrdinal(wanted[j], -1, base, -1, TRUE);
                if (!result) return -1;
                w = result == CSTR_EQUAL;
            }
#else
            for (int j = 0; j < nincl && !w; j++)
                if (strcmp(incl[j], bn) == 0) w = 1;
#endif
        }
        keep[i] = (char)w;
        nkeep += w;
    }
    return nkeep;
}

static int dg_digest_ordered(const int *ord, int nord, char out[WCS_SHA])
{
    static char sha[WCS_SHA];
    struct wcs_sha s;
    sha_init(&s);
    for (int i = 0; i < nord; i++) {
        int en = 0;
        const char *p = dg_paths[ord[i]];
        char target[DG_PATH];
        bool link;
        if (dg_read_path(p, target, &link) != 0) return -1;
        if (sha_file_ex(target, sha, &en) != 0) {
            fprintf(stderr, "tu_cache_include_digest: sha256 reported an "
                    "error the vanished-path race does not explain:\n"
                    "  %s: %s\n", p, strerror(errno));
            return -1;
        }
        if (en) return -1;
        sha_update(&s, (const uint8_t *)p, strlen(p));
        sha_update(&s, (const uint8_t *)"\t", 1);
        sha_update(&s, (const uint8_t *)sha, 64);
        sha_update(&s, (const uint8_t *)"\n", 1);
        if (link) {
            size_t n = strlen(dg_root);
            const char *rel = target + n + (n > 1);
            if (dg_bad_path(rel)) return -1;
            sha_update(&s, (const uint8_t *)"link\t", 5);
            sha_update(&s, (const uint8_t *)p, strlen(p));
            sha_update(&s, (const uint8_t *)"\t", 1);
            sha_update(&s, (const uint8_t *)rel, strlen(rel));
            sha_update(&s, (const uint8_t *)"\n", 1);
        }
    }
    sha_final(&s, out);
    return 0;
}

static bool dg_collect(const char *root)
{
    dg_n = 0;
#if defined(_WIN32)
    char dir[WCS_PATH];
    if (dg_windows_path(root, dir) ||
        !platform_directory_canonical_real(dir, dg_root, sizeof dg_root))
        return false;
    size_t n = strlen(dir);
    if (dir[n - 1] == '/') dir[--n] = '\0';
    dg_prefix = n + 1;
    return dg_scan(dir, 0) == 0 && dg_n > 0;
#else
    return realpath(root, dg_root) && dg_scan(root, 0) == 0 && dg_n > 0;
#endif
}


int wcs_include_digest(const char *root, char out[WCS_SHA])
{
    static char incl[DG_INCL][256];
    static int ord[DG_MAX];
    static char keep[DG_MAX];
    int nincl = 0;
    if (!dg_collect(root))
        return -1;
    for (int i = 0; i < dg_n; i++)
        if (dg_bad_path(dg_paths[i])) return -1;
    if (dg_incl_scan(incl, &nincl) != 0) return -1;
    if (dg_mark_keep(incl, nincl, keep) <= 0) return -1;
    const char *prod = getenv("ZCL_LINT_PRODUCTION_SCAN");
    if (prod && strcmp(prod, "1") == 0 && excl_ensure() == 0)
        for (int i = 0; i < dg_n; i++)
            if (keep[i] && lint_path_is_excluded(dg_paths[i])) keep[i] = 0;
    int nord = 0;
    for (int i = 0; i < dg_n; i++)
        if (keep[i]) ord[nord++] = i;
    qsort(ord, (size_t)nord, sizeof(int), dg_cmp);
    return dg_digest_ordered(ord, nord, out);
}

