/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: HARD gate check_package_anatomy — contexts/commons/packages/
 * format discipline (docs/spec/c23-package-format.md section 2). Ported
 * from tools/lint/check_package_anatomy.sh (deleted). Selftest:
 * gate_package_anatomy_selftest.c.
 *
 * RULES (per contexts/commons/packages/<pkg>/):
 *   R1  zcode-package.json, LICENSE, README.md, include/, src/, tests/ exist.
 *   R2  manifest: schema 1, language c23, name "<pkg>/<pkg>", license on the
 *       frozen v1 SPDX allowlist.
 *   R3  the manifest's files[] array is exact in both directions (parsed
 *       strictly: one array, quoted entries, comma discipline, no dups).
 *   R4  exactly one public header include/<pkg>/<pkg>.h with the <PKG>_H guard.
 *   R5  zero function-like macros in the public header (comments stripped).
 *   R6  no inline function bodies in the public header.
 *   R7  src/<pkg>.c is the primary TU; other src .c and .h files are internal.
 *   R8  tests/ holds at least one .c.
 *   R9  no executable build logic (makefile, configure, cmakelists in any
 *       case, or .sh files) anywhere under a package.
 *
 * When the root is the production root the gate also compiles and runs the
 * three declared package KATs (ball, zdemo, zhello) under the bounded runner
 * build/bin/z23_bounded_run, via posix_spawn (never system/popen).
 *
 * Exit: 0 clean, 1 violations, 2 hollow scan set / fatal. Fail closed: an
 * unreadable file or directory or a failed subprocess is an error, never a
 * skip or a pass. Fixed result arrays; Windows owns a temporary name
 * list per directory. Overflow prints
 * "<gate>: <what> exceeds <N>" and returns 2.
 */
#include "lintc_storage.h"
#include "gate_package_anatomy_priv.h"
#include "lint_narrow_hook.h"
#include "lintc_path.h"
#include "lintc_read_regular.h"
#include "lintc_scan.h"
#if !defined(_WIN32)
#include <pthread.h>
#endif

const char k_pka_gate[] = "check_package_anatomy";
static const char k_pka_default_root[] = "contexts/commons/packages";
static const char k_pka_lics[] =
    " 0BSD MIT Apache-2.0 BSD-2-Clause BSD-3-Clause ISC Zlib ";

/* Record one violation row; 0 ok, 2 fatal (row overflow / too many). */
int pka_fail(struct pka_ctx *cf, const char *fmt, ...)
{
    va_list ap;
    if (cf->nfail >= PKA_FAILS) {
        fprintf(lc_diag(), "%s: violation count exceeds %d\n", k_pka_gate,
                PKA_FAILS);
        return 2;
    }
    va_start(ap, fmt);
    int n = vsnprintf(cf->fail[cf->nfail], PKA_FAIL, fmt, ap);
    va_end(ap);
    /* Count the attempt so a prior range filling the global row limit
     * takes precedence over a formatting error on the very next row. */
    cf->nfail++;
    if (ovf(n, PKA_FAIL))
        return 2;
    return 0;
}

static int pka_cmp(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

size_t pka_ws(const char *s, size_t i)
{
    while (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\v'
           || s[i] == '\f')
        i++;
    return i;
}

int pka_idch(char c)
{
    return isalnum((unsigned char)c) || c == '_';
}

void pka_upper(const char *in, char *out, size_t cap)
{
    size_t i = 0;
    for (; in[i] && i + 1 < cap; i++)
        out[i] = (in[i] >= 'a' && in[i] <= 'z') ? (char)(in[i] - 32) : in[i];
    out[i] = '\0';
}

static void pka_lower(const char *in, char *out, size_t cap)
{
    size_t i = 0;
    for (; in[i] && i + 1 < cap; i++)
        out[i] = (in[i] >= 'A' && in[i] <= 'Z') ? (char)(in[i] + 32) : in[i];
    out[i] = '\0';
}

/* ---------- recursive file listing (find "$dir" -type f | sort) ---------- */

static const char *const k_required[] = {
    "zcode-package.json", "LICENSE", "README.md", "include", "src", "tests"
};
enum { PKA_REQUIRED = sizeof k_required / sizeof k_required[0] };

struct pka_list {
    char (*paths)[PKA_PATH];
    int count, max, directories;
    enum lint_path_kind required[PKA_REQUIRED];
};

/* Reuse R1's non-following classification only at the package top level.
 * Missing or unclassified entries still take the checked scan path. */
static int pka_classify(const struct pka_list *list, int depth, const char *name,
                        const char *path, enum lint_path_kind *kind)
{
    if (!depth && !list->directories) {
        for (int i = 0; i < PKA_REQUIRED; i++) {
            if (list->required[i] && !strcmp(name, k_required[i])) {
                *kind = list->required[i];
                return 0;
            }
        }
    }
    return lint_path_classify(path, kind);
}

static int pka_collect(const char *dir, int depth, struct pka_list *list);

static int pka_entry(const char *dir, const char *name, int depth,
                     struct pka_list *list)
{
    if (!strcmp(name, ".") || !strcmp(name, ".."))
        return 0;
    char path[PKA_PATH];
    enum lint_path_kind kind;
    if (ovf(snprintf(path, sizeof path, "%s/%s", dir, name), sizeof path))
        return 2;
    if (pka_classify(list, depth, name, path, &kind))
        return die("check_package_anatomy: cannot stat %s\n", path);
#if defined(_WIN32)
    if (kind == LINT_PATH_LINK)
        return die("check_package_anatomy: reparse point in scan: %s\n", path);
#endif
    if (!list->directories && kind == LINT_PATH_DIRECTORY)
        return pka_collect(path, depth + 1, list);
    if (kind != (list->directories ? LINT_PATH_DIRECTORY : LINT_PATH_REGULAR))
        return 0;
    if (list->count >= list->max) {
        fprintf(lc_diag(), "%s: %s count exceeds %d\n", k_pka_gate,
                list->directories ? "package" : "file", list->max);
        return 2;
    }
    memcpy(list->paths[list->count++], path, strlen(path) + 1);
    return 0;
}

/* Collect either the root's direct package directories or a package's
 * regular files recursively. Both callers sort by byte order afterward. */
static int pka_collect(const char *dir, int depth, struct pka_list *list)
{
    if (depth > 64)
        return die("check_package_anatomy: directory depth under %s exceeds 64\n", dir);
    int rc = 0;
#if defined(_WIN32)
    struct dirent **names;
    int n = lint_scan_names(dir, &names);
    if (n < 0)
        return die("check_package_anatomy: cannot read directory %s\n", dir);
    for (int i = 0; i < n; i++) {
        if (!rc)
            rc = pka_entry(dir, names[i]->d_name, depth, list);
        free(names[i]);
    }
    free(names);
#else
    DIR *dd = opendir(dir);
    if (!dd) {
        if (list->directories)
            return 0; /* The original find scan floor rejects an unreadable root. */
        return die("check_package_anatomy: cannot read directory %s\n", dir);
    }
    while (!rc) {
        errno = 0;
        struct dirent *e = readdir(dd);
        if (!e) {
            if (errno)
                rc = die("check_package_anatomy: cannot read directory %s\n", dir);
            break;
        }
        rc = pka_entry(dir, e->d_name, depth, list);
    }
    if (closedir(dd) != 0 && !rc)
        rc = die("check_package_anatomy: cannot close directory %s\n", dir);
#endif
    return rc;
}

static int pka_scan_root(const char *root, char dirs[][PKA_PATH], int max)
{
    struct pka_list list = { .paths = dirs, .max = max, .directories = 1 };
    if (pka_collect(root, 0, &list))
        return -1;
    qsort(dirs, (size_t)list.count, PKA_PATH, pka_cmp);
    return list.count;
}

static int pka_expected(const char *path, enum lint_path_kind expected)
{
#if defined(_WIN32)
    enum lint_path_kind kind;
    return !lint_path_classify(path, &kind) && kind == expected;
#else
    struct stat st;
    if (stat(path, &st) != 0)
        return 0;
    return expected == LINT_PATH_DIRECTORY ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode);
#endif
}

static int pka_slurp(const char *path, char *buf, size_t cap)
{
#if defined(_WIN32)
    FILE *f = lintc_read_regular(path);
#else
    FILE *f = fopen(path, "rb");
#endif
    if (!f) {
        fprintf(lc_diag(), "%s: cannot read %s\n", k_pka_gate, path);
        return 2;
    }
    size_t n = fread(buf, 1, cap - 1, f);
    int too_long = !feof(f);
    int failed = ferror(f);
    if (fclose(f) != 0 || failed)
        return die("check_package_anatomy: cannot read %s\n", path);
    if (too_long) {
        fprintf(lc_diag(), "%s: %s exceeds %zu bytes\n", k_pka_gate, path,
                cap - 1);
        return 2;
    }
    buf[n] = '\0';
    return 0;
}

/* ---------- manifest files[] strict parser (port of the awk) ---------- */

static int pka_is_files_key(const char *s)
{
    size_t i = pka_ws(s, 0);
    if (s[i] != '"')
        return 0;
    i++;
    if (strncmp(s + i, "files\"", 6) != 0)
        return 0;
    i += 6;
    i = pka_ws(s, i);
    if (s[i] != ':')
        return 0;
    i = pka_ws(s, i + 1);
    return s[i] == '[';
}

static int pka_is_close(const char *s)
{
    size_t i = pka_ws(s, 0);
    if (s[i] != ']')
        return 0;
    i = pka_ws(s, i + 1);
    if (s[i] == ',')
        i = pka_ws(s, i + 1);
    return s[i] == '\0';
}

/* 1 matched (val/comma filled), 0 not an entry line, -1 value overflow. */
static int pka_parse_entry(const char *s, char *val, size_t cap, int *comma)
{
    size_t i = pka_ws(s, 0);
    if (s[i] != '"')
        return 0;
    i++;
    size_t j = i;
    while (s[j] && s[j] != '"')
        j++;
    if (s[j] != '"' || j == i)
        return 0;
    if (j - i >= cap)
        return -1;
    memcpy(val, s + i, j - i);
    val[j - i] = '\0';
    j++;
    j = pka_ws(s, j);
    *comma = 0;
    if (s[j] == ',') {
        *comma = 1;
        j = pka_ws(s, j + 1);
    }
    return s[j] == '\0' ? 1 : 0;
}

static int pka_files_finish(const struct pka_decl *d)
{
    if (d->comma[d->n - 1])
        return 1;
    for (int i = 0; i + 1 < d->n; i++)
        if (!d->comma[i])
            return 1;
    return 0;
}

struct pka_files_st {
    int seen, inside, closed, bad;
};

static int pka_files_entry(const char *line, struct pka_decl *d, int *bad)
{
    char val[PKA_PATH];
    int comma = 0;
    int e = pka_parse_entry(line, val, sizeof val, &comma);
    if (e < 0) {
        fprintf(lc_diag(), "%s: manifest files[] entry exceeds %d\n", k_pka_gate,
                PKA_PATH);
        return 2;
    }
    if (e == 0 || d->n >= PKA_DECL) {
        *bad = 1;
        return 0;
    }
    memcpy(d->v[d->n], val, strlen(val) + 1);
    d->comma[d->n] = comma;
    d->n++;
    return 0;
}

static int pka_files_line(const char *line, struct pka_decl *d,
                          struct pka_files_st *s)
{
    if (pka_is_files_key(line)) {
        if (s->seen)
            s->bad = 1;
        s->seen = 1;
        s->inside = 1;
        return 0;
    }
    if (s->inside && pka_is_close(line)) {
        s->inside = 0;
        s->closed = 1;
        return 0;
    }
    if (s->inside)
        return pka_files_entry(line, d, &s->bad);
    return 0;
}

/* 0 ok, 1 malformed, 2 fatal. */
static int pka_files_parse(const char *man, struct pka_decl *d)
{
    struct pka_files_st s = { 0, 0, 0, 0 };
    const char *p = man;
    char line[PKA_MLINE];
    d->n = 0;
    for (;;) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        if (n >= sizeof line) {
            fprintf(lc_diag(), "%s: manifest line exceeds %d bytes\n", k_pka_gate,
                    PKA_MLINE);
            return 2;
        }
        memcpy(line, p, n);
        line[n] = '\0';
        int rc = pka_files_line(line, d, &s);
        if (rc)
            return rc;
        if (!nl)
            break;
        p = nl + 1;
    }
    if (!s.seen || s.inside || !s.closed || s.bad || d->n == 0)
        return 1;
    return pka_files_finish(d);
}

static int pka_declared(const struct pka_ctx *cf, const char *rel)
{
    for (int i = 0; i < cf->decl.n; i++)
        if (!strcmp(cf->decl.v[i], rel))
            return 1;
    return 0;
}

/* ---------- per-package rules ---------- */

static int pka_r1(const char *dir, const char *pkg, struct pka_ctx *cf,
                  struct pka_list *list, int *has_manifest)
{
    char p[PKA_PATH];
    for (int i = 0; i < PKA_REQUIRED; i++) {
        const char *name = k_required[i];
        enum lint_path_kind want = i < 3 ? LINT_PATH_REGULAR : LINT_PATH_DIRECTORY;
        if (ovf(snprintf(p, sizeof p, "%s/%s", dir, name), sizeof p))
            return 2;
        int present = !lint_path_classify(p, &list->required[i]) &&
                      list->required[i] == want;
        if (list->required[i] == LINT_PATH_LINK)
            present = pka_expected(p, want);
        if (i == 0)
            *has_manifest = present;
        if (!present)
            PKA_FAIL("%s: missing %s%s", pkg, name, i < 3 ? "" : "/ directory");
    }
    return 0;
}

static void pka_license(const char *man, char *out, size_t cap)
{
    out[0] = '\0';
    const char *k = strstr(man, "\"license\": \"");
    if (!k)
        return;
    k += strlen("\"license\": \"");
    size_t i = 0;
    while (k[i] && k[i] != '"' && i + 1 < cap) {
        out[i] = k[i];
        i++;
    }
    out[i] = '\0';
}

static int pka_r2(const char *man, const char *pkg, struct pka_ctx *cf)
{
    char want[PKA_PATH], lic[256], probe[300];
    if (!strstr(man, "\"schema\": 1"))
        PKA_FAIL("%s: manifest schema is not 1", pkg);
    if (ovf(snprintf(want, sizeof want, "\"name\": \"%s/%s\"", pkg, pkg),
            sizeof want))
        return 2;
    if (!strstr(man, want))
        PKA_FAIL("%s: manifest name is not \"%s/%s\"", pkg, pkg, pkg);
    if (!strstr(man, "\"language\": \"c23\""))
        PKA_FAIL("%s: manifest language is not \"c23\"", pkg);
    pka_license(man, lic, sizeof lic);
    if (ovf(snprintf(probe, sizeof probe, " %s ", lic), sizeof probe))
        return 2;
    if (!strstr(k_pka_lics, probe))
        PKA_FAIL("%s: license '%s' is not on the frozen v1 SPDX allowlist",
                 pkg, lic);
    return 0;
}

static int pka_r3_dups(const char *pkg, struct pka_ctx *cf)
{
    for (int i = 0; i < cf->decl.n; i++)
        for (int j = 0; j < i; j++)
            if (!strcmp(cf->decl.v[i], cf->decl.v[j])) {
                PKA_FAIL("%s: manifest files[] lists %s more than once", pkg,
                         cf->decl.v[i]);
                break;
            }
    return 0;
}

static int pka_r3_unlisted(const char *dir, const char *pkg,
                           struct pka_ctx *cf)
{
    size_t dl = strlen(dir);
    for (int i = 0; i < cf->files.n; i++) {
        const char *rel = cf->files.p[i] + dl + 1;
        if (!pka_declared(cf, rel))
            PKA_FAIL("%s: %s exists but is not listed in manifest files[]",
                     pkg, rel);
    }
    return 0;
}

/* A collected regular file was already classified. Preserve stat semantics
 * for alternate spellings, links and paths outside the collected set. */
static int pka_regular(const struct pka_ctx *cf, const char *path)
{
    return bsearch(path, cf->files.p, (size_t)cf->files.n, PKA_PATH, pka_cmp)
           || pka_expected(path, LINT_PATH_REGULAR);
}

static int pka_r3_missing(const char *dir, const char *pkg,
                          struct pka_ctx *cf)
{
    char p[PKA_PATH];
    for (int i = 0; i < cf->decl.n; i++) {
        if (ovf(snprintf(p, sizeof p, "%s/%s", dir, cf->decl.v[i]),
                sizeof p))
            return 2;
        if (!pka_regular(cf, p))
            PKA_FAIL("%s: manifest files[] lists %s but it does not exist",
                     pkg, cf->decl.v[i]);
    }
    return 0;
}

static int pka_r3(const char *dir, const char *pkg, const char *man,
                  struct pka_ctx *cf)
{
    int pr = pka_files_parse(man, &cf->decl);
    if (pr == 2)
        return 2;
    if (pr)
        PKA_FAIL("%s: manifest files[] is missing, duplicated, or malformed",
                 pkg);
    int r = pka_r3_dups(pkg, cf);
    if (r)
        return r;
    r = pka_r3_unlisted(dir, pkg, cf);
    if (r)
        return r;
    return pka_r3_missing(dir, pkg, cf);
}

static int pka_r7(const char *dir, const char *pkg, struct pka_ctx *cf)
{
    char prim[600], p[PKA_PATH], srcpfx[PKA_PATH];
    if (ovf(snprintf(prim, sizeof prim, "src/%s.c", pkg), sizeof prim))
        return 2;
    if (ovf(snprintf(p, sizeof p, "%s/%s", dir, prim), sizeof p))
        return 2;
    if (!pka_regular(cf, p))
        PKA_FAIL("%s: missing primary translation unit src/%s.c", pkg, pkg);
    if (ovf(snprintf(srcpfx, sizeof srcpfx, "%s/src/", dir), sizeof srcpfx))
        return 2;
    size_t pl = strlen(srcpfx);
    for (int i = 0; i < cf->files.n; i++) {
        size_t len = strlen(cf->files.p[i]);
        if (len < pl + 1 || strncmp(cf->files.p[i], srcpfx, pl) != 0)
            continue;
        const char *rel = cf->files.p[i] + strlen(dir) + 1;
        if (strcmp(rel, prim) == 0)
            continue;
        if (len > 2 && (strcmp(cf->files.p[i] + len - 2, ".h") == 0
                        || strcmp(cf->files.p[i] + len - 2, ".c") == 0))
            continue;
        PKA_FAIL("%s: unexpected file under src/: %s", pkg, rel);
    }
    return 0;
}

static int pka_r8(const char *dir, const char *pkg, struct pka_ctx *cf)
{
    char tspfx[PKA_PATH];
    if (ovf(snprintf(tspfx, sizeof tspfx, "%s/tests/", dir), sizeof tspfx))
        return 2;
    size_t pl = strlen(tspfx);
    int has = 0;
    for (int i = 0; i < cf->files.n && !has; i++) {
        size_t len = strlen(cf->files.p[i]);
        if (len >= pl + 2 && strncmp(cf->files.p[i], tspfx, pl) == 0
            && strcmp(cf->files.p[i] + len - 2, ".c") == 0)
            has = 1;
    }
    if (!has)
        PKA_FAIL("%s: tests/ holds no .c file", pkg);
    return 0;
}

static int pka_r9(const char *pkg, struct pka_ctx *cf)
{
    for (int i = 0; i < cf->files.n; i++) {
        const char *bn = strrchr(cf->files.p[i], '/');
        bn = bn ? bn + 1 : cf->files.p[i];
        char lc[PKA_PATH];
        pka_lower(bn, lc, sizeof lc);
        size_t bl = strlen(bn);
        if (strncmp(lc, "makefile", 8) == 0 || strncmp(lc, "configure", 9) == 0
            || strncmp(lc, "cmakelists", 10) == 0
            || (bl > 3 && strcmp(bn + bl - 3, ".sh") == 0)) {
            PKA_FAIL("%s: executable build logic %s — the recipe is "
                     "declarative", pkg, cf->files.p[i]);
            break;
        }
    }
    return 0;
}

static int pka_check_pkg(const char *dir, struct pka_ctx *cf)
{
    char *man = cf->man;
    const char *pkg = strrchr(dir, '/');
    pkg = pkg ? pkg + 1 : dir;
    int has_manifest = 0;
    struct pka_list list = { .paths = cf->files.p, .max = PKA_FILES };
    int r = pka_r1(dir, pkg, cf, &list, &has_manifest);
    if (r || !has_manifest)
        return r;
    char mpath[PKA_PATH];
    if (ovf(snprintf(mpath, sizeof mpath, "%s/zcode-package.json", dir),
            sizeof mpath))
        return 2;
    if (pka_collect(dir, 0, &list))
        return 2;
    cf->files.n = list.count;
    qsort(cf->files.p, (size_t)cf->files.n, PKA_PATH, pka_cmp);
    r = pka_slurp(mpath, man, sizeof cf->man);
    if (r)
        return r;
    r = pka_r2(man, pkg, cf);
    if (r)
        return r;
    r = pka_r3(dir, pkg, man, cf);
    if (r)
        return r;
    r = pka_r4(dir, pkg, cf);
    if (r)
        return r;
    r = pka_r7(dir, pkg, cf);
    if (r)
        return r;
    r = pka_r8(dir, pkg, cf);
    if (r)
        return r;
    return pka_r9(pkg, cf);
}

/* ---------- verdict ---------- */
#if !defined(_WIN32)
/* Each worker owns a contiguous part of the sorted directory list. Keep
 * fatal diagnostics local too: only the first fatal in serial order wins. */
enum { PKA_WORKERS = 8 };
struct pka_range {
    char (*dirs)[PKA_PATH];
    int count, rc;
    struct pka_ctx *cf;
    char *diagnostic;
};

static void *pka_worker(void *arg)
{
    struct pka_range *range = arg;
    size_t size = 0;
    FILE *stream = open_memstream(&range->diagnostic, &size);
    if (!stream) {
        range->rc = 2;
        return NULL;
    }
    FILE *previous = lc_diag_set(stream);
    for (int i = 0; i < range->count && !range->rc; i++)
        range->rc = pka_check_pkg(range->dirs[i], range->cf);
    lc_diag_set(previous);
    if (fclose(stream))
        range->rc = 2;
    return NULL;
}

static int pka_ranges(struct pka_range *ranges, int workers, struct pka_ctx *result)
{
    for (int i = 0; i < workers; i++) {
        const struct pka_ctx *cf = ranges[i].cf;
        if (cf->nfail > PKA_FAILS - result->nfail) {
            fprintf(stderr, "%s: violation count exceeds %d\n", k_pka_gate, PKA_FAILS);
            return 2;
        }
        if (ranges[i].rc) {
            fputs(ranges[i].diagnostic ? ranges[i].diagnostic :
                  "check_package_anatomy: cannot capture diagnostics\n", stderr);
            return 2;
        }
        memcpy(result->fail + result->nfail, cf->fail,
               (size_t)cf->nfail * sizeof cf->fail[0]);
        result->nfail += cf->nfail;
    }
    return 0;
}

static int pka_validate(char dirs[][PKA_PATH], int n, struct pka_ctx *result)
{
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    int workers = cpus > PKA_WORKERS ? PKA_WORKERS : cpus > 0 ? (int)cpus : 1;
    if (workers > n)
        workers = n;
    struct pka_ctx *scratch = calloc((size_t)workers, sizeof *scratch); // raw-alloc-ok:lint-runtime
    if (!scratch)
        return die("check_package_anatomy: cannot allocate worker scratch\n", "");
    struct pka_range ranges[PKA_WORKERS] = { 0 };
    pthread_t threads[PKA_WORKERS];
    int started = 0;
    for (int i = 0; i < workers; i++) {
        int first = i * n / workers;
        ranges[i].dirs = dirs + first;
        ranges[i].count = (i + 1) * n / workers - first;
        ranges[i].cf = &scratch[i];
        /* raw-pthread-ok: bounded lint workers joined below */
        if (i + 1 < workers && !pthread_create(&threads[started], NULL, pka_worker, &ranges[i]))
            started++;
        else
            pka_worker(&ranges[i]);
    }
    for (int i = 0; i < started; i++)
        if (pthread_join(threads[i], NULL))
            abort(); /* A live worker could still own the caller's storage. */
    int rc = pka_ranges(ranges, workers, result);
    for (int i = 0; i < workers; i++)
        free(ranges[i].diagnostic);
    free(scratch);
    return rc;
}

#else
static int pka_validate(char dirs[][PKA_PATH], int n, struct pka_ctx *result)
{
    for (int i = 0; i < n; i++)
        if (pka_check_pkg(dirs[i], result))
            return 2;
    return 0;
}
#endif

static int pka_finish(const struct pka_ctx *cf, int n, int run_kats, int scoped)
{
    if (cf->nfail) {
        fprintf(stderr, "\nFAIL: %d package-anatomy violation(s):\n",
                cf->nfail);
        for (int i = 0; i < cf->nfail; i++)
            fprintf(stderr, "  %s\n", cf->fail[i]);
        fprintf(stderr, "\nRules: docs/spec/c23-package-format.md §2 "
                "(package anatomy discipline).\n");
        return 1;
    }
    if (run_kats) {
        int r = pka_run_kats();
        if (r)
            return r;
    }
    if (scoped)
        printf("check_package_anatomy: clean — %d package(s) conform (R1-R9, scoped)\n", n);
    else
        printf("check_package_anatomy: clean — %d packages conform (R1-R9)\n", n);
    return 0;
}

static int pka_check_root(const char *root, int run_kats)
{
    static char dirs[PKA_PKGS][PKA_PATH];
    LINT_LOCAL(cf, struct pka_ctx);
    char hint[PKA_FAIL];
    cf->nfail = 0;
    int n = pka_scan_root(root, dirs, PKA_PKGS);
    if (n < 0)
        return 2;
    if (ovf(snprintf(hint, sizeof hint,
                     "%s held almost no package directories; run from a real "
                     "checkout.", root), sizeof hint))
        return 2;
    if (gate_require_scanned(n, 70, k_pka_gate, hint))
        return 2;
    if (pka_validate(dirs, n, cf))
        return 2;
    return pka_finish(cf, n, run_kats, 0);
}

struct pka_scope {
    char names[PKA_PKGS][PKA_PATH];
    int n;
};

static int pka_name_ok(const char *name, size_t n)
{
    static const char allowed[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-";
    return n > 0 && n < PKA_PATH && name[0] != '-' && name[n - 1] != '.'
           && strspn(name, allowed) == n && !strstr(name, "..");
}

static int pka_scope_add(struct pka_scope *scope, const char *name)
{
    for (int i = 0; i < scope->n; i++)
        if (!strcmp(scope->names[i], name))
            return 0;
    if (scope->n == PKA_PKGS)
        return die("check_package_anatomy: too many scoped packages at %s\n", name);
    memcpy(scope->names[scope->n++], name, strlen(name) + 1);
    return 0;
}

static int pka_check_scope(const char *root, struct pka_scope *scope, int run_kats)
{
    LINT_LOCAL(cf, struct pka_ctx);
    cf->nfail = 0;
    qsort(scope->names, (size_t)scope->n, PKA_PATH, pka_cmp);
    for (int i = 0; i < scope->n; i++) {
        char dir[PKA_PATH];
        if (ovf(snprintf(dir, sizeof dir, "%s/%s", root, scope->names[i]), sizeof dir))
            return die("check_package_anatomy: package path too long for %s\n", scope->names[i]);
        enum lint_path_kind kind;
        if (lint_path_classify(dir, &kind) || kind != LINT_PATH_DIRECTORY)
            return die("check_package_anatomy: expected package directory %s\n", dir);
        if (pka_check_pkg(dir, cf))
            return 2;
    }
    return pka_finish(cf, scope->n, run_kats, 1);
}

/* Only ordinary path components can establish that a file is inside a package. */
static int pka_package_file(const char *path)
{
    if (strpbrk(path, "\\:"))
        return 0;
    for (;;) {
        size_t n = strcspn(path, "/");
        if (!n || path[n - 1] == '.' || path[n - 1] == ' ')
            return 0;
        if (!path[n])
            return 1;
        path += n + 1;
    }
}

static int pka_changed_name(const char *path, char name[PKA_PATH])
{
    size_t prefix = sizeof k_pka_default_root - 1;
    if (strncmp(path, k_pka_default_root, prefix) || path[prefix] != '/')
        return 0;
    path += prefix + 1;
    const char *slash = strchr(path, '/');
    if (!slash || (size_t)(slash - path) >= PKA_PATH || !pka_package_file(slash + 1))
        return 0;
    size_t n = (size_t)(slash - path);
    memcpy(name, path, n);
    name[n] = '\0';
    char lower[PKA_PATH];
    pka_lower(name, lower, sizeof lower);
    /* Keep in step with the declared KAT packages. */
    return pka_name_ok(name, n) && strcmp(lower, "ball")
           && strcmp(lower, "zdemo") && strcmp(lower, "zhello");
}

static int pka_check_changed(const char *root, const struct lint_changed *changed,
                             struct pka_scope *scope, int run_kats)
{
    char repo_buf[4096];
    const char *repo = NULL;
    if (changed->n && lint_narrow_repo_opt(changed, repo_buf, &repo))
        return pka_check_root(root, 1);
    for (int i = 0; i < changed->n; i++) {
        char name[PKA_PATH];
        const char *path = lint_narrow_repo_form_opt(changed->path[i], repo);
        if (!pka_changed_name(path, name))
            return pka_check_root(root, 1);
        if (pka_scope_add(scope, name))
            return 2;
    }
    return pka_check_scope(root, scope, run_kats);
}

struct pka_options {
    const char *root;
    int with_kats;
};

static int pka_option(int argc, char **argv, int *i, struct pka_options *opts,
                      struct pka_scope *scope)
{
    const char *arg = argv[*i];
    if (!strcmp(arg, "--root")) {
        if (opts->root || ++*i == argc || !argv[*i][0])
            return die("%s: --root requires exactly one nonempty directory\n"
                       "  Use --root DIR to choose the directory containing the packages to check.\n",
                       k_pka_gate);
        opts->root = argv[*i];
        return 0;
    }
    if (!strcmp(arg, "--package")) {
        if (++*i == argc)
            return die("%s: --package requires a name\n", k_pka_gate);
        const char *name = argv[*i];
        if (!pka_name_ok(name, strlen(name)))
            return die("check_package_anatomy: invalid package name '%s'\n", name);
        return pka_scope_add(scope, name);
    }
    if (!strcmp(arg, "--with-kats")) {
        opts->with_kats = 1;
        return 0;
    }
    return die("check_package_anatomy: unknown argument '%s'\n"
               "  Use --help for usage or --root DIR to choose the package directory.\n", arg);
}

static int pka_run_options(int argc, char **argv, const struct lint_changed *changed,
                           int has_changed)
{
    LINT_LOCAL(scope, struct pka_scope);
    scope->n = 0;
    struct pka_options opts = { 0 };
    for (int i = 0; i < argc; i++)
        if (pka_option(argc, argv, &i, &opts, scope))
            return 2;
    const char *root = opts.root ? opts.root : k_pka_default_root;
    if (has_changed && scope->n)
        return die("%s: use either --package or --changed-files\n", k_pka_gate);
    if (changed->active)
        return pka_check_changed(root, changed, scope, opts.with_kats);
    if (scope->n)
        return pka_check_scope(root, scope, opts.with_kats);
    return pka_check_root(root, has_changed || opts.with_kats ||
                          !strcmp(root, k_pka_default_root));
}

/* The driver uses --changed-files=PATH. Accept the standalone CLI's two words
 * too, then let the shared binder own list loading and duplicate diagnostics. */
static int pka_changed_arg(int *argc, char **argv, char *flag, size_t cap)
{
    for (int i = 0; i < *argc; i++) {
        if (strcmp(argv[i], "--changed-files"))
            continue;
        if (i + 1 == *argc || flag[0] || !argv[i + 1][0])
            return die("%s: --changed-files requires one path\n", k_pka_gate);
        if (ovf(snprintf(flag, cap, "--changed-files=%s", argv[i + 1]), cap))
            return die("%s: --changed-files path is too long\n", k_pka_gate);
        argv[i] = flag;
        --*argc;
        memmove(argv + i + 1, argv + i + 2, (size_t)(*argc - i - 1) * sizeof *argv);
    }
    return 0;
}

int check_package_anatomy_run(int argc, char **argv)
{
    if (!argc || (argc == 1 && (!strcmp(argv[0], ".") || argv[0][0] == '\0')))
        return pka_check_root(k_pka_default_root, 1);
    if (argc == 2 && !strcmp(argv[0], "--root") && argv[1][0])
        return pka_check_root(argv[1], !strcmp(argv[1], k_pka_default_root));
    if (!strcmp(argv[0], "--help") || !strcmp(argv[0], "-h")) {
        printf("usage: check_package_anatomy [--root DIR] "
               "[--package NAME ... | --changed-files PATH] [--with-kats]\n"
               "Check that packages have the required files and manifest entries.\n"
               "Use --root DIR to check a different package directory.\n");
        return 0;
    }
    char flag[4096 + sizeof "--changed-files="] = "";
    if (pka_changed_arg(&argc, argv, flag, sizeof flag))
        return 2;
    struct lint_changed changed;
    int before = argc;
    if (lint_changed_bind(&argc, &argv, &changed))
        return 2;
    int rc = pka_run_options(argc, argv, &changed, argc != before);
    lint_changed_free(&changed);
    return rc;
}
