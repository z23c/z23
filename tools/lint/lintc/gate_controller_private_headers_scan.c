/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Gates: check-controller-private-headers
 * Second file of the check-controller-private-headers family (the 700-line
 * family ceiling split): the native collect (git index / find mirror), the
 * per-file include scan, and the private-header presence count. The gate
 * body (baseline loader, verdict, preflight, entry) and the family's
 * parity notes live in gate_controller_private_headers.c; the --selftest
 * probes live in gate_controller_private_headers_workers.c.
 */

/* ── collect_files and scan_external_edges, natively ───────────────────────
 * Byte-parity replacements for the shell gate's file enumeration and its
 * per-file grep|sed include extraction — spawn-free (verifier ruling on
 * 0a5eb681d).
 *
 * - "." mode: `git ls-files -- '*.c' '*.h'` is the runtime's native
 *   git-index reader (lint_git_index_foreach) — index order, byte-sorted
 *   by path then ascending stage, which is exactly the order ls-files
 *   prints (it walks the same sorted index and only filters). The
 *   pathspec glob with a star that crosses '/' is exactly the ".c"/".h"
 *   suffix test (cphs_index_add). A reader failure is silent and reads as
 *   an EMPTY list — the shell's mapfile also saw an empty list from a
 *   failed git, and the caller's "no C/H inputs" UNPROVEN follows on both
 *   sides; git's own fatal stderr line is the one lost byte stream (an
 *   environment defect, never a gate verdict). Unmerged entries emit once
 *   per stage, as ls-files prints them.
 * - find mode: `find "$SCAN_ROOT" -type f \( -name '*.c' -o -name '*.h'
 *   \) | sort` is cphs_walk plus a byte-order qsort. The walk is
 *   readdir-order depth-first (fts with no comparison function, which is
 *   what GNU find uses), symlinks are never followed (find -P, lstat — a
 *   symlinked ROOT therefore yields nothing, matching find on a symlink
 *   operand), a trailing-slash root joins without a doubled slash, and an
 *   unreadable directory or vanished entry reproduces find's own
 *   "find: '<path>': <strerror>" diagnostic and continues (the pipeline's
 *   rc never reached mapfile, even under pipefail). The `| sort` ran
 *   under the harness locale in the shell; BYTE order is the deliberate,
 *   deterministic replacement — the gate must report the same order on
 *   every node — and the A/B fixtures run with LC_ALL=C, under which the
 *   shell's sort is byte-wise anyway. find's path quoting in its
 *   diagnostics is locale-sensitive outside LC_ALL=C (findutils i18n
 *   quotes); the C-locale form is reproduced, which is the fixture locale.
 * - display_path strips the literal "$SCAN_ROOT/" prefix only when it
 *   truly prefixes the collected path; a trailing-slash scan root never
 *   matches (find prints no doubled slash), so the prefix stays —
 *   exactly like ${file#"$SCAN_ROOT"/}.
 * - is_test_path: the six bash case patterns use only literal bytes
 *   and '*' (which crosses '/', as in bash case).
 * - The per-file `grep -nE <ere> "$file" || true` piped through the sed
 *   extraction `s@^[0-9]+:<the same ERE with the path captured>@\1@p` is
 *   ONE capture-group ERE per line (cphs_scan_lines): every grep-matched
 *   line also matches the sed pattern, so group 1 is the include — the
 *   same glibc regexec resolved both sides. An open failure reproduces
 *   grep's own "grep: <file>: <strerror>" diagnostic and is swallowed
 *   like the shell's `|| true`. A file containing NUL is binary to grep:
 *   a match prints "grep: <path>: binary file matches" on grep's STDERR
 *   (an empirical probe of the real binary, matching the supervisor-domain
 *   port's finding) — never a stdout row, so the sed filter and this scan
 *   yield no edge either way. Detection here is whole-file; grep's is
 *   per-32-KiB-buffer, which differs only for a file whose NUL and match
 *   sit in different buffers — no such file exists in the tree.
 * - The exclusion predicates keep the original's exact anchoring: the
 *   composing-private-header skip is a *_internal/_private suffix case on
 *   the includer's extensionless basename; the owning-family skip applies
 *   only under a ".../controllers/src/..." path and matches base == owner
 *   or owner_* (cphs_exempt). owner = include leaf minus %_internal.h
 *   then %_private.h; base = basename minus ${base%.*} (from the LAST
 *   dot).
 * - Edge format is the shell's printf '%s:#include "%s"\n' — always the
 *   quoted form, even when the source line used angle brackets.
 * - The private-header presence check: with HEADER_ROOT, the shell's
 *   `find "$HEADER_ROOT" -maxdepth 1 -type f \( -name '*_internal.h' -o
 *   -name '*_private.h' \) -print` counted by lines is a native one-level
 *   readdir count (only the count is ever used; an unreadable root
 *   reproduces find's diagnostic and counts 0). Without it, the grep -E
 *   '(^|/)controllers/include/controllers/...' over the RAW collected
 *   paths stays an in-memory regexec (the (^|/) anchor sees the
 *   still-unstripped scan-root prefix).
 * - A newline inside a file name: the shell's mapfile counted LINES, the
 *   port counts FILES (index/walk entries). No such name exists in the
 *   tree. The shell was unbounded; the fixed pools fail closed with
 *   die().
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "lintc_storage.h"
#include <dirent.h>
#include <errno.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lintc.h"
#include "lintc_scan.h"
#include "lintc_read_regular.h"
#include "lintc_text.h"
#include "lint_narrow_hook.h"

/* CPHS_MAXF bounds every tracked .c and .h path, not a subset: the tree
 * passed 8192 on 2026-11-02 (8340), so the cap has headroom to 65536. */
enum { CPHS_MAXF = 1 << 16, CPHS_FPOOL = 1 << 23, CPHS_MAXE = 8192,
       CPHS_EPOOL = 1 << 20, CPHS_LINE = 8192 };

LINT_STORE(g_cphs_fpool, char[CPHS_FPOOL])
#define g_cphs_fpool (*g_cphs_fpool_store())   /* the collected file set */
static size_t g_cphs_fused;
static const char *g_cphs_files[CPHS_MAXF];
static int g_cphs_nfiles;
static char g_cphs_epool[CPHS_EPOOL];   /* the realized edges */
static size_t g_cphs_eused;
static const char *g_cphs_edges[CPHS_MAXE];
static int g_cphs_nedges;
static regex_t g_cphs_inc;  /* the grep+sed include matcher, one capture */
static regex_t g_cphs_priv; /* the private-header path grep */

/* ── small buffer utilities ────────────────────────────────────────────── */

static int cphs_pool(char *pool, size_t cap, size_t *used, const char *s,
                     const char **out)
{
    size_t n = strlen(s) + 1;
    if (*used + n > cap)
        return die("z23-lint: derived buffer overflow\n", "");
    char *dst = pool + *used;
    memcpy(dst, s, n);
    *used += n;
    *out = dst;
    return 0;
}

static int cphs_file_add(const char *path)
{
    if (g_cphs_nfiles >= CPHS_MAXF)
        return die("z23-lint: scan-set overflow\n", "");
    return cphs_pool(g_cphs_fpool, sizeof g_cphs_fpool, &g_cphs_fused, path,
                     &g_cphs_files[g_cphs_nfiles++]);
}

/* ── collect_files ─────────────────────────────────────────────────────── */

/* The "."-mode collector: one index entry per *.c or *.h path, in index
 * order — exactly the order ls-files prints. ctx is the collector's rc: an
 * overflow is recorded there so the caller fails closed instead of scanning
 * a truncated set (which reported live baseline rows as stale). */
static int cphs_index_add(const char *path, int stage, void *ctx)
{
    (void)stage;
    size_t n = strlen(path);
    if (n >= 2 && path[n - 2] == '.'
        && (path[n - 1] == 'c' || path[n - 1] == 'h')) {
        int rc = cphs_file_add(path);
        if (rc != 0)
            *(int *)ctx = rc;
        return rc;
    }
    return 0;
}

#if !defined(_WIN32)
/* find's own diagnostic, byte-for-byte (the C-locale quoting); the walk
 * continues, exactly like the shell's unmasked find inside the pipeline
 * (whose rc never reached mapfile, even under pipefail). */
static void cphs_walk_diag(const char *path, int errnum)
{
    fprintf(stderr, "find: '%s': %s\n", path, strerror(errnum));
}
#endif

static int cphs_walk(const char *root, int *private_count);

static bool cphs_source_entry(enum lint_path_kind kind, const char *nm)
{
    size_t nl = strlen(nm);
    return kind == LINT_PATH_REGULAR && nl >= 2 && nm[nl - 2] == '.' &&
           (nm[nl - 1] == 'c' || nm[nl - 1] == 'h');
}

static int cphs_walk_entry(const char *root, const char *nm, int *private_count)
{
    size_t rl = strlen(root);
    char path[4096];
    int k = snprintf(path, sizeof path, "%s%s%s", root,
                     !private_count && rl && root[rl - 1] == '/' ? "" : "/", nm);
    if (k < 0 || (size_t)k >= sizeof path)
        return die("z23-lint: path too long: %s\n", root);
    enum lint_path_kind kind;
    int classified = lint_path_classify(path, &kind);
#if defined(_WIN32)
    if (classified || kind == LINT_PATH_LINK)
        return die("z23-lint: cannot classify: %s\n", path);
#else
    if (classified) {
        if (!private_count)
            cphs_walk_diag(path, errno);
        return 0;
    }
#endif
    if (private_count) {
        if (kind == LINT_PATH_REGULAR)
            *private_count += lct_glob_star(nm, "*_internal.h")
                              || lct_glob_star(nm, "*_private.h");
        return 0;
    }
    if (kind == LINT_PATH_DIRECTORY)
        return cphs_walk(path, NULL);
    if (cphs_source_entry(kind, nm))
        return cphs_file_add(path);
    return 0;
}

/* Depth-first C/H walk or one-level private-header count. */
static int cphs_walk(const char *root, int *private_count)
{
#if defined(_WIN32)
    /* Hold a no-follow directory handle through enumeration. Neither a
     * partial name list nor a lossy code-page conversion is a clean scan. */
    struct dirent **names;
    int n = lint_scan_names(root, &names);
    if (n < 0)
        return die("z23-lint: cannot list: %s\n", root);
    int rc = 0;
    for (int i = 0; i < n; ++i) {
        const char *name = names[i]->d_name;
        if (!rc && strcmp(name, ".") && strcmp(name, ".."))
            rc = cphs_walk_entry(root, name, private_count);
        free(names[i]);
    }
    free(names);
    return rc;
#else
    DIR *d = opendir(root);
    if (!d) {
        cphs_walk_diag(root, errno);
        return 0;
    }
    int rc = 0;
    errno = 0;
    struct dirent *de;
    while (rc == 0 && (de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
            rc = cphs_walk_entry(root, de->d_name, private_count);
        errno = 0;
    }
    if (errno != 0)
        cphs_walk_diag(root, errno);
    closedir(d);
    return rc;
#endif
}

/* The mandatory index extension the reader last refused on ("" when the
 * last read was clean or failed for another reason) — the
 * gate_supervisor_domain.c precedent. */
static char g_cphs_badext[5];

/* A mandatory extension ('link', 'sdir'): reading past it could silently
 * yield a PARTIAL file list, so it is named and refused here rather than
 * falling through to a downstream floor check with an incomplete
 * collection — the same failure mode, and the same message shape,
 * gate_supervisor_domain.c's sd_oracle_badext refuses. */
static int cphs_badext_report(void)
{
    fprintf(stderr, "[%s] UNPROVEN: the git index carries a mandatory\n"
            "  extension ('%s') this native reader does not interpret;\n"
            "  reading past it could silently yield a PARTIAL file list\n"
            "  (a split index's shared entries, a sparse directory's\n"
            "  collapsed trees). Refusing to grade. Re-create the index\n"
            "  without split-index/sparse extensions, or teach\n"
            "  lint_git_index_foreach the extension first.\n",
            "check_controller_private_headers", g_cphs_badext);
    return 2;
}

/* The injectable index walker: lint_git_index_foreach in the gate, a scripted
 * reader in the selftest (cphs_collect_selftest). */
typedef int (*cphs_index_walk_fn)(int (*)(const char *, int, void *), void *,
                                  char *);

static void cphs_reset_set(void)
{
    g_cphs_nfiles = 0;
    g_cphs_fused = 0;
}

/* The walk's own rc. A reader failure after some entries were accepted (a
 * truncated or malformed index) leaves a PARTIAL set: empty it and refuse
 * with one named line, so the gate never grades the prefix. A mandatory
 * extension keeps its named refusal. */
static int cphs_index_refuse(int walk_rc)
{
    cphs_reset_set();
    if (g_cphs_badext[0])
        return cphs_badext_report();
    fprintf(stderr, "[check_controller_private_headers] git index reader "
            "failed (rc %d) after collecting entries; discarding the partial "
            "file set\n", walk_rc);
    return walk_rc;
}

/* The "." collect over an injected walker. The scan-set overflow refusal
 * (add_rc) is returned first, unchanged; the walk's own rc is checked next. */
static int cphs_collect_index(cphs_index_walk_fn walk)
{
    cphs_reset_set();
    g_cphs_badext[0] = '\0';
    int add_rc = 0;
    int walk_rc = walk(cphs_index_add, &add_rc, g_cphs_badext);
    if (add_rc != 0)
        return add_rc;
    if (walk_rc != 0)
        return cphs_index_refuse(walk_rc);
    return g_cphs_badext[0] ? cphs_badext_report() : 0;
}

int cphs_collect(const char *root)
{
    g_cphs_nfiles = 0;
    g_cphs_fused = 0;
    if (strcmp(root, ".") == 0)
        return cphs_collect_index(lint_git_index_foreach);
    enum lint_path_kind kind;
    if (lint_path_classify(root, &kind) != 0 || kind != LINT_PATH_DIRECTORY) {
#if defined(_WIN32)
        return die("z23-lint: invalid scan root: %s\n", root);
#else
        return 0;
#endif
    }
    int rc = cphs_walk(root, NULL);
    if (rc == 0)
        qsort(g_cphs_files, (size_t)g_cphs_nfiles, sizeof g_cphs_files[0],
              lintc_strcmp_ptr);
    return rc;
}

int cphs_nfiles(void)
{
    return g_cphs_nfiles;
}

/* -- --selftest: the collect step over a scripted index reader ----------
 * A fixture cannot reach a real git index that is truncated mid-walk, so the
 * probe injects a reader that emits N entries through the same callback
 * lgi_entries uses, then returns a scripted rc. Three cases: one entry past
 * the cap is refused; exactly the cap collects fully; a reader failure after
 * accepted entries leaves no partial set. */
static long g_cphs_probe_n;   /* entries the scripted reader emits */
static int g_cphs_probe_rc;   /* the rc it returns after them */

static int cphs_probe_walk(int (*fn)(const char *, int, void *), void *ctx,
                           char *badext)
{
    if (badext)
        badext[0] = '\0';
    for (long i = 0; i < g_cphs_probe_n; i++) {
        int rc = fn("probe.c", 0, ctx);
        if (rc != 0)
            return rc;
    }
    return g_cphs_probe_rc;
}

static int cphs_probe_run(long n, int rc)
{
    g_cphs_probe_n = n;
    g_cphs_probe_rc = rc;
    return cphs_collect_index(cphs_probe_walk);
}

static int cphs_probe_fail(const char *label)
{
    fprintf(stderr, "check_controller_private_headers: SELFTEST FAILED - %s\n",
            label);
    return 2;
}

int cphs_collect_selftest(void)
{
    if (cphs_probe_run(CPHS_MAXF + 1, 0) == 0)
        return cphs_probe_fail("one entry past the file cap was collected");
    if (cphs_probe_run(CPHS_MAXF, 0) != 0 || cphs_nfiles() != CPHS_MAXF)
        return cphs_probe_fail("exactly the file cap did not collect fully");
    if (cphs_probe_run(3, 2) == 0 || cphs_nfiles() != 0 || g_cphs_fused != 0)
        return cphs_probe_fail("reader failure left a partial file set");
    return 0;
}

/* display_path: see the file header for the trailing-slash case. */
static const char *cphs_display(const char *file, const char *root)
{
    if (strcmp(root, ".") == 0)
        return file;
    size_t rl = strlen(root);
    if (strncmp(file, root, rl) == 0 && file[rl] == '/')
        return file + rl + 1;
    return file;
}

/* Only '*' is special in these fixed patterns. It also matches '/'. */
static int cphs_is_test(const char *path)
{
    static const char *const pats[] = {
        "tests/*", "lib/test/*", "*/test/*", "*/tests/*",
        "*/test_*.c", "*/test_*.h",
    };
    for (size_t i = 0; i < sizeof pats / sizeof pats[0]; i++)
        if (lct_glob_star(path, pats[i]))
            return 1;
    return 0;
}

/* ── scan_external_edges ───────────────────────────────────────────────── */

/* owner = include leaf minus %_internal.h, then minus %_private.h. */
static int cphs_owner(const char *include, char *out, size_t cap)
{
    const char *leaf = strrchr(include, '/');
    leaf = leaf ? leaf + 1 : include;
    if (ovf(snprintf(out, cap, "%s", leaf), cap))
        return 2;
    size_t n = strlen(out);
    if (n >= 11 && strcmp(out + n - 11, "_internal.h") == 0)
        out[n -= 11] = '\0';
    if (n >= 10 && strcmp(out + n - 10, "_private.h") == 0)
        out[n - 10] = '\0';
    return 0;
}

/* base = display-path basename minus ${base%.*} (from the LAST dot). */
static int cphs_base(const char *path, char *out, size_t cap)
{
    const char *leaf = strrchr(path, '/');
    leaf = leaf ? leaf + 1 : path;
    if (ovf(snprintf(out, cap, "%s", leaf), cap))
        return 2;
    char *dot = strrchr(out, '.');
    if (dot)
        *dot = '\0';
    return 0;
}

/* The two exclusion predicates, anchoring preserved: a composing private
 * header (base ends _internal/_private), then — only under a path matching
 * the controllers/src/ shape — the owning family (base == owner or
 * owner_*). */
static int cphs_exempt(const char *path, const char *base, const char *owner)
{
    if (lct_glob_star(base, "*_internal") || lct_glob_star(base, "*_private"))
        return 1;
    if (!lct_glob_star(path, "*/controllers/src/*"))
        return 0;
    size_t bl = strlen(base), ol = strlen(owner);
    if (bl == ol && memcmp(base, owner, ol) == 0)
        return 1;
    return bl > ol && memcmp(base, owner, ol) == 0 && base[ol] == '_';
}

static int cphs_edge_add(const char *path, const char *include)
{
    if (g_cphs_nedges >= CPHS_MAXE)
        return die("z23-lint: scan-set overflow\n", "");
    char buf[CPHS_LINE];
    if (ovf(snprintf(buf, sizeof buf, "%s:#include \"%s\"", path, include),
            sizeof buf))
        return 2;
    return cphs_pool(g_cphs_epool, sizeof g_cphs_epool, &g_cphs_eused, buf,
                     &g_cphs_edges[g_cphs_nedges++]);
}


/* Pass 2 for a binary file: grep matches the ERE against the raw buffer,
 * NULs included; testing each NUL-separated segment is exact because the
 * ERE itself contains no NUL. A match prints grep's stderr note — never a
 * stdout row, so the sed filter and this scan yield no edge either way. */
static int cphs_binary_note(const char *path, FILE *f)
{
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int matched = 0;
    while (!matched && (n = getline(&line, &cap, f)) >= 0) {
        const char *end = line + n;
        for (const char *seg = line; !matched && seg < end;
             seg += strlen(seg) + 1)
            matched = regexec(&g_cphs_inc, seg, 0, NULL, 0) == 0;
    }
    free(line);
    if (matched)
        fprintf(stderr, "grep: %s: binary file matches\n", path);
    return 0;
}

static int cphs_scan_lines(const char *path, FILE *f)
{
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    int rc = 0;
    while (rc == 0 && (len = getline(&line, &cap, f)) >= 0) {
        regmatch_t m[2];
        if (regexec(&g_cphs_inc, line, 2, m, 0) != 0)
            continue;
        size_t il = (size_t)(m[1].rm_eo - m[1].rm_so);
        if (il >= 4096) {
            rc = die("z23-lint: derived buffer overflow\n", "");
            break;
        }
        char inc[4096], owner[4096], base[4096];
        memcpy(inc, line + m[1].rm_so, il);
        inc[il] = '\0';
        rc = cphs_owner(inc, owner, sizeof owner);
        if (rc == 0)
            rc = cphs_base(path, base, sizeof base);
        if (rc == 0 && !cphs_exempt(path, base, owner))
            rc = cphs_edge_add(path, inc);
    }
    return fin(f, line, path, rc);
}

/* Sound raw-byte prefilter: the include ERE and its binary-file note both
 * need the literal "controllers/" on one line, so a file whose whole buffer
 * lacks it yields neither an edge nor a note. One bulk read replaces the NUL
 * probe, the getline loop and a regexec per line. A read problem or an
 * oversized file returns 0 (not provably clean) and takes the full scan. */
enum { CPHS_PRE_CAP = 1 << 20 };

static int cphs_lacks_controllers(FILE *f)
{
    static char buf[CPHS_PRE_CAP];
    size_t n = fread(buf, 1, sizeof buf, f);
    if (ferror(f) || n == sizeof buf)
        return 0;
    for (size_t i = 11; i < n;) {
        const char *p = memchr(buf + i, '/', n - i);
        if (!p)
            return 1;
        if (memcmp(p - 11, "controllers", 11) == 0)
            return 0;
        i = (size_t)(p - buf) + 1;
    }
    return 1;
}

static int cphs_scan_file(const char *file, const char *root)
{
    if (!*file)
        return 0;
    const char *path = cphs_display(file, root);
    if (cphs_is_test(path))
        return 0;
    FILE *f = lintc_read_regular(file);
#if defined(_WIN32)
    if (!f)
        return die("z23-lint: cannot open: %s\n", file);
#else
    if (!f) {
        fprintf(stderr, "grep: %s: %s\n", file, strerror(errno));
        return 0;
    }
#endif
    if (cphs_lacks_controllers(f)) {
        (void)fclose(f);
        return 0;
    }
    rewind(f);
    int binary = 0;
    int rc = lint_stream_has_nul(f, &binary);
    if (rc == 0 && binary) {
        rc = cphs_binary_note(file, f);
        (void)fclose(f);
        return rc;
    }
    if (rc == 0)
        rc = cphs_scan_lines(path, f);
    return rc;
}

int cphs_scan_all(const char *root)
{
    g_cphs_nedges = 0;
    g_cphs_eused = 0;
    int rc = 0;
    for (int i = 0; rc == 0 && i < g_cphs_nfiles; i++)
        rc = cphs_scan_file(g_cphs_files[i], root);
    return rc;
}

/* cphs_path_form body lives in the shared narrowing hooks
 * (lint_narrow_hook.h). */
static const char *cphs_path_form(const char *path, const char *repo)
{
    return lint_narrow_repo_form_opt(path, repo);
}

int cphs_scan_changed(const char *root, const struct lint_changed *ch,
                      const char *repo)
{
    g_cphs_nedges = 0;
    g_cphs_eused = 0;
    int rc = 0, examined = 0;
    for (int i = 0; rc == 0 && i < g_cphs_nfiles; i++) {
        const char *path = cphs_display(g_cphs_files[i], root);
        int selected = 0;
        for (int k = 0; k < ch->n; k++)
            if (strcmp(cphs_path_form(ch->path[k], repo), path) == 0)
                selected = 1;
        if (!selected)
            continue;
        examined++;
        rc = cphs_scan_file(g_cphs_files[i], root);
    }
    if (rc == 0 && lint_examined_print(examined, 0) < 0)
        rc = 2;
    return rc;
}

/* Byte-order sort -u: the deliberate deterministic replacement for the
 * shell's locale-dependent sort -u (identical under LC_ALL=C). */
void cphs_sort_uniq(void)
{
    qsort(g_cphs_edges, (size_t)g_cphs_nedges, sizeof g_cphs_edges[0],
          lintc_strcmp_ptr);
    int w = 0;
    for (int i = 0; i < g_cphs_nedges; i++) {
        if (w > 0 && strcmp(g_cphs_edges[w - 1], g_cphs_edges[i]) == 0)
            continue;
        g_cphs_edges[w++] = g_cphs_edges[i];
    }
    g_cphs_nedges = w;
}

const char *const *cphs_edges(int *out_n)
{
    *out_n = g_cphs_nedges;
    return g_cphs_edges;
}

/* ── the private-header presence check ─────────────────────────────────── */

/* Count matching regular files immediately beneath HEADER_ROOT. */
int cphs_count_private(const char *hroot, int *out)
{
    if (hroot[0]) {
        *out = 0;
        return cphs_walk(hroot, out);
    }
    int n = 0;
    for (int i = 0; i < g_cphs_nfiles; i++)
        n += regexec(&g_cphs_priv, g_cphs_files[i], 0, NULL, 0) == 0;
    *out = n;
    return 0;
}

/* ── pattern lifecycle ─────────────────────────────────────────────────── */

int cphs_comp(void)
{
    int cr = compile_pat(&g_cphs_inc, REG_EXTENDED,
                         "^[[:space:]]*#include[[:space:]]+[\"<](",
                         "controllers/[^\">]+_(internal|private)\\.h",
                         ")[\">]", "");
    if (cr)
        return cr;
    cr = compile_pat(&g_cphs_priv, REG_EXTENDED,
                     "(^|/)controllers/include/controllers/",
                     "[^/]+_(internal|private)\\.h$", "", "");
    if (cr)
        regfree(&g_cphs_inc);
    return cr;
}

void cphs_drop(void)
{
    regfree(&g_cphs_inc);
    regfree(&g_cphs_priv);
}
