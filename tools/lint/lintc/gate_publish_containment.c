/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Gates: check-stable-publish-contained
 * Single-gate family file: a project-wide textual containment tripwire,
 * not a per-file shrinking-floor ratchet (that shape is this job's
 * sibling file, gate_service_result_convergence.c). Per the standing
 * 2026-09-06 single-gate-file placement ruling already used by
 * gate_framework_shape.c and gate_zclassicd_reach.c (each holds ONE
 * gate, each says so in its own header), this port lands in its own
 * file rather than being folded into either of those or any other.
 *
 * Byte-parity C23 port of tools/scripts/check_stable_publish_containment.sh
 * (Phase-0 containment: no production path may create a network release
 * until immutable quality/release evidence and the signed stable publisher
 * exist). A textual tripwire, not a parser; the actual stable entrypoints
 * (tools/dev/release_containment.c, the `release:`/`bootstrap-publish:` Makefile targets)
 * are separately asserted hard-contained by known_entrypoints_contained().
 *
 * Scan roots (existence-gated): Makefile Dockerfile Jenkinsfile Justfile
 * Taskfile core engine contexts cognition platform tools .github deploy.
 * File filter (recursive): Makefile, *.mk, *.sh, *.c, *.h, *.yml, *.yaml,
 * *.json, *.toml, Dockerfile*, Jenkinsfile*, Justfile, Taskfile,
 * *.service, *.timer — pruning build/vendor/test-tmp.
 *
 * PATTERN_PUBLISH (a real release/upload primitive) vs. PATTERN_TRANSFER
 * (host-to-host transfer — copying a file to a machine the operator owns
 * is not publishing a release). TRANSFER_EXEMPT_REL (tools/ship.sh) is
 * exempt from PATTERN_TRANSFER only — a line there that also matches
 * PATTERN_PUBLISH still trips.
 *
 * Self-exclusion: the shell excluded its own script text (SELF_REL) — its
 * pattern definitions/--self-test fixtures are full of literal matches.
 * This port's fixtures live in THIS .c file instead, so
 * gate_publish_containment.c joins the shim script on the self-exclusion
 * list (neither is scanned at all), or the gate would trip on its own
 * test fixtures the moment this port lands.
 *
 * Exit codes, preserved rather than collapsed to the runtime's usual
 * UNPROVEN-2 convention: 3 is FATAL (the scan itself could not be
 * trusted); 2 is a clean scan with a live containment violation or a
 * structural known-entrypoints gap; 0 success.
 *
 * ZCL_CONTAINMENT_GREP: the shell let a test point this at a
 * missing/unexecutable path to prove a broken scanner fails CLOSED. This
 * runtime has no external grep to override — the scanner is the linked-in
 * regex engine, always available — so the seam keeps its name but changes
 * meaning: set and non-empty, it must name an executable path or the
 * gate FATALs exit 3 before scanning; unset, no effect.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <dirent.h>
#include <errno.h>
#include <regex.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "lintc.h"
#include "lintc_denied_fixture.h"
#include "lintc_env.h"
#include "lintc_read_regular.h"
#include "lintc_scan.h"
#include "lint_narrow_hook.h"
#if defined(_WIN32)
#include "base/safe_alloc.h"
#include "platform/positioned_file.h"
#endif

static const char k_pgc_name[] = "check_stable_publish_containment";

static const char *const k_pgc_self_rel[] = {
    "tools/dev/stable_publish_containment.c",
    "tools/lint/lintc/gate_publish_containment.c",
};
enum { PGC_N_SELF = (int)(sizeof k_pgc_self_rel / sizeof k_pgc_self_rel[0]) };

static const char k_pgc_transfer_exempt[] = "tools/ship.sh";

static const char *const k_pgc_roots[] = {
    "Makefile", "Dockerfile", "Jenkinsfile", "Justfile", "Taskfile",
    "core", "engine", "contexts", "cognition", "platform", "tools",
    ".github", "deploy",
};
enum { PGC_N_ROOTS = (int)(sizeof k_pgc_roots / sizeof k_pgc_roots[0]) };

static const char k_pgc_pattern_publish[] =
    "gh[[:space:]]+release[[:space:]]+(create|upload)"
    "|\"gh\"[[:space:]]*,[[:space:]]*\"release\"[[:space:]]*,[[:space:]]*"
    "\"(create|upload)\""
    "|gh[[:space:]]+api.*(/releases|uploads\\.github\\.com)"
    "|hub[[:space:]]+release[[:space:]]+(create|edit)"
    "|glab[[:space:]]+release"
    "|git[[:space:]]+push.*(--tags|refs/tags|\\$TAG)"
    "|actions/(create-release|upload-release-asset)"
    "|softprops/action-gh-release"
    "|ncipollo/release-action"
    "|uploads\\.github\\.com/[^[:space:]]*/releases"
    "|aws[[:space:]]+s3[[:space:]]+(cp|sync)"
    "|gsutil[[:space:]]+(cp|rsync)"
    "|python(.*)-m[[:space:]]+twine[[:space:]]+upload"
    "|curl.*(--upload-file|-T[[:space:]]|-X[[:space:]]*(POST|PUT)"
    "|--request[[:space:]]*(POST|PUT)).*(release|upload|artifact|s3|gitlab)";

static const char k_pgc_pattern_transfer[] =
    "scp[[:space:]].+[^[:space:]]:[^[:space:]]"
    "|rsync[[:space:]].+[^[:space:]]:[^[:space:]]";

enum { PGC_LINE = 4096, PGC_PATH = 4096, PGC_MSG = 512 };

struct pgc_list { char **v; size_t n, cap; };

struct pgc_acc {
    const regex_t *combined, *publish;
    struct pgc_list hits;
    int fatal_rc;
    char fatal_msg[PGC_MSG];
};

static regex_t g_pgc_combined, g_pgc_publish;
static int g_pgc_re_ok;

static int pgc_regex_ensure(void)
{
    if (g_pgc_re_ok)
        return 0;
    int cr = reg_fail(&g_pgc_publish,
                      regcomp(&g_pgc_publish, k_pgc_pattern_publish,
                              REG_EXTENDED));
    if (cr)
        return cr;
    static char combined[sizeof k_pgc_pattern_publish
                         + sizeof k_pgc_pattern_transfer + 2];
    if (ovf(snprintf(combined, sizeof combined, "%s|%s",
                     k_pgc_pattern_publish, k_pgc_pattern_transfer),
            sizeof combined)) {
        regfree(&g_pgc_publish);
        return 2;
    }
    cr = reg_fail(&g_pgc_combined, regcomp(&g_pgc_combined, combined,
                                           REG_EXTENDED));
    if (cr) {
        regfree(&g_pgc_publish);
        return cr;
    }
    g_pgc_re_ok = 1;
    return 0;
}

static void pgc_regex_drop(void)
{
    if (!g_pgc_re_ok)
        return;
    drop2(&g_pgc_combined, &g_pgc_publish);
    g_pgc_re_ok = 0;
}

/* The hit list: a heap-owned "path:lineno:body" string per surviving match,
 * mirroring the shell's filtered grep -rEn lines. */
static int pgc_push(struct pgc_list *l, const char *s)
{
    if (l->n == l->cap) {
        size_t nc = l->cap ? l->cap * 2 : 64;
        char **nv = realloc(l->v, nc * sizeof *nv); // raw-alloc-ok:lint-runtime
        if (!nv)
            return die("z23-lint: out of memory\n", "");
        l->v = nv;
        l->cap = nc;
    }
    char *copy = strdup(s); // raw-alloc-ok:lint-runtime
    if (!copy)
        return die("z23-lint: out of memory\n", "");
    l->v[l->n++] = copy;
    return 0;
}

static void pgc_free(struct pgc_list *l)
{
    for (size_t i = 0; i < l->n; i++)
        free(l->v[i]);
    free(l->v);
    l->v = NULL;
    l->n = l->cap = 0;
}

/* Sets a->fatal_rc = 3 and formats a->fatal_msg; every FATAL exit path
 * (missing scanner, no scannable roots, an unopenable/unreadable scanned
 * file or directory) shares this one formatter. */
static int pgc_fatal(struct pgc_acc *a, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(a->fatal_msg, sizeof a->fatal_msg, fmt, ap);
    va_end(ap);
    a->fatal_rc = 3;
    return 3;
}

static int pgc_resolve_scanner(struct pgc_acc *a)
{
    const char *ov = getenv("ZCL_CONTAINMENT_GREP");
    if (!ov || !*ov)
        return 0;
#if defined(_WIN32)
    /* The CRT's access() does not check whether a file is executable. */
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    bool executable = lint_path_spelling_ok(ov) &&
        platform_positioned_file_open(&file, ov) &&
        platform_positioned_file_is_executable(&file);
    platform_positioned_file_close(&file);
    if (!executable)
#else
    if (access(ov, X_OK) != 0)
#endif
        return pgc_fatal(a, "FAIL: stable-publish containment cannot scan "
                         "(grep missing/unexecutable)\n");
    return 0;
}

static int pgc_excluded_dir(const char *name)
{
    return strcmp(name, "build") == 0 || strcmp(name, "vendor") == 0
        || strcmp(name, "test-tmp") == 0;
}

static int pgc_suffix_is(const char *name, size_t nl, const char *suf)
{
    size_t sl = strlen(suf);
    return nl >= sl && strcmp(name + nl - sl, suf) == 0;
}

static int pgc_matches_glob(const char *name)
{
    if (strcmp(name, "Makefile") == 0 || strcmp(name, "Justfile") == 0
        || strcmp(name, "Taskfile") == 0)
        return 1;
    if (strncmp(name, "Dockerfile", 10) == 0
        || strncmp(name, "Jenkinsfile", 11) == 0)
        return 1;
    static const char *const sufs[] = {
        ".mk", ".sh", ".c", ".h", ".yml", ".yaml", ".json", ".toml",
        ".service", ".timer",
    };
    size_t nl = strlen(name);
    for (size_t i = 0; i < sizeof sufs / sizeof sufs[0]; i++)
        if (pgc_suffix_is(name, nl, sufs[i]))
            return 1;
    return 0;
}

static int pgc_is_self(const char *rel)
{
    for (int i = 0; i < PGC_N_SELF; i++)
        if (strcmp(rel, k_pgc_self_rel[i]) == 0)
            return 1;
    return 0;
}

static int pgc_record_hit(struct pgc_acc *a, const char *rel, int lineno,
                          const char *body)
{
    char rec[PGC_LINE + PGC_PATH];
    if (ovf(snprintf(rec, sizeof rec, "%s:%d:%s", rel, lineno, body),
            sizeof rec))
        return 2;
    return pgc_push(&a->hits, rec);
}

#if defined(_WIN32)
static int pgc_read_record(FILE *f, char **line, size_t *cap, size_t *len)
{
    enum { max_record = 16 * 1024 * 1024 };
    size_t n = 0;
    for (;;) {
        int c = fgetc(f);
        if (c == EOF) {
            if (ferror(f) || !feof(f)) return -1;
            if (!n) return 0;
            break;
        }
        if (!c || n == max_record) return -1;
        if (n + 2 > *cap) {
            size_t next = *cap ? *cap * 2 : 256;
            if (next > max_record + 1) next = max_record + 1;
            char *p = zcl_realloc(*line, next, "lint-publish-line");
            if (!p) return -1;
            *line = p;
            *cap = next;
        }
        (*line)[n++] = (char)c;
        if (c == '\n') break;
    }
    *len = n;
    return 1;
}
#endif

/* 1 complete line, 0 clean EOF, -1 unreadable. The shared UCRT getline
 * exits 2 on read errors; this gate must distinguish a broken scan (3)
 * from a positive containment violation (2). Preserve its 16 MiB limit. */
static int pgc_next(FILE *f, char **line, size_t *cap)
{
#if defined(_WIN32)
    size_t n;
    int status = pgc_read_record(f, line, cap, &n);
    if (status <= 0) return status;
#else
    ssize_t len = getline(line, cap, f);
    if (len < 0) return feof(f) && !ferror(f) ? 0 : -1;
    size_t n = (size_t)len;
    if (memchr(*line, '\0', n)) return -1;
#endif
    if (n && (*line)[n - 1] == '\n') {
        n--;
#if defined(_WIN32)
        if (n && (*line)[n - 1] == '\r') n--;
#endif
    }
    (*line)[n] = '\0';
    return 1;
}

static int pgc_scan_line(struct pgc_acc *a, const char *rel, int lineno,
                         const char *line)
{
    const regex_t *re = strcmp(rel, k_pgc_transfer_exempt) == 0
        ? a->publish : a->combined;
    int match = regexec(re, line, 0, NULL, 0);
    if (match == REG_NOMATCH)
        return 0;
    if (match)
        return pgc_fatal(a, "FAIL: containment regex failed on %s\n", rel);
    return pgc_record_hit(a, rel, lineno, line);
}

static int pgc_scan_file(struct pgc_acc *a, const char *full, const char *rel)
{
    if (pgc_is_self(rel))
        return 0;
    FILE *f = lintc_read_regular(full);
    if (!f)
        return pgc_fatal(a, "FAIL: stable-publish containment scan error "
                         "(native scanner): cannot open %s\n", rel);
    char *line = NULL;
    size_t cap = 0;
    int lineno = 0, rc = 0, status;
    while ((status = pgc_next(f, &line, &cap)) > 0) {
        rc = pgc_scan_line(a, rel, ++lineno, line);
        if (rc) break;
    }
    free(line);
    if (fclose(f) || status < 0)
        return pgc_fatal(a, "FAIL: stable-publish containment scan error "
                         "(native scanner): cannot read %s\n", rel);
    return rc;
}

static int pgc_walk_dir(struct pgc_acc *a, const char *dir,
                        const char *reldir);

static int pgc_walk_entry(struct pgc_acc *a, const char *dir,
                          const char *reldir, const char *name)
{
    char full[PGC_PATH], rel[PGC_PATH];
    if (ovf(snprintf(full, sizeof full, "%s/%s", dir, name), sizeof full)
        || ovf(reldir[0]
                   ? snprintf(rel, sizeof rel, "%s/%s", reldir, name)
                   : snprintf(rel, sizeof rel, "%s", name),
               sizeof rel))
        return 2;
    enum lint_path_kind kind;
    if (lint_path_classify(full, &kind)) {
#if defined(_WIN32)
        return pgc_fatal(a, "FAIL: cannot inspect %s\n", rel);
#else
        return 0; /* vanished mid-walk: matches the original find lane */
#endif
    }
#if defined(_WIN32)
    if (kind != LINT_PATH_DIRECTORY && kind != LINT_PATH_REGULAR)
        return pgc_fatal(a, "FAIL: unsupported containment entry %s\n", rel);
#endif
    if (kind == LINT_PATH_DIRECTORY)
        return pgc_excluded_dir(name) ? 0 : pgc_walk_dir(a, full, rel);
    if (kind == LINT_PATH_REGULAR && pgc_matches_glob(name))
        return pgc_scan_file(a, full, rel);
    return 0;
}

static int pgc_walk_dir(struct pgc_acc *a, const char *dir,
                        const char *reldir)
{
    struct dirent **names = NULL;
    int n = lint_scan_names(dir, &names);
    if (n < 0) {
#if !defined(_WIN32)
        if (errno == ENOENT)
            return 0;
#endif
        return pgc_fatal(a, "FAIL: stable-publish containment scan error "
                         "(native scanner): cannot read directory %s\n",
                         reldir[0] ? reldir : ".");
    }
    int rc = 0;
    for (int i = 0; i < n; i++) {
        if (rc == 0 && strcmp(names[i]->d_name, ".") != 0
            && strcmp(names[i]->d_name, "..") != 0)
            rc = pgc_walk_entry(a, dir, reldir, names[i]->d_name);
        free(names[i]);
    }
    free(names);
    return rc;
}

static int pgc_scan_roots(struct pgc_acc *a, const char *root)
{
    int rc = pgc_resolve_scanner(a);
    if (rc)
        return rc;
    int nfound = 0;
    for (int i = 0; rc == 0 && i < PGC_N_ROOTS; i++) {
        char full[PGC_PATH];
        if (ovf(snprintf(full, sizeof full, "%s/%s", root, k_pgc_roots[i]),
                sizeof full))
            return 2;
        enum lint_path_kind kind;
        if (lint_path_classify(full, &kind)) {
#if defined(_WIN32)
            if (errno != ENOENT)
                return pgc_fatal(a, "FAIL: cannot inspect %s\n", full);
#endif
            continue;
        }
#if defined(_WIN32)
        if (kind != LINT_PATH_DIRECTORY && kind != LINT_PATH_REGULAR)
            return pgc_fatal(a, "FAIL: unsupported containment root %s\n", full);
#endif
        nfound++;
        rc = kind == LINT_PATH_DIRECTORY
            ? pgc_walk_dir(a, full, k_pgc_roots[i])
            : pgc_scan_file(a, full, k_pgc_roots[i]);
    }
    if (rc)
        return rc;
    if (nfound == 0)
        return pgc_fatal(a, "FAIL: stable-publish containment has no "
                         "scannable roots\n");
    return 0;
}

/* Keep the literal presence tests and the anchored recipe checks in one
 * read of the Makefile. An unreadable input must not count as absent. */
struct pgc_targets {
    int has_release, seen_release, need_recipe, bad_recipe;
    int has_bootstrap, seen_bootstrap, in_bootstrap, refused;
};

static void pgc_make_line(struct pgc_targets *t, const char *line)
{
    if (strstr(line, "release:"))
        t->has_release = 1;
    if (t->need_recipe) {
        t->need_recipe = 0;
        if (strcmp(line, "\t@$(BIN_DIR)/release") != 0)
            t->bad_recipe = 1;
    } else if (!strncmp(line, "release:", 8)) {
        t->seen_release = t->need_recipe = 1;
        if (strcmp(line, "release: $(BIN_DIR)/release") != 0)
            t->bad_recipe = 1;
    }
    if (strstr(line, "bootstrap-publish:"))
        t->has_bootstrap = 1;
    if (!strncmp(line, "bootstrap-publish:", 18)) {
        t->in_bootstrap = t->seen_bootstrap = 1;
    } else if (t->in_bootstrap && line[0] == '\t') {
        if (strstr(line, "REFUSING"))
            t->refused = 1;
    } else
        t->in_bootstrap = 0;
}

static int pgc_check_targets(const struct pgc_targets *t, int makefile,
                             int contained, FILE *err)
{
    if (!makefile && !contained) {
        fputs("FAIL: tools/dev/release_containment.c is not hard-contained\n", err);
        return 2;
    }
    if (t->has_release && (!t->seen_release || t->need_recipe || t->bad_recipe)) {
        fputs("FAIL: make release does not run the contained "
              "release tool\n", err);
        return 2;
    }
    if (t->has_bootstrap && (!t->seen_bootstrap || !t->refused)) {
        fputs("FAIL: bootstrap-publish is not hard-contained\n", err);
        return 2;
    }
    return 0;
}

static int pgc_check_known_file(const char *root, const char *rel,
                                int makefile, FILE *err)
{
    char path[PGC_PATH];
    if (ovf(snprintf(path, sizeof path, "%s/%s", root, rel), sizeof path))
        return 3;
#if defined(_WIN32)
    enum lint_path_kind kind;
    if (lint_path_classify(path, &kind)) {
        if (errno == ENOENT) return 0;
        goto unreadable;
    }
    if (kind != LINT_PATH_REGULAR) goto unreadable;
#else
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return 0;
#endif
    FILE *f = lintc_read_regular(path);
    if (!f) goto unreadable;
    char *line = NULL;
    size_t cap = 0;
    struct pgc_targets t = {0};
    int status, contained = 0;
    while ((status = pgc_next(f, &line, &cap)) > 0) {
        if (makefile)
            pgc_make_line(&t, line);
        else if (strstr(line, "REFUSING: stable release build/package/sign/publish is "
                              "contained"))
            contained = 1;
    }
    free(line);
    if (fclose(f) || status < 0) goto unreadable;
    return pgc_check_targets(&t, makefile, contained, err);

unreadable:
    fprintf(err, "FAIL: stable-publish containment cannot read %s\n", rel);
    return 3;
}

static int pgc_known_entrypoints(const char *root, FILE *err)
{
    int rc = pgc_check_known_file(root, "tools/dev/release_containment.c", 0, err);
    return rc ? rc : pgc_check_known_file(root, "Makefile", 1, err);
}

static int pgc_check_root(const char *root, FILE *out, FILE *err)
{
    (void)out;
    struct pgc_acc a = { .combined = &g_pgc_combined, .publish = &g_pgc_publish };
    int rc = pgc_scan_roots(&a, root);
    if (rc == 3)
        fputs(a.fatal_msg, err);
    else if (rc == 0 && a.hits.n > 0) {
        for (size_t i = 0; i < a.hits.n; i++)
            fprintf(err, "%s\n", a.hits.v[i]);
        fputs("FAIL: network release creation is contained until stable "
              "evidence/signing gates land\n", err);
        rc = 2;
    } else if (rc == 0)
        rc = pgc_known_entrypoints(root, err);
    pgc_free(&a.hits);
    return rc;
}

int check_stable_publish_containment_run(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    char root[4096];
    int rc = cic_repo_root(root, sizeof root);
    if (rc == 0 && chdir(root) != 0)
        rc = 2;
    if (rc == 0)
        rc = pgc_regex_ensure();
    if (rc == 0) {
        rc = pgc_check_root(".", stdout, stderr);
        if (rc == 0)
            fputs("  OK: known stable entrypoints are hard-contained; no "
                  "known network publication primitive found\n", stdout);
        pgc_regex_drop();
    }
    return rc;
}

/* Runs pgc_check_root(root, ...) with scratch out/err streams the caller
 * never needs to read, and hands back only the exit code. */
static int pgc_run_check(const char *root, int *code)
{
    FILE *out = lintc_tmpfile(), *err = lintc_tmpfile();
    if (!out || !err) {
        if (out)
            fclose(out);
        if (err)
            fclose(err);
        return die("z23-lint: tmpfile failed\n", "");
    }
    *code = pgc_check_root(root, out, err);
    fclose(out);
    fclose(err);
    return 0;
}

/* Every case owns a distinct root. Windows cleanup requires private
 * creation for each directory and file, including nested fixtures. */
static int pgc_fixture_write(const char *root, const char *rel, const char *body)
{
    char path[PGC_PATH];
    if (ovf(snprintf(path, sizeof path, "%s/%s", root, rel), sizeof path))
        return 2;
#if defined(_WIN32)
    for (char *p = path + strlen(root) + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        if (!platform_private_directory_create(path))
            return die("z23-lint: cannot create private fixture %s\n", path);
        *p = '/';
    }
#endif
    return lint_fixture_write(path, body);
}

static int pgc_fixture(const char *name, const char *rel,
                       const char *body, int want)
{
    lint_fixture_dir owned;
    char root[PGC_PATH];
#if defined(_WIN32)
    if (lint_fixture_private_root(&owned, "test-tmp", "pgc-", root, sizeof root))
        return 2;
#else
    strcpy(root, "test-tmp/pgc.XXXXXX");
    if (csr_mkdirs("test-tmp") || !mkdtemp(root))
        return die("z23-lint: cannot create fixture %s\n", root);
#endif
    int rc = 0, code = 0;
    if (want != 2)
        rc = pgc_fixture_write(root, "Makefile", "safe:\n\t@echo local-only\n");
    if (!rc && rel)
        rc = pgc_fixture_write(root, rel, body);
    if (!rc && want == 3) {
        char path[PGC_PATH];
        if (ovf(snprintf(path, sizeof path, "%s/missing.exe", root), sizeof path)
            || lct_env_set("ZCL_CONTAINMENT_GREP", path, 1))
            rc = 2;
    }
    if (!rc)
        rc = pgc_run_check(root, &code);
    if (!rc && code != want) {
        fprintf(stderr, "FAIL: stable-publish %s fixture returned %d, expected %d\n",
                name, code, want);
        rc = 2;
    }
    return lint_fixture_cleanup(&owned, root) ? 2 : rc;
}

struct pgc_bad_case { const char *name, *rel, *body; };
static const struct pgc_bad_case k_pgc_bad_cases[] = {
    { "gh-cli", "Makefile", "bad:\n\tgh release create forbidden\n" },
    { "gh-api", "Makefile", "bad:\n\tgh api repos/acme/project/releases\n" },
    { "tag-push", "Makefile", "bad:\n\tgit push origin refs/tags/v1.2.3\n" },
    { "workflow", ".github/workflows/release.yml",
      "uses: softprops/action-gh-release@deadbeef\n" },
    { "service", "deploy/publish.service",
      "ExecStart=scp artifact host:/stable/releases/\n" },
    { "json", "tools/config/release.json",
      "{\"command\":[\"gh\",\"release\",\"upload\",\"v1\",\"artifact\"]}\n" },
    { "toml", "tools/config/release.toml",
      "command = \"aws s3 cp artifact s3://stable/releases/\"\n" },
    { "extensionless", "Dockerfile", "RUN gh release create forbidden\n" },
    { "transfer-elsewhere", "tools/other_deploy.sh",
      "scp artifact host:/stable/releases/\n" },
    { "publish-inside-exempt", NULL, "gh release create v1 artifact\n" },
    { "s3-inside-exempt", NULL,
      "aws s3 cp artifact s3://stable/releases/\n" },
};

static int pgc_selftest_cases(void)
{
    static const char *const names[] = { "ZCL_CONTAINMENT_GREP", NULL };
    char *saved[1];
    if (lint_narrow_env_save(names, saved, 1))
        return die("z23-lint: cannot save %s\n", names[0]);
    int rc = lint_narrow_env_clear(names, 1) ? 2 : 0;
    for (size_t i = 0; rc == 0
             && i < sizeof k_pgc_bad_cases / sizeof k_pgc_bad_cases[0]; i++) {
        const struct pgc_bad_case *c = &k_pgc_bad_cases[i];
        rc = pgc_fixture(c->name, c->rel ? c->rel : k_pgc_transfer_exempt,
                         c->body, 2);
    }
    if (!rc)
        rc = pgc_fixture("clean", k_pgc_transfer_exempt,
                         "scp -q \"$CANDIDATE\" \"$REMOTE_HOST:${svc_bin}.incoming\"\n", 0);
    if (!rc)
        rc = pgc_fixture("missing scanner", NULL, NULL, 3);
    if (lint_narrow_env_restore(names, saved, 1))
        return die("z23-lint: cannot restore %s\n", names[0]);
    return rc;
}

int check_stable_publish_containment_selftest(void)
{
    char root[4096];
    int rc = cic_repo_root(root, sizeof root);
    if (rc == 0 && chdir(root) != 0)
        rc = 2;
    if (rc == 0)
        rc = pgc_regex_ensure();
    if (rc == 0)
        rc = pgc_selftest_cases();
    if (g_pgc_re_ok)
        pgc_regex_drop();
    if (rc != 0) {
        fprintf(stderr, "%s: SELFTEST FAILED\n", k_pgc_name);
        return rc;
    }
    fputs("  OK: independent CLI/tag/workflow/service/JSON/TOML/"
          "extensionless fixtures trip; clean and scanner-failure fixtures "
          "behave\n", stdout);
    return 0;
}
