/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: gate family — secret-printf static audit of the C23 lint
 * runtime (check-no-secret-printf). Production scan walks git-tracked
 * files via lint_git_index_foreach; full/dev scan walks the filesystem
 * directly.
 */
/*
ALLOWLIST_RE=(
'tools/wallet_dump\.c'
)
*/

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "lintc_storage.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "lintc.h"
#include "lintc_scan.h"

enum { NSP_MAX = 32768, NSP_SLOTS = 2 * NSP_MAX, NSP_HIT = 256, NSP_LINE = 8192 };
struct nsp_set {
    char p[NSP_MAX][RS_PATH];
    int slot[NSP_SLOTS]; /* One-based path indices, zero for empty. */
    int n;
};
struct nsp_collect {
    const char (*roots)[RS_PATH];
    int nroots;
    struct nsp_set *set;
};

static const char *const k_nsp_def[] = {
    "core", "engine", "contexts", "cognition", "platform", "tools"
};
static const char k_nsp_allow[] = "tools/wallet_dump.c";

static int nsp_is_src(const char *path)
{
    size_t n = strlen(path);
    return n >= 2 && path[n - 2] == '.'
        && (path[n - 1] == 'c' || path[n - 1] == 'h');
}

static int nsp_under(const char *path, const char *root)
{
    size_t n = strlen(root);
    if (strncmp(path, root, n) != 0)
        return 0;
    return path[n] == '/' || path[n] == '\0';
}

static int nsp_skip(const char *path)
{
    if (strncmp(path, "tests/harness", 13) == 0
        && (path[13] == '/' || path[13] == '\0'))
        return 1;
    if (strncmp(path, "vendor", 6) == 0
        && (path[6] == '/' || path[6] == '\0'))
        return 1;
    return lint_path_is_excluded(path);
}

static int nsp_in_roots(const char *path, const char (*roots)[RS_PATH], int n)
{
    int i;
    for (i = 0; i < n; i++)
        if (nsp_under(path, roots[i]))
            return 1;
    return 0;
}

static unsigned nsp_slot(const struct nsp_set *s, const char *path)
{
    unsigned hash = 2166136261u;
    for (const char *p = path; *p; p++)
        hash = (hash ^ (unsigned char)*p) * 16777619u;
    /* At most half full, so probing always reaches an empty slot. */
    unsigned i = hash % NSP_SLOTS;
    while (s->slot[i] && strcmp(s->p[s->slot[i] - 1], path) != 0)
        i = (i + 1) % NSP_SLOTS;
    return i;
}

static int nsp_add(struct nsp_set *s, const char *path)
{
    size_t n;
    unsigned i = nsp_slot(s, path);
    if (s->slot[i])
        return 0;
    n = strlen(path);
    if (s->n >= NSP_MAX || n >= RS_PATH)
        return die("z23-lint: secret-printf path set overflow\n", "");
    memcpy(s->p[s->n++], path, n + 1);
    s->slot[i] = s->n;
    return 0;
}

static int nsp_on_index(const char *path, int stage, void *ctx)
{
    if (stage != 0)
        return 0;
    struct nsp_collect *c = ctx;
    if (!nsp_is_src(path) || nsp_skip(path))
        return 0;
    if (!nsp_in_roots(path, c->roots, c->nroots))
        return 0;
    return nsp_add(c->set, path);
}

static int nsp_walk(const char *dir, struct nsp_set *s);

/* One scandir() entry: skip . / .. / vendor, then stat and recurse into a
 * directory or add a matching regular file. Split out of nsp_walk to keep
 * both functions under the cyclomatic cap. */
static int nsp_walk_entry(const char *dir, const char *nm, struct nsp_set *s)
{
    char path[4096];
    enum lint_path_kind kind;
    int k;
    if (strcmp(nm, ".") == 0 || strcmp(nm, "..") == 0
        || strcmp(nm, "vendor") == 0)
        return 0;
    k = snprintf(path, sizeof path, "%s/%s", dir, nm);
    if (k < 0 || (size_t)k >= sizeof path)
        return die("z23-lint: path too long: %s\n", dir);
    if (lint_path_classify(path, &kind) != 0)
        return die("z23-lint: cannot stat %s\n", path);
    if (kind == LINT_PATH_DIRECTORY && !nsp_skip(path))
        return nsp_walk(path, s);
    if (kind == LINT_PATH_REGULAR && nsp_is_src(path) && !nsp_skip(path))
        return nsp_add(s, path);
    return 0;
}

static int nsp_walk(const char *dir, struct nsp_set *s)
{
    struct dirent **names = NULL;
    int n = lint_scan_names(dir, &names);
    int rc = 0, i;
    if (n < 0)
        return errno == ENOENT ? 0 : die("z23-lint: cannot scan %s\n", dir);
    for (i = 0; i < n; i++) {
        if (rc == 0)
            rc = nsp_walk_entry(dir, names[i]->d_name, s);
        free(names[i]);
    }
    free(names);
    return rc;
}

static int nsp_split(char *buf, char out[][RS_PATH], int max, int *n)
{
    char *p = buf;
    *n = 0;
    while (*p) {
        char *s, save;
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        if (*n >= max)
            return die("z23-lint: secret-printf scan-dir overflow\n", "");
        s = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        save = *p;
        *p = '\0';
        if (ovf(snprintf(out[*n], RS_PATH, "%s", s), RS_PATH))
            return 2;
        (*n)++;
        if (!save)
            break;
        *p++ = save;
    }
    return 0;
}

static int nsp_fill_def(char out[][RS_PATH], int *n)
{
    size_t i;
    *n = 0;
    for (i = 0; i < sizeof k_nsp_def / sizeof k_nsp_def[0]; i++) {
        if (ovf(snprintf(out[*n], RS_PATH, "%s", k_nsp_def[i]), RS_PATH))
            return 2;
        (*n)++;
    }
    return 0;
}

/* The shared native git-index reader refuses a mandatory extension it does
 * not interpret by naming it in badext: reading past one could silently
 * yield a PARTIAL file list, so this gate refuses to grade rather than pass
 * on a short list. Same message shape as the other index gates. */
static int nsp_from_index(struct nsp_collect *c)
{
    char badext[5] = "";
    int rc = lint_git_index_foreach(nsp_on_index, c, badext);
    if (badext[0]) {
        fprintf(stderr,
                "z23-lint: UNPROVEN — the git index carries a mandatory\n"
                "  extension ('%s') this native reader does not interpret;\n"
                "  reading past it could silently yield a PARTIAL file\n"
                "  list. Refusing to grade. Re-create the index without\n"
                "  split-index/sparse extensions, or teach\n"
                "  lint_git_index_foreach the extension first.\n",
                badext);
        return 2;
    }
    return rc;
}

/* Production scan: git-tracked files only, via the index (fast, no
 * directory traversal) -- an unread or refused index is UNPROVEN 2, same
 * as any other production-mode gate. Full/dev scan (the default, and what
 * every fixture and selftest exercises): walk the filesystem directly,
 * exactly like the original shell script always did. This gate's fixtures
 * run inside the make_lint_gates sandbox lane, a hardlink clone with .git
 * deliberately excluded -- so the full-scan path must never touch the git
 * index. */
static int nsp_collect(struct nsp_set *s, char roots[][RS_PATH], int nr,
                       int override)
{
    struct nsp_collect c = { .roots = roots, .nroots = nr, .set = s };
    int rc, i;
    s->n = 0;
    memset(s->slot, 0, sizeof s->slot);
    if (!override && lint_prod_scan())
        return nsp_from_index(&c);
    rc = 0;
    for (i = 0; rc == 0 && i < nr; i++)
        rc = nsp_walk(roots[i], s);
    return rc;
}

static int nsp_allowed(const char *path)
{
    return strstr(path, k_nsp_allow) != NULL;
}

static int nsp_word_start(const char *line, const char *p)
{
    unsigned char c;
    if (p == line)
        return 1;
    c = (unsigned char)p[-1];
    return !isalnum(c) && c != '_';
}

static int nsp_is_secret(const char *p)
{
    static const char *const t[] = {
        "priv_key", "privkey", "privateKey", "spending_key", "spendingkey",
        "sk_data", "sk_bytes", "wif_str", "wif_data", "wif", "seed_phrase",
        "seed_words", "viewing_key", "viewingkey", "extfvk", "extspk",
        "xpriv", "xprv", "xpri", "xprvv"
    };
    size_t i, n;
    if (strncmp(p, "mnemonic", 8) == 0)
        return 1;
    for (i = 0; i < sizeof t / sizeof t[0]; i++) {
        n = strlen(t[i]);
        if (strncmp(p, t[i], n) != 0)
            continue;
        if (p[n] && (isalnum((unsigned char)p[n]) || p[n] == '_'))
            continue;
        return 1;
    }
    return 0;
}

static int nsp_args_hit(const char *args)
{
    const char *p = args;
    int in_str = 0;
    while (*p && *p != ')') {
        if (*p == '"')
            in_str = !in_str;
        else if (!in_str && nsp_word_start(args, p) && nsp_is_secret(p))
            return 1;
        p++;
    }
    return 0;
}

static const char *nsp_after_fmt(const char *p)
{
    while (*p && *p != '"')
        p++;
    if (*p != '"')
        return NULL;
    p++;
    while (*p && *p != '"')
        p++;
    if (*p != '"')
        return NULL;
    p++;
    while (*p == ' ' || *p == '\t')
        p++;
    return *p == ',' ? p + 1 : NULL;
}

static int nsp_line_hit(const char *line)
{
    const char *p = line;
    while ((p = strstr(p, "printf")) != NULL) {
        const char *s = p, *q, *args;
        if (s > line && s[-1] == 'n')
            s--;
        if (s > line && (s[-1] == 'f' || s[-1] == 's'))
            s--;
        if (s > line && (isalnum((unsigned char)s[-1]) || s[-1] == '_')) {
            p += 6;
            continue;
        }
        q = p + 6;
        while (*q == ' ' || *q == '\t')
            q++;
        if (*q != '(') {
            p += 6;
            continue;
        }
        args = nsp_after_fmt(q + 1);
        if (args && nsp_args_hit(args))
            return 1;
        p += 6;
    }
    return 0;
}

/* One already-chomped source line: report it as a hit (or return 0 if it
 * is not a secret-printf line, or the file is allowlisted). Split out of
 * nsp_scan_file to keep both functions under the cyclomatic cap. */
static int nsp_scan_line(const char *path, int lineno, const char *buf,
                         FILE *hits, int *nhit)
{
    if (!nsp_line_hit(buf) || nsp_allowed(path))
        return 0;
    if (*nhit >= NSP_HIT)
        return die("z23-lint: secret-printf hit overflow\n", "");
    if (fprintf(hits, "%s:%d:%s\n", path, lineno, buf) < 0)
        return die("z23-lint: write failed\n", "");
    (*nhit)++;
    return 0;
}

static int nsp_scan_file(const char *path, FILE *hits, int *nhit)
{
    FILE *f = fopen(path, "r");
    char buf[NSP_LINE];
    int rc = 0, lineno = 0;
    if (!f) {
        fprintf(stderr, "z23-lint: UNPROVEN — cannot read %s\n"
                "  Check that the file exists and is readable, then rerun "
                "check-no-secret-printf.\n"
                "  The scan could not finish; this is not a clean result.\n", path);
        return 2;
    }
    while (rc == 0 && fgets(buf, (int)sizeof buf, f)) {
        size_t n = strlen(buf);
        lineno++;
        if (n && buf[n - 1] == '\n')
            buf[--n] = '\0';
        if (n && buf[n - 1] == '\r')
            buf[n] = '\0';
        rc = nsp_scan_line(path, lineno, buf, hits, nhit);
    }
    if (rc == 0 && ferror(f))
        rc = die("z23-lint: read failed: %s\n", path);
    if (fclose(f) != 0 && rc == 0)
        rc = die("z23-lint: fclose failed: %s\n", path);
    return rc;
}

static int nsp_dump(FILE *hits)
{
    char buf[NSP_LINE];
    if (fseek(hits, 0, SEEK_SET) != 0)
        return die("z23-lint: fseek failed\n", "");
    while (fgets(buf, (int)sizeof buf, hits))
        if (fputs(buf, stdout) < 0)
            return die("z23-lint: write failed\n", "");
    return 0;
}

int check_no_secret_printf_run(int argc, char **argv)
{
    char roots[16][RS_PATH], ovbuf[4096];
    int nr = 0, override = 0, rc, i, nhit = 0;
    LINT_LOCAL(set, struct nsp_set);
    FILE *hits;
    const char *ov;
    (void)argc;
    (void)argv;
    ov = env_or("ZCL_SECRET_PRINTF_SCAN_DIRS", "");
    if (ov[0]) {
        if (ovf(snprintf(ovbuf, sizeof ovbuf, "%s", ov), sizeof ovbuf))
            return 2;
        rc = nsp_split(ovbuf, roots, 16, &nr);
        override = 1;
    } else {
        rc = nsp_fill_def(roots, &nr);
    }
    if (rc)
        return rc;
    rc = nsp_collect(set, roots, nr, override);
    if (rc)
        return rc;
    rc = gate_require_scanned(set->n, 1, "check_no_secret_printf",
                              "no *.c/*.h under the scan dirs");
    if (rc)
        return rc;
    hits = lintc_tmpfile();
    if (!hits)
        return die("z23-lint: tmpfile failed\n", "");
    for (i = 0; rc == 0 && i < set->n; i++)
        rc = nsp_scan_file(set->p[i], hits, &nhit);
    if (rc) {
        fclose(hits);
        return rc;
    }
    if (nhit == 0) {
        fclose(hits);
        fputs("check_no_secret_printf: clean — no suspicious printf "
              "calls found\n", stdout);
        return 0;
    }
    fputs("check_no_secret_printf: SUSPICIOUS PRINTF CALLS FOUND\n\n", stdout);
    rc = nsp_dump(hits);
    fclose(hits);
    if (rc)
        return rc;
    fputs("\nIf any of these are false positives, add a regex to ALLOWLIST_RE "
          "in\n./build/bin/z23-lint check-no-secret-printf (with a justification)."
          "\nIf they're real leaks, fix the call and run the script again.\n",
          stdout);
    return 1;
}

static int nsp_st_line(const char *line, int want)
{
    int got = nsp_line_hit(line);
    if (got != want) {
        fprintf(stderr, "check_no_secret_printf selftest: want %d got %d: %s\n",
                want, got, line);
        return 1;
    }
    return 0;
}

static int nsp_st_planted(void)
{
    char line[80];
    if (ovf(snprintf(line, sizeof line, "%s%s", "printf(\"%s\", ",
                     "priv_key);"), sizeof line))
        return 2;
    return nsp_st_line(line, 1);
}

static int nsp_st_clean(void)
{
    return nsp_st_line("printf(\"private: %f\", amount);", 0);
}

int check_no_secret_printf_selftest(void)
{
    return st_ok(nsp_st_planted() | nsp_st_clean(),
                 "check_no_secret_printf selftest: PASS — a planted secret "
                 "identifier argument is named, a benign amount print is "
                 "clean\n");
}
