/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: --selftest for check-model-sql-literals (gate_model_sql_literals.c).
 * Plants each violation shape (SELECT/INSERT/UPDATE/DELETE literals, a split
 * literal, a stale baseline row, a regression) and each innocent shape
 * (lowercase identifier, continuation fragment, documentation comment, a
 * builder caller, the builder itself) in a scratch fixture tree, and proves
 * an empty scan set fails loud. Output is captured by redirecting the real
 * stdout/stderr file descriptors to a temp file around each sub-run;
 * fflush() runs before the descriptors are restored.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "lintc.h"
#include "lintc_env.h"
#include "lintc_denied_fixture.h"

int check_model_sql_literals_run(int argc, char **argv);

enum { MSLS_OUT = 65536 };

static int msls_redirect(int tfd, int saved_out, int saved_err, int *rc)
{
    int bad = saved_out < 0 || saved_err < 0 || fflush(stdout) || fflush(stderr)
              || dup2(tfd, STDOUT_FILENO) < 0;
    if (!bad) {
        if (dup2(tfd, STDERR_FILENO) < 0)
            bad = 1;
        else {
            *rc = check_model_sql_literals_run(0, NULL);
            if (fflush(stdout)) bad = 1;
            if (fflush(stderr)) bad = 1;
            if (dup2(saved_err, STDERR_FILENO) < 0) bad = 1;
        }
        if (dup2(saved_out, STDOUT_FILENO) < 0) bad = 1;
    }
    return bad;
}

static int msls_capture(char *buf, size_t cap, int *rc)
{
    FILE *tf = lintc_tmpfile();
    if (!tf)
        return die("z23-lint: tmpfile failed\n", "");
    int tfd = fileno(tf);
    int saved_out = dup(STDOUT_FILENO);
    int saved_err = dup(STDERR_FILENO);
    int bad = msls_redirect(tfd, saved_out, saved_err, rc);
    if (saved_out >= 0 && close(saved_out)) bad = 1;
    if (saved_err >= 0 && close(saved_err)) bad = 1;
    if (!bad) bad = csr_slurp(tf, buf, cap);
    if (fclose(tf)) bad = 1;
    return bad ? die("z23-lint: model SQL capture failed\n", "") : 0;
}

struct msls_env { const char *root; const char *base; };

static int msls_run(const struct msls_env *e, char *buf, size_t cap, int *rc)
{
    if (lct_env_set("ZCL_MODEL_SQL_SCAN_ROOT", e->root, 1)
        || lct_env_set("ZCL_MODEL_SQL_BASELINE", e->base, 1)
        || lct_env_set("ZCL_MODEL_SQL_FILE_FLOOR", "1", 1)
        || lct_env_set("ZCL_LINT_MODE", "FAIL", 1))
        return die("z23-lint: setenv failed\n", "");
    return msls_capture(buf, cap, rc);
}

/* want: 1 = expect a rejection (rc != 0), 0 = expect a PASS (rc == 0).
 * needle (may be NULL/empty) must appear in the captured output. */
static int msls_expect(const struct msls_env *e, const char *label, int want,
                       const char *needle, int *fails)
{
    static char buf[MSLS_OUT];
    int rc = 0;
    if (msls_run(e, buf, sizeof buf, &rc))
        return 2;
    int got = rc != 0;
    if (got != want) {
        fprintf(stderr,
               "check_model_sql_literals: SELFTEST FAILED — %s (rc=%d)\n",
               label, rc);
        (*fails)++;
        return 0;
    }
    if (needle && needle[0] && strstr(buf, needle) == NULL) {
        fprintf(stderr,
               "check_model_sql_literals: SELFTEST FAILED — %s (never named "
               "'%s')\n", label, needle);
        (*fails)++;
        return 0;
    }
    printf("  selftest ok: %s\n", label);
    return 0;
}

static int msls_plant(const char *root, const char *name, const char *body)
{
    char path[4096];
    if (ovf(snprintf(path, sizeof path, "%s/src/%s", root, name), sizeof path))
        return 2;
    return lint_fixture_write(path, body);
}

static int msls_unplant(const char *root, const char *name)
{
    char path[4096];
    if (ovf(snprintf(path, sizeof path, "%s/src/%s", root, name), sizeof path))
        return 2;
    return lint_fixture_unlink(path, false);
}

static int msls_truncate(const char *base)
{ return lint_fixture_write(base, ""); }

static int msls_loader_expect(const char *path, int want_rc, int want_count)
{
    static struct sr_set small;
    static struct bln_set large;
    small.count = 0;
    large.count = 0;
    int sr = sr_load(&small, path);
    int bln = bln_load(&large, path);
    if (sr != want_rc || bln != want_rc ||
        small.count != want_count || large.count != want_count) {
        fprintf(stderr, "model SQL baseline loader witness failed: %s "
                        "sr=%d/%d bln=%d/%d\n", path,
                sr, small.count, bln, large.count);
        return 1;
    }
    return 0;
}

static int msls_baseline_gate_error(const struct msls_env *e, const char *path)
{
    struct msls_env bad = {.root = e->root, .base = path};
    static char out[MSLS_OUT];
    int rc = 0;
    if (msls_run(&bad, out, sizeof out, &rc))
        return 2;
    if (rc != 2 || strstr(out, path) == NULL || strstr(out, "PASS") != NULL) {
        fprintf(stderr, "model SQL gate swallowed baseline error: rc=%d %s\n",
                rc, out);
        return 1;
    }
    return 0;
}

static int msls_baseline_io(const struct msls_env *e)
{
    char missing[4200], child[4200];
    if (ovf(snprintf(missing, sizeof missing, "%s.missing", e->base), sizeof missing)
        || ovf(snprintf(child, sizeof child, "%s/child", e->base), sizeof child))
        return 2;
    int rc = msls_truncate(e->base);
    if (rc == 0) rc = msls_loader_expect(missing, 0, 0);
    if (rc == 0) rc = msls_loader_expect(e->base, 0, 0);
    if (rc == 0) rc = lint_fixture_write(e->base, " alpha # comment\n beta\nalpha\n");
    if (rc == 0) rc = msls_loader_expect(e->base, 0, 2);
    if (rc == 0) rc = msls_loader_expect(child, 2, 0);
    if (rc == 0) rc = msls_loader_expect(e->root, 2, 0);
    if (rc == 0) rc = msls_plant(e->root, "io_control.c", "int clean;\n");
    if (rc == 0) rc = msls_baseline_gate_error(e, child);
    if (rc == 0) rc = msls_unplant(e->root, "io_control.c");
    if (rc == 0) rc = msls_truncate(e->base);
    if (rc == 0)
        puts("  selftest ok: optional missing/empty/parsed baselines preserved; "
             "ENOTDIR and directory reads fail closed in both loaders and gate");
    return rc;
}

static int msls_negative_controls(const struct msls_env *e, int *fails)
{
    int rc = msls_truncate(e->base);
    if (rc) return rc;
    if ((rc = msls_plant(e->root, "offender.c",
                         "static const char *k = \"SELECT id FROM peers "
                         "WHERE ip=?\";\n")))
        return rc;
    if ((rc = msls_expect(e, "an unbaselined SELECT literal is caught", 1,
                          "offender.c", fails)))
        return rc;
    if ((rc = msls_plant(e->root, "offender.c",
                         "bool save(void) { return exec(\"INSERT INTO peers "
                         "(ip) VALUES (?)\"); }\n")))
        return rc;
    if ((rc = msls_expect(e, "an INSERT literal is caught", 1, "offender.c",
                          fails)))
        return rc;
    if ((rc = msls_plant(e->root, "offender.c",
                         "bool bump(void) { return exec(\"UPDATE peers SET "
                         "a=a+1 WHERE ip=?\"); }\n")))
        return rc;
    if ((rc = msls_expect(e, "an UPDATE literal is caught", 1, "offender.c",
                          fails)))
        return rc;
    if ((rc = msls_plant(e->root, "offender.c",
                         "bool reap(void) { return exec(\"DELETE FROM peers "
                         "WHERE id<?\"); }\n")))
        return rc;
    return msls_expect(e, "a DELETE literal is caught", 1, "offender.c",
                       fails);
}

static int msls_split_literal(const struct msls_env *e, int *fails)
{
    int rc = msls_plant(e->root, "offender.c",
                        "static const char *k =\n"
                        "    \"SELECT a,b,c\"\n"
                        "    \" FROM peers WHERE ip=?\";\n");
    if (rc) return rc;
    return msls_expect(e, "a statement split across adjacent literals is "
                          "caught", 1, "offender.c", fails);
}

static int msls_ratchet(const struct msls_env *e, int *fails)
{
    int rc = msls_plant(e->root, "offender.c",
                        "static const char *k = \"SELECT id FROM peers\";\n");
    if (rc) return rc;
    char path[4096], row[4200];
    if (ovf(snprintf(path, sizeof path, "%s/src/offender.c", e->root),
            sizeof path)
        || ovf(snprintf(row, sizeof row, "%s\n", path), sizeof row))
        return 2;
    if ((rc = lint_fixture_write(e->base, row)))
        return rc;
    return msls_expect(e, "a baselined file is tolerated (ratchet, not a "
                          "hard ban)", 0, "", fails);
}

static int msls_stale(const struct msls_env *e, int *fails)
{
    int rc = msls_plant(e->root, "offender.c",
                        "static int clean(void) { return 0; }\n");
    if (rc) return rc;
    return msls_expect(e, "a baseline row whose file is now clean is caught "
                          "as STALE", 1, "STALE", fails);
}

static int msls_regression(const struct msls_env *e, int *fails)
{
    char path[4096], row[4200];
    if (ovf(snprintf(path, sizeof path, "%s/src/other.c", e->root),
            sizeof path)
        || ovf(snprintf(row, sizeof row, "%s\n", path), sizeof row))
        return 2;
    int rc = lint_fixture_write(e->base, row);
    if (rc) return rc;
    if ((rc = msls_plant(e->root, "other.c",
                         "static const char *k = \"SELECT 1 FROM peers\";\n")))
        return rc;
    if ((rc = msls_plant(e->root, "converted.c",
                         "static const char *k = \"SELECT id FROM peers "
                         "WHERE ip=?\";\n")))
        return rc;
    if ((rc = msls_expect(e, "a converted file that regresses to literal "
                             "SQL is caught", 1, "converted.c", fails)))
        return rc;
    return msls_unplant(e->root, "converted.c");
}

static int msls_positive_controls(const struct msls_env *e, int *fails)
{
    int rc = msls_truncate(e->base);
    if (rc) return rc;
    if (msls_unplant(e->root, "offender.c") || msls_unplant(e->root, "other.c"))
        return 2;
    if ((rc = msls_plant(e->root, "innocent.c",
                         "bool f(void) { return log(\"update_tree: invalid "
                         "args\"); }\n")))
        return rc;
    if ((rc = msls_expect(e, "a lowercase identifier that merely starts "
                             "with a keyword", 0, "", fails)))
        return rc;

    if ((rc = msls_plant(e->root, "innocent.c",
                         "static const char *k = \" FROM peers WHERE "
                         "ip=?\";\n")))
        return rc;
    if ((rc = msls_expect(e, "a continuation fragment with no opening "
                             "keyword", 0, "", fails)))
        return rc;

    if ((rc = msls_plant(e->root, "innocent.c",
                         "/* Example: AR_PREPARE(ndb, s, \"SELECT id FROM "
                         "peers\"); */\nbool f(void) { return true; }\n")))
        return rc;
    if ((rc = msls_expect(e, "a SELECT shown in a documentation comment, "
                             "not carried", 0, "", fails)))
        return rc;

    if ((rc = msls_plant(e->root, "innocent.c",
                         "/* static const char *k = \"SELECT id FROM "
                         "peers\"; */\n")))
        return rc;
    if ((rc = msls_expect(e, "a SQL example inside a C comment", 0, "",
                          fails)))
        return rc;
    return 0;
}

static int msls_comment_opener_and_builder(const struct msls_env *e,
                                           int *fails)
{
    int rc = msls_plant(e->root, "innocent.c",
                        "static const char *a = \"x /* y\";\n"
                        "static const char *k = \"SELECT id FROM peers\";\n");
    if (rc) return rc;
    if ((rc = msls_expect(e, "a comment opener inside a literal cannot "
                             "blind the scan", 1, "innocent.c", fails)))
        return rc;

    if ((rc = msls_plant(e->root, "innocent.c",
                         "void f(struct qb *q) { qb_select(q, QB_T_peers); "
                         "}\n")))
        return rc;
    if ((rc = msls_expect(e, "a file that uses the query builder", 0, "",
                          fails)))
        return rc;

    char qb[4096];
    if (ovf(snprintf(qb, sizeof qb, "%s/src/query_builder.c", e->root),
            sizeof qb))
        return 2;
    if ((rc = lint_fixture_write(qb, "void e(struct qb *q){ qb_puts(q, \"INSERT "
                            "INTO \"); }\n")))
        return rc;
    if ((rc = msls_expect(e, "the query builder itself is not flagged for "
                             "its own keywords", 0, "", fails)))
        return rc;
    return lint_fixture_unlink(qb, false);
}

static int msls_hollow_scan(const char *empty_root, const char *base,
                            int *fails)
{
    if (lct_env_set("ZCL_MODEL_SQL_SCAN_ROOT", empty_root, 1)
        || lct_env_set("ZCL_MODEL_SQL_BASELINE", base, 1)
        || lct_env_set("ZCL_MODEL_SQL_FILE_FLOOR", "1", 1)
        || lct_env_set("ZCL_LINT_MODE", "FAIL", 1))
        return die("z23-lint: setenv failed\n", "");
    static char buf[MSLS_OUT];
    int rc = 0;
    if (msls_capture(buf, sizeof buf, &rc))
        return 2;
    if (rc != 2) {
        fprintf(stderr, "check_model_sql_literals: SELFTEST FAILED — an "
               "empty scan set did not exit 2 (rc=%d)\n", rc);
        (*fails)++;
        return 0;
    }
    printf("  selftest ok: an empty scan set fails LOUD (exit 2), never "
          "clean\n");
    return 0;
}

static int msls_mkdir(const char *path)
{
#if defined(_WIN32)
    return !platform_private_directory_create(path)
#else
    return mkdir(path, 0700) != 0
#endif
        ? die("z23-lint: mkdir failed: %s\n", path) : 0;
}

static int msls_setup(const char *tmp, char *models, size_t mcap, char *base,
                      size_t bcap, char *empty, size_t ecap)
{
    if (ovf(snprintf(models, mcap, "%s/models", tmp), mcap)
        || ovf(snprintf(base, bcap, "%s/baseline.txt", tmp), bcap)
        || ovf(snprintf(empty, ecap, "%s/empty", tmp), ecap))
        return 2;
    int rc = msls_mkdir(models);
    if (rc) return rc;
    char srcdir[4200];
    if (ovf(snprintf(srcdir, sizeof srcdir, "%s/src", models), sizeof srcdir))
        return 2;
    rc = msls_mkdir(srcdir);
    if (rc) return rc;
    rc = msls_mkdir(empty);
    if (rc) return rc;
    return lint_fixture_write(base, "");
}

static int msls_run_cases(const struct msls_env *e, const char *empty,
                          const char *base, int *fails)
{
    int rc = msls_negative_controls(e, fails);
    if (rc == 0) rc = msls_split_literal(e, fails);
    if (rc == 0) rc = msls_ratchet(e, fails);
    if (rc == 0) rc = msls_stale(e, fails);
    if (rc == 0) rc = msls_regression(e, fails);
    if (rc == 0) rc = msls_positive_controls(e, fails);
    if (rc == 0) rc = msls_comment_opener_and_builder(e, fails);
    if (rc == 0) rc = msls_baseline_io(e);
    if (rc == 0) rc = msls_hollow_scan(empty, base, fails);
    return rc;
}

int check_model_sql_literals_selftest(void)
{
    char tmpl[4096];
    lint_fixture_dir owned;
#if defined(_WIN32)
    if (lint_fixture_private_root(&owned, "build", "msl-", tmpl, sizeof tmpl))
        return 2;
    char *tmp = tmpl;
#else
    if (ovf(snprintf(tmpl, sizeof tmpl,
                     "build/z23-lint-msl-selftest.XXXXXX"), sizeof tmpl))
        return 2;
    char *tmp = mkdtemp(tmpl);
    if (!tmp)
        return die("z23-lint: mkdir failed: %s\n", tmpl);
#endif

    char models[4096], base[4096], empty[4096];
    int rc = msls_setup(tmp, models, sizeof models, base, sizeof base,
                        empty, sizeof empty);
    int fails = 0;
    if (rc == 0) {
        struct msls_env e = { .root = models, .base = base };
        rc = msls_run_cases(&e, empty, base, &fails);
    }

    lct_env_unset("ZCL_MODEL_SQL_SCAN_ROOT");
    lct_env_unset("ZCL_MODEL_SQL_BASELINE");
    lct_env_unset("ZCL_MODEL_SQL_FILE_FLOOR");
    lct_env_unset("ZCL_LINT_MODE");
    if (lint_fixture_cleanup(&owned, tmp))
        return 2;
    if (rc)
        return rc;
    if (fails)
        return 1;
    return st_ok(0,
        "[check_model_sql_literals] SELFTEST PASS (SELECT/INSERT/UPDATE/"
        "DELETE/split literals fail; baselined tolerated; stale row and "
        "regression fail; lowercase token, continuation fragment, "
        "commented SQL, builder caller and the builder itself pass; "
        "hollow scan exits 2)\n");
}
