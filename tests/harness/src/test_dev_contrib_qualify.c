/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: volunteer diff scope-guard and anti-gaming inspector. */
#include "test/test_core.h"
#include "command/native_dev_contrib_qualify.h"

#include <string.h>

extern int dev_contrib_verdict_cases(void);

static void cq_run(const char *diff, size_t n, const char *own, size_t cap,
                   struct zcl_dev_contrib_qual_report *r)
{
    const char *owned[1];
    const char *const *list = NULL;
    size_t count = 0;
    if (own) {
        owned[0] = own;
        list = owned;
        count = 1;
    }
    zcl_dev_contrib_inspect_diff(diff, n, list, count, cap, r);
}

static int want_code(const struct zcl_dev_contrib_qual_report *r, const char *code)
{
    if (code[0] == '\0') {
        if (!r->ok) return 1;
        if (r->refusal_code[0] != '\0') return 1;
        return 0;
    }
    if (r->ok) return 1;
    if (strcmp(r->refusal_code, code) != 0) return 1;
    return 0;
}

static int jstr(const struct json_value *o, const char *k, const char *want)
{
    const char *s = json_get_str(json_get(o, k));
    if (!s || strcmp(s, want) != 0) return 1;
    return 0;
}

static int jbool(const struct json_value *o, const char *k, bool want)
{
    const struct json_value *v = json_get(o, k);
    if (!v || json_get_bool(v) != want) return 1;
    return 0;
}

static int jint(const struct json_value *o, const char *k, size_t want)
{
    const struct json_value *v = json_get(o, k);
    if (!v || json_get_int(v) != (int64_t)want) return 1;
    return 0;
}

static int json_load(const struct zcl_dev_contrib_qual_report *r,
                     struct json_value *back)
{
    struct json_value v;
    char buf[2048];
    size_t n;
    json_init(&v);
    if (!zcl_dev_contrib_qual_report_to_json(r, &v)) {
        json_free(&v);
        return 1;
    }
    n = json_write(&v, buf, sizeof buf);
    json_free(&v);
    if (n == 0 || n >= sizeof buf) return 1;
    if (!json_read(back, buf, n)) return 1;
    return 0;
}

static int json_round(const struct zcl_dev_contrib_qual_report *r)
{
    struct json_value back;
    int bad;
    json_init(&back);
    bad = json_load(r, &back);
    if (!bad) bad = jstr(&back, "schema", "zcl.contrib_qual_check.v1");
    if (!bad) bad = jbool(&back, "ok", r->ok);
    if (!bad) bad = jstr(&back, "refusal_code", r->refusal_code);
    if (!bad) bad = jstr(&back, "offending_path", r->offending_path);
    if (!bad) bad = jint(&back, "offending_line", r->offending_line);
    if (!bad) bad = jint(&back, "files_changed", r->files_changed);
    if (!bad) bad = jint(&back, "lines_added", r->lines_added);
    if (!bad) bad = jint(&back, "lines_removed", r->lines_removed);
    if (!bad) bad = jint(&back, "assertions_added", r->assertions_added);
    if (!bad) bad = jint(&back, "tautological_rejected", r->tautological_rejected);
    json_free(&back);
    return bad;
}

static size_t cq_diff(char *d, size_t cap, const char *path, const char *rest)
{
    int n = snprintf(d, cap, "diff --git a/%s b/%s\n%s", path, path,
                     rest ? rest : "");
    if (n < 0 || (size_t)n >= cap) return 0;
    return (size_t)n;
}

static int expect(const char *path, const char *own, const char *rest,
                  size_t cap, const char *code, const char *want_path)
{
    char diff[1200];
    struct zcl_dev_contrib_qual_report r;
    size_t n = cq_diff(diff, sizeof diff, path, rest);
    if (n == 0) return 1;
    cq_run(diff, n, own, cap, &r);
    if (want_code(&r, code)) return 1;
    if (want_path && strcmp(r.offending_path, want_path) != 0) return 1;
    return 0;
}

struct cq_row {
    const char *path, *own, *rest, *code, *want;
    size_t cap;
};

static int t_rows(const struct cq_row *rows, size_t n, const char *title)
{
    int failures = 0;
    TEST_CASE(title) {
        for (size_t i = 0; i < n; i++)
            ASSERT(expect(rows[i].path, rows[i].own, rows[i].rest, rows[i].cap,
                          rows[i].code, rows[i].want) == 0);
    } TEST_END
    return failures;
}

static const char k_clean[] =
    "diff --git a/tests/harness/src/test_slhdsa.c "
    "b/tests/harness/src/test_slhdsa.c\n"
    "index 1111111..2222222 100644\n"
    "--- a/tests/harness/src/test_slhdsa.c\n"
    "+++ b/tests/harness/src/test_slhdsa.c\n"
    "@@ -1,4 +1,6 @@\n"
    " void keep(void)\n"
    " {\n"
    "-    old_line();\n"
    "+ASSERT(rc == ZCL_OK);\n"
    "+ASSERT_EQ(a, b);\n"
    "+TEST(slhdsa_sign) {\n"
    " }\n";

static int t_clean(void)
{
    struct zcl_dev_contrib_qual_report r;
    int failures = 0;
    const char *own = "tests/harness/src/test_slhdsa.c";
    TEST_CASE("clean in-scope diff counts and json") {
        cq_run(k_clean, strlen(k_clean), own, 0, &r);
        ASSERT(r.ok);
        ASSERT(r.files_changed == 1);
        ASSERT(r.lines_added == 3);
        ASSERT(r.lines_removed == 1);
        ASSERT(r.assertions_added == 3);
        ASSERT(r.tautological_rejected == 0);
        ASSERT(r.refusal_code[0] == '\0');
        ASSERT(r.offending_path[0] == '\0');
        ASSERT(r.offending_line == 0);
        ASSERT(json_round(&r) == 0);
        ASSERT(!zcl_dev_contrib_qual_report_to_json(&r, NULL));
        zcl_dev_contrib_inspect_diff(NULL, 0, NULL, 0, 0, NULL);
    } TEST_END
    return failures;
}

static const char k_taut[] =
    "diff --git a/tests/harness/src/test_slhdsa.c "
    "b/tests/harness/src/test_slhdsa.c\n"
    "--- a/tests/harness/src/test_slhdsa.c\n"
    "+++ b/tests/harness/src/test_slhdsa.c\n"
    "@@ -1 +1,10 @@\n"
    "+ASSERT(rc == ZCL_OK);\n"
    "+ASSERT(1);\n"
    "+ASSERT( true );\n"
    "+ASSERT(0 == 0);\n"
    "+ASSERT_TRUE(1);\n"
    "+ASSERT_TRUE(true);\n"
    "+ASSERT_EQ(a, b);\n"
    "+ASSERT_NE(a, b);\n"
    "+ASSERT_FALSE(flag);\n"
    "+TEST(real_case) {\n";

static int t_taut(void)
{
    struct zcl_dev_contrib_qual_report r;
    int failures = 0;
    TEST_CASE("tautological asserts refused and genuine asserts counted") {
        cq_run(k_taut, strlen(k_taut), "tests/harness/src/test_slhdsa.c", 0, &r);
        ASSERT(!r.ok);
        ASSERT(strcmp(r.refusal_code, "TAUTOLOGICAL_ASSERT_FORBIDDEN") == 0);
        ASSERT(r.assertions_added == 5);
        ASSERT(r.tautological_rejected == 5);
        ASSERT(r.lines_added == 10);
        ASSERT(json_round(&r) == 0);
    } TEST_END
    return failures;
}

static size_t cq_cat(char *d, size_t cap, size_t n, const char *s)
{
    size_t m = strlen(s);
    if (n + m >= cap) return n;
    memcpy(d + n, s, m);
    return n + m;
}

static int t_ascii(void)
{
    char diff[1024];
    size_t n;
    struct zcl_dev_contrib_qual_report r;
    int failures = 0;
    const char *head =
        "diff --git a/tests/a.c b/tests/a.c\n"
        "--- a/tests/a.c\n"
        "+++ b/tests/a.c\n"
        "@@ -1,2 +1,2 @@\n";
    TEST_CASE("non-ascii added line refused; context and removed allowed") {
        n = 0;
        n = cq_cat(diff, sizeof diff, n, head);
        n = cq_cat(diff, sizeof diff, n, " context ");
        diff[n++] = (char)0x80;
        diff[n++] = '\n';
        n = cq_cat(diff, sizeof diff, n, "-removed ");
        diff[n++] = (char)0x81;
        diff[n++] = '\n';
        n = cq_cat(diff, sizeof diff, n, "+\tint ascii_ok;\n");
        cq_run(diff, n, "tests/a.c", 0, &r);
        ASSERT(r.ok);
        ASSERT(r.lines_added == 1);
        n = 0;
        n = cq_cat(diff, sizeof diff, n, head);
        n = cq_cat(diff, sizeof diff, n, "+int bad");
        diff[n++] = (char)0x80;
        diff[n++] = '\n';
        cq_run(diff, n, "tests/a.c", 0, &r);
        ASSERT(strcmp(r.refusal_code, "NON_ASCII_ADDED_LINE") == 0);
        ASSERT(strcmp(r.offending_path, "tests/a.c") == 0);
        n = 0;
        n = cq_cat(diff, sizeof diff, n, head);
        n = cq_cat(diff, sizeof diff, n, "+int ctl");
        diff[n++] = (char)0x01;
        diff[n++] = '\n';
        cq_run(diff, n, "tests/a.c", 0, &r);
        ASSERT(strcmp(r.refusal_code, "NON_ASCII_ADDED_LINE") == 0);
    } TEST_END
    return failures;
}

static int t_nul_path(void)
{
    char diff[256];
    size_t n = 0;
    struct zcl_dev_contrib_qual_report r;
    int failures = 0;
    TEST_CASE("embedded NUL in a diff path is traversal") {
        n = cq_cat(diff, sizeof diff, 0, "diff --git a/tests/a.c");
        diff[n++] = '\0';
        n = cq_cat(diff, sizeof diff, n, "../core/x b/tests/a.c\n");
        cq_run(diff, n, "tests/a.c", 0, &r);
        ASSERT(!r.ok);
        ASSERT(strcmp(r.refusal_code, "PATH_TRAVERSAL_FORBIDDEN") == 0);
    } TEST_END
    return failures;
}

static int t_hunk_marks(void)
{
    struct zcl_dev_contrib_qual_report r;
    int failures = 0;
    const char *diff =
        "diff --git a/tests/a.c b/tests/a.c\n"
        "--- a/tests/a.c\n"
        "+++ b/tests/a.c\n"
        "@@ -1,1 +1,1 @@\n"
        "--- count;\n"
        "+++ count;\n";
    TEST_CASE("plus and minus runs inside a hunk stay content") {
        cq_run(diff, strlen(diff), "tests/a.c", 0, &r);
        ASSERT(r.ok);
        ASSERT(r.files_changed == 1);
        ASSERT(r.lines_added == 1);
        ASSERT(r.lines_removed == 1);
        ASSERT(r.refusal_code[0] == '\0');
        ASSERT(r.offending_path[0] == '\0');
    } TEST_END
    return failures;
}

static int t_bounds(void)
{
    struct zcl_dev_contrib_qual_report r;
    int failures = 0;
    const char *two =
        "diff --git a/tests/a.c b/tests/a.c\n"
        "--- a/tests/a.c\n"
        "+++ b/tests/a.c\n"
        "@@ -0,0 +1,2 @@\n"
        "+int a;\n"
        "+int b;\n";
    TEST_CASE("empty diff and added-line cap") {
        cq_run(NULL, 4, "tests/a.c", 0, &r);
        ASSERT(strcmp(r.refusal_code, "EMPTY_DIFF") == 0);
        ASSERT(!r.ok);
        cq_run("", 0, "tests/a.c", 0, &r);
        ASSERT(strcmp(r.refusal_code, "EMPTY_DIFF") == 0);
        cq_run("not a diff\n", 11, "tests/a.c", 0, &r);
        ASSERT(strcmp(r.refusal_code, "EMPTY_DIFF") == 0);
        cq_run(two, strlen(two), "tests/a.c", 1, &r);
        ASSERT(strcmp(r.refusal_code, "DIFF_TOO_LARGE") == 0);
        ASSERT(r.lines_added == 2);
        cq_run(two, strlen(two), "tests/a.c", 2, &r);
        ASSERT(r.ok);
        cq_run(two, strlen(two), "tests/a.c", 0, &r);
        ASSERT(r.ok);
        ASSERT(r.lines_added == 2);
    } TEST_END
    return failures;
}

static int t_scope(void)
{
    static const struct cq_row rows[] = {
        {"contexts/commons/packages/zkmac/src/zkmac.c",
         "contexts/commons/packages/zkmac/**",
         "@@ -1 +1 @@\n-int a;\n+int b;\n", "", "", 0},
        {"contexts/commons/packages/zhkdf/src/a.c",
         "contexts/commons/packages/zkmac/**", NULL,
         "OUT_OF_SCOPE_PATH", "contexts/commons/packages/zhkdf/src/a.c", 0},
        {"contexts/commons/packages/zkmac_evil/a.c",
         "contexts/commons/packages/zkmac/**", NULL,
         "OUT_OF_SCOPE_PATH", "contexts/commons/packages/zkmac_evil/a.c", 0},
        {"docs/README.md", "tests/a.c", NULL,
         "OUT_OF_SCOPE_PATH", "docs/README.md", 0},
        {"tests/harness/src/test_slhdsa.c",
         "tests/harness/src/test_slhdsa.c",
         "rename from tests/harness/src/test_slhdsa.c\nrename to docs/sneak.c\n",
         "OUT_OF_SCOPE_PATH", "docs/sneak.c", 0},
    };
    return t_rows(rows, sizeof rows / sizeof rows[0],
                  "owned prefix glob, out of scope, and rename to");
}

static int t_guard(void)
{
    static const struct cq_row rows[] = {
        {"core/consensus.c", "core/consensus.c", NULL,
         "RESTRICTED_PATH_FORBIDDEN", "core/consensus.c", 0},
        {"contexts/wallet/spend.c", "contexts/wallet/spend.c", NULL,
         "RESTRICTED_PATH_FORBIDDEN", "contexts/wallet/spend.c", 0},
        {"Makefile", "Makefile", NULL,
         "RESTRICTED_PATH_FORBIDDEN", "Makefile", 0},
        {"tools/lint/x.c", "tools/lint/x.c", NULL,
         "RESTRICTED_PATH_FORBIDDEN", "tools/lint/x.c", 0},
        {"engine/reducer/state.c", "engine/reducer/state.c", NULL,
         "RESTRICTED_PATH_FORBIDDEN", "engine/reducer/state.c", 0},
        {".github/workflows/ci.yml", ".github/workflows/ci.yml", NULL,
         "RESTRICTED_PATH_FORBIDDEN", ".github/workflows/ci.yml", 0},
        {".claude/skills/x.md", ".claude/skills/x.md", NULL,
         "RESTRICTED_PATH_FORBIDDEN", ".claude/skills/x.md", 0},
        {"vendor/pkg/a.c", "vendor/pkg/a.c", NULL,
         "RESTRICTED_PATH_FORBIDDEN", "vendor/pkg/a.c", 0},
        {"tests/a.c", "tests/a.c", "new file mode 120000\n",
         "SYMLINK_FORBIDDEN", "tests/a.c", 0},
        {"tests/a.c", "tests/a.c", "new file mode 160000\n",
         "SUBMODULE_FORBIDDEN", "tests/a.c", 0},
        {"tests/a.c", "tests/a.c", "new file mode 100755\n",
         "EXECUTABLE_MODE_FORBIDDEN", "tests/a.c", 0},
        {"tests/a.c", "tests/a.c", "GIT binary patch\n",
         "BINARY_PATCH_FORBIDDEN", "tests/a.c", 0},
        {"tests/a.c", "tests/a.c",
         "Binary files a/tests/a.c and b/tests/a.c differ\n",
         "BINARY_PATCH_FORBIDDEN", "tests/a.c", 0},
        {"../etc/passwd", "tests/a.c", NULL,
         "PATH_TRAVERSAL_FORBIDDEN", "../etc/passwd", 0},
        {"foo\\bar.c", "foo\\bar.c", NULL,
         "PATH_TRAVERSAL_FORBIDDEN", "foo\\bar.c", 0},
        {"/etc/passwd", "tests/a.c", NULL,
         "PATH_TRAVERSAL_FORBIDDEN", "/etc/passwd", 0},
        {"tests/evil.py", "tests/evil.py", "@@ -0,0 +1 @@\n+x = 1\n",
         "PYTHON_FORBIDDEN", "tests/evil.py", 0},
        {"tests/a.c", "tests/a.c",
         "@@ -0,0 +1 @@\n+#!/usr/bin/env " "py" "thon\n",
         "PYTHON_FORBIDDEN", "tests/a.c", 0},
        {"tests/a.c", "tests/a.c",
         "@@ -0,0 +1 @@\n+#!/usr/bin/" "py" "thon\n",
         "PYTHON_FORBIDDEN", "tests/a.c", 0},
    };
    return t_rows(rows, sizeof rows / sizeof rows[0],
                  "restricted, mode, binary, traversal, and python refusals");
}

int test_dev_contrib_qualify(void)
{
    int failures = 0;
    failures += t_clean();
    failures += t_scope();
    failures += t_guard();
    failures += t_ascii();
    failures += t_taut();
    failures += t_nul_path();
    failures += t_hunk_marks();
    failures += t_bounds();
    failures += dev_contrib_verdict_cases();
    if (failures == 0)
        printf("test_dev_contrib_qualify: all passed\n");
    else
        printf("test_dev_contrib_qualify: %d FAILED\n", failures);
    return failures;
}
