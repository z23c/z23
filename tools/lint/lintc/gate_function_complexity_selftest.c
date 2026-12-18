/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: selftest of check-cyclomatic-complexity. Proves the metric (the
 * decision points, the preprocessor branch structure, the literal and comment
 * skipping) and the ratchet semantics (exact pins, growth, retired and stale
 * pins, --tighten-baseline, --write-baseline) against fixtures under a private
 * scratch directory. The gate itself lives in gate_function_complexity.c and
 * shares its scanner and ratchet through gate_function_complexity_priv.h.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "lintc.h"
#include "lintc_env.h"
#include "lint_narrow_hook.h"
#include "gate_function_complexity_priv.h"

/* ── selftest ──────────────────────────────────────────────────────────── */

struct cyc_st_acc {
    char name[32][CYC_NAME];
    int m[32];
    int n;
};

static int cyc_st_collect(const char *path, const char *name, int line,
                          int m, void *ctx)
{
    struct cyc_st_acc *a = ctx;
    (void)path;
    (void)line;
    if (a->n >= 32 || strlen(name) >= CYC_NAME)
        return die("z23-lint: selftest overflow\n", "");
    memcpy(a->name[a->n], name, strlen(name) + 1);
    a->m[a->n] = m;
    a->n++;
    return 0;
}

/* Scan text; want exactly one function named `name` with metric `m`. */
static int cyc_st_one(const char *text, const char *name, int m)
{
    struct cyc_st_acc a;
    memset(&a, 0, sizeof a);
    if (cyc_scan_text(text, "st.c", cyc_st_collect, &a))
        return 1;
    if (a.n != 1 || strcmp(a.name[0], name) != 0 || a.m[0] != m) {
        fprintf(stderr, "check_cyclomatic_complexity selftest: want %s M=%d, "
                "got n=%d%s\n", name, m, a.n,
                a.n ? "" : " (no function found)");
        return 1;
    }
    return 0;
}

/* Scan text; want exactly two functions, in order, with those metrics. */
static int cyc_st_two(const char *text, const char *n1, int m1,
                      const char *n2, int m2)
{
    struct cyc_st_acc a;
    memset(&a, 0, sizeof a);
    if (cyc_scan_text(text, "st.c", cyc_st_collect, &a))
        return 1;
    if (a.n != 2 || strcmp(a.name[0], n1) != 0 || a.m[0] != m1
        || strcmp(a.name[1], n2) != 0 || a.m[1] != m2) {
        fprintf(stderr, "check_cyclomatic_complexity selftest: want %s M=%d "
                "then %s M=%d, got n=%d (first %s M=%d)\n", n1, m1, n2, m2,
                a.n, a.n ? a.name[0] : "-", a.n ? a.m[0] : 0);
        return 1;
    }
    return 0;
}

static int cyc_st_none(const char *text)
{
    struct cyc_st_acc a;
    memset(&a, 0, sizeof a);
    if (cyc_scan_text(text, "st.c", cyc_st_collect, &a))
        return 1;
    if (a.n != 0) {
        fprintf(stderr, "check_cyclomatic_complexity selftest: want no "
                "function, got %s\n", a.name[0]);
        return 1;
    }
    return 0;
}

/* && and || count once, and only when the two characters are adjacent. */
static int cyc_st_logic_ops(void)
{
    int bad = 0;
    /* address-of and bitwise & never pair: one decision here, the if */
    bad |= cyc_st_one("int amp_addr(int a, int b)\n{\n"
                      "    f(&a);\n"
                      "    g(&a, &b);\n"
                      "    if (a & b) {\n        return 1;\n    }\n"
                      "    return 0;\n}\n", "amp_addr", 2);
    /* a real && is one decision on top of the if */
    bad |= cyc_st_one("int amp_and(int a, int b)\n{\n"
                      "    if (a && b)\n        return 1;\n"
                      "    return 0;\n}\n", "amp_and", 3);
    /* bitwise | never pairs with a later ||; the || is one decision */
    bad |= cyc_st_one("int bar_or(int p, int q, int c, int d)\n{\n"
                      "    int x = p | q;\n"
                      "    if (c || d)\n        return x;\n"
                      "    return 0;\n}\n", "bar_or", 3);
    /* &=, |=, &&= and ||= are not decisions */
    bad |= cyc_st_one("int assign_ops(int a, int b)\n{\n"
                      "    a &= b;\n    a |= b;\n"
                      "    return a;\n}\n", "assign_ops", 1);
    return bad;
}

/* Every branch of a preprocessor conditional is counted; only the brace and
 * paren structure comes from the first branch. */
static int cyc_st_pp_cond(void)
{
    int bad = 0;
    /* branches that each open a brace would desynchronise the depth and
     * swallow every later function; the decisions in both branches count,
     * and the if after the #endif belongs to the function it is written in */
    bad |= cyc_st_two("int split_brace(int x)\n{\n"
                      "#if ZCL_ALT\n"
                      "    if (x > 0) {\n"
                      "#else\n"
                      "    if (x < 0) {\n"
                      "#endif\n"
                      "        x++;\n"
                      "    }\n"
                      "    if (x > 5)\n        x = 5;\n"
                      "    return x;\n}\n"
                      "int after_region(int y)\n{\n"
                      "    if (y)\n        return 1;\n"
                      "    return 0;\n}\n",
                      "split_brace", 4, "after_region", 2);
    /* #if inside #if, in both the first and a later branch: the region
     * stack pairs each #endif with its own opener */
    bad |= cyc_st_two("int nest(int x)\n{\n"
                      "#if A\n"
                      "#if B\n"
                      "    if (x) x++;\n"
                      "#endif\n"
                      "    if (x) x--;\n"
                      "#else\n"
                      "#if C\n"
                      "    if (x) x += 2;\n"
                      "#endif\n"
                      "    if (x) x += 3;\n"
                      "#endif\n"
                      "    return x;\n}\n"
                      "int tail(int y) { if (y) return 1; return 0; }\n",
                      "nest", 5, "tail", 2);
    /* an #elif chain: every arm is measured, the last arm restores the
     * first arm's structure, and the next function is still found */
    bad |= cyc_st_two("int elifs(int x)\n{\n"
                      "#if A\n"
                      "    if (x) x += 1;\n"
                      "#elif B\n"
                      "    if (x) x += 2;\n"
                      "#elifdef C\n"
                      "    if (x) x += 3;\n"
                      "#else\n"
                      "    if (x) x += 4;\n"
                      "#endif\n"
                      "    return x;\n}\n"
                      "int elif_tail(int y) { if (y) return 1; return 0; }\n",
                      "elifs", 5, "elif_tail", 2);
    /* #ifndef with no #else at all: the single branch is the structure */
    bad |= cyc_st_two("int noelse(int x)\n{\n"
                      "#ifndef ZCL_ALT\n"
                      "    if (x) x++;\n"
                      "#endif\n"
                      "    if (x) x--;\n"
                      "    return x;\n}\n"
                      "int noelse_tail(int y) { if (y) return 1; "
                      "return 0; }\n",
                      "noelse", 3, "noelse_tail", 2);
    /* the #else definition of a name is a second definition, keyed name#2 */
    bad |= cyc_st_two("#ifdef ZCL_ALT\n"
                      "int dup_fn(int x) { return x ? 1 : 0; }\n"
                      "#else\n"
                      "int dup_fn(int x) { if (x) return x ? 1 : 0; "
                      "return 0; }\n"
                      "#endif\n", "dup_fn", 2, "dup_fn#2", 3);
    /* a name defined twice outside any conditional still keys as name#2 */
    bad |= cyc_st_two("int twice(int x) { return x ? 1 : 0; }\n"
                      "int twice(int x) { if (x) return 1; return 0; }\n",
                      "twice", 2, "twice#2", 2);
    return bad;
}

/* A `#endif` inside a block comment, a line comment, or a continued string
 * literal is not a directive: honouring one would close the region early,
 * leave the later braces unpaired, and swallow the next function. */
static int cyc_st_pp_hidden(void)
{
    return cyc_st_two("int cmt_pp(int x)\n{\n"
                      "#if ZCL_ALT\n"
                      "    /* #endif */\n"
                      "    /*\n"
                      "#endif\n"
                      "     */\n"
                      "    // #endif\n"
                      "    const char *s = \"\\\n"
                      "#endif\\\n"
                      "\";\n"
                      "    if (x) {\n"
                      "#else\n"
                      "    if (x) {\n"
                      "#endif\n"
                      "        x++;\n"
                      "    }\n"
                      "    return (int)s[x];\n}\n"
                      "int cmt_tail(int y)\n{\n"
                      "    if (y)\n        return 1;\n"
                      "    return 0;\n}\n",
                      "cmt_pp", 3, "cmt_tail", 2);
}

/* Branches that do not end at the same depth have no single structure to
 * resume from. The gate refuses the file instead of silently attributing
 * every later function to this one. */
static int cyc_st_pp_desync(void)
{
    struct cyc_st_acc a;
    memset(&a, 0, sizeof a);
    fputs("check_cyclomatic_complexity selftest: the next z23-lint line is "
          "expected\n", stderr);
    if (cyc_scan_text("int lopsided(int x)\n{\n"
                      "#if ZCL_WIN\n"
                      "    if (x) {\n"
                      "    return 1;\n"
                      "#else\n"
                      "    if (x) { return 2; }\n"
                      "#endif\n"
                      "    return 0;\n}\n"
                      "int swallowed(int y)\n{\n"
                      "    if (y)\n        return 1;\n"
                      "    return 0;\n}\n",
                      "st.c", cyc_st_collect, &a))
        return 0;
    fputs("check_cyclomatic_complexity selftest: unbalanced preprocessor "
          "branches were not refused\n", stderr);
    return 1;
}

/* CRLF must preserve the same macro/comment splices and decisions as LF. */
static int cyc_st_pp_splice(void)
{
    static const char text[] =
        "#if ENABLED\n"
        "int splice(int x)\n{\n"
        "#define BODY do { \\\n"
        "    if (x) { } \\\n"
        "} while (0)\n"
        "    // continued comment \\\n"
        "    if (x) return 99;\n"
        "    if (x) return 1;\n"
        "    return 0;\n}\n"
        "#else\n#define UNAVAILABLE 1\n#endif\n"
        "int splice_tail(int y) { if (y) return 1; return 0; }\n";
    char crlf[2 * sizeof text];
    size_t j = 0;
    for (size_t i = 0; i < sizeof text - 1; i++) {
        if (text[i] == '\n')
            crlf[j++] = '\r';
        crlf[j++] = text[i];
    }
    crlf[j] = '\0';
    return cyc_st_two(text, "splice", 2, "splice_tail", 2)
        | cyc_st_two(crlf, "splice", 2, "splice_tail", 2);
}

/* A function-like macro defined in a .c file is measured like a function:
 * control flow moved into a macro cannot dodge the cap. The standard
 * do { ... } while (0) wrapper's while is no decision point; object-like
 * macros are not functions. */
static int cyc_st_macro(void)
{
    static const char over[] =
        "#define BIG(x) do { \\\n"
        "    if (x == 0) goto a; \\\n"
        "    switch (x) { \\\n"
        "    case 1: goto a; case 2: goto a; case 3: goto a; \\\n"
        "    case 4: goto a; case 5: goto a; case 6: goto a; \\\n"
        "    case 7: goto a; case 8: goto a; case 9: goto a; \\\n"
        "    case 10: goto a; case 11: goto a; case 12: goto a; \\\n"
        "    case 13: goto a; case 14: goto a; case 15: goto a; \\\n"
        "    default: break; } \\\n"
        "} while (0)\n"
        "int user(int v) { BIG(v); return 0; }\n";
    static const char wrap[] =
        "#define LOGIT(x) do { printf(\"%d\", (x)); } while (0)\n";
    static const char calm[] =
        "#define PICK(a, b) ((a) > (b) ? (a) : (b))\n"
        "#define FLAG 1 && 2 && 3 && 4 && 5 && 6 && 7 && 8 && 9 && 10 && 11 \\\n"
        "    && 12 && 13 && 14 && 15 && 16 && 17\n";
    return cyc_st_two(over, "BIG", 17, "user", 1)
        | cyc_st_one(wrap, "LOGIT", 1)
        | cyc_st_one(calm, "PICK", 2);
}

static int cyc_st_return_declarators(void)
{
    int bad = cyc_st_one("static int (*find_tool(const char *name))(int, char **) {\n"
                         "for (int i = 0; i < 1; i++) { if (name) return 0; }\n"
                         "return 0; }\n", "find_tool", 3);
    bad |= cyc_st_one("static int (*(*nested(int x))(int))(char) {\n"
                      "if (x) return 0; return 0; }\n", "nested", 2);
    bad |= cyc_st_one("int (*(grouped)(int x))(int) {\n"
                      "if (x) return 0; return 0; }\n", "grouped", 2);
    bad |= cyc_st_two("int (plain)(int x) { if (x) return 1; return 0; }\n"
                      "typedef int result; result (typed)(int x) { if (x) return 1; return 0; }\n",
                      "plain", 2, "typed", 2);
    bad |= cyc_st_one("int (((*wrapped(int x))))(int) {\n"
                      "if (x) return 0; return 0; }\n", "wrapped", 2);
    bad |= cyc_st_one("int apply(int (*callback)(int), int x) {\n"
                      "if (x) return callback(x); return 0; }\n", "apply", 2);
    bad |= cyc_st_one("int (*select_callback(int (*callback)(int), int x))(int) {\n"
                      "if (x) return callback; return 0; }\n", "select_callback", 2);
    bad |= cyc_st_one("int (*array_return(int x))[1 + sizeof(int)] {\n"
                      "if (x) return 0; return 0; }\n", "array_return", 2);
    bad |= cyc_st_one("int (*array_cond(int x))[\n#if X\n3\n#else\n3\n#endif\n"
                      "] { if (x) return 0; return 0; }\n", "array_cond", 2);
    bad |= cyc_st_one("static int (*pp_return(\n#if X\nint x\n#else\nint x\n#endif\n"
                      "))(int) { if (x) return 0; return 0; }\n", "pp_return", 2);
    bad |= cyc_st_none("int (**slot)(int) = &(int (*)(int)){0};\nint (*factory(int))(int);\n"
                       "struct callbacks { int (*fn)(int); };\n"
                       "static struct callbacks table = { .fn = 0 };\n");
    bad |= cyc_st_one("int (**slot)(int) = &(int (*)(int)){0};\n"
                      "int after_initializer(int x) { if (x) return 1; return 0; }\n",
                      "after_initializer", 2);
    bad |= cyc_st_two("#if X\nint (*variant(int x))(int) { if(x) return 0; return 0; }\n"
                      "#else\nint (*variant(int x))(int) { if(x && x > 1) return 0; return 0; }\n"
                      "#endif\n", "variant", 2, "variant#2", 3);
    return bad;
}

static int cyc_st_return_array_desync(void)
{
    struct cyc_st_acc a = {0};
    fputs("check_cyclomatic_complexity selftest: the next bracket mismatch is expected\n", stderr);
    if (cyc_scan_text("int (*array(int x))\n#if X\n[3]\n#else\n[3\n#endif\n"
                      "{ if (x) return 0; return 0; }\n", "st.c", cyc_st_collect, &a))
        return 0;
    fputs("check_cyclomatic_complexity selftest: unbalanced array branches were not refused\n", stderr);
    return 1;
}

static int cyc_st_metric(void)
{
    int bad = cyc_st_logic_ops() | cyc_st_pp_cond() | cyc_st_pp_hidden()
        | cyc_st_pp_desync() | cyc_st_pp_splice() | cyc_st_macro()
        | cyc_st_return_declarators() | cyc_st_return_array_desync();
    /* exactly at the cap passes the cap: 14 decision points -> M=15 */
    bad |= cyc_st_one("int cap15(int x)\n{\n"
                      "    int r = 0;\n"
                      "    if (x > 0) r++;\n    if (x > 1) r++;\n"
                      "    if (x > 2) r++;\n    if (x > 3) r++;\n"
                      "    if (x > 4) r++;\n    if (x > 5) r++;\n"
                      "    if (x > 6) r++;\n    if (x > 7) r++;\n"
                      "    if (x > 8) r++;\n    if (x > 9) r++;\n"
                      "    if (x > 10) r++;\n   if (x > 11) r++;\n"
                      "    if (x > 12) r++;\n   if (x > 13) r++;\n"
                      "    return r;\n}\n", "cap15", 15);
    /* one more decision point -> M=16 */
    bad |= cyc_st_one("int cap16(int x)\n{\n"
                      "    int r = 0;\n"
                      "    if (x > 0) r++;\n    if (x > 1) r++;\n"
                      "    if (x > 2) r++;\n    if (x > 3) r++;\n"
                      "    if (x > 4) r++;\n    if (x > 5) r++;\n"
                      "    if (x > 6) r++;\n    if (x > 7) r++;\n"
                      "    if (x > 8) r++;\n    if (x > 9) r++;\n"
                      "    if (x > 10) r++;\n   if (x > 11) r++;\n"
                      "    if (x > 12) r++;\n   if (x > 13) r++;\n"
                      "    if (x > 14) r++;\n   return r;\n}\n", "cap16", 16);
    /* each of &&, ||, ?, case adds exactly one; else/default/switch none */
    bad |= cyc_st_one("int ops(int a, int b)\n{\n"
                      "    switch (a) {\n"
                      "    case 1:\n"
                      "        return a && b ? 2 : 3;\n"
                      "    default:\n"
                      "        return a || b;\n"
                      "    }\n}\n", "ops", 5);
    bad |= cyc_st_one("int loops(int x)\n{\n"
                      "    for (int i = 0; i < x; i++) {\n"
                      "        while (x > 3)\n"
                      "            x--;\n"
                      "    }\n"
                      "    if (x)\n"
                      "        return 1;\n"
                      "    else\n"
                      "        return 0;\n}\n", "loops", 4);
    /* keywords inside string/char literals and both comment kinds hide */
    bad |= cyc_st_one("int hidden(void)\n{\n"
                      "    const char *s = \"if (x) && y ? z : case 1\";\n"
                      "    const char *q = \"quote \\\" if (y)\";\n"
                      "    char c = '?';\n"
                      "    // if (a) || b ? c : d, case 9:\n"
                      "    /* for (;;) while (1) case 7: && || ? */\n"
                      "    return s[0] == c && q[0] != c;\n}\n",
                      "hidden", 2);
    /* multi-line parameter list, attribute between return type and name */
    bad |= cyc_st_one("static ZCL_MUST_USE int\n"
                      "multi_line(\n"
                      "    int a,\n"
                      "    int b)\n"
                      "{\n"
                      "    return a + b;\n}\n", "multi_line", 1);
    bad |= cyc_st_one("static inline int inl(int x) { return x ? x : 0; }\n",
                      "inl", 2);
    /* prototypes, calls, struct/enum definitions, and initializers open
     * no body */
    bad |= cyc_st_none("int proto(int x);\n"
                       "extern int ext_fn(int);\n"
                       "struct point { int x; int y; };\n"
                       "struct point g_origin = { .x = 0, .y = 0 };\n"
                       "enum { RED, GREEN };\n"
                       "int arr[3] = { 1, 2, 3 };\n");
    bad |= cyc_st_none("typedef int (*cmp_fn)(const void *, const void *);\n");
    return bad;
}

static const char k_cyc_st_return_over[] =
    "int (*return_over(int x))(int) {\n"
    "if (x > 0) x--; if (x > 1) x--; if (x > 2) x--;\n"
    "if (x > 3) x--; if (x > 4) x--; if (x > 5) x--;\n"
    "if (x > 6) x--; if (x > 7) x--; if (x > 8) x--;\n"
    "if (x > 9) x--; if (x > 10) x--; if (x > 11) x--;\n"
    "if (x > 12) x--; if (x > 13) x--; if (x > 14) x--;\n"
    "return 0; }\n";

static const char k_cyc_st_fn[] =
    "int over_cap(int x)\n"
    "{\n"
    "    int r = 0;\n"
    "    if (x > 0) r++;\n    if (x > 1) r++;\n"
    "    if (x > 2) r++;\n    if (x > 3) r++;\n"
    "    if (x > 4) r++;\n    if (x > 5) r++;\n"
    "    if (x > 6) r++;\n    if (x > 7) r++;\n"
    "    if (x > 8) r++;\n    if (x > 9) r++;\n"
    "    if (x > 10) r++;\n   if (x > 11) r++;\n"
    "    if (x > 12) r++;\n   if (x > 13) r++;\n"
    "    if (x > 14) r++;\n   return r;\n"
    "}\n"
    "int calm(int x)\n"
    "{\n"
    "    return x + 1;\n"
    "}\n";

/* One gate run captured: the return code and both streams. */
struct cyc_st_run {
    int rc;
    char out[8192];
    char err[8192];
};

static int cyc_st_base_path(const char *root, char *bpath, size_t cap)
{
    return ovf(snprintf(bpath, cap, "%s/baseline.txt", root), cap);
}

/* Write base_body as the fixture baseline and run the gate once against the
 * fixture, optionally with --tighten-baseline semantics. */
static int cyc_st_exec_changed(const char *root, const char *base_body,
                               const char *mode, int tighten,
                               const struct lint_changed *changed,
                               struct cyc_st_run *r)
{
    char bpath[8192];
    if (cyc_st_base_path(root, bpath, sizeof bpath)
        || csr_write(bpath, base_body))
        return 1;
    FILE *out = lintc_tmpfile(), *err = lintc_tmpfile();
    if (!out || !err) {
        if (out)
            fclose(out);
        if (err)
            fclose(err);
        return 1;
    }
    r->rc = cyc_check_with_changed(root, bpath, mode, 0, tighten, out, err,
                                   changed);
    int bad = csr_slurp(out, r->out, sizeof r->out)
        || csr_slurp(err, r->err, sizeof r->err);
    fclose(out);
    fclose(err);
    return bad;
}

static int cyc_st_exec(const char *root, const char *base_body,
                       const char *mode, int tighten, struct cyc_st_run *r)
{
    return cyc_st_exec_changed(root, base_body, mode, tighten, NULL, r);
}

/* Pass when the run returned want_rc and needle (NULL: any text) appears on
 * stdout or stderr. */
static int cyc_st_want(const struct cyc_st_run *r, const char *what,
                       int want_rc, const char *needle)
{
    if (r->rc == want_rc
        && (!needle || strstr(r->out, needle) || strstr(r->err, needle)))
        return 0;
    fprintf(stderr, "check_cyclomatic_complexity selftest: %s want rc %d "
            "needle '%s'; got rc %d and:\n%s%s\n", what, want_rc,
            needle ? needle : "(none)", r->rc, r->out, r->err);
    return 1;
}

/* Run the check against the fixture with the given baseline body; assert
 * the return code and (when needle non-NULL) that the output names it. */
static int cyc_st_case(const char *root, const char *base_body,
                       const char *mode, int want_rc, const char *needle)
{
    struct cyc_st_run r;
    if (cyc_st_exec(root, base_body, mode, 0, &r))
        return 1;
    return cyc_st_want(&r, mode, want_rc, needle);
}

static int cyc_st_failure_marker(const char *root)
{
    struct cyc_st_run r;
    if (cyc_st_exec(root, "", "RATCHET", 0, &r)) return 1;
    return cyc_st_want(&r, "failure marker", 1,
                       "[check-cyclomatic-complexity] FAIL") ||
           cyc_st_want(&r, "failure function", 1, "over_cap M=16");
}

/* Read the fixture baseline back into buf. */
static int cyc_st_read_base(const char *root, char *buf, size_t cap)
{
    char bpath[8192];
    if (cyc_st_base_path(root, bpath, sizeof bpath))
        return 1;
    FILE *f = fopen(bpath, "r");
    if (!f)
        return 1;
    int bad = csr_slurp(f, buf, cap);
    fclose(f);
    return bad;
}

/* Run --tighten-baseline against base_body and assert: the return code, the
 * counts line, the reason text (NULL: none), and that the rewritten file is
 * exactly the generated header followed by rows. */
static int cyc_st_tighten(const char *root, const char *base_body,
                          int want_rc, const char *reason,
                          const char *counts, const char *rows)
{
    struct cyc_st_run r;
    char want[8192], got[8192];
    if (cyc_st_exec(root, base_body, "RATCHET", 1, &r))
        return 1;
    int bad = cyc_st_want(&r, "tighten", want_rc, counts);
    if (!bad && reason && !strstr(r.out, reason) && !strstr(r.err, reason)) {
        fprintf(stderr, "check_cyclomatic_complexity selftest: tighten "
                "missing reason '%s'\n", reason);
        bad = 1;
    }
    if (bad)
        return 1;
    if (ovf(snprintf(want, sizeof want, "%s%s", k_cyc_base_hdr, rows),
            sizeof want))
        return 1;
    if (cyc_st_read_base(root, got, sizeof got) || strcmp(got, want) != 0) {
        fprintf(stderr, "check_cyclomatic_complexity selftest: tighten "
                "rewrote the baseline wrongly:\n%s\n", got);
        return 1;
    }
    return 0;
}

/* A second tighten over its own output changes nothing: same counts, and
 * the file is byte-identical. */
static int cyc_st_tighten_twice(const char *root)
{
    struct cyc_st_run r;
    char first[8192], second[8192];
    if (cyc_st_exec(root, "case.c:over_cap:17\n", "RATCHET", 1, &r)
        || cyc_st_read_base(root, first, sizeof first))
        return 1;
    if (cyc_st_exec(root, first, "RATCHET", 1, &r)
        || cyc_st_want(&r, "tighten again", 0, "lowered=0 deleted=0 kept=1")
        || cyc_st_read_base(root, second, sizeof second))
        return 1;
    if (strcmp(first, second) != 0) {
        fputs("check_cyclomatic_complexity selftest: second tighten changed "
              "the baseline\n", stderr);
        return 1;
    }
    return 0;
}

/* --write-baseline regenerates exact pins: verify the generated file pins
 * the over-cap fixture function, excludes the under-cap one, and passes the
 * gate unchanged. */
static int cyc_st_writeback(const char *root)
{
    char wb[8192];
    if (ovf(snprintf(wb, sizeof wb, "%s/gen_baseline.txt", root), sizeof wb))
        return 1;
    if (cyc_write_baseline(root, wb))
        return 1;
    FILE *g = fopen(wb, "r");
    char body[8192];
    if (!g || csr_slurp(g, body, sizeof body)) {
        if (g)
            fclose(g);
        return 1;
    }
    fclose(g);
    if (strstr(body, "case.c:over_cap:16\n") == NULL
        || strstr(body, "calm") != NULL) {
        fputs("check_cyclomatic_complexity selftest: generated baseline "
              "content wrong\n", stderr);
        return 1;
    }
    FILE *out = lintc_tmpfile(), *err = lintc_tmpfile();
    int bad = !out || !err
        || cyc_check(root, wb, "RATCHET", 0, 0, out, err);
    if (bad)
        fputs("check_cyclomatic_complexity selftest: generated baseline "
              "did not pass\n", stderr);
    if (out)
        fclose(out);
    if (err)
        fclose(err);
    return bad;
}

/* Exercise the same extension set in the fixture walker and baseline writer. */
static int cyc_st_scope_files(const char *root)
{
    static const char *const paths[] = {
        "one.c", "two.h", "three.inc", "four.def", "return_pointer.c", "ignored.txt",
        "tests/fixtures/five.inc", "vendor/ignored.h", "build/ignored.def",
        "test-tmp/ignored.c", "vendor/tor_stub.c", "vendor/tor_stub_extra.c",
        "vendor/tor_stub.c.h", NULL
    };
    char dir[8192], path[8192];
    if (ovf(snprintf(dir, sizeof dir, "%s/vendor", root), sizeof dir) || csr_mkdirs(dir) ||
        ovf(snprintf(dir, sizeof dir, "%s/tests/fixtures", root), sizeof dir) || csr_mkdirs(dir) ||
        ovf(snprintf(dir, sizeof dir, "%s/build", root), sizeof dir) || csr_mkdirs(dir) ||
        ovf(snprintf(dir, sizeof dir, "%s/test-tmp", root), sizeof dir) || csr_mkdirs(dir))
        return 1;
    for (int i = 0; paths[i]; i++) {
        if (ovf(snprintf(path, sizeof path, "%s/%s", root, paths[i]), sizeof path) ||
            csr_write(path, strcmp(paths[i], "return_pointer.c") == 0
                            ? k_cyc_st_return_over : k_cyc_st_fn)) return 1;
    }
    if (ovf(snprintf(path, sizeof path, "%s/macro.h", root), sizeof path)) return 1;
    return csr_write(path, "#define macro(x) ((x)?1:0)+((x)?1:0)+((x)?1:0)+((x)?1:0)+"
        "((x)?1:0)+((x)?1:0)+((x)?1:0)+((x)?1:0)+((x)?1:0)+((x)?1:0)+"
        "((x)?1:0)+((x)?1:0)+((x)?1:0)+((x)?1:0)+((x)?1:0)\n");
}

static int cyc_st_scope_return_missing(const char *s)
{
    return !strstr(s, "return_pointer.c:1: return_over M=16") &&
        !strstr(s, "return_pointer.c:return_over:16");
}

static int cyc_st_scope_contents(const char *s)
{
    return !strstr(s, "one.c:") || !strstr(s, "two.h:") ||
        !strstr(s, "three.inc:") || !strstr(s, "four.def:") ||
        !strstr(s, "tests/fixtures/five.inc:") || !strstr(s, "macro.h:") || !strstr(s, "over_cap") ||
        !strstr(s, "vendor/tor_stub.c:") || cyc_st_scope_return_missing(s) ||
        strstr(s, "vendor/tor_stub_extra.c:") || strstr(s, "vendor/tor_stub.c.h:") ||
        strstr(s, "ignored") != NULL;
}

static const char *const k_cyc_saved_env[] = {
    "GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE", "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "ZCL_CYCLOMATIC_ROOT", "ZCL_CYCLOMATIC_BASELINE", "ZCL_LINT_MODE",
    "ZCL_LINT_REPO_ROOT", NULL
};
struct cyc_st_env { char *value[10]; };

/* The save/restore bodies live in the shared narrowing hooks
 * (lint_narrow_hook.h); the selftest keeps calling the cyc_* names. */
static int cyc_st_env_save(struct cyc_st_env *env)
{
    return lint_narrow_env_save(k_cyc_saved_env, env->value,
                                (int)(sizeof env->value / sizeof env->value[0]));
}

static int cyc_st_env_restore(struct cyc_st_env *env)
{
    return lint_narrow_env_restore(k_cyc_saved_env, env->value,
                                   (int)(sizeof env->value /
                                         sizeof env->value[0]));
}

static int cyc_st_scope_git_check(void)
{
    char errors[8192];
    FILE *out = lintc_tmpfile(), *err = lintc_tmpfile();
    int bad = !out || !err;
    if (!bad && (cyc_check(NULL, "baseline.txt", "RATCHET", 0, 0, out, err) != 1 ||
                 csr_slurp(err, errors, sizeof errors) || cyc_st_scope_contents(errors))) bad = 1;
    if (out) fclose(out);
    if (err) fclose(err);
    return bad;
}

static int cyc_st_scope_git_narrow(void)
{
    char *paths[] = { "one.c" };
    struct lint_changed one = { paths, 1, 1 };
    char errors[8192] = {0};
    FILE *out = lintc_tmpfile(), *err = lintc_tmpfile();
    int bad = !out || !err;
    if (!bad) {
        int rc = cyc_check_with_changed(NULL, "baseline.txt", "RATCHET", 0, 0,
                                        out, err, &one);
        bad = rc != 1 || csr_slurp(err, errors, sizeof errors) ||
              !strstr(errors, "one.c:") ||
              !strstr(errors, "1 complexity violation(s)");
        if (bad)
            fprintf(stderr, "unmerged narrowed rc=%d err=%s\n", rc, errors);
    }
    if (out) fclose(out);
    if (err) fclose(err);
    return bad;
}

static int cyc_st_scope_git_conflict(void)
{
    char info[1024], cmd[4096];
    int code = 0;
    if (capture_cmd("git ls-files -s -- one.c", info, sizeof info, &code) != 0 ||
        code != 0 || strlen(info) < 50 || memcmp(info, "100644 ", 7) != 0 ||
        info[47] != ' ' || info[48] != '0' || info[49] != '\t')
        return 1;
    char hash[41];
    memcpy(hash, info + 7, 40);
    hash[40] = '\0';
    int n = snprintf(cmd, sizeof cmd,
        "git update-index --force-remove -- one.c && "
        "printf '100644 %s 1\\tone.c\\n100644 %s 2\\tone.c\\n"
        "100644 %s 3\\tone.c\\n' | git update-index --index-info",
        hash, hash, hash);
    if (ovf(n, sizeof cmd) || capture_cmd(cmd, info, sizeof info, &code) != 0 ||
        code != 0)
        return 1;
    return cyc_st_scope_git_narrow();
}

/* The production rail enumerates Git's index, rather than walking the tree. */
static int cyc_st_scope_git_clean(const char *root)
{
    char old[4096], cmdout[1024];
    struct cyc_st_env env;
    if (cyc_st_env_save(&env)) return 1;
    int bad = 0;
    for (int i = 0; k_cyc_saved_env[i]; i++) bad |= lct_env_unset(k_cyc_saved_env[i]) != 0;
    if (!getcwd(old, sizeof old) || chdir(root)) {
        (void)cyc_st_env_restore(&env);
        return 1;
    }
    int code = 0;
    if (!bad) bad = capture_cmd("GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null "
        "sh -c 'git init -q . && git add -f -- .' 2>&1", cmdout, sizeof cmdout, &code) || code;
    if (!bad) bad = cyc_st_scope_git_check();
    if (!bad) bad = cyc_st_scope_git_conflict();
    if (chdir(old)) bad = 1;
    if (cyc_st_env_restore(&env)) bad = 1;
    return bad;
}

static int cyc_st_scope_git(const char *root)
{
    struct cyc_st_env env;
    if (cyc_st_env_save(&env)) return 1;
    int bad = lct_env_set("GIT_DIR", "conflicting-git-dir", 1) != 0;
    if (!bad) bad = cyc_st_scope_git_clean(root);
    const char *value = getenv("GIT_DIR");
    if (!value || strcmp(value, "conflicting-git-dir")) bad = 1;
    if (cyc_st_env_restore(&env)) bad = 1;
    return bad;
}

static int cyc_st_scope_report(const char *root, const char *baseline)
{
    FILE *out = lintc_tmpfile(), *err = lintc_tmpfile();
    if (!out || !err) {
        if (out) fclose(out);
        if (err) fclose(err);
        return 1;
    }
    int bad = cyc_check(root, baseline, "RATCHET", 0, 0, out, err);
    fclose(out); fclose(err);
    out = lintc_tmpfile(); err = lintc_tmpfile();
    if (!out || !err) bad = 1;
    char report[8192];
    if (!bad && (cyc_check(root, baseline, "RATCHET", 1, 0, out, err) ||
                 csr_slurp(out, report, sizeof report) ||
                 !strstr(report, "14 functions in 8 files") ||
                 !strstr(report, "M>15: 8"))) bad = 1;
    if (out) fclose(out);
    if (err) fclose(err);
    return bad;
}

static int cyc_st_scope_baseline(const char *path)
{
    char body[8192];
    FILE *f = fopen(path, "r");
    if (!f) return 1;
    int bad = csr_slurp(f, body, sizeof body) || cyc_st_scope_contents(body);
    fclose(f);
    return bad;
}

static int cyc_st_scope(void)
{
    const char *td = env_or("TMPDIR", cyc_tmp_default);
    char root[4096], wb[8192] = {0};
    if (ovf(snprintf(root, sizeof root, "%s/z23-lint-cyc-scope-XXXXXX", td), sizeof root) ||
        !mkdtemp(root) || cyc_st_scope_files(root)) return 1;
    struct cyc_st_run r;
    int bad = cyc_st_exec(root, "", "RATCHET", 0, &r) || r.rc != 1 ||
        cyc_st_scope_contents(r.err);
    if (ovf(snprintf(wb, sizeof wb, "%s/generated.txt", root), sizeof wb) ||
        cyc_write_baseline(root, wb)) bad = 1;
    if (wb[0] && cyc_st_scope_baseline(wb)) bad = 1;
    if (!bad) bad = cyc_st_scope_report(root, wb);
    if (bad) fputs("check_cyclomatic_complexity selftest: fixture scope failed\n", stderr);
    int git_bad = cyc_st_scope_git(root);
    if (git_bad) fputs("check_cyclomatic_complexity selftest: Git-index scope failed\n", stderr);
    (void)rap_rm_rf(root);
    return bad || git_bad;
}

/* Write one C function `name` with cyclomatic M = m (m - 1 if statements)
 * into buf. Returns 0, or 1 when the text would not fit. */
static int cyc_st_fn(char *buf, size_t cap, const char *name, int m)
{
    int n = snprintf(buf, cap, "int %s(int x)\n{\n    int r = 0;\n", name);
    if (n < 0 || (size_t)n >= cap)
        return 1;
    for (int i = 1; i < m; i++) {
        int w = snprintf(buf + n, cap - (size_t)n, "    if (x > %d) r++;\n", i);
        if (w < 0 || (size_t)w >= cap - (size_t)n)
            return 1;
        n += w;
    }
    int w = snprintf(buf + n, cap - (size_t)n, "    return r;\n}\n");
    return w < 0 || (size_t)w >= cap - (size_t)n;
}

/* One fixture file: its path under the root, its function and its M. */
struct cyc_st_hist_case {
    const char *rel;
    const char *name;
    int m;
};

/* The sealed/custody prefixes are core/, contexts/wallet/ and
 * engine/reducer/; coreish/ and contexts/market/ must count as outside. */
static const struct cyc_st_hist_case k_cyc_st_hist_cases[] = {
    { "calm.c", "calm", 1 },
    { "util/u11.c", "u11", 11 },
    { "util/u12.c", "u12", 12 },
    { "core/c13.c", "c13", 13 },
    { "coreish/k13.c", "k13", 13 },
    { "contexts/wallet/w14.c", "w14", 14 },
    { "engine/reducer/r15.c", "r15", 15 },
    { "contexts/market/m15.c", "m15", 15 },
};

static int cyc_st_hist_write(const char *root,
                             const struct cyc_st_hist_case *c)
{
    char path[8192], text[8192];
    if (ovf(snprintf(path, sizeof path, "%s/%s", root, c->rel), sizeof path)
        || cyc_st_fn(text, sizeof text, c->name, c->m)
        || csr_write(path, text))
        return 1;
    return 0;
}

static int cyc_st_hist_fixture(const char *root)
{
    size_t n = sizeof k_cyc_st_hist_cases / sizeof k_cyc_st_hist_cases[0];
    for (size_t i = 0; i < n; i++)
        if (cyc_st_hist_write(root, &k_cyc_st_hist_cases[i]))
            return 1;
    return 0;
}

/* --report prints the M=11..15 histogram after the M>10 line, and a second
 * line with the same five counts for paths outside the sealed/custody
 * rooms. The M>10 line itself must stay byte-identical. */
static const char k_cyc_st_hist_want[] =
    "  M>10: 7  M>15: 0  M>20: 0\n"
    "  M=11: 1  M=12: 1  M=13: 2  M=14: 1  M=15: 2\n"
    "  outside sealed/custody: M=11: 1  M=12: 1  M=13: 1  M=14: 0  M=15: 1\n"
    "  top 20 by M:\n";

static int cyc_st_hist_run(const char *root, struct cyc_st_run *r)
{
    FILE *out = lintc_tmpfile(), *err = lintc_tmpfile();
    if (!out || !err) {
        if (out)
            fclose(out);
        if (err)
            fclose(err);
        return 1;
    }
    r->rc = cyc_check(root, NULL, "RATCHET", 1, 0, out, err);
    int bad = csr_slurp(out, r->out, sizeof r->out)
        || csr_slurp(err, r->err, sizeof r->err);
    fclose(out);
    fclose(err);
    return bad;
}

static int cyc_st_hist(void)
{
    const char *td = env_or("TMPDIR", cyc_tmp_default);
    char tmpl[4096];
    if (ovf(snprintf(tmpl, sizeof tmpl, "%s/z23-lint-cych-XXXXXX", td),
            sizeof tmpl))
        return 1;
    char *root = mkdtemp(tmpl);
    if (!root)
        return 1;
    int bad = cyc_st_hist_fixture(root);
    struct cyc_st_run r;
    if (!bad)
        bad = cyc_st_hist_run(root, &r)
            || cyc_st_want(&r, "report histogram", 0, k_cyc_st_hist_want);
    (void)rap_rm_rf(root);
    return bad;
}

static int cyc_st_narrow_one(const char *root, const char *path,
                             const char *baseline, const char *mode, int want,
                             const char *needle)
{
    char *paths[] = { (char *)path };
    struct lint_changed one = { paths, 1, 1 };
    struct cyc_st_run r;
    if (cyc_st_exec_changed(root, baseline, mode, 0, &one, &r))
        return 1;
    return cyc_st_want(&r, "narrowed complexity", want, needle);
}

static int cyc_st_narrow(const char *root)
{
    static const struct {
        const char *path, *baseline, *mode;
        int want;
        const char *needle;
    } cases[] = {
        { "docs/README.md", "", "RATCHET", 0, "0 functions scanned in 0 files" },
        { "case.c", "case.c:over_cap:16\n", "RATCHET", 0,
          "2 functions scanned in 1 files" },
        { "case.c", "", "RATCHET", 1, "not pinned" },
        { "case.c", "case.c:over_cap:15\n", "RATCHET", 1, "grew M=15 -> M=16" },
        { "case.c", "case.c:over_cap:17\n", "RATCHET", 0, "shrank M=17 -> M=16" },
        { "case.c", "case.c:over_cap:16\nother.c:other:20\n", "RATCHET", 0, NULL },
        { "case.c", "case.c:over_cap:16\ncase.c:ghost:20\n", "RATCHET", 1,
          "stale baseline" },
        { "gone.c", "gone.c:ghost:20\n", "RATCHET", 1, "stale baseline" },
        { "case.c", "", "FAIL", 1, "baseline ignored" },
    };
    int bad = 0;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
        bad |= cyc_st_narrow_one(root, cases[i].path, cases[i].baseline,
                                 cases[i].mode, cases[i].want, cases[i].needle);
    return bad;
}

static int cyc_st_baseline_guard(void)
{
    static const char path[] = "tools/lint/cyclomatic_complexity_baseline.txt";
    char *paths[] = { (char *)path };
    struct lint_changed edit = { paths, 1, 1 };
    if (cyc_narrow_ok(&edit, path))
        return 1;
    char *dot[] = { "./tools/lint/cyclomatic_complexity_baseline.txt" };
    struct lint_changed dotted = { dot, 1, 1 };
    if (cyc_narrow_ok(&dotted, path))
        return 1;
    struct lint_changed empty = { NULL, 0, 1 };
    if (!cyc_narrow_ok(&empty, path) ||
        lct_env_set("ZCL_LINT_REPO_ROOT", "relative", 1) != 0)
        return 1;
    return cyc_narrow_ok(&edit, "/repo/tools/lint/cyclomatic_complexity_baseline.txt") != 0;
}

static int cyc_st_mutations(const char *root)
{
    struct cyc_st_env env;
    if (cyc_st_env_save(&env))
        return 1;
    char base[8192], list[8192], flag[8192 + 32];
    int bad = ovf(snprintf(base, sizeof base, "%s/baseline.txt", root), sizeof base)
            || ovf(snprintf(list, sizeof list, "%s/changed.txt", root), sizeof list)
            || ovf(snprintf(flag, sizeof flag, "--changed-files=%s", list), sizeof flag)
            || lct_env_set("ZCL_CYCLOMATIC_ROOT", root, 1) != 0
            || lct_env_set("ZCL_CYCLOMATIC_BASELINE", base, 1) != 0
            || lct_env_set("ZCL_LINT_MODE", "RATCHET", 1) != 0
            || csr_write(base, "case.c:over_cap:16\n")
            || csr_write(list, "case.c\n");
    if (!bad) {
        char *report[] = { flag, "--report", NULL };
        char *write[] = { flag, "--write-baseline", NULL };
        char *tighten[] = { flag, "--tighten-baseline", NULL };
        bad |= check_cyclomatic_complexity_run(2, report) != 2;
        bad |= check_cyclomatic_complexity_run(2, write) != 2;
        bad |= check_cyclomatic_complexity_run(2, tighten) != 2;
        char got[8192];
        if (cyc_st_read_base(root, got, sizeof got) ||
            strcmp(got, "case.c:over_cap:16\n") != 0)
            bad = 1;
    }
    bad |= cyc_st_baseline_guard();
    bad |= cyc_st_env_restore(&env);
    return bad;
}

struct cyc_st_path_case {
    char *argv[6];
    int status;
    const char *out, *err;
};

static int cyc_st_path_case(const struct cyc_st_path_case *c)
{
    char *argv[6];
    memcpy(argv, c->argv, sizeof argv);
    int argc = 0;
    while (argc < (int)(sizeof argv / sizeof argv[0]) && argv[argc])
        argc++;
    FILE *out = lintc_tmpfile(), *err = lintc_tmpfile();
    struct cyc_st_run r = {0};
    int bad = !out || !err;
    if (!bad) {
        r.rc = cyc_run(argc, argv, out, err);
        bad = csr_slurp(out, r.out, sizeof r.out)
            || csr_slurp(err, r.err, sizeof r.err)
            || r.rc != c->status
            || (c->out ? !strstr(r.out, c->out) : r.out[0] != '\0')
            || (c->err ? !strstr(r.err, c->err) : r.err[0] != '\0')
            || strstr(r.err, "case.c:") != NULL;
    }
    if (bad)
        fprintf(stderr, "complexity path selftest: %s %s rc=%d, wanted %d\n"
                "stdout=%s\nstderr=%s\n", c->argv[0], c->argv[1],
                r.rc, c->status, r.out, r.err);
    if (out)
        fclose(out);
    if (err)
        fclose(err);
    return bad;
}

static int cyc_st_path_fixture(const char *root)
{
    static const struct { const char *rel, *body; } files[] = {
        { "baseline.txt", "case.c:missing:20\nscoped/clean/gone.c:ghost:20\n"
          "scoped/clean/good.h:gone.c:ghost:20\n"
          "scoped-other/out.c:ghost:20\n" },
        { "scoped/clean/good.h", "int good(void) { return 0; }\n" },
        { "scoped/clean/.z23-hidden/skipped.c", k_cyc_st_fn },
        { "scoped/deep/bad.def", k_cyc_st_fn },
        { "scoped-other/out.c", k_cyc_st_fn },
        { "hollow/README", "no sources\n" },
    };
    char path[8192];
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
        if (ovf(snprintf(path, sizeof path, "%s/%s", root, files[i].rel), sizeof path)
            || csr_write(path, files[i].body))
            return 1;
    }
    return 0;
}

static int cyc_st_path_cases(void)
{
    static const struct cyc_st_path_case cases[] = {
        { { "--path", "scoped/clean" }, 0, "complexity OK (1 functions, 1 files)", NULL },
        { { "--path", "scoped/clean", "--quiet" }, 0, NULL, NULL },
        { { "--path", "scoped/clean/good.h", "--path", "scoped/./deep/../clean/" },
          0, "complexity OK (1 functions, 1 files)", NULL },
        { { "--path", "Scoped/clean/good.h" }, 2, NULL, "invalid --path" },
        { { "--path", "scoped/clean/Good.h" }, 2, NULL, "invalid --path" },
        { { "--path", "scoped", "-q" }, 1, NULL, "scoped/deep/bad.def:" },
        { { "--path", "scoped/clean/good.h", "--path", "scoped/deep/bad.def" },
          1, NULL, "not pinned" },
        { { "--path", "nonexistent", "--quiet" }, 2, NULL, "invalid --path 'nonexistent'" },
        { { "--path", "scoped/clean", "--path", "nonexistent" }, 2, NULL, "invalid --path" },
        { { "--path", "" }, 2, NULL, "usage:" },
        { { "--path", "scoped/../../case.c" }, 2, NULL, "invalid --path" },
        { { "--path", "hollow" }, 2, NULL, "scanned no source files" },
        { { "--path", "hollow/README" }, 2, NULL, "invalid --path" },
        { { "--path", "scoped/clean/.z23-hidden" }, 2, NULL, "scanned no source files" },
        { { "--path", "scoped", "--report" }, 2, NULL, "usage:" },
        { { "--path", "scoped", "--write-baseline" }, 2, NULL, "usage:" },
        { { "--path", "scoped", "--tighten-baseline" }, 2, NULL, "usage:" },
        { { "--changed-files=missing-list", "--path", "scoped" }, 2, NULL, "usage:" },
    };
    int bad = 0;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
        bad |= cyc_st_path_case(&cases[i]);
    return bad;
}

static int cyc_st_path_pins(const char *base)
{
    const struct cyc_st_path_case pinned = {
        { "--path", "scoped", "--quiet" }, 0, NULL, NULL
    };
    const struct cyc_st_path_case stale = {
        { "--path", "scoped", "--quiet" }, 1, NULL, "stale baseline, delete the line"
    };
    if (csr_write(base, "scoped/deep/bad.def:over_cap:16\n")
        || cyc_st_path_case(&pinned))
        return 1;
    return csr_write(base, "scoped/deep/bad.def:over_cap:16\n"
                     "scoped/clean/good.h:ghost:20\n")
        || cyc_st_path_case(&stale);
}

#if !defined(_WIN32)
static int cyc_st_path_links(const char *root)
{
    static const struct cyc_st_path_case direct = {
        { "--path", "direct.c" }, 2, NULL, "invalid --path 'direct.c'"
    };
    static const struct cyc_st_path_case intermediate = {
        { "--path", "outside/case.c" }, 2, NULL, "invalid --path 'outside/case.c'"
    };
    /* Narrow the scan root so both links resolve to the existing parent fixture. */
    char scoped[8192], link[8192];
    if (ovf(snprintf(scoped, sizeof scoped, "%s/scoped", root), sizeof scoped)
        || ovf(snprintf(link, sizeof link, "%s/direct.c", scoped), sizeof link)
        || symlink("../case.c", link)
        || ovf(snprintf(link, sizeof link, "%s/outside", scoped), sizeof link)
        || symlink("..", link)
        || lct_env_set("ZCL_CYCLOMATIC_ROOT", scoped, 1))
        return die("complexity path selftest: could not set up links under %s\n", root);
    int bad = cyc_st_path_case(&direct);
    bad |= cyc_st_path_case(&intermediate);
    return bad;
}
#endif

static int cyc_st_paths(const char *root)
{
    struct cyc_st_env env;
    if (cyc_st_env_save(&env))
        return 1;
    char base[8192];
    int bad = ovf(snprintf(base, sizeof base, "%s/baseline.txt", root), sizeof base)
        || lct_env_set("ZCL_CYCLOMATIC_ROOT", root, 1)
        || lct_env_set("ZCL_CYCLOMATIC_BASELINE", base, 1)
        || lct_env_set("ZCL_LINT_MODE", "RATCHET", 1)
        || cyc_st_path_fixture(root);
    if (!bad) {
        bad = cyc_st_path_cases();
        bad |= cyc_st_path_pins(base);
#if !defined(_WIN32)
        bad |= cyc_st_path_links(root);
#endif
    }
    return bad | cyc_st_env_restore(&env);
}

int check_cyclomatic_complexity_selftest(void)
{
    int bad = cyc_st_metric() | cyc_st_hist() | cyc_st_scope();
    const char *td = env_or("TMPDIR", cyc_tmp_default);
    char tmpl[4096];
    if (ovf(snprintf(tmpl, sizeof tmpl, "%s/z23-lint-cyc-XXXXXX", td),
            sizeof tmpl))
        return 2;
    char *root = mkdtemp(tmpl);
    if (!root)
        return die("z23-lint: mkdtemp failed: %s\n", tmpl);
    char src[8192];
    if (ovf(snprintf(src, sizeof src, "%s/case.c", root), sizeof src))
        bad = 1;
    else if (csr_write(src, k_cyc_st_fn))
        bad = 1;
    if (!bad) {
        /* exact pin passes */
        bad |= cyc_st_case(root, "case.c:over_cap:16\n", "RATCHET", 0, NULL);
        /* an unpinned over-cap function fails as new complexity */
        bad |= cyc_st_case(root, "", "RATCHET", 1, "not pinned");
        /* a pin below the current M fails as growth */
        bad |= cyc_st_case(root, "case.c:over_cap:15\n", "RATCHET", 1,
                           "grew M=15 -> M=16");
        /* a pin above the current M passes with a note; tighten lowers it */
        bad |= cyc_st_case(root, "case.c:over_cap:17\n", "RATCHET", 0,
                           "shrank M=17 -> M=16");
        /* a pin for a function now within the cap fails as retired, so it
         * cannot regrow under the old line */
        bad |= cyc_st_case(root, "case.c:over_cap:16\ncase.c:calm:3\n",
                           "RATCHET", 1,
                           "now within the cap (M=1 <= 15); delete the "
                           "baseline line");
        /* tighten: a shrunk pin is lowered to the current M */
        bad |= cyc_st_tighten(root, "case.c:over_cap:17\n", 0, NULL,
                              "lowered=1 deleted=0 kept=0",
                              "case.c:over_cap:16\n");
        /* tighten: a pin for a missing function is deleted */
        bad |= cyc_st_tighten(root, "case.c:over_cap:16\ncase.c:ghost:20\n",
                              0, NULL, "lowered=0 deleted=1 kept=1",
                              "case.c:over_cap:16\n");
        /* tighten: a pin for a function within the cap is deleted */
        bad |= cyc_st_tighten(root, "case.c:over_cap:16\ncase.c:calm:3\n",
                              0, NULL, "lowered=0 deleted=1 kept=1",
                              "case.c:over_cap:16\n");
        /* tighten never raises a pin: a 15 pin on M=16 is kept and the gate
         * still fails as growth */
        bad |= cyc_st_tighten(root, "case.c:over_cap:15\n", 1,
                              "grew M=15 -> M=16", "lowered=0 deleted=0 kept=1",
                              "case.c:over_cap:15\n");
        /* tighten never adds a row: an unpinned over-cap function stays
         * unpinned and still fails */
        bad |= cyc_st_tighten(root, "", 1, "not pinned",
                              "lowered=0 deleted=0 kept=0", "");
        bad |= cyc_st_tighten_twice(root);
        /* a pin for a missing function fails as stale */
        bad |= cyc_st_case(root, "case.c:over_cap:16\ncase.c:ghost:20\n",
                           "RATCHET", 1, "stale baseline, delete the line");
        /* a duplicated baseline row fails closed at load */
        bad |= cyc_st_case(root, "case.c:over_cap:16\ncase.c:over_cap:16\n",
                           "RATCHET", 2, "duplicate baseline entry");
        /* a row without :M fails closed at load */
        bad |= cyc_st_case(root, "case.c:over_cap\n", "RATCHET", 2,
                           "malformed baseline M in line");
        /* WARN reports but exits 0 */
        bad |= cyc_st_failure_marker(root);
        bad |= cyc_st_case(root, "", "WARN", 0,
                           "[check-cyclomatic-complexity] WARN");
        bad |= cyc_st_case(root, "", "WARN", 0, "not pinned");
        /* FAIL mode trips even an exactly pinned function */
        bad |= cyc_st_case(root, "case.c:over_cap:16\n", "FAIL", 1,
                           "baseline ignored");
        bad |= cyc_st_writeback(root);
        bad |= cyc_st_narrow(root);
        bad |= cyc_st_mutations(root);
        bad |= cyc_st_paths(root);
    }
    (void)rap_rm_rf(root);
    return st_ok(bad, "check_cyclomatic_complexity selftest: OK\n");
}
