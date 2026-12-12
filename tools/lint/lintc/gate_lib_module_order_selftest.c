/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: --selftest for check-lib-module-order
 * (gate_lib_module_order.c). Proves one passing and several failing shapes
 * against a fixture tree under the lint scratch area: a cold tree reports
 * NOT MEASURED (exit 0); a forward edge passes; an unbaselined back edge
 * fails; a baselined back edge passes; an undeclared graph module fails; a
 * .def that disagrees with the tree fails; a baseline keyed to another tree
 * fails; objects with no cross-module edge fail closed. The objects are
 * real tiny ELF files read by the real nm (gate_lib_module_order_selftest_
 * graph.c), reached through the ZCL_LINKGRAPH_OBJ_DIR seam; the same file
 * checks the object-tree rules and the --edges/--modules/--fas reports.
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
#include "lint_narrow_hook.h"
#include "lintc_denied_fixture.h"
#include "lintc_env.h"
#include "lintc_stream.h"
#include "lintc_text.h"
#include "gate_lib_module_order_priv.h"

enum { LMOS_PATH = 1024, LMOS_TEXT = 2048 };


struct lmos_case {
    const char *name;
    const char *extra_def; /* extra LIB_MODULE line, "" for none */
    const char *baseline;  /* baseline text; "# ..." headers honored */
    const char *edges;     /* graph spec ("a>b;c"); NULL means cold tree */
    int want;
    const char *want_text; /* substring the report must hold, or NULL */
};

static const struct lmos_case k_lmos_cases[] = {
    { "cold tree is NOT MEASURED (exit 0)", "", "", NULL, 0, NULL },
    { "forward edge passes", "", "", "beta>alpha", 0, NULL },
    { "unbaselined back edge fails", "", "", "alpha>beta", 1, NULL },
    { "baselined back edge passes", "",
      "# measured-from-tree: build/obj\nlib/alpha -> lib/beta\n",
      "alpha>beta", 0, NULL },
    { "undeclared graph module fails", "", "", "gamma>alpha", 1, NULL },
    { "def disagreeing with the tree fails", "LIB_MODULE(\"delta\")\n", "",
      NULL, 1, NULL },
    { "baseline keyed to another tree fails", "",
      "# measured-from-tree: build/test-rel-obj\n", NULL, 1, NULL },
    { "stale baseline entry: ratchet can tighten", "",
      "lib/alpha -> lib/beta\n", "beta>alpha", 0, "ratchet can tighten" },
    { "indented baseline key never matches (still a violation)", "",
      "  lib/alpha -> lib/beta\n", "alpha>beta", 1, "NEW rank violation" },
    { "whitespace-only baseline line counts as a key", "", "   \n",
      "beta>alpha", 0, "1 baselined" },
    { "unterminated final baseline line is not a key", "",
      "lib/alpha -> lib/beta", "alpha>beta", 1, "NEW rank violation" },
    { "objects without one cross-module edge fail closed", "", "",
      "alpha;beta", 1, NULL },
};

/* Writes the fixture .def (alpha, beta, plus any extra declaration). */
static int lmos_write_def(const char *root, const char *extra)
{
    char path[LMOS_PATH], text[LMOS_TEXT];
    if (ovf(snprintf(path, sizeof path,
                     "%s/engine/composition/lib_module_order.def", root),
             sizeof path))
        return 2;
    if (ovf(snprintf(text, sizeof text,
                     "/* fixture */\n"
                     "LIB_MODULE(\"alpha\")\n"
                     "LIB_MODULE(\"beta\")\n"
                     "%s", extra), sizeof text))
        return 2;
    return lint_fixture_write(path, text);
}

static int lmos_write_baseline(const char *root, const char *body)
{
    char path[LMOS_PATH];
    if (ovf(snprintf(path, sizeof path,
                     "%s/tools/scripts/lib_module_order_baseline.txt", root),
             sizeof path))
        return 2;
    return lint_fixture_write(path, body);
}


/* Points the shared repo-shape reader at the fixture so the declared-set
 * check reads the fixture's module dirs, Makefile and .def, not the lane's. */
static int lmos_point_repo_shape(const char *root)
{
    char path[LMOS_PATH];
    if (lct_env_set("ZCL_REPO_SHAPE_ROOT", root, 1) != 0)
        return 2;
    if (ovf(snprintf(path, sizeof path, "%s/Makefile", root), sizeof path))
        return 2;
    if (lct_env_set("ZCL_REPO_SHAPE_MAKEFILE", path, 1) != 0)
        return 2;
    if (ovf(snprintf(path, sizeof path, "%s/engine/composition/"
                     "lib_module_order.def", root), sizeof path))
        return 2;
    return lct_env_set("ZCL_REPO_SHAPE_MODULE_DEF", path, 1) != 0 ? 2 : 0;
}

static int lmos_fixture(const char *root)
{
    static const char *const dirs[] = {
#if defined(_WIN32)
        "core", "core/fixture", "core/fixture/modules", "contexts", "build",
        "engine", "engine/composition", "tools", "tools/scripts",
#endif
        "core/fixture/modules/alpha", "core/fixture/modules/beta",
        "contexts/wallet",
        "build/obj",
    };
    char path[LMOS_PATH];
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
        if (ovf(snprintf(path, sizeof path, "%s/%s", root, dirs[i]),
                 sizeof path))
            return 2;
#if defined(_WIN32)
        if (!platform_private_directory_create(path))
            return die("z23-lint: cannot create private fixture %s\n", path);
#else
        int rc = csr_mkdirs(path);
        if (rc)
            return rc;
#endif
    }
    if (ovf(snprintf(path, sizeof path, "%s/Makefile", root), sizeof path))
        return 2;
    int rc = lint_fixture_write(path, "PRODUCT_CONTEXTS = wallet\nAPP_DIRS = app\n");
    if (rc)
        return rc;
    rc = lmos_write_def(root, "");
    if (rc)
        return rc;
    rc = lmos_write_baseline(root, "");
    if (rc)
        return rc;
    return rc ? rc : lmos_point_repo_shape(root);
}

/* Re-lays the object tree for one case (empty = cold) and points the seam
 * at it. */
static int lmos_arm(const char *root, const struct lmos_case *c)
{
    char dir[LMOS_PATH];
    if (ovf(snprintf(dir, sizeof dir, "%s/build/obj", root), sizeof dir))
        return 2;
#if defined(_WIN32)
    /* Each case starts empty. Remove all cases together via the retained root. */
    char fresh[LMOS_PATH];
    if (!platform_temp_directory_create_under(dir, "case-", fresh, sizeof fresh))
        return die("z23-lint: cannot create object fixture under %s\n", dir);
    for (char *p = fresh; *p; p++)
        if (*p == '\\') *p = '/';
    if (c->edges && lmos_write_graph(fresh, c->edges))
        return 2;
    return lct_env_set("ZCL_LINKGRAPH_OBJ_DIR", fresh, 1) != 0 ? 2 : 0;
#else
    if (rap_rm_rf(dir))
        return 2;
    int rc = csr_mkdirs(dir);
    if (rc == 0 && c->edges)
        rc = lmos_write_graph(dir, c->edges);
    if (rc)
        return rc;
    return lct_env_set("ZCL_LINKGRAPH_OBJ_DIR", dir, 1) != 0 ? 2 : 0;
#endif
}

static int lmos_run_case_in(const char *root, const struct lmos_case *c);

/* Runs one case from inside the fixture root: the gate reads its object
 * tree and tool relative to the working directory, as the shell did. */
static int lmos_run_case(const char *root, const struct lmos_case *c)
{
#if defined(_WIN32)
    /* All fixture paths and the selected nm image are absolute. */
    return lmos_run_case_in(root, c);
#else
    char saved[LMOS_PATH];
    if (!getcwd(saved, sizeof saved) || chdir(root) != 0) {
        fputs("check_lib_module_order selftest: cannot enter fixture\n",
              stderr);
        return 2;
    }
    int rc = lmos_run_case_in(root, c);
    if (chdir(saved) != 0) {
        fputs("check_lib_module_order selftest: cannot leave fixture\n",
              stderr);
        return 2;
    }
    return rc;
#endif
}

/* Runs one case; returns 0 when the gate answered as expected. */
static int lmos_run_case_in(const char *root, const struct lmos_case *c)
{
    int rc = lmos_write_def(root, c->extra_def);
    if (rc == 0)
        rc = lmos_write_baseline(root, c->baseline);
    if (rc == 0)
        rc = lmos_arm(root, c);
    if (rc)
        return rc;
    FILE *sink = lintc_tmpfile();
    if (!sink)
        return die("z23-lint: tmpfile failed\n", "");
    int got = lmo_check_root(root, sink);
    char buf[LMOS_TEXT];
    size_t n;
    if (lintc_close_report(sink, buf, sizeof buf, &n) || memchr(buf, '\0', n))
        return die("z23-lint: incomplete module-order report\n", "");
    if (got != c->want) {
        fprintf(stderr, "check_lib_module_order selftest: %s: want rc=%d "
                "got rc=%d\n", c->name, c->want, got);
        fputs(buf, stderr);
        return 1;
    }
    if (c->want_text && !strstr(buf, c->want_text)) {
        fprintf(stderr, "check_lib_module_order selftest: %s: report lacks "
                "\"%s\"\n", c->name, c->want_text);
        fputs(buf, stderr);
        return 1;
    }
    if (got == 0 && c->edges && !strstr(buf, "clean — ")) {
        fprintf(stderr, "check_lib_module_order selftest: %s: clean line "
                "missing from report\n", c->name);
        return 1;
    }
    printf("  selftest ok: %s (rc=%d)\n", c->name, got);
    return 0;
}

static int lmos_cases(const char *root)
{
    int rc = lmos_fixture(root);
    int bad = 0;
    if (rc == 0)
        for (size_t i = 0; i < sizeof k_lmos_cases / sizeof k_lmos_cases[0];
             i++)
            bad |= lmos_run_case(root, &k_lmos_cases[i]) != 0;
    else
        bad = 1;
    if (lct_env_unset("ZCL_LINKGRAPH_OBJ_DIR"))
        return 2;
    if (rc == 0) {
        char sub[LMOS_PATH];
        if (ovf(snprintf(sub, sizeof sub, "%s/graphfix", root), sizeof sub))
            bad = 1;
        else
            bad |= lmos_graph_selftest(sub) != 0;
    }
    return bad;
}

int check_lib_module_order_selftest(void)
{
    static const char *const keys[] = {
        "ZCL_REPO_SHAPE_ROOT", "ZCL_REPO_SHAPE_MAKEFILE",
        "ZCL_REPO_SHAPE_MODULE_DEF", "ZCL_LINKGRAPH_OBJ_DIR", NULL
    };
    enum { N = sizeof keys / sizeof keys[0] - 1 };
    char *saved[N], root[LMOS_PATH];
    lint_fixture_dir owned;
#if defined(_WIN32)
    char base[4096];
    int rc = lct_scratch_base(base, sizeof base);
    if (!rc)
        rc = lint_fixture_private_root(&owned, base, "module-order-", root, sizeof root);
#else
    int rc = lct_scratch_dir(root, sizeof root, "lib-module-order");
#endif
    if (rc)
        return rc;
    int bad = lint_narrow_env_save(keys, saved, N);
    if (!bad) {
        bad = lmos_cases(root);
        bad |= lint_narrow_env_restore(keys, saved, N);
    }
    if (lint_fixture_cleanup(&owned, root))
        return 2;
    if (bad)
        fputs("FAIL: check_lib_module_order selftest\n", stderr);
    return st_ok(bad, "check-lib-module-order selftest: OK\n");
}
