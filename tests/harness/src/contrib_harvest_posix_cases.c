/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: POSIX-guard and windows_compat harvest card checks. */
#include "command/native_dev_contrib_harvest_priv.h"

#include <stdio.h>
#include <string.h>

static int px_scan(const char *path, const char *text, struct zcl_harvest_card *out)
{
    struct zcl_hv_acc a;
    struct zcl_harvest_options o;
    struct zcl_harvest_card cards[4];
    memset(&a, 0, sizeof a);
    memset(&o, 0, sizeof o);
    memset(cards, 0, sizeof cards);
    a.cards = cards;
    a.cap = 4;
    a.opt = &o;
    zcl_hv_scan_posix(&a, path, text, strlen(text));
    if (out && a.n > 0) *out = cards[0];
    return (int)a.n;
}

static int px_eq(const char *text, const char *path, int want, const char *sym)
{
    struct zcl_harvest_card c;
    int n = px_scan(path, text, &c);
    if (n != want) return 1;
    if (want == 0) return 0;
    if (!sym || strcmp(c.symbol, sym) != 0) return 1;
    if (c.signal != ZCL_HARVEST_PORTABILITY_HYGIENE) return 1;
    return 0;
}

static int px_fail(int id, const char *text, const char *path, int want,
                   const char *sym)
{
    if (px_eq(text, path, want, sym) == 0) return 0;
    printf("contrib_harvest_posix_cases: case %d failed\n", id);
    return 1;
}

static int hv_area_case(const char *path, const char *want)
{
    struct zcl_hv_acc a;
    struct zcl_harvest_options o;
    struct zcl_harvest_card cards[2];
    memset(&a, 0, sizeof a);
    memset(&o, 0, sizeof o);
    memset(cards, 0, sizeof cards);
    a.cards = cards;
    a.cap = 2;
    a.opt = &o;
    a.min_m = 15;
    a.max_m = 30;
    a.max_loc = 400;
    zcl_hv_emit_complexity(&a, path, "demo", 16, 1, 20);
    if (a.n != 1 || strcmp(cards[0].area, want) != 0) {
        printf("contrib_harvest_area: %s got '%s' want '%s'\n",
               path, a.n ? cards[0].area : "(none)", want);
        return 1;
    }
    return 0;
}

static int hv_area_cases(void)
{
    int f = 0;
    f += hv_area_case("docs/README.md", "docs-claims");
    f += hv_area_case("platform/modules/sha3/src/sha3.c", "crypto-tests");
    f += hv_area_case("platform/modules/mlkem/src/kem.c", "crypto-tests");
    f += hv_area_case("platform/modules/codec/src/codec.c", "codecs-parsers");
    f += hv_area_case("platform/modules/mmb/src/mmb.c", "codecs-parsers");
    f += hv_area_case("engine/jobs/src/utxo_apply_stage.c", "codecs-parsers");
    f += hv_area_case("engine/modules/storage/src/coins_kv.c", "codecs-parsers");
    f += hv_area_case("platform/modules/platform/src/os_proc.c",
                      "win32-portability");
    f += hv_area_case("contexts/commons/src/pkg.c", "commons-packages");
    f += hv_area_case("tools/command/demo.c", "cli-ux");
    f += hv_area_case("engine/controllers/src/api.c", "rest-api");
    f += hv_area_case("cognition/modules/foo.c", "review-audit");
    return f;
}

static int hv_diversity_case(void)
{
    struct zcl_harvest_options opt = {0};
    struct zcl_harvest_card cards[8];
    struct zcl_hv_acc a = {0};
    size_t i, win_n = 0, codecs_n = 0, rest_n = 0;
    a.opt = &opt;
    a.cards = cards;
    a.cap = 8;
    a.min_m = 15;
    a.max_m = 30;
    a.max_loc = 400;
    for (i = 0; i < 12; i++) {
        char path[64];
        (void)snprintf(path, sizeof path, "engine/services/src/s%zu.c", i);
        zcl_hv_emit_complexity(&a, path, "fn", 15, 1, 20);
    }
    for (i = 0; i < 3; i++) {
        char path[64];
        (void)snprintf(path, sizeof path, "platform/modules/platform/src/p%zu.c", i);
        zcl_hv_emit_complexity(&a, path, "fn", 15, 1, 20);
        (void)snprintf(path, sizeof path, "engine/jobs/src/j%zu.c", i);
        zcl_hv_emit_complexity(&a, path, "fn", 15, 1, 20);
    }
    for (i = 12; i < 24; i++) {
        char path[64];
        (void)snprintf(path, sizeof path, "engine/services/src/s%zu.c", i);
        zcl_hv_emit_complexity(&a, path, "fn", 15, 1, 20);
    }
    /* Follow with Tier-0 repro cards (cap/4 = 2) and verify scarce areas survive. */
    zcl_hv_emit_repro(&a, "contexts/commons/packages/p0/zcode-package.json", "p0");
    zcl_hv_emit_repro(&a, "contexts/commons/packages/p1/zcode-package.json", "p1");
    zcl_hv_emit_repro(&a, "contexts/commons/packages/p2/zcode-package.json", "p2");
    for (i = 0; i < a.n; i++) {
        if (strcmp(cards[i].area, "win32-portability") == 0) win_n++;
        else if (strcmp(cards[i].area, "codecs-parsers") == 0) codecs_n++;
        else if (strcmp(cards[i].area, "rest-api") == 0) rest_n++;
    }
    if (a.n != 8 || win_n < 2 || codecs_n < 2 || rest_n < 2) {
        printf("hv_diversity_case FAIL: n=%zu win=%zu codecs=%zu rest=%zu\n",
               a.n, win_n, codecs_n, rest_n);
        return 1;
    }
    return 0;
}

int contrib_harvest_posix_cases(void)
{
    int failures = 0;
    failures += px_fail(1,
        "#if defined(__linux__)\n"
        "int f(void) { fork(); return 0; }\n"
        "#endif\n",
        "linux_defined.c", 0, NULL);
    failures += px_fail(2,
        "#ifdef __linux__\n"
        "int f(void) { fork(); return 0; }\n"
        "#endif\n",
        "linux_ifdef.c", 0, NULL);
    failures += px_fail(3,
        "#if defined(__unix__)\n"
        "int f(void) { fork(); return 0; }\n"
        "#endif\n",
        "unix_defined.c", 0, NULL);
    failures += px_fail(4,
        "#ifdef __unix__\n"
        "int f(void) { fork(); return 0; }\n"
        "#endif\n",
        "unix_ifdef.c", 0, NULL);
    failures += px_fail(5,
        "#if defined(__APPLE__)\n"
        "int f(void) { fork(); return 0; }\n"
        "#endif\n",
        "apple_defined.c", 0, NULL);
    failures += px_fail(6,
        "#ifdef __APPLE__\n"
        "int f(void) { fork(); return 0; }\n"
        "#endif\n",
        "apple_ifdef.c", 0, NULL);
    failures += px_fail(7,
        "#if defined(__ANDROID__)\n"
        "int f(void) { fork(); return 0; }\n"
        "#endif\n",
        "android_defined.c", 0, NULL);
    failures += px_fail(8,
        "#ifdef __ANDROID__\n"
        "int f(void) { fork(); return 0; }\n"
        "#endif\n",
        "android_ifdef.c", 0, NULL);
    failures += px_fail(9,
        "#if !defined(__linux__)\n"
        "int stub(void) { return 0; }\n"
        "#else\n"
        "int live(void) { fork(); return 0; }\n"
        "#endif\n",
        "not_linux_else.c", 0, NULL);
    failures += px_fail(10,
        "#ifndef __linux__\n"
        "int stub(void) { return 0; }\n"
        "#else\n"
        "int live(void) { fork(); return 0; }\n"
        "#endif\n",
        "ifndef_linux_else.c", 0, NULL);
    failures += px_fail(11,
        "#if !defined(__unix__)\n"
        "#else\n"
        "int live(void) { fork(); return 0; }\n"
        "#endif\n",
        "not_unix_else.c", 0, NULL);
    failures += px_fail(12,
        "#ifndef __APPLE__\n"
        "#else\n"
        "int live(void) { fork(); return 0; }\n"
        "#endif\n",
        "ifndef_apple_else.c", 0, NULL);
    failures += px_fail(13,
        "#if !defined(__linux__)\n"
        "int stub(void) { fork(); return 0; }\n"
        "#endif\n",
        "not_linux_body.c", 1, "fork");
    failures += px_fail(14,
        "#if defined(__linux__) || defined(_WIN32)\n"
        "int f(void) { fork(); return 0; }\n"
        "#endif\n",
        "linux_or_win.c", 1, "fork");
    failures += px_fail(15,
        "#if !defined(__linux__) && !defined(__APPLE__)\n"
        "#else\n"
        "int live(void) { fork(); return 0; }\n"
        "#endif\n",
        "compound_else.c", 1, "fork");
    failures += px_fail(16,
        "#if !defined(__linux__) && !defined(__APPLE__)\n"
        "int f(void) { fork(); return 0; }\n"
        "#endif\n",
        "compound_body.c", 1, "fork");
    failures += px_fail(17,
        "#include \"test/windows_compat.h\"\n"
        "void f(void) { setenv(\"A\", \"B\", 1); }\n",
        "compat_setenv.c", 0, NULL);
    failures += px_fail(18,
        "#include \"test/windows_compat.h\"\n"
        "void f(void) { unsetenv(\"A\"); }\n",
        "compat_unsetenv.c", 0, NULL);
    failures += px_fail(19,
        "#include \"test/windows_compat.h\"\n"
        "void f(char *t) { mkdtemp(t); }\n",
        "compat_mkdtemp.c", 0, NULL);
    failures += px_fail(20,
        "#include \"test/windows_compat.h\"\n"
        "void f(char *t) {\n"
        "    setenv(\"A\", \"B\", 1);\n"
        "    unsetenv(\"A\");\n"
        "    mkdtemp(t);\n"
        "    fork();\n"
        "}\n",
        "compat_fork.c", 1, "fork");
    failures += px_fail(21,
        "void f(void) { setenv(\"A\", \"B\", 1); }\n",
        "bare_setenv.c", 1, "setenv");
    failures += px_fail(22,
        "void f(void) { unsetenv(\"A\"); }\n",
        "bare_unsetenv.c", 1, "unsetenv");
    failures += px_fail(23,
        "void f(char *t) { mkdtemp(t); }\n",
        "bare_mkdtemp.c", 1, "mkdtemp");
    failures += px_fail(24,
        "void f(void) { fork(); }\n",
        "bare_fork.c", 1, "fork");
    failures += px_fail(25,
        "// #include \"test/windows_compat.h\"\n"
        "void f(void) { setenv(\"A\", \"B\", 1); }\n",
        "comment_include.c", 1, "setenv");
    failures += px_fail(26,
        "#if defined(__linux__)\n"
        "#include \"test/windows_compat.h\"\n"
        "#endif\n"
        "void f(void) { setenv(\"A\", \"B\", 1); }\n",
        "guarded_include.c", 1, "setenv");
    failures += px_fail(27,
        "#ifndef _WIN32\n"
        "void f(void) { setenv(\"A\", \"B\", 1); }\n"
        "#endif\n",
        "ifndef_win.c", 0, NULL);
    failures += px_fail(28,
        "#if !defined(_WIN32)\n"
        "void f(void) { setenv(\"A\", \"B\", 1); }\n"
        "#endif\n",
        "not_win.c", 0, NULL);
    failures += px_fail(29,
        "#ifdef _WIN32\n"
        "#else\n"
        "void f(void) { fork(); }\n"
        "#endif\n",
        "ifdef_win_else.c", 0, NULL);
    failures += px_fail(30,
        "#if defined(_WIN32)\n"
        "void f(void) { fork(); }\n"
        "#else\n"
        "void g(void) { setenv(\"A\", \"B\", 1); }\n"
        "#endif\n",
        "defined_win_body.c", 1, "fork");
    failures += px_fail(31,
        "#if !defined(__linux__)\n"
        "#if defined(_WIN32)\n"
        "int w(void) { return 0; }\n"
        "#else\n"
        "int o(void) { return 0; }\n"
        "#endif\n"
        "#else\n"
        "int live(void) { fork(); return 0; }\n"
        "#endif\n",
        "broker_shape.c", 0, NULL);
    failures += hv_area_cases();
    failures += hv_diversity_case();
    if (failures)
        printf("contrib_harvest_posix_cases: %d FAILED\n", failures);
    else
        printf("contrib_harvest_posix_cases: all passed\n");
    return failures;
}
