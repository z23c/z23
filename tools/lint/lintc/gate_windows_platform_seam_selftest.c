/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: --selftest for check-windows-platform-seam
 * (gate_windows_platform_seam.c). Builds a fixture tree under
 * the shared lint scratch base: a fixture
 * Makefile with the Windows API floor, the platform defines and the
 * host-OS guard around LIB_SRCS; a seam directory with one exempt and
 * eight in-scope files; fifteen module include roots; and a baseline.
 * The fake compiler is "cat": it runs (so the tool is observed) but its
 * flag error output matches no diagnostic line, so every in-scope file
 * scores zero sites — which is exactly what the clean, improvement,
 * missing-baseline, UNOBSERVED and fail-closed cases need. A baseline
 * count below the live count is the one honest way to drive the
 * regression branch without a real mingw toolchain. Additional drivers
 * exercise parallel diagnostic ordering and bounded overflow cleanup.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "lintc.h"
#include "lintc_text.h"
#include "lintc_scan.h"
#include "lint_narrow_hook.h"
#include "gate_windows_platform_seam_cache.h"

/* Modes mirrored from gate_windows_platform_seam.c. */
#define WS2_SCAN 0
#define WS2_SITES 1

int wps_check_root(const char *root, const struct lint_changed *changed,
                   FILE *out, FILE *err, int mode);
int check_windows_platform_seam_run(int argc, char **argv);
int wps_narrow_ok(const struct lint_changed *ch);

enum { WS2_PATH = 1024, WS2_NINC = 15 };

struct ws2_case {
    const char *name;
    int makefile;   /* 0 normal, 1 no host-OS guard, 2 no _WIN32_WINNT floor,
                       3 platform flags without the floor reference */
    int baseline;   /* 0 empty, 1 lists b.c with 2, 2 lists b.c with -1,
                       3 missing file */
    const char *cc; /* fake compiler to install as ZCL_MINGW_CC */
    int require;    /* 1 sets ZCL_REQUIRE_MINGW=1 */
    int want;       /* expected return of wps_check_root */
};

static const struct ws2_case k_ws2_cases[] = {
    { "clean fixture passes", 0, 0, "cat", 0, 0 },
    { "baseline improvement is noted, not fatal", 0, 1, "cat", 0, 0 },
    { "empty exemption parse fails closed", 1, 0, "cat", 0, 1 },
    { "missing _WIN32_WINNT floor fails", 2, 0, "cat", 0, 1 },
    { "platform flags without floor reference fail", 3, 0, "cat", 0, 1 },
    { "missing baseline is fatal", 0, 3, "cat", 0, 2 },
    { "absent compiler is UNOBSERVED, not a pass", 0, 0,
      "/nonexistent/z23-lint-no-such-cc", 0, 0 },
    { "absent required compiler fails acceptance", 0, 0,
      "/nonexistent/z23-lint-no-such-cc", 1, 2 },
    { "baseline count below live count is a regression", 0, 2, "cat", 0, 1 },
};

static const char *const k_ws2_names[] = {
    "a.c", "b.c", "c.c", "d.c", "e.c", "f.c", "g.c", "h.c",
};

static int ws2_write_makefile(const char *root, int variant)
{
    static const char normal[] =
        "ZCL_WINDOWS_API_FLOOR := -D_WIN32_WINNT=0x0601\n"
        "ZCL_PLATFORM_CPPFLAGS = -DZCL_PLAT $(ZCL_WINDOWS_API_FLOOR) \\\n"
        " -DZCL_PLAT2\n"
        "ifeq ($(ZCL_HOST_OS),Linux)\n"
        "LIB_SRCS += platform/modules/platform/src/os_sandbox_linux.c\n"
        "else\n"
        "LIB_SRCS := $(filter-out platform/modules/platform/src/os_sandbox_linux.c,$(LIB_SRCS))\n"
        "endif\n";
    static const char noguard[] =
        "ZCL_WINDOWS_API_FLOOR := -D_WIN32_WINNT=0x0601\n"
        "ZCL_PLATFORM_CPPFLAGS = -DZCL_PLAT $(ZCL_WINDOWS_API_FLOOR) \\\n"
        " -DZCL_PLAT2\n";
    static const char nowinnt[] =
        "ZCL_PLATFORM_CPPFLAGS = -DZCL_PLAT $(ZCL_WINDOWS_API_FLOOR) \\\n"
        " -DZCL_PLAT2\n"
        "ifeq ($(ZCL_HOST_OS),Linux)\n"
        "LIB_SRCS += platform/modules/platform/src/os_sandbox_linux.c\n"
        "else\n"
        "LIB_SRCS := $(filter-out platform/modules/platform/src/os_sandbox_linux.c,$(LIB_SRCS))\n"
        "endif\n";
    static const char noref[] =
        "ZCL_WINDOWS_API_FLOOR := -D_WIN32_WINNT=0x0601\n"
        "ZCL_PLATFORM_CPPFLAGS = -DZCL_PLAT \\\n"
        " -DZCL_PLAT2\n"
        "ifeq ($(ZCL_HOST_OS),Linux)\n"
        "LIB_SRCS += platform/modules/platform/src/os_sandbox_linux.c\n"
        "else\n"
        "LIB_SRCS := $(filter-out platform/modules/platform/src/os_sandbox_linux.c,$(LIB_SRCS))\n"
        "endif\n";
    const char *text = variant == 1   ? noguard
                       : variant == 2 ? nowinnt
                       : variant == 3 ? noref
                                      : normal;
    char path[WS2_PATH];
    if (ovf(snprintf(path, sizeof path, "%s/Makefile", root), sizeof path))
        return 2;
    return csr_write(path, text);
}

static int ws2_write_srcs(const char *root)
{
    char dir[WS2_PATH], path[WS2_PATH];
    size_t i;
    int rc;
    if (ovf(snprintf(dir, sizeof dir, "%s/platform/modules/platform/src", root),
            sizeof dir))
        return 2;
    rc = csr_mkdirs(dir);
    if (rc)
        return rc;
    for (i = 0; i < sizeof k_ws2_names / sizeof k_ws2_names[0]; i++) {
        if (ovf(snprintf(path, sizeof path, "%s/%s", dir, k_ws2_names[i]),
                sizeof path))
            return 2;
        rc = csr_write(path, "int zcl_ws2_fixture(void);\n");
        if (rc)
            return rc;
    }
    if (ovf(snprintf(path, sizeof path, "%s/os_sandbox_linux.c", dir),
            sizeof path))
        return 2;
    return csr_write(path, "int zcl_ws2_exempt(void);\n");
}

static int ws2_write_incs(const char *root)
{
    int i;
    for (i = 1; i <= WS2_NINC; i++) {
        char d[WS2_PATH];
        int rc;
        if (ovf(snprintf(d, sizeof d, "%s/core/modules/m%02d/include", root,
                         i),
                sizeof d))
            return 2;
        rc = csr_mkdirs(d);
        if (rc)
            return rc;
    }
    return 0;
}

static int ws2_write_baseline(const char *root, int variant)
{
    static const char empty[] = "# empty baseline\n";
    static const char two[] = "platform/modules/platform/src/b.c 2\n";
    static const char neg[] = "platform/modules/platform/src/b.c -1\n";
    const char *text = variant == 1 ? two : variant == 2 ? neg : empty;
    char dir[WS2_PATH], path[WS2_PATH];
    int rc;
    if (variant == 3)
        return 0;
    if (ovf(snprintf(dir, sizeof dir, "%s/tools/lint", root), sizeof dir))
        return 2;
    rc = csr_mkdirs(dir);
    if (rc)
        return rc;
    if (ovf(snprintf(path, sizeof path, "%s/windows_platform_seam_baseline.txt",
                     dir),
            sizeof path))
        return 2;
    return csr_write(path, text);
}

static int ws2_run_case(const char *root, const struct ws2_case *c)
{
    FILE *sink;
    int got, rc = ws2_write_makefile(root, c->makefile);
    if (rc == 0)
        rc = ws2_write_srcs(root);
    if (rc == 0)
        rc = ws2_write_incs(root);
    if (rc == 0)
        rc = ws2_write_baseline(root, c->baseline);
    if (rc) {
        fprintf(stderr,
                "check-windows-platform-seam selftest: fixture write failed"
                " for %s\n",
                c->name);
        return rc;
    }
    if (setenv("ZCL_MINGW_CC", c->cc, 1) != 0)
        return 2;
    if (c->require)
        (void)setenv("ZCL_REQUIRE_MINGW", "1", 1);
    else
        unsetenv("ZCL_REQUIRE_MINGW");
    sink = lintc_tmpfile();
    if (!sink)
        return 2;
    got = wps_check_root(root, NULL, sink, sink, WS2_SCAN);
    fclose(sink);
    unsetenv("ZCL_REQUIRE_MINGW");
    if (got != c->want) {
        fprintf(stderr,
                "check-windows-platform-seam selftest: %s: want rc=%d"
                " got rc=%d\n",
                c->name, c->want, got);
        return 1;
    }
    printf("  selftest ok: %s (rc=%d)\n", c->name, got);
    return 0;
}

static int ws2_case_root(const char *base, char *out, size_t cap)
{
    if (ovf(snprintf(out, cap, "%s/case", base), cap))
        return 2;
    rap_rm_rf(out);
    return csr_mkdirs(out);
}

static int ws2_scratch_base(char *out, size_t cap)
{
    char base[WS2_PATH];
    if (lct_scratch_base(base, sizeof base))
        return 2;
    if (csr_mkdirs(base))
        return 2;
    if (ovf(snprintf(out, cap, "%s/z23-lint-win-seam.XXXXXX", base), cap))
        return 2;
    if (!mkdtemp(out)) {
        fprintf(stderr, "z23-lint: mkdtemp failed for selftest scratch\n");
        return 2;
    }
    return 0;
}

static const char *const ws2_env_names[] = {
    "ZCL_REQUIRE_MINGW", "ZCL_MINGW_CC", "WS2_TRACE", "WS2_OVERLAP_DIR", "PATH",
    "ZCL_LINT_TU_CACHE", "ZCL_LINT_TU_CACHE_DIR", "ZCL_NO_TU_CACHE", "ZCC_DISABLE",
    "LC_ALL",
    NULL,
};
enum { WS2_ENV_COUNT = sizeof ws2_env_names / sizeof ws2_env_names[0] - 1 };

/* Keep fixture compiler names within the gate's command-name limit. */
static int ws2_fixture_path(const char *base)
{
    char resolved[PATH_MAX], path[PATH_MAX + 8192];
    if (!realpath(base, resolved) ||
        ovf(snprintf(path, sizeof path, "%s/case:%s", resolved,
                     env_or("PATH", "/usr/bin:/bin")), sizeof path))
        return 2;
    return setenv("PATH", path, 1) == 0 ? 0 : 2;
}

static int ws2_run_cases(const char *base)
{
    char root[WS2_PATH];
    int bad = 0;
    size_t i;
    for (i = 0; i < sizeof k_ws2_cases / sizeof k_ws2_cases[0]; i++) {
        if (ws2_case_root(base, root, sizeof root))
            return 1;
        bad |= ws2_run_case(root, &k_ws2_cases[i]) != 0;
    }
    return bad;
}

static int ws2_trace_count(const char *path)
{
    FILE *f = fopen(path, "r");
    char line[4096];
    int n = 0;
    if (!f)
        return -1;
    while (fgets(line, sizeof line, f))
        n++;
    fclose(f);
    return n;
}

static int ws2_narrow_compiler(const char *root)
{
    char cc[WS2_PATH], trace[WS2_PATH];
    static const char script[] =
        "#!/bin/sh\nprintf 'call\\n' >> \"$WS2_TRACE\"\nexec cat \"$@\"\n";
    if (ovf(snprintf(cc, sizeof cc, "%s/trace-cc", root), sizeof cc) ||
        ovf(snprintf(trace, sizeof trace, "%s/trace", root), sizeof trace))
        return 2;
    if (csr_write(cc, script) != 0 || chmod(cc, 0700) != 0 ||
        setenv("WS2_TRACE", trace, 1) != 0 ||
        setenv("ZCL_MINGW_CC", "trace-cc", 1) != 0)
        return 2;
    return 0;
}

static int ws2_no_baseline_note(FILE *sink)
{
    char line[4096];
    rewind(sink);
    while (fgets(line, sizeof line, sink))
        if (strstr(line, "NOTE: mingw diagnostics went DOWN") ||
            strstr(line, "platform/modules/platform/src/b.c"))
            return 0;
    return 1;
}

static int ws2_narrow_call(const char *root, const struct lint_changed *ch,
                           const char *trace, int want, const char *label)
{
    FILE *sink = lintc_tmpfile();
    if (!sink)
        return 2;
    int rc = wps_check_root(root, ch, sink, sink, WS2_SCAN);
    int clean = ws2_no_baseline_note(sink);
    fclose(sink);
    int count = ws2_trace_count(trace);
    if (rc == 0 && count == want && clean)
        return 0;
    fprintf(stderr, "%s: rc=%d compiler_calls=%d want=%d baseline_clean=%d\n",
            label, rc, count, want, clean);
    return 1;
}

static int ws2_baseline_full_run(const char *root, const char *trace)
{
    char list[WS2_PATH], flag[WS2_PATH + 32], cwd[WS2_PATH];
    if (ws2_write_baseline(root, 0) != 0 ||
        ovf(snprintf(list, sizeof list, "%s/changed", root), sizeof list) ||
        csr_write(list, "tools/lint/windows_platform_seam_baseline.txt\n") != 0 ||
        ovf(snprintf(flag, sizeof flag, "--changed-files=%s", list), sizeof flag) ||
        !getcwd(cwd, sizeof cwd))
        return 2;
    if (chdir(root) != 0)
        return 2;
    char *args[] = { flag, NULL };
    int before = ws2_trace_count(trace);
    int rc = check_windows_platform_seam_run(1, args);
    int count = ws2_trace_count(trace);
    if (chdir(cwd) != 0)
        return 2;
    if (rc == 0 && count == before + 8)
        return 0;
    fprintf(stderr, "baseline full scan: rc=%d before=%d after=%d\n", rc, before, count);
    return 1;
}

static int ws2_narrow_suite(const char *base)
{
    char root[WS2_PATH], trace[WS2_PATH];
    if (ws2_case_root(base, root, sizeof root) ||
        ovf(snprintf(trace, sizeof trace, "%s/trace", root), sizeof trace))
        return 2;
    if (ws2_write_makefile(root, 0) ||
        ws2_write_srcs(root) || ws2_write_incs(root) ||
        ws2_write_baseline(root, 2) || ws2_narrow_compiler(root))
        return 2;
    char *one_path[] = { "platform/modules/platform/src/a.c" };
    struct lint_changed one = { one_path, 1, 1 };
    if (ws2_narrow_call(root, &one, trace, 1, "narrow one-file") != 0)
        return 1;
    struct lint_changed empty = { NULL, 0, 1 };
    if (ws2_narrow_call(root, &empty, trace, 1, "narrow empty") != 0)
        return 1;
    static const char *const unsafe[] = {
        "platform/modules/platform/include/platform/clock.h",
        "engine/composition/flags.def", "platform/modules/base/src/table.inc",
        "tools/windows.mk", "Makefile", "tools/lint/windows_platform_seam_baseline.txt"
    };
    for (size_t i = 0; i < sizeof unsafe / sizeof unsafe[0]; i++) {
        struct lint_changed wide = { (char **)&unsafe[i], 1, 1 };
        if (wps_narrow_ok(&wide)) {
            fprintf(stderr, "narrow dependency fallback missed %s\n", unsafe[i]);
            return 1;
        }
    }
    if (!wps_narrow_ok(&one) || !wps_narrow_ok(&empty) ||
        ws2_baseline_full_run(root, trace) != 0)
        return 1;
    puts("  selftest ok: changed-file scans preserve baseline and force wide dependency inputs");
    return 0;
}

static int ws2_overlap_setup(const char *base, const char *cc_name,
                             const char *script, char root[WS2_PATH])
{
    char cc[WS2_PATH];
    if (ws2_case_root(base, root, WS2_PATH) ||
        ovf(snprintf(cc, sizeof cc, "%s/%s", root, cc_name), sizeof cc) ||
        ws2_write_makefile(root, 0) || ws2_write_srcs(root) ||
        ws2_write_incs(root) || ws2_write_baseline(root, 0) ||
        csr_write(cc, script) != 0 || chmod(cc, 0700) != 0 ||
        setenv("WS2_OVERLAP_DIR", root, 1) != 0 ||
        setenv("ZCL_MINGW_CC", cc_name, 1) != 0)
        return 2;
    return 0;
}

static int ws2_run_overlap(const char *base, const char *cc_name,
                           const char *script, int check_f, const char *ok_msg)
{
    char root[WS2_PATH], text[4096];
    if (ws2_overlap_setup(base, cc_name, script, root))
        return 2;
    FILE *sink = lintc_tmpfile();
    if (!sink)
        return 2;
    int rc = wps_check_root(root, NULL, sink, sink, WS2_SITES);
    rewind(sink);
    size_t len = fread(text, 1, sizeof text - 1, sink);
    if (ferror(sink))
        rc = 2;
    text[len] = '\0';
    fclose(sink);
    const char *a = strstr(text, "a.c:1:1: warning: A");
    const char *b = strstr(text, "b.c:2:1: warning: B");
    const char *f = check_f ? strstr(text, "f.c:6:1: warning: F") : b;
    if (rc == 0 && a && b && a < b && (!check_f || (f && b < f))) {
        puts(ok_msg);
        return 0;
    }
    fprintf(stderr, "parallel compile fixture: rc=%d output=%s\n", rc, text);
    return 1;
}

static int ws2_overlap_suite(const char *base)
{
    static const char script[] =
        "#!/bin/sh\nfor source in \"$@\"; do :; done\n"
        "case \"$source\" in\n"
        "    */a.c)\n"
        "        attempts=0\n"
        "        while [ ! -f \"$WS2_OVERLAP_DIR/b-called\" ] && [ \"$attempts\" -lt 200 ]; do\n"
        "            sleep 0.005; attempts=$((attempts + 1))\n        done\n"
        "        [ -f \"$WS2_OVERLAP_DIR/b-called\" ] || exit 91\n"
        "        printf '%s\\n' 'a.c:1:1: warning: A' ;;\n"
        "    */b.c) printf '%s\\n' 'b.c:2:1: warning: B'; : > \"$WS2_OVERLAP_DIR/b-called\" ;;\n"
        "    *) exec cat \"$@\" ;;\nesac\n";
    return ws2_run_overlap(base, "overlap-cc", script, 0,
                           "  selftest ok: parallel compiles preserve source-order diagnostics");
}

static int ws2_wide_overlap_suite(const char *base)
{
    if (sysconf(_SC_NPROCESSORS_ONLN) < 6)
        return 0;
    static const char script[] =
        "#!/bin/sh\nfor source in \"$@\"; do :; done\n"
        "case \"$source\" in\n"
        "    */a.c)\n"
        "        attempts=0\n"
        "        while [ ! -f \"$WS2_OVERLAP_DIR/f-called\" ] && [ \"$attempts\" -lt 200 ]; do\n"
        "            sleep 0.005; attempts=$((attempts + 1))\n        done\n"
        "        [ -f \"$WS2_OVERLAP_DIR/f-called\" ] || exit 91\n"
        "        printf '%s\\n' 'a.c:1:1: warning: A' ;;\n"
        "    */b.c) printf '%s\\n' 'b.c:2:1: warning: B' ;;\n"
        "    */f.c) printf '%s\\n' 'f.c:6:1: warning: F'; : > \"$WS2_OVERLAP_DIR/f-called\" ;;\n"
        "    *) exec cat \"$@\" ;;\nesac\n";
    return ws2_run_overlap(base, "wide-cc", script, 1,
                           "  selftest ok: >4-way parallel pool preserves source-order diagnostics");
}

static int ws2_failure_order_suite(const char *base)
{
    char root[WS2_PATH], text[4096];
    static const char script[] =
        "#!/bin/sh\nfor source in \"$@\"; do :; done\n"
        "case \"$source\" in\n"
        "    */a.c)\n"
        "        attempts=0\n"
        "        while [ ! -f \"$WS2_OVERLAP_DIR/b-ovf\" ] && [ \"$attempts\" -lt 200 ]; do\n"
        "            sleep 0.005; attempts=$((attempts + 1))\n        done\n"
        "        [ -f \"$WS2_OVERLAP_DIR/b-ovf\" ] || exit 91\n"
        "        awk 'BEGIN { printf \"a.c:1:1: warning: \"; for (i = 0; i < 600; i++) printf \"z\"; print \"\" }' ;;\n"
        "    */b.c) awk 'BEGIN { for (i = 0; i < 70000; i++) printf \"x\" }' || :; : > \"$WS2_OVERLAP_DIR/b-ovf\" ;;\n"
        "    *) exec cat \"$@\" ;;\nesac\n";
    if (ws2_overlap_setup(base, "order-err-cc", script, root))
        return 2;
    FILE *sink = lintc_tmpfile();
    int saved_err = sink ? dup(STDERR_FILENO) : -1;
    if (!sink || saved_err < 0) {
        if (sink) fclose(sink);
        return 2;
    }
    fflush(stderr);
    dup2(fileno(sink), STDERR_FILENO);
    alarm(5);
    int rc = wps_check_root(root, NULL, sink, sink, WS2_SCAN);
    alarm(0);
    fflush(stderr);
    dup2(saved_err, STDERR_FILENO);
    close(saved_err);
    rewind(sink);
    size_t len = fread(text, 1, sizeof text - 1, sink);
    text[len] = '\0';
    fclose(sink);
    if (rc == 2 && strstr(text, "diagnostic line exceeds 512") &&
        !strstr(text, "child output over 65536 bytes")) {
        puts("  selftest ok: competing failure precedence keeps earlier source error first");
        return 0;
    }
    fprintf(stderr, "failure precedence fixture: rc=%d output=%s\n", rc, text);
    return 1;
}

static int ws2_boundary_suite(const char *base)
{
    char root[WS2_PATH];
    static const char ok_script[] =
        "#!/bin/sh\nfor source in \"$@\"; do :; done\n"
        "case \"$source\" in\n"
        "    */a.c) exec awk 'BEGIN { for (i = 0; i < 65535; i++) printf \"\\n\" }' ;;\n"
        "    *) exec cat \"$@\" ;;\nesac\n";
    static const char ovf_script[] =
        "#!/bin/sh\nfor source in \"$@\"; do :; done\n"
        "case \"$source\" in\n"
        "    */a.c) exec awk 'BEGIN { for (i = 0; i < 65536; i++) printf \"\\n\" }' ;;\n"
        "    *) exec cat \"$@\" ;;\nesac\n";
    if (ws2_overlap_setup(base, "bnd-ok-cc", ok_script, root))
        return 2;
    FILE *sink = lintc_tmpfile();
    if (!sink)
        return 2;
    int rc_ok = wps_check_root(root, NULL, sink, sink, WS2_SCAN);
    fclose(sink);
    if (ws2_overlap_setup(base, "bnd-ovf-cc", ovf_script, root))
        return 2;
    sink = lintc_tmpfile();
    if (!sink)
        return 2;
    int rc_ovf = wps_check_root(root, NULL, sink, sink, WS2_SCAN);
    fclose(sink);
    if (rc_ok == 0 && rc_ovf == 2) {
        puts("  selftest ok: exact WPS_OUTBUF boundary (65535 pass, 65536 overflow)");
        return 0;
    }
    fprintf(stderr, "boundary fixture: rc_ok=%d rc_ovf=%d\n", rc_ok, rc_ovf);
    return 1;
}

static int ws2_overflow_suite(const char *base)
{
    char root[WS2_PATH], cc[WS2_PATH];
    static const char script[] =
        "#!/bin/sh\n"
        "for source in \"$@\"; do :; done\n"
        "case \"$source\" in\n"
        "    *.c) exec awk 'BEGIN { for (i = 0; i < 1000000; i++) "
        "printf \"x\"; print \"\" }' ;;\n"
        "    *) printf '%s\\n' 'fixture compiler' ;;\n"
        "esac\n";
    if (ws2_case_root(base, root, sizeof root) ||
        ovf(snprintf(cc, sizeof cc, "%s/overflow-cc", root), sizeof cc) ||
        ws2_write_makefile(root, 0) || ws2_write_srcs(root) ||
        ws2_write_incs(root) || ws2_write_baseline(root, 0) ||
        csr_write(cc, script) != 0 || chmod(cc, 0700) != 0 ||
        setenv("ZCL_MINGW_CC", "overflow-cc", 1) != 0)
        return 2;
    FILE *sink = lintc_tmpfile();
    if (!sink)
        return 2;
    alarm(5);
    int rc = wps_check_root(root, NULL, sink, sink, WS2_SCAN);
    alarm(0);
    fclose(sink);
    if (rc != 2) {
        fprintf(stderr, "parallel overflow fixture: rc=%d, want 2\n", rc);
        return 1;
    }
    puts("  selftest ok: parallel output overflow fails promptly");
    return 0;
}

static const char ws2_cache_src[] = WPS_SEAM "/a.c";
static const char ws2_cache_header[] = WPS_SEAM "/nested.h";

static int ws2_cache_root(const char *base, const char *leaf)
{
    char root[WS2_PATH];
    if (ovf(snprintf(root, sizeof root, "%s/%s", base, leaf), sizeof root) ||
        csr_mkdirs(root) || ws2_write_makefile(root, 0) || ws2_write_incs(root) ||
        ws2_write_srcs(root) || ws2_write_baseline(root, 0) || chdir(root))
        return 2;
    return csr_write(ws2_cache_src, "#include <windows.h>\n#include \"direct.h\"\n") ||
           csr_write(WPS_SEAM "/direct.h", "#include \"nested.h\"\n") ||
           csr_write(ws2_cache_header, "int zcl_ws2_cache_fixture(void);\n");
}

static int ws2_cache_expect(int delta, int want, const char *label)
{
    char *paths[] = {(char *)ws2_cache_src};
    struct lint_changed changed = {paths, 1, 1};
    FILE *sink = lintc_tmpfile();
    if (!sink)
        return 2;
    int calls = 0;
    int rc = wps_check_root_count(".", &changed, sink, sink, WS2_SCAN, &calls);
    if (rc != want || calls != delta) {
        fprintf(stderr, "%s: rc=%d want=%d compiler calls=%d want=%d\n",
                label, rc, want, calls, delta);
        rewind(sink);
        char line[4096];
        while (fgets(line, sizeof line, sink))
            fputs(line, stderr);
    }
    fclose(sink);
    return rc != want || calls != delta;
}

static int ws2_cache_env(const char *base)
{
    char cache[WS2_PATH];
    if (ovf(snprintf(cache, sizeof cache, "%s/cache", base), sizeof cache))
        return 2;
    return setenv("ZCL_MINGW_CC", WPS_CC_DEF, 1) ||
           setenv("ZCL_LINT_TU_CACHE_DIR", cache, 1) ||
           unsetenv("ZCL_LINT_TU_CACHE") || unsetenv("ZCL_NO_TU_CACHE") ||
           unsetenv("ZCC_DISABLE") || setenv("LC_ALL", "C", 1);
}

static int ws2_cache_entry(const char *base, char entry[WS2_PATH])
{
    char dir[WS2_PATH];
    if (ovf(snprintf(dir, sizeof dir, "%s/cache/%s", base, WPS_GATE), sizeof dir))
        return 2;
    struct dirent **names;
    int n = lint_scan_names(dir, &names);
    if (n < 0)
        return 2;
    int found = 0, bad = 0;
    for (int i = 0; i < n; i++) {
        if (strlen(names[i]->d_name) == 64) {
            found++;
            bad |= ovf(snprintf(entry, WS2_PATH, "%s/%s", dir, names[i]->d_name),
                       WS2_PATH);
        }
        free(names[i]);
    }
    free(names);
    return bad || found != 1;
}

static int ws2_cache_replay(const char *base)
{
    char entry[WS2_PATH], target[WS2_PATH];
    if (ws2_cache_root(base, "cache-one") ||
        ws2_cache_expect(1, 0, "cache cold") ||
        ws2_cache_expect(0, 0, "cache warm") ||
        ws2_cache_root(base, "cache-two") ||
        ws2_cache_expect(0, 0, "cache cross-worktree") ||
        ws2_cache_entry(base, entry))
        return 1;
    if (csr_write(entry, "tu-result-cache-entry/v4/windows-platform-seam\n") ||
        ws2_cache_expect(1, 0, "cache corrupt entry") ||
        ws2_cache_expect(0, 0, "cache repaired entry") ||
        ovf(snprintf(target, sizeof target, "%s/saved-entry", base), sizeof target) ||
        rename(entry, target) || symlink(target, entry) ||
        ws2_cache_expect(1, 0, "cache symlink entry"))
        return 1;
    return ws2_cache_expect(0, 0, "cache replaced symlink");
}

static int ws2_cache_invalidate(void)
{
    return csr_write(ws2_cache_header, "#error broken transitive header\n") ||
           ws2_cache_expect(2, 1, "cache transitive edit") ||
           ws2_cache_expect(2, 1, "cache does not store failure") ||
           unlink(ws2_cache_header) ||
           ws2_cache_expect(2, 1, "cache missing dependency");
}

static int ws2_cache_dynamic_probe(void)
{
    static const char source[] =
        "#if __has\\\n_inc\\\nlude(\"../../../../build/optional\")\n"
        "#error out-of-layout header exists\n"
        "#endif\n";
    return csr_write(ws2_cache_src, source) ||
           ws2_cache_expect(1, 0, "cache out-of-layout probe initially absent") ||
           csr_mkdirs("build") || csr_write("build/optional", "/* present */\n") ||
           ws2_cache_expect(2, 1, "cache out-of-layout probe now present");
}

static int ws2_cache_isolated(const char *base, const char *name, int prime,
                              int (*probe)(void))
{
    char cache[WS2_PATH];
    if (ovf(snprintf(cache, sizeof cache, "%s/%s-cache", base, name),
            sizeof cache) ||
        setenv("ZCL_LINT_TU_CACHE_DIR", cache, 1) != 0)
        return 2;
    char tree[WS2_PATH];
    if (ovf(snprintf(tree, sizeof tree, "%s-tree", name), sizeof tree))
        return 2;
    if (ws2_cache_root(base, tree))
        return 1;
    if (prime && ws2_cache_expect(1, 0, "cache invalidation cold"))
        return 1;
    return probe();
}

static int ws2_cache_invalidate_suite(const char *base)
{
    return ws2_cache_isolated(base, "invalidate", 1, ws2_cache_invalidate);
}

static int ws2_cache_dynamic_suite(const char *base)
{
    return ws2_cache_isolated(base, "dynamic", 0, ws2_cache_dynamic_probe);
}

static int ws2_cache_parallel(const char *base)
{
    static const char *const labels[] = { "replay", "invalidate", "dynamic" };
    int (*const probes[])(const char *) = {
        ws2_cache_replay, ws2_cache_invalidate_suite, ws2_cache_dynamic_suite
    };
    pid_t pids[] = { -1, -1, -1 };
    int bad = 0;
    for (size_t i = 0; i < sizeof pids / sizeof pids[0]; i++) {
        fflush(NULL);
        pids[i] = fork();
        if (pids[i] == 0) {
            int rc = probes[i](base);
            fflush(NULL);
            _exit(rc != 0);
        }
        if (pids[i] < 0) {
            fprintf(stderr, "cache %s: fork failed: %s\n", labels[i],
                    strerror(errno));
            bad = 1;
        }
    }
    for (size_t i = 0; i < sizeof pids / sizeof pids[0]; i++) {
        if (pids[i] < 0)
            continue;
        int status = 0;
        pid_t waited;
        do {
            waited = waitpid(pids[i], &status, 0);
        } while (waited < 0 && errno == EINTR);
        if (waited < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "cache %s: parallel scenario failed\n", labels[i]);
            bad = 1;
        }
    }
    return bad;
}

static int ws2_cache_suite(const char *base)
{
    if (wcs_have_cmd(WPS_CC_DEF) != 1)
        return 0; /* The gate's real compiler probe reports UNOBSERVED. */
    char cwd[WS2_PATH], absolute[PATH_MAX];
    if (!getcwd(cwd, sizeof cwd) || !realpath(base, absolute) ||
        ws2_cache_env(absolute))
        return 2;
    int bad = ws2_cache_parallel(absolute);
    if (chdir(cwd))
        return 2;
    if (!bad)
        puts("  selftest ok: warm cross-worktree hits, corrupt and symlink misses, transitive edit and removal");
    return bad;
}

int check_windows_platform_seam_selftest(void)
{
    char base[WS2_PATH];
    char *probe_argv[] = {"--self-test", NULL};
    int bad, rc = ws2_scratch_base(base, sizeof base);
    if (rc)
        return rc;
    char *saved[WS2_ENV_COUNT];
    if (lint_narrow_env_save(ws2_env_names, saved, WS2_ENV_COUNT)) {
        rap_rm_rf(base);
        return 2;
    }
    bad = setenv("ZCL_LINT_TU_CACHE", "0", 1) || ws2_run_cases(base);
    if (!bad)
        bad = ws2_fixture_path(base);
    if (!bad)
        bad = ws2_narrow_suite(base);
    if (!bad)
        bad = ws2_overlap_suite(base);
    if (!bad)
        bad = ws2_wide_overlap_suite(base);
    if (!bad)
        bad = ws2_failure_order_suite(base);
    if (!bad)
        bad = ws2_boundary_suite(base);
    if (!bad)
        bad = ws2_overflow_suite(base);
    if (!bad)
        bad = ws2_cache_suite(base);
    bad |= lint_narrow_env_restore(ws2_env_names, saved, WS2_ENV_COUNT);
    rap_rm_rf(base);
    if (bad) {
        fputs("FAIL: check-windows-platform-seam selftest\n", stderr);
        return 1;
    }
    printf("check-windows-platform-seam selftest: OK\n");
    /* The original --self-test: the real cross-compiler must reject a
     * POSIX-only translation unit and accept a clean one. */
    return check_windows_platform_seam_run(1, probe_argv);
}
