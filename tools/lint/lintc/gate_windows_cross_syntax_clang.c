/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: --screen-clang-changed for check-windows-cross-syntax.
 * Syntax-only clang screen of the changed NODE_C23_SRCS members for
 * -Werror=vla, -Werror=alloca, and -Werror=unused-but-set-global. The changed-path set is the hardened
 * collector in gate_windows_cross_syntax_changed.c (leading '-' base
 * refused with exit 2, git argv separated by "--"). Include flags are
 * the same walk the mingw gate uses. Win32 and mingw -D flags are
 * omitted so a Linux clang syntax check stays on the host branch.
 * No shell, popen, or system: every compiler run is fork plus execvp.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "lintc_storage.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "lintc.h"
#include "gate_windows_cross_syntax_priv.h"

static const char *const k_clang_fixed[] = {
    "-std=c23", "-fsyntax-only", "-Wvla", "-Werror=vla",
    "-Walloca", "-Werror=alloca", "-Wno-error=unknown-warning-option",
    "-Werror=unused-but-set-global", NULL
};

static const char *const k_host_defs[] = {
    "-D_POSIX_C_SOURCE=200809L", "-DZCL_AR_ENFORCE", "-DZCL_C23_NODE",
    "-DZCL_CC_CLANG=1", "-UHAVE_GTK", "-UHAVE_WEBKIT", NULL
};

static int clang_drop_def(const char *f)
{
    static const char *const exact[] = {
        "-DWIN32", "-DWIN32_LEAN_AND_MEAN", "-DSECP256K1_STATIC", NULL
    };
    static const char *const prefix[] = {
        "-D_WIN32", "-D__USE_MINGW_ANSI_STDIO", "-D__MINGW", NULL
    };
    int i;
    for (i = 0; exact[i]; i++)
        if (strcmp(f, exact[i]) == 0) return 1;
    for (i = 0; prefix[i]; i++)
        if (strncmp(f, prefix[i], strlen(prefix[i])) == 0) return 1;
    return 0;
}

/* Host -I/-D/-U only. Drops -std/-W/-S/-o and every Win32 or mingw -D. */
static int clang_keep_flag(const char *f)
{
    if (f[0] != '-' || f[1] == '\0') return 0;
    if (f[1] != 'I' && f[1] != 'D' && f[1] != 'U') return 0;
    if (f[1] == 'D' && clang_drop_def(f)) return 0;
    return 1;
}

static int clang_push(char **av, int *n, int cap, char *s)
{
    if (*n + 1 >= cap) return -1;
    av[(*n)++] = s;
    return 0;
}

static int clang_fill_argv(const char *cc, const char *src, char **av, int cap)
{
    int n = 0, i;
    if (clang_push(av, &n, cap, (char *)cc) != 0) return -1;
    for (i = 0; k_clang_fixed[i]; i++)
        if (clang_push(av, &n, cap, (char *)k_clang_fixed[i]) != 0) return -1;
    static char *flags[WCS_FLAGS];
    int count = wcs_source_flags(src, flags);
    for (i = 0; i < count; i++) {
        if (!clang_keep_flag(flags[i])) continue;
        if (clang_push(av, &n, cap, flags[i]) != 0) return -1;
    }
    if (clang_push(av, &n, cap, (char *)src) != 0) return -1;
    av[n] = NULL;
    return 0;
}

static int clang_dump_log(const char *log)
{
    FILE *f = fopen(log, "r");
    int ch, failed = 0;
    if (!f) return 1;
    while ((ch = fgetc(f)) != EOF) fputc(ch, stderr);
    if (ferror(f)) failed = 1;
    if (fclose(f) != 0) failed = 1;
    return failed;
}

/* Compiler status (>=0), or -1 when the argv, log path, or log read fails. */
static int clang_syntax_status(const char *cc, const char *src)
{
    static char *av[WCS_ARGS];
    char log[WCS_PATH];
    int rc;
    if (clang_fill_argv(cc, src, av, WCS_ARGS) != 0) return -1;
    if (ovf(snprintf(log, sizeof log, "%s/clang-screen.log", g_wcs_work),
            sizeof log))
        return -1;
    rc = wcs_run_capture(log, log, av);
    if (clang_dump_log(log) != 0) return -1;
    return rc;
}

static int clang_screen_one(const char *cc, const char *src)
{
    int rc = clang_syntax_status(cc, src);
    if (rc < 0 || rc == 127 || rc >= 128) return 2;
    fprintf(stderr, "%s: partial clang screen: %s (compiler exit %d); "
            "full gate still required\n", k_wcs_gate, src, rc);
    return rc == 0 ? 0 : 1;
}

static int clang_screen_list(const char *cc, char tus[][WCS_PATH], int n,
                             int *screened, int *failed)
{
    int i, saw = 0, bad = 0, infra = 0;
    for (i = 0; i < n; i++) {
        int rc = clang_screen_one(cc, tus[i]);
        if (rc == 2) { infra = 1; break; }
        saw++;
        if (rc == 1) bad++;
    }
    if (screened) *screened = saw;
    if (failed) *failed = bad;
    return infra ? 2 : (bad > 0 ? 1 : 0);
}

static int clang_copy_ok(char *out, size_t cap, const char *src)
{
    return wcs_copy(out, cap, src) == 0 ? 1 : -1;
}

/* Pinned LLVM 23 under $HOME. The binary name is joined at runtime so
 * this source names no operator account. */
static int clang_pinned(char *out, size_t cap)
{
    const char *home = getenv("HOME");
    char path[WCS_PATH];
    if (!home || !home[0]) return 0;
    if (ovf(snprintf(path, sizeof path,
                     "%s/.local/opt/llvm-23.1.6/bin/clang", home),
            sizeof path))
        return -1;
    if (access(path, X_OK) != 0) return 0;
    return clang_copy_ok(out, cap, path);
}

/* 1 when env names an executable (a path, or a command on PATH). */
static int clang_resolve_env(const char *env, char *out, size_t cap)
{
    int on_path;
    if (strchr(env, '/'))
        return access(env, X_OK) == 0 ? clang_copy_ok(out, cap, env) : 0;
    on_path = wcs_have_cmd(env);
    if (on_path < 0) return -1;
    if (on_path == 1) return clang_copy_ok(out, cap, env);
    return 0;
}

/* 1 resolved, 0 absent, -1 when a path does not fit or PATH is overlong.
 * Order: ZCL_CLANG_SCREEN_CC, then clang on PATH, then the pinned LLVM. */
static int clang_resolve(char *out, size_t cap)
{
    const char *env = getenv("ZCL_CLANG_SCREEN_CC");
    int on_path;
    if (env && env[0]) return clang_resolve_env(env, out, cap);
    on_path = wcs_have_cmd("clang");
    if (on_path < 0) return -1;
    if (on_path == 1) return clang_copy_ok(out, cap, "clang");
    return clang_pinned(out, cap);
}

static int clang_missing(void)
{
    if (env_or("ZCL_REQUIRE_CLANG", "0")[0] == '1') {
        fprintf(stderr, "%s: FAIL - required clang is unavailable. "
                "Set ZCL_CLANG_SCREEN_CC or install clang.\n", k_wcs_gate);
        return 1;
    }
    printf("%s: SKIP - clang is not installed. 0 files were screened. "
           "This is not a pass. Set ZCL_CLANG_SCREEN_CC or install clang.\n",
           k_wcs_gate);
    return 0;
}

static void clang_banner(void)
{
    printf("Clang VLA/alloca screen: partial, non-authoritative local "
           "screen of changed TUs; full check-windows-cross-syntax "
           "remains authoritative\n");
}

static int clang_add_defs(void)
{
    int i;
    g_wcs_nflag = 0;
    for (i = 0; k_host_defs[i]; i++)
        if (wcs_flag_add(k_host_defs[i]) != 0) return 2;
    return 0;
}

static int clang_prepare(void)
{
    int rc;
    g_wcs_nsrc = 0;
    if (clang_add_defs() != 0) return 2;
    if (wcs_build_include_flags() != 0) return 2;
    rc = gate_require_scanned(g_wcs_nflag, 50, k_wcs_gate,
        "no include/ roots found - the layout moved or the walk was pruned too hard");
    if (rc != 0) return rc;
    return wcs_load_sources();
}

static const char *clang_tmpdir(void)
{
    const char *td = getenv("TMPDIR");
    return (td && td[0]) ? td : P_tmpdir;
}

static int clang_work_dir(void)
{
    const char *td = clang_tmpdir();
    if (ovf(snprintf(g_wcs_work, sizeof g_wcs_work,
                     "%s/zcl-clang-vla.XXXXXX", td), sizeof g_wcs_work)) {
        fprintf(stderr, "%s: work path exceeds %d\n", k_wcs_gate, WCS_PATH);
        return 2;
    }
    if (!mkdtemp(g_wcs_work)) {
        fprintf(stderr, "%s: FATAL - mktemp failed.\n", k_wcs_gate);
        return 2;
    }
    return 0;
}

/* Invalid base: the collector's own refusal (exit 2) before any work dir.
 * A usable base returns 0 so the caller can load the scan set first. */
static int clang_reject_base(const char *base)
{
    static char row[1][WCS_PATH];
    int n = 0, h = 0;
    if (base && base[0] && base[0] != '-') return 0;
    return wcs_changed_collect(base, row, &n, &h);
}

static void clang_summary(int screened, int failed)
{
    printf("check-windows-cross-syntax --screen-clang-changed: %d changed "
           "scanned TU(s) screened, %d failed\n", screened, failed);
}

static int clang_screen_body(const char *base, const char *cc)
{
    LINT_ARRAY(tus, char, WCS_TUS, [WCS_PATH]);
    int ntus = 0, nhdr = 0, screened = 0, failed = 0, rc;
    rc = wcs_changed_collect(base, tus, &ntus, &nhdr);
    if (rc != 0) return rc;
    (void)wcs_changed_header_note(stdout, nhdr);
    if (ntus == 0) {
        printf("check-windows-cross-syntax --screen-clang-changed: 0 changed "
               "scanned TUs (nothing to screen)\n");
        return 0;
    }
    rc = clang_screen_list(cc, tus, ntus, &screened, &failed);
    if (rc != 2) clang_summary(screened, failed);
    return rc;
}

int wcs_clang_changed_run(const char *base)
{
    char cc[WCS_PATH];
    int rc = clang_reject_base(base);
    if (rc != 0) return rc;
    clang_banner();
    rc = clang_resolve(cc, sizeof cc);
    if (rc < 0) return 2;
    if (rc == 0) return clang_missing();
    rc = clang_work_dir();
    if (rc == 0) rc = clang_prepare();
    if (rc == 0) rc = clang_screen_body(base, cc);
    rap_rm_rf(g_wcs_work);
    return rc;
}

static int clang_put(const char *name, const char *body, char *path, size_t cap)
{
    FILE *f;
    if (ovf(snprintf(path, cap, "%s/%s", g_wcs_work, name), cap)) return 1;
    f = fopen(path, "w");
    if (!f) return 1;
    if (fputs(body, f) < 0) {
        fclose(f);
        return 1;
    }
    return fclose(f) != 0;
}

static int clang_case(const char *cc, const char *path, int want_fail,
                      const char *label)
{
    int rc = clang_syntax_status(cc, path);
    if (rc < 0) {
        fprintf(stderr, "FAIL: clang VLA screen %s: infrastructure error\n",
                label);
        return 1;
    }
    if (want_fail && rc == 0) {
        fprintf(stderr, "FAIL: clang VLA screen accepted %s\n", label);
        return 1;
    }
    if (!want_fail && rc != 0) {
        fprintf(stderr, "FAIL: clang VLA screen rejected %s (exit %d)\n",
                label, rc);
        return 1;
    }
    return 0;
}

static int clang_fixtures(const char *cc)
{
    char bad[WCS_PATH], okp[WCS_PATH];
    static const char k_bad[] =
        "int zcl_clang_vla_bad(int n) { int arr[n]; return arr[0]; }\n";
    static const char k_ok[] =
        "int zcl_clang_vla_ok(void) { int arr[4] = {1, 2, 3, 4}; return arr[0]; }\n";
    if (clang_put("vla_bad.c", k_bad, bad, sizeof bad) != 0) return 1;
    if (clang_put("vla_ok.c", k_ok, okp, sizeof okp) != 0) return 1;
    if (clang_case(cc, bad, 1, "a VLA") != 0) return 1;
    if (clang_case(cc, okp, 0, "a clean C23 TU") != 0) return 1;
    return 0;
}

int wcs_clang_selftest(void)
{
    char cc[WCS_PATH];
    int found;
    if (wcs_clang_changed_run("-p") != 2) {
        fprintf(stderr, "FAIL: a leading '-' git base was not refused "
                "with exit 2\n");
        return 1;
    }
    found = clang_resolve(cc, sizeof cc);
    if (found < 0) return 2;
    if (found == 0) {
        if (env_or("ZCL_REQUIRE_CLANG", "0")[0] == '1') return clang_missing();
        printf("%s --self-test: SKIP - clang is not installed; "
               "VLA screen fixtures were not compiled.\n", k_wcs_gate);
        return 0;
    }
    if (clang_fixtures(cc) != 0) return 1;
    printf("  OK: --self-test - clang -Werror=vla rejects a VLA, accepts a "
           "clean C23 TU, and a leading '-' git base exits 2\n");
    return 0;
}
