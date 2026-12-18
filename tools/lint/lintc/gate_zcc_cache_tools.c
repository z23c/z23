/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: check-zcc-cache sections that depend on the toolchain the compiler
 * driver selects: a replaced assembler and frontend with a restored mtime
 * (Linux), the named-library search keying with fake libraries and GNU ld
 * scripts, and later -L flags. The macOS backend block of the shell original
 * is not ported (see the gate file header).
 */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include "lintc_host.h"
#include <unistd.h>
#include "lintc.h"
#include "gate_zcc_cache_priv.h"

static int is_linux(void)
{
    lint_host_info un;
    return lint_host_read(&un) == 0 && strcmp(un.sysname, "Linux") == 0;
}

static char lt_cc[ZC_PATH];
static bool lt_clang;

static int lt_compile(const char *cache, int disable)
{
    const char *env[4] = { zc_zd(cache),
                           zcf("ZCC_LOG=%s", zcw("linux-tool.log")) };
    if (disable)
        env[2] = "ZCC_DISABLE=1";
    const char *const gcc[] = { zc.zcc, lt_cc, "-std=c23", "-O1",
        zcf("-B%s/linux-tools/", zc.work), "-c", zcw("linux-tool.c"), "-o",
        zcw("linux-tool.o"), NULL };
    const char *const clang[] = { zc.zcc, lt_cc, "-std=c23", "-O1",
        "-fno-integrated-as", zcf("-B%s/linux-tools/", zc.work), "-c",
        zcw("linux-tool.c"), "-o", zcw("linux-tool.o"), NULL };
    return zc_x(lt_clang ? clang : gcc, env, NULL);
}

static int lt_preprocess(const char *outname)
{
    struct zc_cmd c = { .argv = ZC_ARGV(lt_cc, zcf("-B%s/linux-tools/", zc.work),
        "-E", zcw("linux-tool.c")), .outf = zcw("%s", outname),
        .errf = "/dev/null" };
    return zc_run(&c);
}

static int lt_wrap(const char *tool, const char *fmt_body, const char *arg)
{
    const char *p = zcw("linux-tools/%s", tool);
    if (csr_write(p, zcf(fmt_body, arg)) != 0)
        return 1;
    return chmod(p, 0700) != 0;
}

/* Shared tail: mutate-with-restored-mtime misses, cache equals cold output. */
static int lt_mutate(const char *label, const char *tool, const char *cache,
                     int (*rewrite)(void))
{
    const char *log = zcw("linux-tool.log");
    const char *t = zcw("linux-tools/%s", tool);
    if (lt_preprocess("linux-before.i"))
        return 1;
    if (lt_compile(cache, 0))
        return 1;
    zc_disp_in(log, "MISS", zcf("Linux selected %s cold compile was not a MISS", label));
    zc_copy(zcw("linux-tool.o"), zcw("linux-first.o"), 0);
    if (lt_compile(cache, 0))
        return 1;
    zc_disp_in(log, "HIT", zcf("Linux selected %s warm compile was not a HIT", label));
    if (zc_copy(t, zcw("linux-as-before"), 1) || rewrite() ||
        zc_touch_ref(zcw("linux-as-before"), t) || lt_preprocess("linux-after.i"))
        return 1;
    zc_want(zc_same(zcw("linux-before.i"), zcw("linux-after.i")),
            zcf("Linux %s fixture unexpectedly changed preprocessing", label));
    if (lt_compile(cache, 0))
        return 1;
    zc_disp_in(log, "MISS", strcmp(tool, "as") == 0
               ? "mutated Linux assembler with restored mtime was served from cache"
               : "changed Linux frontend bytes were served from cache");
    zc_copy(zcw("linux-tool.o"), zcw("linux-cached.o"), 0);
    if (lt_compile(cache, 1))
        return 1;
    zc_want(zc_same(zcw("linux-cached.o"), zcw("linux-tool.o")),
            zcf("Linux selected %s cache differs from cold output", label));
    zc_want(!zc_same(zcw("linux-first.o"), zcw("linux-tool.o")),
            zcf("Linux %s fixture did not change object bytes", label));
    if (lt_compile(cache, 0))
        return 1;
    zc_disp_in(log, "HIT", zcf("stable Linux selected %s did not return to HIT", label));
    return 0;
}

static char lt_as_real[ZC_PATH], lt_fe_real[ZC_PATH];

static int lt_rewrite_as(void)
{
    return lt_wrap("as", "#!/bin/sh\nexec \"%s\" --defsym ZCC_BACKEND_TEST=2 \"$@\"\n",
                   lt_as_real);
}

static int lt_rewrite_fe(void)
{
    return lt_wrap("cc1", "#!/bin/sh\nexec \"%s\" \"$@\" -fleading-underscore\n",
                   lt_fe_real);
}

static int lt_prog_name(const char *prog, char *out, size_t cap)
{
    struct zc_cmd c = { .argv = ZC_ARGV(lt_cc, zcf("-print-prog-name=%s", prog)),
                        .out = out, .cap = cap };
    int rc = zc_run(&c);
    size_t n = strlen(out);
    while (n && (out[n - 1] == '\n' || out[n - 1] == '\r'))
        out[--n] = '\0';
    return rc;
}

static int lt_query_failure(void)
{
    if (csr_mkdirs(zcw("query-scratch")) != 0 ||
        zc_put("query-fail-cc",
            "#!/bin/sh\n"
            "case \" $* \" in\n"
            "    *-print-prog-name=cc1*)\n"
            "        attempts=0\n"
            "        while [ \"$attempts\" -lt 200 ] && [ ! -f \"$QUERY_AS_CALLED\" ]; do\n"
            "            sleep 0.005\n"
            "            attempts=$((attempts + 1))\n"
            "        done\n"
            "        [ -f \"$QUERY_AS_CALLED\" ] || exit 91\n"
            "        cc \"$@\" || exit $?\n"
            "        : > \"$QUERY_CC1_DONE\"\n"
            "        ;;\n"
            "    *-print-prog-name=as*)\n"
            "        : > \"$QUERY_AS_CALLED\"\n"
            "        exit 42\n"
            "        ;;\n"
            "    *)\n"
            "        exec cc \"$@\"\n"
            "        ;;\n"
            "esac\n") != 0 || chmod(zcw("query-fail-cc"), 0700) != 0)
        return 1;
    const char *const env[] = { zc_zd("query-failure-cache"),
        zcf("ZCC_LOG=%s", zcw("query-failure.log")),
        zcf("TMPDIR=%s", zcw("query-scratch")),
        zcf("QUERY_AS_CALLED=%s", zcw("query-as-called")),
        zcf("QUERY_CC1_DONE=%s", zcw("query-cc1-done")), NULL };
    struct zc_cmd c = { .argv = ZC_ARGV(zc.zcc, zcw("query-fail-cc"),
        "-std=c23", "-O0", "-c", zcw("main.c"), "-o", zcw("query-fail.o")),
        .env = env, .errf = "/dev/null" };
    if (zc_run(&c) != 0)
        return 1;
    zc_want(zc_exists(zcw("query-as-called")),
            "Linux tool query failure skipped the assembler query");
    zc_want(zc_exists(zcw("query-cc1-done")),
            "Linux frontend query did not observe the assembler query or complete");
    zc_want(zc_line_with_prefix(zcw("query-failure.log"), "UNKEY"),
            "Linux failed tool query did not fall back to an uncached compile");
    DIR *dir = opendir(zcw("query-scratch"));
    zc_want(dir != NULL, "Linux tool query scratch directory is missing");
    if (!dir)
        return 1;
    bool leftover = false;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL)
        leftover |= strncmp(entry->d_name, "zcc-tool.", 9) == 0;
    closedir(dir);
    zc_want(!leftover, "Linux tool query failure left scratch files");
    return 0;
}

static int lt_preprocess_overlap(void)
{
    if (zc_put("preprocess-overlap-cc",
            "#!/bin/sh\n"
            "case \" $* \" in\n"
            "    *-print-prog-name=cc1*)\n"
            "        : > \"$OVERLAP_CC1\"\n"
            "        attempts=0\n"
            "        while [ \"$attempts\" -lt 200 ] && [ ! -f \"$OVERLAP_PP\" ]; do\n"
            "            sleep 0.005\n"
            "            attempts=$((attempts + 1))\n"
            "        done\n"
            "        [ -f \"$OVERLAP_PP\" ] || exit 91\n"
            "        exec cc \"$@\"\n"
            "        ;;\n"
            "    *-print-prog-name=as*) exec cc \"$@\" ;;\n"
            "    *-E*)\n"
            "        : > \"$OVERLAP_PP\"\n"
            "        attempts=0\n"
            "        while [ \"$attempts\" -lt 200 ] && [ ! -f \"$OVERLAP_CC1\" ]; do\n"
            "            sleep 0.005\n"
            "            attempts=$((attempts + 1))\n"
            "        done\n"
            "        [ -f \"$OVERLAP_CC1\" ] || exit 92\n"
            "        exec cc \"$@\"\n"
            "        ;;\n"
            "    *) exec cc \"$@\" ;;\n"
            "esac\n") != 0 || chmod(zcw("preprocess-overlap-cc"), 0700) != 0)
        return 1;
    const char *const env[] = { zc_zd("preprocess-overlap-cache"),
        zcf("ZCC_LOG=%s", zcw("preprocess-overlap.log")),
        zcf("OVERLAP_CC1=%s", zcw("overlap-cc1")),
        zcf("OVERLAP_PP=%s", zcw("overlap-pp")), NULL };
    struct zc_cmd c = { .argv = ZC_ARGV(zc.zcc, zcw("preprocess-overlap-cc"),
        "-std=c23", "-O0", "-c", zcw("main.c"), "-o", zcw("overlap.o")),
        .env = env, .errf = "/dev/null" };
    if (zc_run(&c) != 0)
        return 1;
    zc_disp_in(zcw("preprocess-overlap.log"), lt_clang ? "UNKEY" : "MISS",
               "Linux overlapped preprocessing had the wrong cold disposition");
    if (zc_run(&c) != 0)
        return 1;
    zc_disp_in(zcw("preprocess-overlap.log"), lt_clang ? "UNKEY" : "HIT",
               "Linux overlapped preprocessing had the wrong warm disposition");
    if (lt_clang) {
        FILE *log = fopen(zcw("preprocess-overlap.log"), "r");
        int unkey = 0;
        char line[ZC_LINE];
        while (log && fgets(line, sizeof line, log))
            if (strncmp(line, "UNKEY", 5) == 0) unkey++;
        if (log) fclose(log);
        zc_want(unkey == 2, "two unknown wrapper invocations must both be UNKEY");
    }
    zc_want(zc_exists(zcw("overlap-cc1")) && zc_exists(zcw("overlap-pp")),
            "Linux preprocessing did not overlap toolchain hashing");
    return 0;
}

static int lt_scratch_record(const char *cwd, const char *marker, char out[ZC_OUT])
{
    struct zc_cmd c = {
        .cwd = cwd, .argv = ZC_ARGV(zc.zcc, "--zcc-compiler-scratch"),
        .env = ZC_ENV("DEVBUILD_ACTIVE=z23", zcf("TMPDIR=%s", zc.work),
                      zcf("DEVBUILD_Z23_JOB_TMPDIR=%s", marker)),
        .out = out, .cap = ZC_OUT
    };
    return zc_run(&c);
}

static int lt_compiler_scratch(void)
{
    const char *dir = zcw("scratch-case");
    const char *scratch = zcw("scratch-case/build/zcc-compiler-tmp");
    char out[ZC_OUT], first[ZC_OUT];
    if (mkdir(dir, 0700) || lt_scratch_record(dir, "", out) || out[0] ||
        zc_exists(scratch))
        return 1;
    static const char allowed[] =
        "/.-_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    int rc = lt_scratch_record(dir, zc.work, first);
    if (scratch[strspn(scratch, allowed)] != 0)
        return rc == 0 || first[0] != 0;
    if (rc != 0)
        return 1;
    size_t n = strlen(scratch);
    if (strncmp(first, scratch, n) || first[n] != ' ' ||
        strspn(first + n + 1, "0123456789abcdef") != 64 ||
        strcmp(first + n + 65, "\n") ||
        lt_scratch_record(dir, zc.work, out) || strcmp(first, out))
        return 1;
    return 0;
}

static int lt_scratch_refusals(void)
{
    const char *dir = zcw("scratch-case");
    const char *scratch = zcw("scratch-case/build/zcc-compiler-tmp");
    char out[ZC_OUT];
    if (chmod(scratch, 0755) || lt_scratch_record(dir, zc.work, out) == 0 || out[0])
        return 1;
    if (rmdir(scratch) || symlink(dir, scratch) ||
        lt_scratch_record(dir, zc.work, out) == 0 || out[0])
        return 1;
    const char *unsafe = zcw("scratch-case/newline\ncomponent");
    if (mkdir(unsafe, 0700) || lt_scratch_record(unsafe, zc.work, out) == 0 || out[0])
        return 1;
    return 0;
}

static bool lt_select_compiler(void)
{
    char frontend[ZC_PATH];
    if (!zc_which("cc", lt_cc, sizeof lt_cc) ||
        lt_prog_name("cc1", frontend, sizeof frontend)) return false;
    lt_clang = strcmp(frontend, "cc1") == 0;
    return true;
}

/* Change the exact driver bytes without changing its behavior. */
static int lt_pinned_tamper(void)
{
    const char *driver = zcw("clang-mutant");
    const char *const env[] = { zc_zd("clang-mutant-cache"), NULL };
    const char *const av[] = { zc.zcc, driver, "-std=c23", "-c",
        zcw("linux-tool.c"), "-o", zcw("clang-mutant.o"), NULL };
    if (zc_copy(lt_cc, driver, 0) || chmod(driver, 0700) || zc_x(av, env, NULL))
        return 1;
    zc_disp("MISS", "copied pinned driver did not start cold");
    if (zc_x(av, env, NULL)) return 1;
    zc_disp("HIT", "copied pinned driver did not hit");
    FILE *f = fopen(driver, "ab");
    if (!f) return 1;
    bool ok = fputc(0, f) != EOF;
    if (fclose(f) != 0 || !ok || zc_x(av, env, NULL)) return 1;
    zc_disp("UNKEY", "changed pinned driver was still authorized");
    return 0;
}

static int lt_clang_checks(void)
{
    if (lt_pinned_tamper() || lt_query_failure()) return 1;
    return lt_preprocess_overlap();
}

int zc_sec_linux(void)
{
    char as[ZC_PATH];
    if (!is_linux())
        return 0;
    zc_want(lt_compiler_scratch() == 0, "private compiler scratch selection failed");
    zc_want(lt_scratch_refusals() == 0, "unsafe compiler scratch was accepted");
    if (!lt_select_compiler())
        return 1;
    if (lt_prog_name("as", as, sizeof as) || !zc_which(as, lt_as_real, sizeof lt_as_real) ||
        csr_mkdirs(zcw("linux-tools")) ||
        zc_put("linux-tool.c", "int zcc_selected_tool(void) { return 7; }\n") ||
        lt_wrap("as", "#!/bin/sh\nexec \"%s\" --defsym ZCC_BACKEND_TEST=1 \"$@\"\n",
                lt_as_real))
        return 1;
    if (lt_mutate("assembler", "as", "linux-tool-cache", lt_rewrite_as))
        return 1;
    if (lt_clang) return lt_clang_checks();
    if (lt_prog_name("cc1", lt_fe_real, sizeof lt_fe_real))
        return 1;
    zc_want(access(lt_fe_real, X_OK) == 0, "Linux selected frontend is unavailable");
    if (lt_wrap("cc1", "#!/bin/sh\nexec \"%s\" \"$@\" -fno-leading-underscore\n",
                lt_fe_real))
        return 1;
    char sel[ZC_PATH];
    struct zc_cmd c = { .argv = ZC_ARGV(lt_cc, zcf("-B%s/linux-tools/", zc.work),
        "-print-prog-name=cc1"), .out = sel, .cap = sizeof sel };
    zc_run(&c);
    sel[strcspn(sel, "\n")] = '\0';
    zc_want(strcmp(sel, zcw("linux-tools/cc1")) == 0,
            "Linux driver did not select fixture frontend");
    if (lt_mutate("frontend", "cc1", "linux-frontend-cache", lt_rewrite_fe))
        return 1;
    if (lt_query_failure())
        return 1;
    return lt_preprocess_overlap();
}

/* ---- named libraries ---- */

static int nl_cc(const char *dir, const char *cc, const char *src,
                 const char *lib, const char *out, const char *cache,
                 const char *extra)
{
    const char *const env[] = { zcf("PWD=%s", dir), zcf("ZCC_DIR=%s", cache), NULL };
    const char *const av[] = { zc.zcc, cc, "-std=c23", "-O1",
        zcf("-ffile-prefix-map=%s=/zcl", dir), src, lib, "-o", out, extra, NULL };
    const char *const clang_lto[] = { zc.zcc, cc, "-std=c23", "-O1",
        zcf("-ffile-prefix-map=%s=/zcl", dir), src, lib, "-o", out,
        "-flto=auto", "-fuse-ld=lld", NULL };
    bool use_lld = lt_clang && extra && strcmp(extra, "-flto=auto") == 0;
    struct zc_cmd c = { .cwd = dir, .argv = use_lld ? clang_lto : av, .env = env, .errf = "/dev/null" };
    return zc_run(&c);
}

static void nl_is(const char *want, const char *why)
{
    zc_disp(want, zcf("named library: %s (wanted %s)", why, want));
}

static int nl_default_search(const char *cold, const char *warm, const char *error)
{
    const char *def = zcw("cache"), *a = zcw("nl.a"), *b = zcw("nl.b");
    char out[ZC_LINE];
    if (nl_cc(a, "cc", "named.c", "-lm", zcw("named.a"), def, NULL) != 0)
        zc_fail("named library: compile failed");
    nl_is(cold, "unexpected default-search disposition");
    zc_want(zc_prog_out(zcw("named.a"), out, sizeof out) == 7 && strcmp(out, "9") == 0,
            "named library: program behavior changed");
    if (nl_cc(b, "cc", "named.c", "-lm", zcw("named.b"), def, NULL) != 0)
        zc_fail("named library: second compile failed");
    nl_is(warm, "unexpected repeated default-search disposition");
    zc_want(zc_prog_out(zcw("named.b"), out, sizeof out) == 7 && strcmp(out, "9") == 0,
            "named library: repeated program behavior changed");
    if (strcmp(warm, "HIT") == 0)
        zc_want(zc_same(zcw("named.a"), zcw("named.b")),
                "named library: the hit is not byte-identical");
    if (nl_cc(a, "cc", "named.c", "-lm", zcw("n.lto.a"), def, "-flto=auto") ||
        nl_cc(b, "cc", "named.c", "-lm", zcw("n.lto.b"), def, "-flto=auto"))
        return 1;
    nl_is(lt_clang ? "BYPASS" : cold, "unexpected -flto default-search disposition");
    if (zc_put("named-error.c", "#error ZCC_NAMED_LIBRARY_DIAGNOSTIC\n"))
        return 1;
    const char *src = zcw("named-error.c"), *bin = zcw("named-error");
    struct zc_cmd d = { .argv = ZC_ARGV("cc", "-std=c23", src, "-lm", "-o", bin),
        .outf = zcw("named-direct.out"), .merge = 1 };
    zc_want(zc_run(&d) != 0, "named library: error fixture compiled");
    const char *const env[] = { zc_zd("cache-unkey"), NULL };
    struct zc_cmd e = { .argv = ZC_ARGV(zc.zcc, "cc", "-std=c23", src, "-lm", "-o", bin),
        .env = env, .outf = zcw("named-cached.out"), .merge = 1 };
    zc_want(zc_run(&e) != 0, "named library: error status lost");
    zc_want(zc_same(zcw("named-direct.out"), zcw("named-cached.out")),
            "named library: compiler diagnostics changed");
    nl_is(error, "a compile error was not left to the compiler");
    return 0;
}

static int nl_fake(int value)
{
    const char *o = zcw("nlf.o"), *lib = zcw("nlfake/libzv.a");
    if (zc_put("nlf.c", zcf("int zv(void){return %d;}\n", value)))
        return 1;
    if (zc_x(ZC_ARGV("cc", "-c", zcw("nlf.c"), "-o", o), NULL, NULL) != 0)
        return 1;
    unlink(lib);
    return zc_x(ZC_ARGV("ar", "rcs", lib, o), NULL, NULL) != 0;
}

static int nl_fb(const char *lib, const char *cache)
{
    return nl_cc(zcw("nl.a"), zcw("nlcc"), "fake.c", lib, zcw("fake.out"), cache, NULL);
}

static int nl_linux_fake(void)
{
    const char *nlf = zcw("nlfake"), *cache = zcw("cache"), *unkey = zcw("cache-unkey");
    if (zc_put("nlcc", zcf("#!/usr/bin/env bash\n"
                           "if [ \"$1\" = -print-prog-name=cc1 ]; then\n"
                           " p=$(cc -print-prog-name=cc1); if [ \"$p\" = cc1 ]; then command -v cc; else echo \"$p\"; fi; exit\n"
                           "fi\ncase \" $* \" in *\" -print-search-dirs \"*) "

                           "printf 'programs: =/x/\\nlibraries: =%s\\n'; exit 0 ;; esac\n"
                           "exec cc \"$@\" -L\"%s\"\n", nlf, nlf)) ||
        chmod(zcw("nlcc"), 0755) != 0 || zc_put("nl.a/fake.c", "int main(void){return 0;}\n"))
        return 1;
    if (nl_fake(5) == 0 && nl_fb("-lzv", cache) == 0)
        nl_is("MISS", "fake library first build");
    if (nl_fb("-lzv", cache))
        return 1;
    nl_is("HIT", "unchanged fake library");
    if (nl_fake(6) == 0 && nl_fb("-lzv", cache))
        return 1;
    nl_is("MISS", "changed library bytes were served");
    if (zc_put("nlfake/libzs.so", zcf("/* GNU ld script */\nGROUP ( %s/libzv.a )\n", nlf)) ||
        nl_fb("-lzs", cache) || nl_fb("-lzs", cache))
        return 1;
    nl_is("HIT", "unchanged linker script");
    if (nl_fake(7) == 0 && nl_fb("-lzs", cache))
        return 1;
    nl_is("MISS", "a changed script target was served");
    if (zc_put("nlfake/libzg.so", zcf("/* GNU ld script */\nGROUP ( %s/missing.a )\n", nlf)))
        return 1;
    nl_fb("-lzg", unkey);
    nl_is("UNKEY", "a script naming a missing file was keyed");
    return 0;
}

int zc_sec_named(void)
{
    int lin = is_linux();
    if (lin && !lt_cc[0] && !lt_select_compiler())
        return 1;
    if (zc_put("named.c", "#include <math.h>\n#include <stdio.h>\nint main(void)"
               "{volatile double v=81.0;printf(\"%.0f\\n\",sqrt(v));return 7;}\n") ||
        csr_mkdirs(zcw("nlfake")) || csr_mkdirs(zcw("nl.a")) || csr_mkdirs(zcw("nl.b")) ||
        zc_copy(zcw("named.c"), zcw("nl.a/named.c"), 0) ||
        zc_copy(zcw("named.c"), zcw("nl.b/named.c"), 0))
        return 1;
    if (nl_default_search(lin ? "MISS" : "BYPASS", lin ? "HIT" : "BYPASS",
                          lin ? "UNKEY" : "BYPASS"))
        return 1;
    return lin ? nl_linux_fake() : 0;
}

static int archive_rebuild_lib(int value)
{
    const char *lib = zcw("named-lib.o"), *a = zcw("libzccnamed.a");
    if (zc_put("named-lib.c", zcf("int named_value(void) { return %d; }\n", value)))
        return 1;
    if (zc_x(ZC_ARGV("cc", "-std=c23", "-c", zcw("named-lib.c"), "-o", lib), NULL, NULL))
        zc_fail("named archive fixture compile failed");
    unlink(a);
    if (zc_x(ZC_ARGV("ar", "rcs", a, lib), NULL, NULL))
        zc_fail("named archive fixture creation failed");
    return 0;
}

static int archive_rebuild_so(int value)
{
    const char *so = zcw("libzccnamed.so");
    if (zc_put("named-so.c", zcf("int named_value(void) { return %d; }\n", value)))
        return 1;
    unlink(so);
    if (zc_x(ZC_ARGV("cc", "-std=c23", "-shared", "-fPIC", zcw("named-so.c"),
                     "-o", so), NULL, "/dev/null") != 0)
        zc_fail("named shared library fixture build failed");
    return 0;
}

static int archive_rsp_interior_quoting(void)
{
    static const char *const bad_objs[] = { "in\"q.o", "in'q.o", "in\\z.o" };
    for (size_t i = 0; i < sizeof bad_objs / sizeof bad_objs[0]; i++) {
        const char *rsp = zcf("badq%zu.rsp", i);
        if (zc_put(bad_objs[i], "") ||
            zc_put(rsp, zcf("%s\n", bad_objs[i])))
            return 1;
        struct zc_cmd c = { .cwd = zc.work,
            .argv = ZC_ARGV(zc.zcc, "cc", "-std=c23", "-O1",
                            zcf("@%s", rsp), "-o", zcw("badq-out")),
            .outf = "/dev/null", .errf = "/dev/null" };
        zc_run(&c);
        zc_disp("BYPASS", "response-file token with interior quote or backslash entered cache");
    }
    return 0;
}

static int archive_so_shadow_linux(const char *rsp)
{
    const char *prog = zcw("shadow-prog");
    const char *const link[] = { zc.zcc, "cc", "-std=c23", "-O1",
        zcf("@%s", rsp), zcf("-L%s", zc.work), zcf("-Wl,-rpath,%s", zc.work),
        "-lzccnamed", "-lm", "-o", prog, NULL };
    if (archive_rebuild_so(41))
        return 1;
    if (zc_x(link, NULL, zcw("shadow.err")) != 0)
        zc_fail(".so shadowing -L archive cold link failed");
    zc_disp("MISS", ".so shadowing -L archive cold link did not miss");
    zc_want(zc_prog_is(prog, "41:4"), ".so did not shadow -L archive");
    if (zc_x(link, NULL, zcw("shadow.err")) != 0)
        zc_fail(".so shadowing -L archive warm link failed");
    zc_disp("HIT", ".so shadowing -L archive warm link did not hit");
    if (archive_rebuild_so(43))
        return 1;
    if (zc_x(link, NULL, zcw("shadow.err")) != 0)
        zc_fail(".so shadowing -L archive edit link failed");
    zc_disp("MISS", "edited .so shadowing -L archive was served from cache");
    zc_want(zc_prog_is(prog, "43:4"), "edited .so shadowing -L archive kept stale behavior");
    const char *const blocked_so[] = { zc.zcc, "cc", "-std=c23", "-O1",
        zcw("named-main.c"), zcf("-L%s", zc.work), zcf("-Wl,-rpath,%s", zc.work),
        "-Wl,-Bdynamic", "-lzccnamed", "-o", zcw("shadow-blocked"), NULL };
    if (zc_x(blocked_so, NULL, zcw("shadow.err")) != 0)
        zc_fail("blocked search with .so beside .a failed to link");
    zc_disp("BYPASS", "blocked search with .so beside .a did not bypass cleanly");
    zc_want(zc_prog_is(zcw("shadow-blocked"), "43"),
            "blocked search with .so beside .a produced wrong behavior");
    unlink(zcw("libzccnamed.so"));
    return 0;
}

/* An unreadable earlier -L dir (EACCES on stat) must fail closed instead of
 * skipping the candidate and serving a cached hit from a later -L dir. */
static int archive_eacces_linux(void)
{
    if (geteuid() == 0)
        return 0;
    const char *locked = zcw("locked-libdir");
    const char *log = zcw("eacces.log"), *prog = zcw("eacces-prog");
    if (csr_mkdirs(locked) || chmod(locked, 0000) != 0)
        return 1;
    const char *const env[] = { zc_zd("cache-eacces"), zcf("ZCC_LOG=%s", log), NULL };
    const char *const av[] = { zc.zcc, "cc", "-std=c23", "-O1", zcw("named-main.c"),
        zcf("-L%s", locked), zcf("-L%s", zc.work), "-lzccnamed", "-o", prog, NULL };
    int rc = 0;
    for (int i = 0; i < 2 && rc == 0; i++) {
        if (zc_x(av, env, zcw("eacces.err")) != 0)
            rc = 1;
        else
            zc_disp_in(log, "UNKEY", "unreadable -L directory was not failed closed");
    }
    (void)chmod(locked, 0700);
    if (rc != 0)
        zc_fail("link with unreadable earlier -L directory failed");
    zc_want(!zc_line_with_prefix(log, "HIT "),
            "unreadable earlier -L directory served a cache HIT");
    zc_want(zc_prog_is(prog, "29"),
            "link with unreadable earlier -L directory produced wrong behavior");
    return 0;
}

static int archive_mixed_rsp_linux(void)
{
    if (!is_linux())
        return archive_rsp_interior_quoting();
    const char *main_o = zcw("mixed-main.o"), *rsp = zcw("mixed.rsp");
    const char *prog = zcw("mixed-prog");
    if (zc_put("mixed-main.c",
               "#include <math.h>\n#include <stdio.h>\nint named_value(void);\n"
               "int main(void) { volatile double x = 16.0; "
               "printf(\"%d:%.0f\\n\", named_value(), sqrt(x)); return 0; }\n") ||
        zc_x(ZC_ARGV("cc", "-std=c23", "-O1", "-c", zcw("mixed-main.c"), "-o", main_o),
             NULL, NULL) != 0 ||
        zc_put("mixed.rsp", zcf("%s\n", main_o)))
        return 1;
    const char *const link[] = { zc.zcc, "cc", "-std=c23", "-O1",
        zcf("@%s", rsp), zcf("-L%s", zc.work), "-lzccnamed", "-lm",
        "-o", prog, NULL };
    const char *const env1[] = { "ZCC_PORTABLE_ENV=1", zcf("TMPDIR=%s/tm1", zc.work), NULL };
    const char *const env2[] = { "ZCC_PORTABLE_ENV=1", zcf("TMPDIR=%s/tm2", zc.work), NULL };
    if (csr_mkdirs(zcw("tm1")) || csr_mkdirs(zcw("tm2")))
        return 1;
    if (zc_x(link, env1, zcw("mixed.err")) != 0)
        zc_fail("mixed -L + @rsp + -lm cold link failed");
    zc_disp("MISS", "mixed -L + @rsp + -lm cold link did not miss");
    zc_want(zc_prog_is(prog, "23:4"), "mixed -L + @rsp + -lm produced wrong behavior");
    if (zc_x(link, env2, zcw("mixed.err")) != 0)
        zc_fail("mixed -L + @rsp + -lm warm link failed");
    zc_disp("HIT", "mixed -L + @rsp + -lm with new TMPDIR did not hit");
    if (archive_rebuild_lib(29))
        return 1;
    if (zc_x(link, env2, zcw("mixed.err")) != 0)
        zc_fail("mixed -L + @rsp + -lm post-edit link failed");
    zc_disp("MISS", "edited -L archive behind mixed @rsp + -lm was served from cache");
    zc_want(zc_prog_is(prog, "29:4"), "mixed -L + @rsp + -lm kept stale archive behavior");
    const char *const blocked[] = { zc.zcc, "cc", "-std=c23", "-O1",
        zcf("@%s", rsp), zcf("-L%s", zc.work), "-lzccnamed", "-lm",
        "-Wl,-Bdynamic", "-o", zcw("mixed-blocked"), NULL };
    if (zc_x(blocked, NULL, zcw("mixed.err")) != 0)
        zc_fail("blocked default search behind -L failed to link");
    zc_disp("BYPASS", "blocked default search behind -L did not bypass cleanly");
    zc_want(zc_prog_is(zcw("mixed-blocked"), "29:4"),
            "blocked default search behind -L produced wrong behavior");
    return archive_so_shadow_linux(rsp) || archive_eacces_linux() ||
           archive_rsp_interior_quoting();
}

int zc_sec_archive(void)
{
    static const char *const style[2] = { "separated", "joined" };
    static const char *const want[2] = { "MISS", "HIT" };
    if (zc_put("named-main.c", "#include <stdio.h>\nint named_value(void);\n"
               "int main(void) { printf(\"%d\\n\", named_value()); return 0; }\n") ||
        archive_rebuild_lib(23))
        return 1;
    for (int s = 0; s < 2; s++) {
        for (int w = 0; w < 2; w++) {
            const char *const sep[] = { zc.zcc, "cc", "-std=c23", "-O1", zcw("named-main.c"),
                "-lzccnamed", "-L", zc.work, "-o", zcw("named-archive"), NULL };
            const char *const joined[] = { zc.zcc, "cc", "-std=c23", "-O1", zcw("named-main.c"),
                "-lzccnamed", zcf("-L%s", zc.work), "-o", zcw("named-archive"), NULL };
            if (zc_x(s ? joined : sep, NULL, zcw("named-archive.err")) != 0)
                zc_fail(zcf("later %s -L compile failed", style[s]));
            zc_disp(want[w], zcf("later %s -L did not retain %s", style[s], want[w]));
            zc_want(zc_prog_is(zcw("named-archive"), "23"),
                    zcf("later %s -L produced wrong behavior", style[s]));
        }
    }
    return archive_mixed_rsp_linux();
}
