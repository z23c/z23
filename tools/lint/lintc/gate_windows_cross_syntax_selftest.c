/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: --selftest for check-windows-cross-syntax
 * (gate_windows_cross_syntax.c). Two halves, graded together because
 * everything else is hollow if a stale cached verdict can replay:
 *   1. the flag-set probes — a Windows-only undeclared identifier must
 *      trip, clean and test-compat TUs must pass, and a crashed compiler
 *      backend must classify as COMPILER_FAILURE;
 *   2. the per-TU result cache soundness proofs, ported from
 *      tu_cache_selftest in tools/lint/tu_result_cache.sh (deleted), over
 *      16 synthetic TUs plus one real TU with the gate's real compiler.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "lintc_storage.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "lintc.h"
#include "gate_windows_cross_syntax_priv.h"

enum { SFP = 1024, SFL = 4096 };

static const char k_stub_body[] =
    "#!/usr/bin/env bash\n"
    "set -uo pipefail\n"
    "if [ \"${1:-}\" = \"--version\" ]; then echo \"tu-cache stub compiler "
    "1.0\"; exit 0; fi\n"
    "dep=\"\"; incs=\"\"\n"
    "while [ $# -gt 1 ]; do\n"
    "    case \"$1\" in\n"
    "        -MF) dep=\"$2\"; shift 2 ;;\n"
    "        -I*) incs=\"$incs ${1#-I}\"; shift ;;\n"
    "        *) shift ;;\n"
    "    esac\n"
    "done\n"
    "src=\"$1\"\n"
    "echo x >> \"$ZCL_TU_STUB_RUNS\"\n"
    "case \"$src\" in\n"
    "    *u7.c)\n"
    "        printf '%s\\n' \"$src:1:1: error: stub planted rejection\" >&2\n"
    "        exit 1\n"
    "        ;;\n"
    "esac\n"
    "if [ -n \"$dep\" ]; then\n"
    "    deps=\"$src\"; queue=\"$src\"\n"
    "    while [ -n \"$queue\" ]; do\n"
    "        cur=\"${queue%%$'\\n'*}\"\n"
    "        if [ \"$cur\" = \"$queue\" ]; then queue=\"\"; else queue=\"${queue#*$'\\n'}\"; fi\n"
    "        [ -r \"$cur\" ] || continue\n"
    "        dir=\"${cur%/*}\"; [ \"$dir\" = \"$cur\" ] && dir=\".\"\n"
    "        while IFS= read -r line; do\n"
    "            case \"$line\" in\n"
    "                *#include*\\\"*\\\")\n"
    "                    inc=\"${line#*\\\"}\"; inc=\"${inc%%\\\"*}\"; found=\"\"\n"
    "                    if [ -f \"$dir/$inc\" ]; then found=\"$dir/$inc\"\n"
    "                    else for id in $incs; do\n"
    "                        if [ -f \"$id/$inc\" ]; then found=\"$id/$inc\"; break; fi\n"
    "                    done; fi\n"
    "                    if [ -n \"$found\" ]; then case \" $deps \" in\n"
    "                        *\" $found \"*) ;;\n"
    "                        *) deps=\"$deps $found\"; queue=\"${queue:+$queue$'\\n'}$found\" ;;\n"
    "                    esac; fi ;;\n"
    "            esac\n"
    "        done < \"$cur\"\n"
    "    done\n"
    "    if [ \"${ZCL_TU_STUB_ABS:-0}\" = \"1\" ]; then\n"
    "        abs=\"\"\n"
    "        for d in $deps; do case \"$d\" in /*) abs=\"$abs $d\" ;; *) abs=\"$abs $PWD/$d\" ;; esac; done\n"
    "        deps=\"$abs\"\n"
    "    fi\n"
    "    printf '/dev/null: %s\\n' \"$deps\" > \"$dep\"\n"
    "fi\n"
    "exit 0\n";

static int sf_fail(const char *msg)
{
    printf("FAIL: --self-test — tu-cache: %s\n", msg);
    return 1;
}

static int copy_one(const char *from, const char *to)
{
    FILE *i = fopen(from, "rb");
    if (!i) return -1;
    FILE *o = fopen(to, "wb");
    if (!o) { fclose(i); return -1; }
    static char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, i)) > 0) fwrite(buf, 1, n, o);
    fclose(i);
    fclose(o);
    return 0;
}

static int files_equal(const char *a, const char *b)
{
    struct stat sa, sb;
    if (stat(a, &sa) != 0 || stat(b, &sb) != 0) return 0;
    if (sa.st_size != sb.st_size) return 0;
    FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
    if (!fa || !fb) { if (fa) fclose(fa); if (fb) fclose(fb); return 0; }
    static char ba[4096], bb[4096];
    int same = 1;
    for (;;) {
        size_t na = fread(ba, 1, sizeof ba, fa);
        size_t nb = fread(bb, 1, sizeof bb, fb);
        if (na != nb || memcmp(ba, bb, na) != 0) { same = 0; break; }
        if (na == 0) break;
    }
    fclose(fa);
    fclose(fb);
    return same;
}

int wcs_sf_count_lines(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    static char line[SFL];
    int n = 0;
    while (fgets(line, sizeof line, f)) n++;
    fclose(f);
    return n;
}

/* dst = dir + leaf, failing closed (-1) when it does not fit. */
static int sjoin(char *dst, size_t cap, const char *dir, const char *leaf)
{
    return ovf(snprintf(dst, cap, "%s%s", dir, leaf), cap) ? -1 : 0;
}

int wcs_sf_flat_paths(const char *out_dir, const char *src, char *log,
                      size_t lcap, char *rc, size_t rcap)
{
    char k[SFP];
    size_t o = 0;
    for (const char *p = src; *p && o + 1 < sizeof k; p++)
        k[o++] = isalnum((unsigned char)*p) ? *p : '_';
    k[o] = '\0';
    if (ovf(snprintf(log, lcap, "%s/%s.log", out_dir, k), lcap) ||
        ovf(snprintf(rc, rcap, "%s/%s.rc", out_dir, k), rcap))
        return -1;
    return 0;
}

/* All self-test compiles consume the same complete, NUL-delimited argv. */
int wcs_sf_read_flags_nul(const char *path, char **argv)
{
    LINT_ARRAY(flags, char, WCS_FLAGS, [WCS_FLAGLEN]);
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    int n = 0, c;
    size_t len = 0;
    while ((c = fgetc(f)) != EOF) {
        if (n == WCS_FLAGS || (c && len == WCS_FLAGLEN - 1)) break;
        flags[n][len++] = (char)c;
        if (c) continue;
        argv[n] = flags[n];
        n++;
        len = 0;
    }
    int bad = c != EOF || len || ferror(f);
    return fclose(f) || bad ? -1 : n;
}

int wcs_sf_run_misses(const char *miss_list, const char *out_dir,
                      const char *cc, const char *flags_nul)
{
    static char *cargv[WCS_ARGS];
    int nf = wcs_sf_read_flags_nul(flags_nul, cargv + 1);
    if (nf < 0) return -1;
    FILE *mf = fopen(miss_list, "r");
    if (!mf) return -1;
    static char src[SFP];
    while (fgets(src, sizeof src, mf)) {
        size_t l = strlen(src);
        if (l && src[l - 1] == '\n') src[--l] = '\0';
        if (!l) continue;
        char log[SFP], rc[SFP];
        if (wcs_sf_flat_paths(out_dir, src, log, sizeof log, rc, sizeof rc))
            return -1;
        cargv[0] = (char *)cc;
        cargv[nf + 1] = src;
        cargv[nf + 2] = NULL;
        wcs_cache_compile(log, rc, cc, cargv, src);
    }
    fclose(mf);
    return 0;
}

#define count_lines wcs_sf_count_lines
#define flat_paths wcs_sf_flat_paths
#define run_misses wcs_sf_run_misses

/* One synthetic sweep: setup with a private cachedir, plan, compile the
 * misses serially with the stub. */
static int sweep_once(const char *base, const char *stub, const char *root,
                      const char *flags, const char *srclist, int check_on)
{
    char miss[SFP], cd[SFP], outdir[SFP];
    if (ovf(snprintf(miss, sizeof miss, "%s/miss.txt", base), sizeof miss) ||
        ovf(snprintf(cd, sizeof cd, "%s/cachedir", base), sizeof cd) ||
        ovf(snprintf(outdir, sizeof outdir, "%s/out", base), sizeof outdir))
        return -1;
    if (csr_mkdirs(outdir) != 0) return -1;
    wcs_cache_setup("tu-cache-selftest", stub, stub, flags, base, root, cd);
    if (check_on && !wcs_cache_on())
        return sf_fail("the cache refused to enable on a synthetic root");
    if (wcs_cache_plan(srclist, miss, outdir, 1) != 0) return -1;
    if (run_misses(miss, outdir, stub, flags) != 0) return -1;
    return 0;
}

static int sweep_expect(const char *base, const char *stub, const char *root,
                        const char *flags, const char *srclist, int eh,
                        int em, int es)
{
    if (sweep_once(base, stub, root, flags, srclist, 1) != 0) return -1;
    int h, m, s;
    wcs_cache_counts(&h, &m, &s);
    if (h != eh || m != em || s != es) {
        char msg[SFL];
        if (ovf(snprintf(msg, sizeof msg,
                         "a run over synthetic TUs reported '%d' hit / '%d' "
                         "miss / '%d' stored, wanted %d/%d/%d",
                         h, m, s, eh, em, es), sizeof msg))
            return -1;
        return sf_fail(msg);
    }
    return 0;
}

static int write_unit(const char *root, int i)
{
    char p[SFP], text[512];
    if (ovf(snprintf(p, sizeof p, "%s/src/u%d.c", root, i), sizeof p))
        return -1;
    if (ovf(snprintf(text, sizeof text,
                     "#include \"shared.h\"\nint unit_%d(void);\n", i),
             sizeof text))
        return -1;
    return csr_write(p, text);
}

static int bf_units(const char *root, const char *srclist)
{
    FILE *sl = fopen(srclist, "w");
    if (!sl) return -1;
    for (int i = 0; i < 16; i++) {
        char path[SFP];
        if (ovf(snprintf(path, sizeof path, "%s/src/u%d.c", root, i),
                sizeof path) || write_unit(root, i) != 0) {
            fclose(sl);
            return -1;
        }
        fprintf(sl, "%s\n", path);
    }
    fclose(sl);
    return 0;
}

static int bf_includes(const char *root)
{
    char p[SFP], u0[SFP], text[SFL];
    if (sjoin(p, sizeof p, root, "/src/shared.h")) return 2;
    if (csr_write(p, "#define TU_SELFTEST_SHARED 1\n") != 0) return -1;
    if (sjoin(p, sizeof p, root, "/src/unrelated.h")) return 2;
    if (csr_write(p, "#define TU_SELFTEST_UNRELATED 1\n") != 0) return -1;
    if (sjoin(p, sizeof p, root, "/src/nested/trans_u0.h")) return 2;
    if (csr_write(p, "#define TU_SELFTEST_TRANS 1\n") != 0) return -1;
    if (sjoin(p, sizeof p, root, "/src/only_u0.h")) return 2;
    if (csr_write(p, "#include \"nested/trans_u0.h\"\n#define ONLY_U0 1\n") != 0)
        return -1;
    if (sjoin(u0, sizeof u0, root, "/src/u0.c")) return 2;
    if (ovf(snprintf(text, sizeof text,
                     "#include \"shared.h\"\n#include \"only_u0.h\"\n"
                     "int unit_0(void);\n"
                     "#include \"bare.c\"\n#include \"nested/qualified.c\"\n"
                     "#include \"nested/regex[1].c\"\n"), sizeof text))
        return -1;
    if (csr_write(u0, text) != 0) return -1;
    const char *const inc[] = { "bare.c", "nested/qualified.c",
                                "nested/regex[1].c", NULL };
    for (int i = 0; inc[i]; i++) {
        if (ovf(snprintf(p, sizeof p, "%s/src/%s", root, inc[i]), sizeof p))
            return -1;
        if (csr_write(p, "/* included body */\n") != 0) return -1;
    }
    return 0;
}

static int build_fixture(const char *base, const char *root, char *srclist)
{
    char p[SFP];
    if (csr_mkdirs(root) != 0 || csr_mkdirs(base) != 0) return -1;
    if (sjoin(p, sizeof p, root, "/src/nested")) return 2;
    if (csr_mkdirs(p) != 0) return -1;
    if (sjoin(srclist, SFP, base, "/srcs.txt")) return -1;
    if (bf_units(root, srclist) != 0) return -1;
    return bf_includes(root);
}

struct cold_art {
    char u7l[SFP * 2], u7r[SFP * 2], cl[SFP], cr[SFP];
};

/* Copy the cold run's u7 artifacts aside and prove the planted unit failed. */
static int record_cold(const char *base, const char *root, struct cold_art *a)
{
    char cold[SFP], u7p[SFP];
    if (sjoin(u7p, sizeof u7p, root, "/src/u7.c")) return 2;
    if (sjoin(cold, sizeof cold, base, "/cold-out")) return 2;
    csr_mkdirs(cold);
    if (flat_paths(cold, u7p, a->cl, sizeof a->cl, a->cr, sizeof a->cr)) return 2;
    char outd[SFP];
    if (sjoin(outd, sizeof outd, base, "/out")) return 2;
    if (flat_paths(outd, u7p, a->u7l, sizeof a->u7l, a->u7r, sizeof a->u7r))
        return 2;
    copy_one(a->u7l, a->cl);
    copy_one(a->u7r, a->cr);
    if (!files_equal(a->u7r, a->cr) || !files_equal(a->cl, a->u7l))
        return sf_fail("cold artifact copy failed");
    FILE *ck = fopen(a->cr, "r");
    static char ln[32];
    int ok = ck && fgets(ln, sizeof ln, ck) && strcmp(ln, "1\n") == 0;
    if (ck) fclose(ck);
    if (!ok)
        return sf_fail("the planted failing unit did not fail on the cold "
                       "run");
    return 0;
}

/* Editing a C body included only by u0.c must bust only u0.c (+ uncached u7.c). */
static int include_edit_loop(const char *base, const char *root,
                             const char *srclist, const char *stub,
                             const char *flags)
{
    static const char *const inc[] = { "bare.c", "nested/qualified.c",
                                       "nested/regex[1].c", NULL };
    char p[SFP];
    for (int i = 0; inc[i]; i++) {
        if (ovf(snprintf(p, sizeof p, "%s/src/%s", root, inc[i]), sizeof p)) return 2;
        if (csr_write(p, "/* changed included body */\n") != 0) return 2;
        if (sweep_expect(base, stub, root, flags, srclist, 14, 2, 1) != 0)
            return 1;
    }
    return 0;
}

/* Cold sweep over the synthetic tree: 15 passing stored, u7.c (rc=1) never stored. */
static int cps_cold(const char *base, const char *root, const char *srclist,
                    const char *stub, const char *flags,
                    struct cold_art *a)
{
    char miss[SFP];
    int rc = sweep_expect(base, stub, root, flags, srclist, 0, 16, 15);
    if (rc) return rc;
    if (sjoin(miss, sizeof miss, base, "/miss.txt")) return 2;
    if (count_lines(miss) != 16)
        return sf_fail("checksum mode markers changed the cold compiler "
                       "source paths");
    return record_cold(base, root, a);
}

/* Warm sweeps: 15 passing hit, only uncached failing u7.c recompiles. */
static int cps_warm(const char *base, const char *root, const char *srclist,
                    const char *stub, const char *flags, const char *runs,
                    const struct cold_art *a)
{
    int before = count_lines(runs);
    int rc = sweep_expect(base, stub, root, flags, srclist, 15, 1, 0);
    if (rc) return rc;
    if (count_lines(runs) != before + 1)
        return sf_fail("warm run invoked compiler for passing cached TUs");
    if (!files_equal(a->u7l, a->cl) || !files_equal(a->u7r, a->cr))
        return sf_fail("u7.c failing artifact differs from the cold artifact");
    return sweep_expect(base, stub, root, flags, srclist, 15, 1, 0);
}

static int cps_header_edits(const char *base, const char *root,
                            const char *srclist, const char *stub,
                            const char *flags)
{
    static const struct { const char *leaf, *body; int eh, em, es; } steps[] = {
        { "/src/unrelated.h", "#define TU_SELFTEST_UNRELATED 2\n", 15, 1, 0 },
        { "/src/only_u0.h", "#include \"nested/trans_u0.h\"\n#define ONLY_U0 2\n", 14, 2, 1 },
        { "/src/nested/trans_u0.h", "#define TU_SELFTEST_TRANS 2\n", 14, 2, 1 },
    };
    char p[SFP];
    for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) {
        if (sjoin(p, sizeof p, root, steps[i].leaf) ||
            csr_write(p, steps[i].body) != 0) return 2;
        if (sweep_expect(base, stub, root, flags, srclist,
                         steps[i].eh, steps[i].em, steps[i].es) != 0) return 1;
    }
    return include_edit_loop(base, root, srclist, stub, flags);
}

/* Source & header edits: unrelated header hits all 15; direct/transitive/included-C
 * edits bust only u0.c; shared.h busts all; single .c edit + revert hits again. */
static int cps_edits(const char *base, const char *root, const char *srclist,
                     const char *stub, const char *flags)
{
    char p[SFP], sh[SFP];
    int rc = cps_header_edits(base, root, srclist, stub, flags);
    if (rc) return rc;
    if (sjoin(sh, sizeof sh, root, "/src/shared.h") ||
        csr_write(sh, "#define TU_SELFTEST_SHARED 2\n") != 0) return 2;
    rc = sweep_expect(base, stub, root, flags, srclist, 0, 16, 15);
    if (rc) return rc;
    if (sjoin(p, sizeof p, root, "/src/u3.c")) return 2;
    if (csr_write(p, "#include \"shared.h\"\nint unit_3(int);\n") != 0) return 2;
    rc = sweep_expect(base, stub, root, flags, srclist, 14, 2, 1);
    if (rc) return rc;
    if (csr_write(p, "#include \"shared.h\"\nint unit_3(void);\n") != 0) return 2;
    return sweep_expect(base, stub, root, flags, srclist, 15, 1, 0);
}

/* (1)-(6) over the synthetic tree; helper keeps the caller small. */
static int cache_symlink_fallback(const char *base, const char *root,
                                  const char *srclist, const char *stub,
                                  const char *flags, const char *name,
                                  const char *target)
{
    char link[SFP], miss[SFP];
    if (sjoin(link, sizeof link, root, name) ||
        sjoin(miss, sizeof miss, base, "/miss.txt") || symlink(target, link) != 0) return 2;
    int result = sweep_once(base, stub, root, flags, srclist, 0);
    bool safe = result == 0 && !wcs_cache_on() && count_lines(miss) == 16;
    if (unlink(link) != 0 || !safe) return sf_fail("unsafe symlink did not fall back to uncached compilation");
    return 0;
}

static int cache_symlink_directory(const char *base, const char *root,
                                   const char *srclist, const char *stub,
                                   const char *flags)
{
    int rc = cache_symlink_fallback(base, root, srclist, stub, flags, "/alias", ".");
    return rc ? rc : cache_symlink_fallback(base, root, srclist, stub, flags, "/external.h", flags);
}


static int cache_symlink_same_bytes(const char *base, const char *root,
                                    const char *srclist, const char *stub,
                                    const char *flags, const char *one,
                                    const char *two, const char *link)
{
    if (csr_write(one, "#pragma once\n#define CHOICE 2\n") ||
        csr_write(two, "#pragma once\n#define CHOICE 2\n")) return 2;
    if (sweep_expect(base, stub, root, flags, srclist, 14, 2, 1) != 0) return 1;
    if (unlink(link) != 0 || symlink("one.h", link) != 0) return 2;
    /* Retargeting back to one.h re-enters the one.h generation: the 14 TUs
     * unaffected by choice.h hit, while u0.c misses because one.h changed. */
    if (sweep_expect(base, stub, root, flags, srclist, 14, 2, 1) != 0) return 1;
    return sweep_expect(base, stub, root, flags, srclist, 15, 1, 0);
}


static int cache_symlink_test(const char *base, const char *root,
                              const char *srclist, const char *stub,
                              const char *flags)
{
    char one[SFP], two[SFP], link[SFP], src[SFP];
    if (sjoin(one, sizeof one, root, "/src/one.h") ||
        sjoin(two, sizeof two, root, "/src/two.h") ||
        sjoin(link, sizeof link, root, "/src/choice.h") ||
        sjoin(src, sizeof src, root, "/src/u0.c")) return 2;
    if (csr_write(one, "#define CHOICE 1\n") || csr_write(two, "#define CHOICE 2\n") ||
        csr_write(src, "#include \"choice.h\"\nint unit_0(void);\n") ||
        symlink("one.h", link) != 0) return 2;
    if (sweep_expect(base, stub, root, flags, srclist, 0, 16, 15) != 0) return 1;
    if (unlink(link) != 0 || symlink("two.h", link) != 0) return 2;
    if (sweep_expect(base, stub, root, flags, srclist, 0, 16, 15) != 0) return 1;
    if (sweep_expect(base, stub, root, flags, srclist, 15, 1, 0) != 0) return 1;
    if (cache_symlink_same_bytes(base, root, srclist, stub, flags, one, two, link) != 0) return 1;
    return cache_symlink_directory(base, root, srclist, stub, flags);
}


static int cache_proofs_synthetic(const char *base, const char *root,
                                  const char *srclist, const char *stub,
                                  const char *flags, const char *runs)
{
    static struct cold_art a;
    int rc = cps_cold(base, root, srclist, stub, flags, &a);
    if (rc) return rc;
    rc = cps_warm(base, root, srclist, stub, flags, runs, &a);
    if (rc) return rc;
    rc = cps_edits(base, root, srclist, stub, flags);
    if (rc == 0) rc = cache_symlink_test(base, root, srclist, stub, flags);
    return rc ? rc : wcs_selftest_shared_store(base, stub, flags);
}

/* The real sweep follows this selftest in-process: preserve its cache policy. */
static int cache_off_setup(const char *base, const char *root,
                           const char *stub, const char *flags, const char *dir)
{
    const char *key = "ZCL_LINT_TU_CACHE", *prior = getenv(key);
    char *saved = prior ? strdup(prior) : NULL;
    if (prior && !saved) return sf_fail("cannot save caller cache policy");
    int setup = setenv("ZCL_TU_CACHE_SELFTEST_FORCE", "0", 1);
    if (!setup) setup = setenv(key, "0", 1);
    if (!setup)
        wcs_cache_setup("tu-cache-selftest", stub, stub, flags, base, root, dir);
    int restore = saved ? setenv(key, saved, 1) : unsetenv(key);
    int force = setenv("ZCL_TU_CACHE_SELFTEST_FORCE", "1", 1);
    free(saved);
    if (setup || restore || force)
        return sf_fail("cannot configure disabled cache or restore caller policy");
    return 0;
}

static int cache_proof_disabled(const char *base, const char *root,
                                const char *srclist, const char *stub,
                                const char *flags, const char *runs)
{
    char cdoff[SFP], miss[SFP], outdir[SFP];
    if (sjoin(cdoff, sizeof cdoff, base, "/cachedir-off")) return 2;
    if (sjoin(miss, sizeof miss, base, "/miss-off.txt")) return 2;
    if (sjoin(outdir, sizeof outdir, base, "/out")) return 2;
    if (cache_off_setup(base, root, stub, flags, cdoff) != 0) return 2;
    if (wcs_cache_on())
        return sf_fail("ZCL_LINT_TU_CACHE=0 did not disable the cache");
    if (wcs_cache_plan(srclist, miss, outdir, 1) != 0) return 2;
    if (count_lines(miss) != 16)
        return sf_fail("a disabled cache did not send every TU to the "
                       "compiler");
    int before = count_lines(runs);
    char log[SFP], rc[SFP], src[SFP];
    char *cargv[4] = { (char *)stub, (char *)"-c", NULL, NULL };
    if (sjoin(src, sizeof src, root, "/src/u0.c")) return 2;
    cargv[2] = src;
    if (flat_paths(outdir, src, log, sizeof log, rc, sizeof rc)) return 2;
    wcs_cache_compile(log, rc, stub, cargv, src);
    if (count_lines(runs) == before)
        return sf_fail("a disabled cache did not invoke the compiler");
    struct stat st;
    if (stat(cdoff, &st) == 0)
        return sf_fail("a disabled cache still opened a cache directory");
    return 0;
}

struct cpr {
    char rdir[SFP], srclist[SFP], miss[SFP], outdir[SFP], cd[SFP];
    char coldl[SFP * 2], coldr[SFP * 2], log[SFP * 2], rc[SFP * 2];
};

static int cpr_paths(const char *base, struct cpr *s)
{
    if (sjoin(s->rdir, sizeof s->rdir, base, "/real") ||
        sjoin(s->srclist, sizeof s->srclist, s->rdir, "/srcs.txt") ||
        sjoin(s->miss, sizeof s->miss, s->rdir, "/miss.txt") ||
        sjoin(s->outdir, sizeof s->outdir, s->rdir, "/out") ||
        sjoin(s->cd, sizeof s->cd, s->rdir, "/cachedir"))
        return 2;
    return 0;
}

/* 0 when the real configuration enables the cache; a failure otherwise. */
static int cpr_enable(const char *gate_src, const char *cc,
                      const char *flags_nul, struct cpr *s)
{
    csr_mkdirs(s->outdir);
    wcs_cache_setup("check-windows-cross-syntax", gate_src, cc, flags_nul,
                    s->rdir, ".", s->cd);
    if (wcs_cache_on()) return 0;
    char why[SFL];
    if (ovf(snprintf(why, sizeof why,
                     "the real gate configuration disabled the cache (%s)",
                     wcs_cache_off_reason()), sizeof why))
        return 2;
    return sf_fail(why);
}

/* Compile the real TU cold through the cache and keep its artifacts. */
static int cpr_cold(const char *cc, const char *flags_nul,
                    const char *real_src, struct cpr *s)
{
    FILE *f = fopen(s->srclist, "w");
    if (!f) return 2;
    fprintf(f, "%s\n", real_src);
    fclose(f);
    if (wcs_cache_plan(s->srclist, s->miss, s->outdir, 1) != 0) return 2;
    if (count_lines(s->miss) != 1)
        return sf_fail("a fresh generation served the real source without "
                       "ever compiling it");
    if (flat_paths(s->outdir, real_src, s->log, sizeof s->log, s->rc,
                   sizeof s->rc))
        return 2;
    static char *cargv[WCS_ARGS];
    int nf = wcs_sf_read_flags_nul(flags_nul, cargv + 1);
    if (nf != g_wcs_nflag) return sf_fail("real compiler flag count changed");
    cargv[0] = (char *)cc;
    cargv[nf + 1] = (char *)real_src;
    cargv[nf + 2] = NULL;
    wcs_cache_compile(s->log, s->rc, cc, cargv, real_src);
    if (sjoin(s->coldl, sizeof s->coldl, s->rdir, "/cold.log") ||
        sjoin(s->coldr, sizeof s->coldr, s->rdir, "/cold.rc"))
        return 2;
    copy_one(s->log, s->coldl);
    copy_one(s->rc, s->coldr);
    remove(s->log);
    remove(s->rc);
    return 0;
}

/* Replay from the stored result: no compile, byte-identical artifacts. */
static int cpr_replay(struct cpr *s)
{
    if (sjoin(s->miss, sizeof s->miss, s->rdir, "/miss2.txt"))
        return 2;
    if (wcs_cache_plan(s->srclist, s->miss, s->outdir, 1) != 0) return 2;
    if (count_lines(s->miss) != 0)
        return sf_fail("the real compiler's stored result did not replay");
    if (!files_equal(s->coldl, s->log))
        return sf_fail("the real compiler's replayed log differs from its "
                       "cold log");
    if (!files_equal(s->coldr, s->rc))
        return sf_fail("the real compiler's replayed status differs from "
                       "its cold status");
    return 0;
}

static int cache_proof_real(const char *gate_src, const char *cc,
                            const char *flags_nul, const char *base,
                            const char *real_src)
{
    static struct cpr s;
    int rc = cpr_paths(base, &s);
    if (rc) return rc;
    rc = cpr_enable(gate_src, cc, flags_nul, &s);
    if (rc) return rc;
    rc = cpr_cold(cc, flags_nul, real_src, &s);
    if (rc) return rc;
    rc = cpr_replay(&s);
    if (rc) return rc;
    return wcs_selftest_real_deps(gate_src, cc, base);
}

static int cache_policy_case(const char *base, const char *root,
                             const char *srclist, const char *stub,
                             const char *flags, const char *runs,
                             const char *value, bool failure)
{
    const char *key = "ZCL_LINT_TU_CACHE";
    if (value ? setenv(key, value, 1) != 0 : unsetenv(key) != 0) return 2;
    int rc = cache_proof_disabled(base, root, srclist, stub, flags, runs);
    const char *after = getenv(key);
    bool same = value ? after && !strcmp(value, after) : after == NULL;
    if (!same || (failure ? rc != 2 : rc != 0)) {
        printf("FAIL: --self-test — cache policy input=%s path=%s rc=%d after=%s\n",
               value ? value : "(unset)", failure ? "failure" : "success", rc,
               after ? after : "(unset)");
        return 1;
    }
    return 0;
}

static int cache_policy_proofs(const char *base, const char *root,
                               const char *srclist, const char *stub,
                               const char *flags, const char *runs)
{
    const char *key = "ZCL_LINT_TU_CACHE", *prior = getenv(key);
    bool present = prior != NULL;
    char *saved = present ? strdup(prior) : NULL;
    if (present && !saved) return 2;
    char missing[SFP];
    int bad = sjoin(missing, sizeof missing, base, "/missing-srclist");
    const char *const values[] = {NULL, "", "0", "1"};
    if (!bad) for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        bad |= cache_policy_case(base, root, srclist, stub, flags, runs, values[i], false);
        bad |= cache_policy_case(base, root, missing, stub, flags, runs, values[i], true);
    }
    if (present ? setenv(key, saved, 1) != 0 : unsetenv(key) != 0) bad = 2;
    free(saved);
    return bad;
}

static int cache_io_fallback(const char *base, const char *root,
                             const char *stub, const char *flags,
                             const char *srclist, const char *runs)
{
    char sha[WCS_SHA], dir[SFP], miss[SFP], out[SFP];
    if (sjoin(dir, sizeof dir, base, "/io-cache") ||
        sjoin(miss, sizeof miss, base, "/io-misses") ||
        sjoin(out, sizeof out, base, "/io-out") || csr_mkdirs(out)) return 2;
    if (wcs_include_layout_digest(root, sha) == 0) return 1;
    if (wcs_cache_setup("tu-cache-io", stub, stub, flags, base, root, dir) ||
        wcs_cache_on() || wcs_cache_plan(srclist, miss, out, 1) ||
        count_lines(miss) != 16) return 1;
    int before = count_lines(runs);
    if (run_misses(miss, out, stub, flags) || count_lines(runs) != before + 16)
        return 1;
    return 0;
}

static int cache_io_unreadable_dep(const char *base, const char *root,
                                   const char *stub, const char *flags,
                                   const char *srclist, const char *denied)
{
    char dir[SFP], miss[SFP], out[SFP];
    if (sjoin(dir, sizeof dir, base, "/io-dep-cache") ||
        sjoin(miss, sizeof miss, base, "/io-dep-misses") ||
        sjoin(out, sizeof out, base, "/io-dep-out") || csr_mkdirs(out)) return 2;
    wcs_cache_setup("tu-cache-io-dep", stub, stub, flags, base, root, dir);
    if (!wcs_cache_on() || wcs_cache_plan(srclist, miss, out, 1) ||
        run_misses(miss, out, stub, flags)) return 1;
    if (chmod(denied, 0000) != 0) return 2;
    int rc = 0;
    if (access(denied, R_OK) != 0) {
        if (wcs_cache_plan(srclist, miss, out, 1) != 0 || count_lines(miss) != 16)
            rc = 1;
    }
    if (chmod(denied, 0600) != 0) return 2;
    return rc;
}

static int cache_io_invalid_path(const char *base)
{
    char file[SFP], invalid[SFP], sha[WCS_SHA];
    if (sjoin(file, sizeof file, base, "/not-a-directory") ||
        sjoin(invalid, sizeof invalid, file, "/child")) return 2;
    if (csr_write(file, "fixture\n") != 0) return 2;
    int rc = wcs_sha_file(invalid, sha);
    (void)unlink(file);
    if (rc == 0) return sf_fail("invalid parent was accepted as an absent cache input");
    if (wcs_sha_file(file, sha) != 0 || strcmp(sha, "absent") != 0)
        return sf_fail("vanished input was not tolerated");
    return 0;
}

static int cache_io_refusal(const char *base, const char *root,
                            const char *stub, const char *flags,
                            const char *srclist, const char *runs)
{
    char denied[SFP], subdir[SFP];
    if (sjoin(denied, sizeof denied, root, "/src/shared.h") ||
        sjoin(subdir, sizeof subdir, root, "/src/nested")) return 2;
    int rc = cache_io_invalid_path(base);
    if (rc) return rc;
    rc = cache_io_unreadable_dep(base, root, stub, flags, srclist, denied);
    if (rc == 0 && chmod(subdir, 0000) == 0) {
        if (access(subdir, R_OK | X_OK) != 0)
            rc = cache_io_fallback(base, root, stub, flags, srclist, runs);
        if (chmod(subdir, 0700) != 0) return 2;
    } else if (rc == 0) return 2;
    if (rc != 0) return sf_fail("unreadable include did not miss or disable the cache");
    printf("  OK: --self-test — unreadable dep misses and unreadable directory disables cache\n");
    return 0;
}

/* File-size limit produces a real buffered write/close error in a child. */
static int cache_store_limited(const char *src, const char *log,
                               const char *depf)
{
    pid_t pid = fork();
    if (pid < 0) return 2;
    if (pid == 0) {
        struct rlimit limit = {4, 4};
        if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR || setrlimit(RLIMIT_FSIZE, &limit) != 0)
            _exit(2);
        _exit(wcs_cache_store_deps(src, 0, log, depf) != 0 ? 0 : 1);
    }
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 2;
    return WEXITSTATUS(status);
}

static int cache_preserved_replay(const char *srclist, const char *miss,
                                  const char *out, const char *log,
                                  const char *replay, const char *expected,
                                  const char *rc)
{
    if (wcs_cache_plan(srclist, miss, out, 1) != 0 || count_lines(miss) != 15 ||
        !files_equal(log, replay) || !files_equal(expected, rc))
        return sf_fail("failed replacement changed the cached diagnostic or status");
    return 0;
}

static int cache_replay_refusal(const char *srclist, const char *miss,
                                const char *out, const char *log,
                                const char *replay, const char *expected,
                                const char *rc, bool fail_rc)
{
    const char *blocked = fail_rc ? rc : replay;
    if (remove(rc) != 0 || remove(replay) != 0 || mkdir(blocked, 0700) != 0)
        return 2;
    int result = wcs_cache_plan(srclist, miss, out, 1);
    if (rmdir(blocked) != 0) return 2;
    if (result == 0) return sf_fail("unwritable replay counted as a cache hit");
    return cache_preserved_replay(srclist, miss, out, log, replay, expected, rc);
}

static int cache_replay_failures(const char *srclist, const char *miss,
                                 const char *out, const char *log,
                                 const char *replay, const char *expected,
                                 const char *rc)
{
    int result = cache_preserved_replay(srclist, miss, out, log, replay, expected, rc);
    if (result == 0) result = cache_replay_refusal(srclist, miss, out, log, replay, expected, rc, true);
    if (result == 0) result = cache_replay_refusal(srclist, miss, out, log, replay, expected, rc, false);
    return result;
}

static int cache_corrupt_entries_test(const char *src, const char *depf,
                                      const char *srclist, const char *miss,
                                      const char *out, const char *log,
                                      const char *expected, const char *replay,
                                      const char *rc)
{
    static const char *const bad[] = {
        "0 0\n",
        "tu-result-cache-entry/v3\n0 0 1\n",
        "tu-result-cache-entry/v4\n1 0 1\n",
        "tu-result-cache-entry/v4\n256 0 1\n",
        "tu-result-cache-entry/v4\n0 0 0\n",
        "tu-result-cache-entry/v4\n0 0 999999\n",
        "tu-result-cache-entry/v4\n0 1 1\n",
        "tu-result-cache-entry/v4\n0 0 1\nzzzz 1 x\n",
    };
    char sha[WCS_SHA], entry[WCS_PATH];
    if (wcs_sha_file(src, sha) != 0 ||
        wcs_cache_entry_path(src, sha, entry, sizeof entry) != 0) return 2;
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        if (csr_write(entry, bad[i]) != 0 ||
            wcs_cache_plan(srclist, miss, out, 1) != 0 || count_lines(miss) != 16)
            return sf_fail("corrupt or non-v4 cache entry was accepted as a hit");
    }
    /* Header-only, bad tag, and traversal v4 entries must all miss. */
    static const char *const bad_rows[] = {
        "0 1 1\n%s R 8 src/u0.c\n",
        "0 0 1\n%s X 8 src/u0.c\n",
        "0 0 1\n%s R 11 ../src/u0.c\n",
        "0 0 1\n%s R 9 /src/u0.c\n",
        "0 0 1\n%s A 8 src/u0.c\n",
    };
    char hbuf[WCS_PATH + 128];
    for (size_t i = 0; i < sizeof bad_rows / sizeof bad_rows[0]; i++) {
        if (ovf(snprintf(hbuf, sizeof hbuf, "tu-result-cache-entry/v4\n"), sizeof hbuf))
            return 2;
        size_t pfx = strlen(hbuf);
        if (ovf(snprintf(hbuf + pfx, sizeof hbuf - pfx, bad_rows[i], sha),
                sizeof hbuf - pfx) ||
            csr_write(entry, hbuf) != 0 ||
            wcs_cache_plan(srclist, miss, out, 1) != 0 || count_lines(miss) != 16)
            return sf_fail("header-only or unsafe-tag v4 entry was accepted as a hit");
    }
    if (wcs_cache_store_deps(src, 0, log, depf) != 0) return 2;
    return cache_preserved_replay(srclist, miss, out, log, replay, expected, rc);
}

struct failed_log_paths {
    char cd[SFP], src[SFP], log[SFP], miss[SFP], out[SFP];
    char replay[SFP], rc[SFP], expected[SFP], depf[SFP];
};

static int cache_failed_log_init(const char *base, const char *root,
                                 struct failed_log_paths *p)
{
    char dbody[SFP + 32];
    int bad = sjoin(p->cd, sizeof p->cd, base, "/failed-cache") ||
              sjoin(p->src, sizeof p->src, root, "/src/u0.c") ||
              sjoin(p->log, sizeof p->log, base, "/valid-log") ||
              sjoin(p->miss, sizeof p->miss, base, "/failed-miss.txt") ||
              sjoin(p->out, sizeof p->out, base, "/failed-out") ||
              sjoin(p->expected, sizeof p->expected, base, "/expected-rc") ||
              sjoin(p->depf, sizeof p->depf, base, "/u0.d") ||
              ovf(snprintf(dbody, sizeof dbody, "/dev/null: %s\n", p->src),
                  sizeof dbody) ||
              flat_paths(p->out, p->src, p->replay, sizeof p->replay,
                         p->rc, sizeof p->rc);
    if (bad) return 2;
    if (csr_mkdirs(p->out) || csr_write(p->log, "warning: clean diagnostic\n") ||
        csr_write(p->expected, "0\n") || csr_write(p->depf, dbody))
        return 2;
    return 0;
}

static int cache_failed_log_test(const char *base, const char *root,
                                 const char *stub, const char *flags,
                                 const char *srclist)
{
    struct failed_log_paths p;
    if (cache_failed_log_init(base, root, &p) != 0) return 2;
    wcs_cache_setup("tu-cache-selftest", stub, stub, flags, base, root, p.cd);
    if (!wcs_cache_on() || wcs_cache_store_deps(p.src, 0, p.log, p.depf) != 0)
        return sf_fail("cannot seed a valid v4 cache entry");
    if (wcs_cache_store_deps(p.src, 1, p.log, p.depf) == 0)
        return sf_fail("non-zero rc compile was stored in cache");
    if (wcs_cache_store_deps(p.src, 0, "/dev/null", p.depf) == 0)
        return sf_fail("non-regular empty log was accepted");
    if (cache_store_limited(p.src, p.log, p.depf) != 0)
        return sf_fail("failed entry write was published");
    int res = wcs_selftest_depfile_parser(base, p.src, p.log);
    if (res == 0)
        res = cache_replay_failures(srclist, p.miss, p.out, p.log,
                                    p.replay, p.expected, p.rc);
    if (res == 0)
        res = cache_corrupt_entries_test(p.src, p.depf, srclist, p.miss,
                                         p.out, p.log, p.expected, p.replay, p.rc);
    return res;
}

static int cache_io_and_synthetic(const char *base, const char *root,
                                  const char *srclist, const char *stub,
                                  const char *flags, const char *runs)
{
    int rc = cache_failed_log_test(base, root, stub, flags, srclist);
    if (rc == 0) rc = cache_io_refusal(base, root, stub, flags, srclist, runs);
    return rc ? rc : cache_proofs_synthetic(base, root, srclist, stub, flags, runs);
}


static int cache_selftest(const char *cc, const char *flags_nul,
                          const char *scratch, const char *real_src)
{
    static char base[SFP], root[SFP], srclist[SFP], stub[SFP];
    static char flags[SFP], runs[SFP];
    struct stat st;
    if (stat(real_src, &st) != 0) {
        char why[SFL];
        if (ovf(snprintf(why, sizeof why,
                         "no real source was handed to the wiring proof "
                         "(got '%s'); the gate's scan set is empty or moved",
                         real_src), sizeof why))
            return 2;
        return sf_fail(why);
    }
    if (sjoin(base, sizeof base, scratch, "/tu-cache-selftest")) return 2;
    if (sjoin(root, sizeof root, base, "/root")) return 2;
    if (sjoin(stub, sizeof stub, base, "/stub_cc.sh")) return 2;
    if (sjoin(flags, sizeof flags, base, "/flags.nul")) return 2;
    if (sjoin(runs, sizeof runs, base, "/runs")) return 2;
    rap_rm_rf(base);
    if (build_fixture(base, root, srclist) != 0) return 2;
    if (csr_write(stub, k_stub_body) != 0) return 2;
    chmod(stub, 0755);
    setenv("ZCL_TU_STUB_RUNS", runs, 1);
    FILE *rf = fopen(runs, "w");
    if (!rf) return 2;
    fclose(rf);
    FILE *ff = fopen(flags, "wb");
    if (!ff) return 2;
    fprintf(ff, "-c%c", '\0');
    fclose(ff);
    setenv("ZCL_TU_CACHE_SELFTEST_FORCE", "1", 1);
    int rc = cache_io_and_synthetic(base, root, srclist, stub, flags, runs);
    if (rc == 0)
        rc = cache_policy_proofs(base, root, srclist, stub, flags, runs);
    if (rc == 0)
        rc = cache_proof_real(
            "tools/lint/lintc/gate_windows_cross_syntax.c", cc, flags_nul,
            base, real_src);
    unsetenv("ZCL_TU_STUB_RUNS");
    unsetenv("ZCL_TU_CACHE_SELFTEST_FORCE");
    rap_rm_rf(base);
    if (rc) return rc;
    printf("  OK: --self-test — tu-cache/v4 per-TU dep-closure cache over 16 synthetic TUs:\n"
           "      unchanged passing TUs hit byte-identically, failing TUs (rc!=0) never poison cache,\n"
           "      unrelated header edits hit 100%%, direct/transitive/included-C edits bust only dependents,\n"
           "      shared header edits bust all, .c edits bust 1 and reverting hits again,\n"
           "      corrupt/v3/malformed-.d/deleted-dep fail closed, ZCL_LINT_TU_CACHE=0 stores none,\n"
           "      %s replays real TUs and catches transitive Windows syntax errors,\n"
           "      shared host store hits across worktrees and catches shadowing/symlink changes\n", cc);
    return 0;
}

/* ── the flag-set probes (first phase of the script's self-test) ────── */

static int probe_files(char *violating, char *clean, char *compat,
                       size_t cap)
{
    if (ovf(snprintf(violating, cap, "%s/violating.c", g_wcs_work), cap) ||
        ovf(snprintf(clean, cap, "%s/clean.c", g_wcs_work), cap) ||
        ovf(snprintf(compat, cap, "%s/test_compat.c", g_wcs_work), cap))
        return 2;
    if (csr_write(violating,
                  "#if defined(_WIN32)\n"
                  "int zcl_gate_wincross_probe(void) { return "
                  "this_identifier_does_not_exist; }\n"
                  "#else\n"
                  "int zcl_gate_wincross_probe(void) { return 0; }\n"
                  "#endif\n") != 0)
        return 2;
    if (csr_write(clean, "int zcl_gate_wincross_clean(int a);\n"
                  "int zcl_gate_wincross_clean(int a) { return a + 1; }\n")
        != 0)
        return 2;
    return csr_write(compat,
                     "#include <fcntl.h>\n"
                     "#include <sys/stat.h>\n"
                     "int zcl_gate_wincross_test_compat(void)\n"
                     "{\n"
                     "zcl_win_suppress_abort_dialog();\n"
                     "return mkdir(\"fixture\", 0700) + O_CLOEXEC;\n"
                     "}\n");
}

static int build_argv(char *argv[], int max, const char *tail1,
                      const char *tail2, const char *src)
{
    int n = 0;
    argv[n++] = g_wcs_cc;
    for (int i = 0; i < g_wcs_nflag && n < max - 4; i++)
        argv[n++] = g_wcs_flag[i];
    if (tail1) argv[n++] = (char *)tail1;
    if (tail2) argv[n++] = (char *)tail2;
    argv[n++] = (char *)src;
    argv[n] = NULL;
    return 0;
}

/* A located diagnostic must keep its own class; a hollow classifier that
 * sends every diagnostic to COMPILER_FAILURE would turn real Windows syntax
 * errors and skippable missing headers into infrastructure failures. */
static int located_classifier_probes(void)
{
    static const struct { const char *log, *want; } k[] = {
        { "x.c:1:2: error: unknown type name 'foo'\n", "ERROR" },
        { "x.c:7: error: expected ';'\n", "ERROR" },
        { "x.c:3:10: fatal error: command/native_command.h: "
          "No such file or directory\n", "SKIP_GENERATED" },
        { "x.c:3:10: fatal error: openssl/evp.h: "
          "No such file or directory\n", "SKIP_OPENSSL" },
        { "x.c:3:10: fatal error: command/native_command.h: "
          "No such file or directory\n"
          "y.c:4:1: fatal error: openssl/evp.h: "
          "No such file or directory\n", "SKIP_HEADERS" },
        { "gcc: fatal error: no input files\n", "COMPILER_FAILURE" },
    };
    static char path[SFP];
    char kind[40];
    if (ovf(snprintf(path, sizeof path, "%s/located-compiler.log",
                     g_wcs_work), sizeof path))
        return 2;
    for (size_t i = 0; i < sizeof k / sizeof k[0]; i++) {
        if (csr_write(path, k[i].log) != 0) return 2;
        if (wcs_compile_kind(path, "1", kind, sizeof kind) != 0) return 2;
        if (strcmp(kind, k[i].want) != 0) {
            printf("FAIL: --self-test — located diagnostic probe %zu was "
                   "classified '%s', expected '%s'.\n", i, kind, k[i].want);
            return 1;
        }
    }
    return 0;
}

/* The diagnostics GCC 14 and later reject by default are only warnings on an
 * older gate compiler, which would exit 0 on them. Each body below is a TU
 * that native Windows GCC refuses; the flag set must refuse it here too. */
static int gcc14_error_probes(void)
{
    static const struct { const char *name, *body; } k[] = {
        { "implicit-function-declaration",
          "int zcl_gate_wincross_implicit(void)\n"
          "{ return zcl_gate_wincross_undeclared_call(1); }\n" },
        { "int-conversion",
          "char *zcl_gate_wincross_intconv(void) { return 1; }\n" },
        { "incompatible-pointer-types",
          "int *zcl_gate_wincross_ptrtype(char *c) { return c; }\n" },
        { "unused-function",
          "static int zcl_gate_wincross_unused(void) { return 1; }\n" },
        { "unused-const-variable",
          "static const char zcl_gate_wincross_unused_const[] = \"x\";\n" },
        /* The plain `printf` archetype is the Microsoft dialect on MinGW and
         * rejects %zu; this is the shape that broke the native build. */
        { "format",
          "__attribute__((format(printf, 1, 2)))\n"
          "void zcl_gate_wincross_fmt(const char *f, ...);\n"
          "void zcl_gate_wincross_fmt_use(unsigned long n)\n"
          "{ zcl_gate_wincross_fmt(\"%zu\", n); }\n" },
        { "format-extra-args",
          "__attribute__((__format__(__gnu_printf__, 1, 2)))\n"
          "void zcl_gate_wincross_fmt2(const char *f, ...);\n"
          "void zcl_gate_wincross_fmt2_use(void)\n"
          "{ zcl_gate_wincross_fmt2(\"x\", 1); }\n" },
    };
    static char src[SFP];
    static char *argv[WCS_ARGS];
    if (ovf(snprintf(src, sizeof src, "%s/gcc14_error.c", g_wcs_work),
            sizeof src))
        return 2;
    for (size_t i = 0; i < sizeof k / sizeof k[0]; i++) {
        if (csr_write(src, k[i].body) != 0) return 2;
        build_argv(argv, WCS_ARGS, NULL, NULL, src);
        if (wcs_run_status(argv) == 0) {
            printf("FAIL: --self-test — mingw ACCEPTED a TU that triggers "
                   "-W%s.\n  GCC 14 and later reject it; the gate would "
                   "pass code native Windows cannot build.\n", k[i].name);
            return 1;
        }
    }
    return 0;
}

static int fake_classifier_probes(void)
{
    static char fake[SFP], mixed[SFP];
    char kind[40];
    if (ovf(snprintf(fake, sizeof fake, "%s/fake-compiler.log", g_wcs_work),
            sizeof fake) ||
        ovf(snprintf(mixed, sizeof mixed, "%s/mixed-compiler.log",
                     g_wcs_work), sizeof mixed))
        return 2;
    if (csr_write(fake, "gcc: fatal error: cannot execute 'cc1': "
                  "CreateProcess: No such file or directory\n") != 0)
        return 2;
    if (wcs_compile_kind(fake, "86", kind, sizeof kind) != 0) return 2;
    if (strcmp(kind, "COMPILER_FAILURE") != 0) {
        printf("FAIL: --self-test — a nonzero compiler with no conventional "
               "source diagnostic was classified '%s', not an "
               "infrastructure failure.\n", kind);
        return 1;
    }
    if (csr_write(mixed, "fixture.c:1:2: error: ordinary source rejection\n"
                  "cc1.exe: out of memory allocating 4096 bytes\n") != 0)
        return 2;
    if (wcs_compile_kind(mixed, "1", kind, sizeof kind) != 0) return 2;
    if (strcmp(kind, "COMPILER_FAILURE") != 0) {
        printf("FAIL: --self-test — a source diagnostic followed by a "
               "backend crash was classified '%s', not infrastructure "
               "failure.\n", kind);
        return 1;
    }
    return 0;
}

static int wcs_log_shape_test(const char *base)
{
    char dir[WCS_PATH], log[WCS_PATH];
    if (ovf(snprintf(dir, sizeof dir, "%s/log-shape", base), sizeof dir) ||
        ovf(snprintf(log, sizeof log, "%s/probe.log", dir), sizeof log) ||
        mkdir(dir, 0700) || mkdir(log, 0700)) return 1;
    int bad = wcs_log_shape(log) != 0 || rmdir(log) != 0 || wcs_log_shape(log) != 0;
    FILE *f = fopen(log, "w");
    if (!f || fclose(f) != 0) return 1;
    bad |= wcs_log_shape(log) != 1;
    f = fopen(log, "w");
    if (!f) return 1;
    int write_ok = fputs("diagnostic\n", f) >= 0;
    if (fclose(f) != 0 || !write_ok) return 1;
    bad |= wcs_log_shape(log) != 2;
    (void)unlink(log);
    (void)rmdir(dir);
    if (bad) fprintf(stderr, "FAIL: invalid log shape classification\n");
    return bad;
}

#if defined(__GLIBC__)
int lint_selection_stream_test(FILE *f);
int wcs_stream_test(FILE *f);
int wcs_stream_limit_test(FILE *f);

struct wcs_error_cookie { int reads; int fail; };
static ssize_t wcs_error_read(void *opaque, char *buf, size_t size)
{
    struct wcs_error_cookie *c = opaque;
    static const char row[] = "engine/entry/main.c\n";
    if (c->reads++ == 0) {
        if (size < sizeof(row) - 1) return -1;
        memcpy(buf, row, sizeof(row) - 1);
        return (ssize_t)(sizeof(row) - 1);
    }
    if (c->fail != 1) return 0;
    errno = EIO;
    return -1;
}

static int wcs_error_close(void *opaque)
{
    struct wcs_error_cookie *c = opaque;
    if (c->fail != 2) return 0;
    errno = EIO;
    return -1;
}

static int wcs_stream_error_test(void)
{
    int (*readers[])(FILE *) = { lint_selection_stream_test, wcs_stream_test };
    int bad = 0;
    for (size_t i = 0; i < sizeof(readers) / sizeof(readers[0]); i++) {
        for (int fail = 0; fail <= 2; fail++) {
            struct wcs_error_cookie cookie = { .fail = fail };
            cookie_io_functions_t io = { .read = wcs_error_read, .close = wcs_error_close };
            FILE *f = fopencookie(&cookie, "r", io);
            if (!f) return 1;
            int rc = readers[i](f);
            bool valid = cookie.reads >= 2 && (fail ? rc != 0 : rc == 0);
            if (!valid || rc == 3) {
                fprintf(stderr, "source stream selftest: reader=%zu fail=%d refused=%d\n",
                        i, fail, rc != 0);
                bad = 1;
            }
        }
    }
    struct wcs_error_cookie cookie = {};
    cookie_io_functions_t io = { .read = wcs_error_read, .close = wcs_error_close };
    FILE *f = fopencookie(&cookie, "r", io);
    if (!f || wcs_stream_limit_test(f) != 0) bad = 1;
    return bad;
}
#else
static int wcs_stream_error_test(void) { return 0; }
#endif

static int wcs_log_setup_test(const char *base)
{
    return wcs_stream_error_test() || wcs_lists_selftest() || wcs_log_shape_test(base) ||
           wcs_mkdir_selftest(base);
}

static int diagnostic_probes(void)
{
    int rc = fake_classifier_probes();
    if (!rc) rc = located_classifier_probes();
    if (!rc) rc = gcc14_error_probes();
    return rc;
}

static int screen_fixture_write(const char *body)
{
    FILE *f = fopen("screen.c", "w");
    if (!f) return 1;
    int rc = fputs(body, f) < 0;
    if (fclose(f) != 0) rc = 1;
    return rc;
}

static int screen_fixture(void)
{
    int cwd = open(".", O_RDONLY);
    if (cwd < 0 || chdir(g_wcs_work) != 0) {
        if (cwd >= 0) close(cwd);
        return 1;
    }
    char saved[WCS_PATH];
    memcpy(saved, g_wcs_src[0], sizeof saved);
    int n = g_wcs_nsrc;
    strcpy(g_wcs_src[0], "screen.c");
    g_wcs_nsrc = 1;
    int bad = screen_fixture_write("static int unused(void) { return 1; }\n") ||
              wcs_screen_file("screen.c") != 1 ||
              screen_fixture_write("int screen(void) { return 1; }\n") ||
              wcs_screen_file("screen.c") != 0 ||
              wcs_screen_file("other.c") != 2 ||
              wcs_screen_file("../screen.c") != 2;
    if (symlink("screen.c", "link.c") != 0) bad = 1;
    else {
        strcpy(g_wcs_src[0], "link.c");
        if (wcs_screen_file("link.c") != 2) bad = 1;
    }
    memcpy(g_wcs_src[0], saved, sizeof saved);
    g_wcs_nsrc = n;
    if (fchdir(cwd) != 0) bad = 1;
    close(cwd);
    return bad;
}

/* --screen-changed fixtures: three member TUs, one of which fails the
 * screen, in the gate's own work directory. */
LINT_STORE(g_changed_tus, char[WCS_TUS][WCS_PATH])
#define g_changed_tus (*g_changed_tus_store())

/* Bare-filename sibling of screen_fixture_write: csr_write() needs a
 * slash to derive a parent directory, and these fixtures live in the
 * current working directory. */
static int changed_fixture_write(const char *path, const char *body)
{
    FILE *f = fopen(path, "w");
    if (!f) return 1;
    int rc = fputs(body, f) < 0;
    if (fclose(f) != 0) rc = 1;
    return rc;
}

static int changed_fixture_files(void)
{
    return changed_fixture_write("scr_a.c", "int zcl_changed_scr_a(void) { return 1; }\n") != 0 ||
           changed_fixture_write("scr_b.c", "static int unused(void) { return 1; }\n") != 0 ||
           changed_fixture_write("scr_c.c", "int zcl_changed_scr_c(void) { return 2; }\n") != 0;
}

/* One screening-loop case: the exit code and the number of TUs actually
 * screened (the loop must keep going past a failure). */
static int changed_screen_case(char tus[][WCS_PATH], int n, int want_rc,
                               int want_screened)
{
    int screened = 0, failed = 0;
    int rc = wcs_screen_changed_tus(tus, n, &screened, &failed);
    if (rc != want_rc || screened != want_screened) {
        printf("FAIL: --self-test -- changed screen loop: rc=%d screened=%d "
               "failed=%d, wanted rc=%d screened=%d\n", rc, screened, failed,
               want_rc, want_screened);
        return 1;
    }
    return 0;
}

/* The header-change note is part of the gate's contract with the
 * developer; verify it verbatim through a FILE*. */
static int changed_note_case(void)
{
    static const char k_note[] =
        "note: 2 header/def file(s) changed; run full check-windows-cross-"
        "syntax to check all dependents\n";
    FILE *f = lintc_tmpfile();
    static char line[WCS_LINE];
    int bad = 0;
    if (!f) return 1;
    if (wcs_changed_header_note(f, 0) != 0) bad = 1;
    if (wcs_changed_header_note(f, 2) != 1) bad = 1;
    if (fflush(f) != 0 || fseek(f, 0, SEEK_SET) != 0) bad = 1;
    if (fgets(line, sizeof line, f) == NULL || strcmp(line, k_note) != 0)
        bad = 1;
    if (fgets(line, sizeof line, f) != NULL) bad = 1;
    if (fclose(f) != 0) bad = 1;
    if (bad) printf("FAIL: --self-test -- changed header note mismatch\n");
    return bad;
}

/* The collector against the real repository: an invalid base must be
 * refused fail closed (never an empty set), a valid base must collect,
 * and every collected TU must pass the scan-set membership check. Runs
 * from the repository root, after the fixture restored the cwd. */
static int changed_git_case(void)
{
    int ntus = 0, nhdr = 0;
    if (wcs_changed_collect("refs/heads/zcl-no-such-ref-wcs-selftest",
                            g_changed_tus, &ntus, &nhdr) != 2)
        return sf_fail("an invalid --screen-changed base was not refused");
    if (wcs_changed_collect("-p", g_changed_tus, &ntus, &nhdr) != 2 ||
        wcs_changed_collect("--output=/tmp/wcs-selftest-nope",
                            g_changed_tus, &ntus, &nhdr) != 2)
        return sf_fail("a flag-like --screen-changed base was not refused");
    if (wcs_changed_collect("HEAD", g_changed_tus, &ntus, &nhdr) != 0)
        return sf_fail("a valid --screen-changed base failed to collect");
    for (int i = 0; i < ntus; i++)
        if (!wcs_screen_source_valid(g_changed_tus[i]))
            return sf_fail("a collected TU is not in the current scan set");
    return 0;
}

static int changed_fixture(void)
{
    int cwd = open(".", O_RDONLY);
    if (cwd < 0 || chdir(g_wcs_work) != 0) {
        if (cwd >= 0) close(cwd);
        return 1;
    }
    char saved[3][WCS_PATH];
    memcpy(saved, g_wcs_src, sizeof saved);
    int n = g_wcs_nsrc;
    strcpy(g_wcs_src[0], "scr_a.c");
    strcpy(g_wcs_src[1], "scr_b.c");
    strcpy(g_wcs_src[2], "scr_c.c");
    g_wcs_nsrc = 3;
    int bad = changed_fixture_files();
    strcpy(g_changed_tus[0], "scr_a.c");
    strcpy(g_changed_tus[1], "scr_c.c");
    bad |= changed_screen_case(g_changed_tus, 2, 0, 2);
    strcpy(g_changed_tus[0], "scr_b.c");
    strcpy(g_changed_tus[1], "scr_a.c");
    strcpy(g_changed_tus[2], "scr_c.c");
    bad |= changed_screen_case(g_changed_tus, 3, 1, 3);
    bad |= changed_screen_case(g_changed_tus, 0, 0, 0);
    memcpy(g_wcs_src, saved, sizeof saved);
    g_wcs_nsrc = n;
    if (fchdir(cwd) != 0) bad = 1;
    if (close(cwd) != 0) bad = 1;
    if (!bad) bad = changed_note_case();
    if (!bad) bad = changed_git_case();
    if (bad)
        printf("FAIL: --self-test -- changed-TU screen self-test failed\n");
    return bad;
}

int wcs_screen_selftest(void)
{
    int rc = 0;
    if (wcs_have_cmd(g_wcs_cc) == 1)
        rc = wcs_screen_argv_selftest() || screen_fixture() ||
             changed_fixture();
    if (rc == 0) rc = wcs_clang_selftest();
    return rc;
}

int wcs_selftest_phase(void)
{
    if (wcs_worker_empty_test(g_wcs_work) != 0 ||
        wcs_worker_cap_test(g_wcs_work) != 0) return 1;
    if (wcs_log_setup_test(g_wcs_work) != 0) return 1;
    static char violating[SFP], clean[SFP], compat[SFP];
    static char *argv[WCS_ARGS];
    struct stat st;
    int have = wcs_have_cmd(g_wcs_cc);
    if (have < 0) return 2;
    if (!have) {
        if (env_or("ZCL_REQUIRE_MINGW", "0")[0] == '1') {
            fprintf(stderr, "  %s --self-test: FAIL — required compiler "
                    "'%s' is unavailable.\n", k_wcs_gate, g_wcs_cc);
            return 2;
        }
        printf("  %s --self-test: SKIP — '%s' is not installed;\n"
               "  cannot prove the gate trips without the compiler it "
               "gates.\n", k_wcs_gate, g_wcs_cc);
        return 0;
    }
    if (probe_files(violating, clean, compat, SFP) != 0) return 2;
    build_argv(argv, WCS_ARGS, NULL, NULL, violating);
    if (wcs_run_status(argv) == 0) {
        printf("FAIL: --self-test — mingw ACCEPTED a TU with an undeclared\n"
               "  identifier inside #if defined(_WIN32). The gate is "
               "hollow:\n  it would report clean on a real Windows-only "
               "syntax error.\n");
        return 1;
    }
    build_argv(argv, WCS_ARGS, NULL, NULL, clean);
    if (wcs_run_status(argv) != 0) {
        printf("FAIL: --self-test — mingw REJECTED a trivially clean TU.\n"
               "  The gate would false-fail every contributor.\n");
        return 1;
    }
    build_argv(argv, WCS_ARGS, "-include", "test/windows_compat.h", compat);
    if (wcs_run_status(argv) != 0) {
        printf("FAIL: --self-test — the native test-profile compatibility "
               "header did not compile a representative POSIX-style test "
               "TU.\n");
        return 1;
    }
    int rc = diagnostic_probes();
    if (rc) return rc;
    printf("  OK: --self-test — flag set trips on a Windows-only undeclared "
           "identifier and on the diagnostics GCC 14 makes errors (implicit "
           "declaration, int and pointer conversion) and on the classes the "
           "native build rejects (unused static function and constant, "
           "format dialect and extra arguments), passes clean and "
           "test-compat code, rejects a crashed compiler backend\n");
    (void)st;
    char flagsnul[SFP];
    if (ovf(snprintf(flagsnul, sizeof flagsnul, "%s/flags.nul", g_wcs_work),
            sizeof flagsnul))
        return 2;
    if (wcs_worker_status_test()) return 1;
    return cache_selftest(g_wcs_cc, flagsnul, g_wcs_work, g_wcs_src[0]);
}

int check_windows_cross_syntax_selftest(void)
{
    return wcs_begin(1);
}
