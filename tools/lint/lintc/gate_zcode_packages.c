/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: gates over the zcode package registry and package standalone-ness.
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <dirent.h>
#include <errno.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lintc_host.h"
#include <sys/wait.h>
#include <unistd.h>
#if !defined(_WIN32)
#include <stdbool.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "platform/clock.h"
#endif
#include "base/safe_alloc.h"
#include "platform/toolchain.h"
#include "util/spawn.h"
#include "lint_compiler_argv.h"
#include "lintc.h"
#include "lintc_storage.h"
#include "lint_narrow_hook.h"

enum { ZPKG_MAX = 32, ZSRC_MAX = 32768, ZMONO_MAX = 32768, ZINC_MAX = 32,
       ZSLURP = 32768, ZCAP = 256 * 1024, ZLIST = 4 << 20 };
struct zpkg_row { char name[RS_NAME]; char dir[RS_PATH]; };
struct zpr_acc { char (*v)[RS_PATH]; int n, cap; };
enum { ZPS_FLAGS_MAX = 16 };
struct zps_compile_flags {
    char architecture[128], deployment[64];
    const char *argv[ZPS_FLAGS_MAX];
    size_t count;
};

static const char *const k_zpkg_defs[] = {
    "engine/composition/zcode_package_registry.def",
    "engine/composition/zcode_c23_commons_app.def"
};
static const char k_zpkg_defs_join[] =
    "engine/composition/zcode_package_registry.def "
    "engine/composition/zcode_c23_commons_app.def";
static const char *const k_zpr_groups[] = {
    "platform/modules/platform/src/os_sandbox_linux.c "
    "platform/modules/platform/src/os_sandbox_stub.c",
    "contexts/commons/modules/vcs/src/vcs_devloop.c "
    "contexts/commons/modules/vcs/src/vcs_devloop_windows.c"
};
static const char *const k_zpr_optional[] = {
    "platform/modules/platform/src/os_sandbox_package_linux.c",
    "platform/modules/platform/src/os_sandbox_terminal_worker.c",
    "platform/modules/platform/src/os_sandbox_landlock_linux.c",
    "platform/modules/platform/src/os_sandbox_seccomp_linux.c"
};
static const char *const k_zpr_codec[] = {
    "contexts/commons/modules/vcs/src/package_release.c",
    "contexts/commons/modules/vcs/src/package_recipe.c",
    "contexts/commons/modules/vcs/src/package_deps.c"
};
static int zpkg_copy(char *dst, size_t cap, const char *s, size_t n)
{ if (n >= cap) return ovf((int)n, cap); memcpy(dst, s, n); dst[n] = '\0'; return 0; }
static int zpkg_slurp_path(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "r");
    if (!f) return die("z23-lint: cannot open %s\n", path);
    int rc = csr_slurp(f, buf, cap);
    if (fclose(f) != 0 && rc == 0) rc = die("z23-lint: fclose failed: %s\n", path);
    return rc;
}
static int zpkg_quoted_pair_ok(const char *p, size_t len,
                               const char **q1, const char **q1e,
                               const char **q2, const char **q2e)
{
    const char *lim = p + len;
    *q1 = memchr(p, '"', len);
    *q1e = *q1 ? memchr(*q1 + 1, '"', (size_t)(lim - *q1 - 1)) : NULL;
    *q2 = *q1e ? memchr(*q1e + 1, '"', (size_t)(lim - *q1e - 1)) : NULL;
    *q2e = *q2 ? memchr(*q2 + 1, '"', (size_t)(lim - *q2 - 1)) : NULL;
    return *q1e && *q2e && *q1e > *q1 + 1 && *q2e > *q2 + 1;
}
static int zpkg_parse_rows(const char *text, struct zpkg_row *rows, int cap, int *n)
{
    const char *p = text;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        if (len >= 14 && memcmp(p, "ZCODE_PACKAGE(", 14) == 0) {
            const char *q1, *q1e, *q2, *q2e;
            if (zpkg_quoted_pair_ok(p, len, &q1, &q1e, &q2, &q2e)) {
                if (*n >= cap) return ovf(*n + 1, (size_t)cap);
                if (zpkg_copy(rows[*n].name, sizeof rows[*n].name, q1 + 1, (size_t)(q1e - q1 - 1))
                    || zpkg_copy(rows[*n].dir, sizeof rows[*n].dir, q2 + 1, (size_t)(q2e - q2 - 1)))
                    return 2;
                (*n)++;
            }
        }
        p = eol ? eol + 1 : p + len;
    }
    return 0;
}
static int zpkg_load_rows(struct zpkg_row *rows, int cap, int *n)
{
    char buf[ZSLURP]; *n = 0;
    for (int i = 0; i < 2; i++) {
        int rc = zpkg_slurp_path(k_zpkg_defs[i], buf, sizeof buf);
        if (rc || (rc = zpkg_parse_rows(buf, rows, cap, n))) return rc;
    }
    return 0;
}
static const char *zpkg_dir_of(const struct zpkg_row *rows, int n, const char *name)
{
    const char *d = NULL;
    for (int i = 0; i < n; i++) if (strcmp(rows[i].name, name) == 0) d = rows[i].dir;
    return d ? d : "";
}
static int zpr_out(FILE *fp, const char *s)
{ return fprintf(fp, "%s\n", s) < 0 ? die("z23-lint: write failed\n", "") : 0; }
static int zpr_replay(const char *s) { return s[0] ? zpr_out(stdout, s) : 0; }
static int zpr_cmp_path(const void *a, const void *b) { return strcmp(a, b); }
static int zpr_sort_unique(char v[][RS_PATH], int n)
{
    int w = 0;
    if (n > 1) qsort(v, (size_t)n, RS_PATH, zpr_cmp_path);
    for (int i = 0; i < n; i++) {
        if (w && strcmp(v[i], v[w - 1]) == 0) continue;
        if (w != i) memcpy(v[w], v[i], RS_PATH);
        w++;
    }
    return w;
}
static int zpr_on_path(const char *path, void *ctx)
{
    struct zpr_acc *a = ctx;
    if (a->n >= a->cap) return ovf(a->n + 1, (size_t)a->cap);
    if (ovf(snprintf(a->v[a->n], RS_PATH, "%s", path), RS_PATH)) return 2;
    a->n++; return 0;
}
static int zpr_hits(char v[][RS_PATH], int n, const char *src)
{ int c = 0; for (int i = 0; i < n; i++) if (strcmp(v[i], src) == 0) c++; return c; }
static int zpr_in_group(const char *group, const char *src)
{
    for (const char *p = group; *p; ) {
        while (*p == ' ') p++;
        if (!*p) break;
        const char *e = p; while (*e && *e != ' ') e++;
        if ((size_t)(e - p) == strlen(src) && memcmp(p, src, (size_t)(e - p)) == 0) return 1;
        p = e;
    }
    return 0;
}
static int zpr_excluded(const char *src)
{
    for (size_t i = 0; i < sizeof k_zpr_groups / sizeof k_zpr_groups[0]; i++)
        if (zpr_in_group(k_zpr_groups[i], src)) return 1;
    for (size_t i = 0; i < sizeof k_zpr_optional / sizeof k_zpr_optional[0]; i++)
        if (strcmp(k_zpr_optional[i], src) == 0) return 1;
    return 0;
}
static int zpr_host_expected(const char *host)
{ return strncmp(host, "Linux", 5) == 0 ? 1 : 0; }
#define ZPRF "check-zcode-package-registry: FAIL — "
static int zpr_fmt_exact(char *b, size_t cap, const char *src, int count)
{ return ovf(snprintf(b, cap, ZPRF "%s appears %d times in LIB_SRCS", src, count), cap); }
static int zpr_fmt_host(char *b, size_t cap, const char *opt, int count, int expected, const char *host)
{ return ovf(snprintf(b, cap, ZPRF "host-optional %s appears %d times in LIB_SRCS (expected %d on %s). Adjust the host-specific source selection in the Makefile to match this count.", opt, count, expected, host), cap); }
static int zpr_fmt_host_ok(char *b, size_t cap, const char *opt, int count)
{ return ovf(snprintf(b, cap, "zcode package registry: host-optional source count is exact: %s=%d", opt, count), cap); }
static int zpr_fmt_plat(char *b, size_t cap, int count, const char *group)
{ return ovf(snprintf(b, cap, ZPRF "platform alternative group appears %d times in LIB_SRCS (%s). Select exactly one source from this group for the target platform in the Makefile.", count, group), cap); }
static int zpr_fmt_plat_ok(char *b, size_t cap, const char *chosen)
{ return ovf(snprintf(b, cap, "zcode package registry: exactly one host alternative selected: %s", chosen), cap); }
static int zpr_fmt_codec_miss(char *b, size_t cap, const char *src)
{ return ovf(snprintf(b, cap, ZPRF "%s does not use the bounded codec cursor", src), cap); }
static int zpr_fmt_codec_priv(char *b, size_t cap)
{ return ovf(snprintf(b, cap, ZPRF "package release/recipe/lock restored a private codec"), cap); }
static int zpr_group_hits(const char *group, char mono[][RS_PATH], int n,
                         char *chosen, size_t cap)
{
    int pc = 0; chosen[0] = '\0';
    for (const char *p = group; *p; ) {
        while (*p == ' ') p++;
        if (!*p) break;
        const char *e = p; while (*e && *e != ' ') e++;
        char alt[RS_PATH];
        if (zpkg_copy(alt, sizeof alt, p, (size_t)(e - p))) return -1;
        for (int i = 0; i < n; i++)
            if (strcmp(mono[i], alt) == 0) {
                pc++;
                if (ovf(snprintf(chosen, cap, "%s", alt), cap)) return -1;
            }
        p = e;
    }
    return pc;
}
/* Owned capture storage: delimit only for regex evaluation, restore before
 * copying a matched path or taking any bounds-refusal exit. */
static int zpr_take_match(char *text, const char *tag, regex_t *re,
                          char v[][RS_PATH], int cap, int *n)
{
    size_t tlen = tag ? strlen(tag) : 0;
    for (char *p = text; *p; ) {
        char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        if (!tlen || (len >= tlen && memcmp(p, tag, tlen) == 0)) {
            char *s = p + tlen;
            size_t slen = len - tlen;
            if (eol) *eol = '\0';
            int match = regexec(re, s, 0, NULL, 0);
            if (eol) *eol = '\n';
            if (match == 0) {
                if (*n >= cap) return ovf(*n + 1, (size_t)cap);
                if (zpkg_copy(v[*n], RS_PATH, s, slen)) return 2;
                (*n)++;
            }
        }
        p = eol ? eol + 1 : p + len;
    }
    return 0;
}
static const char k_zpr_mono_tag[] = "ZPR_MONO:";
static const char k_zpr_check[] =
    "ZCL_DEPFILE_PROFILES= ZCL_ZPR_EMIT_MONO=1 tools/scripts/zcode_registry_rederive.sh --check";
static const char k_zpr_selftest[] =
    "ZCL_DEPFILE_PROFILES= tools/scripts/zcode_registry_rederive.sh --selftest";

static int zpr_replay_capture(const char *s)
{
    size_t tlen = sizeof k_zpr_mono_tag - 1;
    for (const char *p = s; *p; ) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        if (len < tlen || memcmp(p, k_zpr_mono_tag, tlen) != 0) {
            if ((len && fwrite(p, 1, len, stdout) != len)
                || fputc('\n', stdout) == EOF)
                return die("z23-lint: write failed\n", "");
        }
        p = eol ? eol + 1 : p + len;
    }
    return 0;
}

static int zpr_run_selftest(const char *cmd)
{
    static char st_cap[ZCAP];
    int code = 0;
    if (capture_cmd(cmd, st_cap, sizeof st_cap, &code) || zpr_replay_capture(st_cap))
        return 2;
    return code != 0;
}

static int zpr_run_serial(char *cap, size_t capn)
{
    int code = 0;
    if (capture_cmd(k_zpr_check, cap, capn, &code) || zpr_replay_capture(cap))
        return 2;
    if (code != 0)
        return 1;
    return zpr_run_selftest(k_zpr_selftest);
}

#if !defined(_WIN32)
static const char k_zpr_st_capture[] =
    "ZCL_DEPFILE_PROFILES= tools/scripts/zcode_registry_rederive.sh --selftest 2>&1";
static const char *const k_zpr_tools[] = {
    "build/bin/zcode-package-registry-check", "build/bin/jsonq"
};
struct zpr_shared {
    int capture_rc, code;
    char cap[ZCAP];
};

static bool zpr_parallel_ok(void)
{
    const char *s = getenv("ZCL_LINT_JOBS");
    char *end;
    long jobs;
    if (!s || !s[0])
        return true;
    errno = 0;
    jobs = strtol(s, &end, 10);
    return !errno && !*end && jobs >= 3 && jobs <= 128;
}

static bool zpr_file_unchanged(const char *path, const struct stat *before,
                               int64_t started)
{
    struct stat after;
    return before->st_ino && (int64_t)before->st_mtime < started
        && stat(path, &after) == 0 && before->st_dev == after.st_dev
        && before->st_ino == after.st_ino && before->st_mode == after.st_mode
        && before->st_size == after.st_size && before->st_mtime == after.st_mtime;
}

static bool zpr_tools_unchanged(const struct stat before[2], int64_t started)
{
    for (size_t i = 0; i < 2; i++)
        if (!zpr_file_unchanged(k_zpr_tools[i], &before[i], started))
            return false;
    return true;
}

static int zpr_parallel_result(const char *cap, int check_rc,
                               int check_code, int wait_rc,
                               const struct zpr_shared *st,
                               const struct stat before[2], int64_t started)
{
    if (check_rc)
        return 2;
    if (zpr_replay_capture(cap))
        return 2;
    if (check_code != 0)
        return 1;
    if (wait_rc)
        return 2;
    if (!zpr_tools_unchanged(before, started))
        return zpr_run_selftest(k_zpr_selftest);
    if (st->capture_rc || zpr_replay_capture(st->cap))
        return 2;
    return st->code != 0;
}

static int zpr_run_rederive(char *cap, size_t capn)
{
    struct stat before[2] = {{0}};
    struct zpr_shared *st;
    int64_t started;
    pid_t pid;
    int check_code = 0, check_rc, wait_rc, rc;
    if (!zpr_parallel_ok())
        return zpr_run_serial(cap, capn);
    st = mmap(NULL, sizeof *st, PROT_READ | PROT_WRITE,
              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED)
        return zpr_run_serial(cap, capn);
    for (size_t i = 0; i < 2; i++)
        (void)stat(k_zpr_tools[i], &before[i]);
    started = clock_now_wall_ms() / 1000;
    if (fflush(NULL) != 0) {
        (void)munmap(st, sizeof *st);
        return zpr_run_serial(cap, capn);
    }
    pid = fork();
    if (pid < 0) {
        (void)munmap(st, sizeof *st);
        return zpr_run_serial(cap, capn);
    }
    if (pid == 0) {
        st->capture_rc = capture_cmd(k_zpr_st_capture, st->cap,
                                     sizeof st->cap, &st->code);
        _exit(0);
    }
    check_rc = capture_cmd(k_zpr_check, cap, capn, &check_code);
    wait_rc = lint_narrow_wait_pid(pid, "zcode registry selftest");
    rc = zpr_parallel_result(cap, check_rc, check_code, wait_rc,
                             st, before, started);
    (void)munmap(st, sizeof *st);
    return rc;
}
#else
static int zpr_run_rederive(char *cap, size_t capn)
{
    return zpr_run_serial(cap, capn);
}
#endif
static int zpr_run_pkg_sources(char pkg_src[][RS_PATH], int *ns)
{
    struct zpkg_row rows[ZPKG_MAX]; int nr = 0;
    if (zpkg_load_rows(rows, ZPKG_MAX, &nr)) return 2;
    char dirs[ZPKG_MAX][RS_PATH];
    int nd = 0;
    for (int i = 0; i < nr; i++) {
        if (nd >= ZPKG_MAX) return ovf(nd + 1, (size_t)ZPKG_MAX);
        memcpy(dirs[nd++], rows[i].dir, RS_PATH);
    }
    nd = zpr_sort_unique(dirs, nd);
    char lscmd[8192], q[RS_PATH + 16], pat[RS_PATH + 16];
    int k = snprintf(lscmd, sizeof lscmd, "git ls-files -z --");
    if (ovf(k, sizeof lscmd)) return 2;
    size_t used = (size_t)k;
    for (int i = 0; i < nd; i++) {
        if (ovf(snprintf(pat, sizeof pat, "%s/src/*.c", dirs[i]), sizeof pat)
            || sh_single_quote(pat, q, sizeof q))
            return 2;
        k = snprintf(lscmd + used, sizeof lscmd - used, " %s", q);
        if (ovf(k, sizeof lscmd - used)) return 2;
        used += (size_t)k;
    }
    struct zpr_acc acc = { .v = pkg_src, .cap = ZSRC_MAX };
    if (each_zpath(lscmd, zpr_on_path, &acc)) return 2;
    *ns = zpr_sort_unique(pkg_src, acc.n);
    return 0;
}
static int zpr_parse_monolith_sources(char *cap, char mono[][RS_PATH], int *nm)
{
    regex_t re;
    int err = reg_fail(&re, regcomp(&re,
        "^(core|engine|contexts|cognition|platform)/.*/src/.*\\.c$", REG_EXTENDED));
    if (err) return err;
    *nm = 0;
    int rc = zpr_take_match(cap, k_zpr_mono_tag, &re, mono, ZMONO_MAX, nm);
    regfree(&re);
    return rc;
}
static int zpr_run_reject_empty(int ns, int nm)
{
    if (ns == 0 || nm == 0)
        return fputs(ZPRF "empty package or monolith source projection\n", stderr) < 0
                   ? die("z23-lint: write failed\n", "") : 1;
    return 0;
}
static int zpr_run_exact_once(char pkg_src[][RS_PATH], int ns, char mono[][RS_PATH], int nm)
{
    char msg[1024];
    for (int i = 0; i < ns; i++) {
        int count = zpr_excluded(pkg_src[i]) ? 1 : zpr_hits(mono, nm, pkg_src[i]);
        if (count != 1)
            return zpr_fmt_exact(msg, sizeof msg, pkg_src[i], count) || zpr_out(stderr, msg) ? 2 : 1;
    }
    return 0;
}
static int zpr_run_host_optional(char mono[][RS_PATH], int nm)
{
    char msg[1024];
    char host[64] = "";
    lint_host_info u;
    if (lint_host_read(&u) == 0 && ovf(snprintf(host, sizeof host, "%s", u.sysname), sizeof host))
        return 2;
    for (size_t i = 0; i < sizeof k_zpr_optional / sizeof k_zpr_optional[0]; i++) {
        int count = zpr_hits(mono, nm, k_zpr_optional[i]), expected = zpr_host_expected(host);
        if (count != expected)
            return zpr_fmt_host(msg, sizeof msg, k_zpr_optional[i], count, expected, host)
                       || zpr_out(stderr, msg) ? 2 : 1;
        if (zpr_fmt_host_ok(msg, sizeof msg, k_zpr_optional[i], count) || zpr_out(stdout, msg))
            return 2;
    }
    return 0;
}
static int zpr_run_plat_groups(char mono[][RS_PATH], int nm)
{
    char msg[1024];
    for (size_t i = 0; i < sizeof k_zpr_groups / sizeof k_zpr_groups[0]; i++) {
        char chosen[RS_PATH];
        int pc = zpr_group_hits(k_zpr_groups[i], mono, nm, chosen, sizeof chosen);
        if (pc < 0) return 2;
        if (pc != 1)
            return zpr_fmt_plat(msg, sizeof msg, pc, k_zpr_groups[i]) || zpr_out(stderr, msg) ? 2 : 1;
        if (zpr_fmt_plat_ok(msg, sizeof msg, chosen) || zpr_out(stdout, msg)) return 2;
    }
    return 0;
}
static int zpr_run_codec_cursor(char *cap)
{
    char msg[1024];
    int code = 0;
    for (size_t i = 0; i < sizeof k_zpr_codec / sizeof k_zpr_codec[0]; i++) {
        char qs[RS_PATH + 8], cmd[1024];
        if (sh_single_quote(k_zpr_codec[i], qs, sizeof qs)
            || ovf(snprintf(cmd, sizeof cmd, "git grep -q '#include \"codec/cursor.h\"' -- %s", qs),
                   sizeof cmd) || capture_cmd(cmd, cap, 64, &code))
            return 2;
        if (code != 0)
            return zpr_fmt_codec_miss(msg, sizeof msg, k_zpr_codec[i]) || zpr_out(stderr, msg) ? 2 : 1;
    }
    return 0;
}
static int zpr_check_codec_priv(const char *cmd, char *cap, size_t capn)
{
    char msg[1024];
    int code = 0;
    if (capture_cmd(cmd, cap, capn, &code)) return 2;
    if (code == 0)
        return zpr_replay(cap) || zpr_fmt_codec_priv(msg, sizeof msg) || zpr_out(stderr, msg) ? 2 : 1;
    if (code == 1) return 0;
    if (ovf(snprintf(msg, sizeof msg,
                    ZPRF "private-codec scan failed (git grep exit %d)", code), sizeof msg))
        return 2;
    return die("%s\n", msg);
}
static int zpr_run_codec_priv(char *cap, size_t capn)
{
    char q0[RS_PATH + 8], q1[RS_PATH + 8], q2[RS_PATH + 8], gcmd[2048];
    if (sh_single_quote(k_zpr_codec[0], q0, sizeof q0)
        || sh_single_quote(k_zpr_codec[1], q1, sizeof q1)
        || sh_single_quote(k_zpr_codec[2], q2, sizeof q2)
        || ovf(snprintf(gcmd, sizeof gcmd,
                        "git grep -n -E 'vcs_(wr|rd)_u(16|32|64)le|#include \"vcs_priv.h\"' -- %s %s %s",
                        q0, q1, q2), sizeof gcmd))
        return 2;
    return zpr_check_codec_priv(gcmd, cap, capn);
}
static int zpr_run_success(int ns)
{
    if (printf("zcode package registry: %d authoritative package sources occur exactly once in monolith LIB_SRCS\n", ns) < 0
        || fputs("zcode package registry: exactly one host sandbox implementation is selected\n", stdout) < 0
        || fputs("zcode package registry: release, recipe and lock wires use codec/cursor.h exclusively\n", stdout) < 0)
        return die("z23-lint: write failed\n", "");
    return 0;
}
static int zpr_prefix(const char *path, const char *prefix)
{
    return strncmp(path, prefix, strlen(prefix)) == 0;
}

/* zpr_suffix body lives in the shared narrowing hooks
 * (lint_narrow_hook.h), alongside the zpr relevant and wait shapes. */
static int zpr_suffix(const char *path, const char *suffix)
{
    return lint_narrow_suffix(path, suffix);
}

static int zpr_source_relevant(const char *path)
{
    return zpr_prefix(path, "core/") || zpr_prefix(path, "contexts/commons/") ||
           zpr_prefix(path, "contexts/explorer/") ||
           zpr_prefix(path, "engine/composition/") ||
           zpr_prefix(path, "platform/") || zpr_prefix(path, "vendor/") ||
           zpr_prefix(path, "tools/dev/") || zpr_prefix(path, "tools/zcode") ||
           zpr_prefix(path, "tools/scripts/zcode") ||
           zpr_prefix(path, "tools/lint/lintc/");
}

static int zpr_build_relevant(const char *path)
{
    const char *base = strrchr(path, '/');
    size_t n = strlen(path);
    base = base ? base + 1 : path;
    return (n >= 2 && path[n - 2] == '.' && path[n - 1] == 'h') ||
           zpr_suffix(path, ".def") || zpr_suffix(path, ".inc") ||
           zpr_suffix(path, ".mk") || strcmp(base, "Makefile") == 0;
}

static int zpr_either_relevant(const char *path)
{
    return zpr_source_relevant(path) || zpr_build_relevant(path);
}

static int zpr_relevant(const struct lint_changed *ch)
{
    return lint_narrow_relevant(ch, zpr_either_relevant);
}

static int zpr_run_parallel_sources(char *cap, size_t capn,
                                    char mono[][RS_PATH], int *nm)
{
    int rc = zpr_run_rederive(cap, capn);
    return rc ? rc : zpr_parse_monolith_sources(cap, mono, nm);
}

int check_zcode_package_registry_run(int argc, char **argv)
{
    struct lint_changed ch;
    if (lint_changed_bind(&argc, &argv, &ch) != 0)
        return 2;
    if (!zpr_relevant(&ch)) {
        lint_changed_free(&ch);
        return lint_examined_print(0, 0) < 0 ? 2 : 0;
    }
    lint_changed_free(&ch);
    char root[4096];
    if (cic_repo_root(root, sizeof root) || chdir(root) != 0)
        return die("z23-lint: cannot scan %s\n", root);
    LINT_ARRAY(cap, char, ZLIST);
    int rc;
    LINT_ARRAY(pkg_src, char, ZSRC_MAX, [RS_PATH]);
    LINT_ARRAY(mono, char, ZMONO_MAX, [RS_PATH]);
    int ns = 0, nm = 0;
    if ((rc = zpr_run_pkg_sources(pkg_src, &ns))) return rc;
    if ((rc = zpr_run_parallel_sources(cap, ZLIST, mono, &nm))) return rc;
    if ((rc = zpr_run_reject_empty(ns, nm))) return rc;
    if ((rc = zpr_run_exact_once(pkg_src, ns, mono, nm))) return rc;
    if ((rc = zpr_run_host_optional(mono, nm))) return rc;
    if ((rc = zpr_run_plat_groups(mono, nm))) return rc;
    if ((rc = zpr_run_codec_cursor(cap))) return rc;
    if ((rc = zpr_run_codec_priv(cap, ZLIST))) return rc;
    return zpr_run_success(ns);
}

static int zpr_st_exact_msgs(char *msg, size_t cap, int *bad)
{
    *bad |= zpr_fmt_exact(msg, cap, "a.c", 0) || strcmp(msg, ZPRF "a.c appears 0 times in LIB_SRCS");
    *bad |= zpr_fmt_exact(msg, cap, "a.c", 2) || strcmp(msg, ZPRF "a.c appears 2 times in LIB_SRCS");
    return 0;
}
static int zpr_st_group_hits(char *msg, size_t mcap, char *chosen, size_t ccap,
                             char mono[][RS_PATH], int *bad)
{
    if (ovf(snprintf(mono[0], RS_PATH, "%s",
                     "platform/modules/platform/src/os_sandbox_linux.c"), RS_PATH)
        || ovf(snprintf(mono[1], RS_PATH, "%s",
                        "platform/modules/platform/src/os_sandbox_stub.c"), RS_PATH))
        return 2;
    int pc = zpr_group_hits(k_zpr_groups[0], mono, 1, chosen, ccap);
    *bad |= pc != 1 || strcmp(chosen, "platform/modules/platform/src/os_sandbox_linux.c");
    pc = zpr_group_hits(k_zpr_groups[0], mono, 0, chosen, ccap);
    *bad |= pc != 0 || zpr_fmt_plat(msg, mcap, 0, k_zpr_groups[0])
        || !strstr(msg, "appears 0 times in LIB_SRCS");
    pc = zpr_group_hits(k_zpr_groups[0], mono, 2, chosen, ccap);
    *bad |= pc != 2 || zpr_fmt_plat(msg, mcap, 2, k_zpr_groups[0])
        || !strstr(msg, "appears 2 times in LIB_SRCS") || !strstr(msg, k_zpr_groups[0]);
    return 0;
}
static int zpr_st_host(char *msg, size_t mcap, char *ok, size_t ocap, int *bad)
{
    *bad |= zpr_host_expected("Linux") != 1 || zpr_host_expected("Linuxfoo") != 1
        || zpr_host_expected("Darwin") != 0;
    *bad |= zpr_fmt_host_ok(ok, ocap, k_zpr_optional[0], 1)
        || strcmp(ok, "zcode package registry: host-optional source count is exact: platform/modules/platform/src/os_sandbox_package_linux.c=1");
    *bad |= zpr_fmt_host(msg, mcap, k_zpr_optional[0], 0, 1, "Linux")
        || !strstr(msg, "expected 1 on Linux");
    return 0;
}
static int zpr_st_codec(char *msg, size_t mcap, int *bad)
{
    *bad |= zpr_fmt_codec_miss(msg, mcap, k_zpr_codec[0])
        || strcmp(msg, ZPRF "contexts/commons/modules/vcs/src/package_release.c does not use the bounded codec cursor");
    *bad |= zpr_fmt_codec_priv(msg, mcap)
        || strcmp(msg, ZPRF "package release/recipe/lock restored a private codec");
    return 0;
}
static int zpr_st_codec_scan(int *bad)
{
    const struct { const char *cmd; size_t cap; int want; } cases[] = {
        {"exit 1", 64, 0},
        {"printf 'private codec fixture\\n'; exit 0", 64, 1},
        {"exit 2", 64, 2},
        {"exit 127", 64, 2},
        {"printf 'overflow'; exit 1", 4, 2},
    };
    char output[64];
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        int rc = zpr_check_codec_priv(cases[i].cmd, output, cases[i].cap);
        if (rc != cases[i].want) {
            fprintf(stderr, "private-codec scan fixture %zu: got %d, expected %d\n",
                    i, rc, cases[i].want);
            *bad = 1;
        }
    }
    return 0;
}
static int zpr_st_excluded_hits(char mono[][RS_PATH], int *bad)
{
    *bad |= !zpr_excluded("platform/modules/platform/src/os_sandbox_linux.c")
        || !zpr_excluded(k_zpr_optional[0]) || zpr_excluded("platform/modules/base/src/log_level.c");
    if (ovf(snprintf(mono[0], RS_PATH, "%s", "ok.c"), RS_PATH)) return 2;
    *bad |= zpr_hits(mono, 1, "ok.c") != 1;
    return 0;
}
static int zpr_st_long_diagnostic(regex_t *re, int *bad)
{
    char text[RS_PATH * 3] = {0}, original[sizeof text], paths[2][RS_PATH];
    static const char valid[] = "engine/models/src/device_pairing.c";
    memset(text, 'x', RS_PATH * 2);
    text[RS_PATH * 2] = '\n';
    memcpy(text + RS_PATH * 2 + 1, valid, sizeof valid - 1);
    text[RS_PATH * 2 + sizeof valid] = '\n';
    memcpy(original, text, sizeof text);
    int n = 0;
    int rc = zpr_take_match(text, NULL, re, paths, 2, &n);
    *bad |= rc != 0 || n != 1;
    if (n == 1) *bad |= strcmp(paths[0], valid) != 0;
    *bad |= memcmp(text, original, sizeof text) != 0;
    return 0;
}
static int zpr_st_matching_bounds(regex_t *re, int *bad)
{
    char text[RS_PATH + 64] = {0}, original[sizeof text], paths[1][RS_PATH];
    static const char prefix[] = "engine/example/src/";
    memcpy(text, prefix, sizeof prefix - 1);
    memset(text + sizeof prefix - 1, 'a', RS_PATH);
    memcpy(text + sizeof prefix - 1 + RS_PATH, ".c\n", 4);
    memcpy(original, text, sizeof text);
    int n = 0;
    *bad |= zpr_take_match(text, NULL, re, paths, 1, &n) != 2 || n != 0;
    *bad |= memcmp(text, original, sizeof text) != 0;
    static const char two[] = "engine/a/src/a.c\nengine/a/src/b.c\n";
    memset(text, 0, sizeof text);
    memcpy(text, two, sizeof two);
    memcpy(original, text, sizeof text);
    n = 0;
    *bad |= zpr_take_match(text, NULL, re, paths, 1, &n) != 2 || n != 1;
    *bad |= memcmp(text, original, sizeof text) != 0;
    return 0;
}
static int zpr_st_tagged_lines(regex_t *re, int *bad)
{
    char text[] = "core/a/src/untagged.c\nZPR_MONO:vendor/x.c\n"
                  "ZPR_MONO:engine/a/src/a.c\nregistry: CLEAN\n";
    char original[sizeof text], paths[2][RS_PATH];
    memcpy(original, text, sizeof text);
    int n = 0;
    *bad |= zpr_take_match(text, k_zpr_mono_tag, re, paths, 2, &n) != 0 || n != 1;
    if (n == 1) *bad |= strcmp(paths[0], "engine/a/src/a.c") != 0;
    *bad |= memcmp(text, original, sizeof text) != 0;
    char untagged[] = "core/a/src/untagged.c\nregistry: CLEAN\n";
    n = 0;
    *bad |= zpr_take_match(untagged, k_zpr_mono_tag, re, paths, 2, &n) != 0 || n != 0;
    return 0;
}
static int zpr_st_captured_lines(int *bad)
{
    regex_t re;
    int error = reg_fail(&re, regcomp(&re,
        "^(core|engine|contexts|cognition|platform)/.*/src/.*\\.c$", REG_EXTENDED));
    if (error) return error;
    int rc = zpr_st_long_diagnostic(&re, bad);
    if (!rc) rc = zpr_st_matching_bounds(&re, bad);
    if (!rc) rc = zpr_st_tagged_lines(&re, bad);
    regfree(&re);
    return rc;
}
static int zpr_st_relevant(void)
{
    char *doc_paths[] = { "docs/README.md" };
    struct lint_changed docs = { doc_paths, 1, 1 };
    char *core_path[] = { "core/modules/crypto/src/sha256.c" };
    struct lint_changed core = { core_path, 1, 1 };
    char *explorer_path[] = { "contexts/explorer/modules/presentation/src/presentation.c" };
    struct lint_changed explorer = { explorer_path, 1, 1 };
    char *package_path[] = { "contexts/commons/packages/zb32/zcode-package.json" };
    struct lint_changed package = { package_path, 1, 1 };
    char *platform_path[] = { "platform/modules/json/src/json.c" };
    struct lint_changed platform = { platform_path, 1, 1 };
    char *tool_path[] = { "tools/dev/jsonq.c" };
    struct lint_changed tool = { tool_path, 1, 1 };
    char *gate_path[] = { "tools/lint/lintc/gate_zcode_packages.c" };
    struct lint_changed gate = { gate_path, 1, 1 };
    char *header_path[] = { "platform/modules/json/include/json/json.h" };
    struct lint_changed header = { header_path, 1, 1 };
    struct lint_changed empty = { NULL, 0, 1 };
    if (zpr_relevant(&docs) || zpr_relevant(&empty) ||
        !zpr_relevant(&core) || !zpr_relevant(&explorer) ||
        !zpr_relevant(&package) || !zpr_relevant(&platform) ||
        !zpr_relevant(&tool) || !zpr_relevant(&gate) || !zpr_relevant(&header)) {
        fputs("check_zcode_package_registry selftest: changed-input relevance mismatch\n", stderr);
        return 1;
    }
    return 0;
}

int check_zcode_package_registry_selftest(void)
{
    char msg[512], ok[512], chosen[RS_PATH], mono[4][RS_PATH];
    int bad = 0;
    if (zpr_st_exact_msgs(msg, sizeof msg, &bad)) return 2;
    if (zpr_st_group_hits(msg, sizeof msg, chosen, sizeof chosen, mono, &bad)) return 2;
    if (zpr_st_host(msg, sizeof msg, ok, sizeof ok, &bad)) return 2;
    if (zpr_st_codec(msg, sizeof msg, &bad)) return 2;
    if (zpr_st_codec_scan(&bad)) return 2;
    if (zpr_st_excluded_hits(mono, &bad)) return 2;
    if (zpr_st_captured_lines(&bad)) return 2;
    if (zpr_st_relevant()) return 2;
    return st_ok(bad, "check_zcode_package_registry selftest: OK\n");
}

static int zps_flag_add(struct zps_compile_flags *flags, const char *arg)
{
    if (!arg || !arg[0]) return 0;
    if (flags->count >= ZPS_FLAGS_MAX) return ovf((int)flags->count + 1, ZPS_FLAGS_MAX);
    flags->argv[flags->count++] = arg;
    return 0;
}

static int zps_platform_flags(struct zps_compile_flags *flags)
{
    const struct platform_toolchain_commons_gc *gc = platform_toolchain_commons_gc();
    if (!gc || !platform_toolchain_commons_architecture_flag(
            flags->architecture, sizeof flags->architecture) ||
        !platform_toolchain_commons_deployment_flag(flags->deployment, sizeof flags->deployment))
        return die("z23-lint: native Commons compile target unavailable\n", "");
    char *save = NULL;
    for (char *arg = strtok_r(flags->architecture, " \t", &save); arg;
         arg = strtok_r(NULL, " \t", &save))
        if (zps_flag_add(flags, arg)) return 2;
    if (zps_flag_add(flags, flags->deployment) ||
        zps_flag_add(flags, platform_toolchain_commons_feature_macros())) return 2;
    for (size_t i = 0; i < gc->compile_count; i++)
        if (zps_flag_add(flags, gc->compile_flags[i])) return 2;
    return 0;
}

/* Object compilation operands only. Receipt policy/sanitizer metadata is not
 * executable flags, and source literals are never scraped or shell-evaluated. */
static int zps_quick_flags(struct zps_compile_flags *flags)
{
    memset(flags, 0, sizeof *flags);
    static const char *const fixed[] = {
        "-std=c23", "-O1", "-fno-omit-frame-pointer", "-D_POSIX_C_SOURCE=200809L", "-c",
    };
    for (size_t i = 0; i < sizeof fixed / sizeof fixed[0]; i++)
        if (zps_flag_add(flags, fixed[i])) return 2;
    return zps_platform_flags(flags);
}
static int zps_take_dep_name(const char *line, const struct zpkg_row *rows, int nr,
                             char out[][RS_PATH], int cap, int *n)
{
    const char *np = strstr(line, "\"name\"");
    if (!np) return 0;
    const char *c = np + 6;
    while (*c == ' ' || *c == '\t') c++;
    if (*c == ':') {
        const char *z = strstr(line, "\"zclassic23/");
        const char *ze = z ? strchr(z + 1, '"') : NULL;
        if (z && ze) {
            char dep[RS_NAME];
            if (zpkg_copy(dep, sizeof dep, z + 1, (size_t)(ze - z - 1))) return 2;
            const char *dir = zpkg_dir_of(rows, nr, dep);
            if (*n >= cap) return ovf(*n + 1, (size_t)cap);
            if (ovf(snprintf(out[*n], RS_PATH, dir[0] ? "-I%s/include" : "MISSINGDEP:%s",
                             dir[0] ? dir : dep), RS_PATH))
                return 2;
            (*n)++;
        }
    }
    return 0;
}
static int zps_dep_includes(const char *text, const struct zpkg_row *rows, int nr,
                            char out[][RS_PATH], int cap, int *n)
{
    *n = 0; int in_deps = 0;
    for (const char *p = text; *p; ) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[4096];
        if (zpkg_copy(line, sizeof line, p, len)) return 2;
        if (strstr(line, "\"dependencies\"")) in_deps = 1;
        if (in_deps && strchr(line, ']')) in_deps = 0;
        if (in_deps) {
            int rc = zps_take_dep_name(line, rows, nr, out, cap, n);
            if (rc) return rc;
        }
        p = eol ? eol + 1 : p + len;
    }
    return 0;
}
static int zps_filter_sources(const char *dir, const char *man, const char *const *files,
                              int nf, char out[][RS_PATH], int cap, int *n)
{
    int subset = strstr(man, "\"files\"") != NULL; *n = 0; size_t dl = strlen(dir);
    for (int i = 0; i < nf; i++) {
        const char *f = files[i];
        if (subset) {
            char needle[RS_PATH + 2];
            if (strncmp(f, dir, dl) != 0 || f[dl] != '/') continue;
            if (ovf(snprintf(needle, sizeof needle, "\"%s\"", f + dl + 1), sizeof needle))
                return 2;
            if (!strstr(man, needle)) continue;
        }
        if (*n >= cap) return ovf(*n + 1, (size_t)cap);
        if (ovf(snprintf(out[*n], RS_PATH, "%s", f), RS_PATH)) return 2;
        (*n)++;
    }
    return 0;
}
static int zps_take_c_file(const char *dir, const char *sub, const char *nm,
                           int subset, const char *man,
                           char out[][RS_PATH], int cap, int *n)
{
    char rel[RS_PATH], full[RS_PATH], needle[RS_PATH + 2];
    if (ovf(snprintf(rel, sizeof rel, "%s/%s", sub, nm), sizeof rel)
        || ovf(snprintf(full, sizeof full, "%s/%s", dir, rel), sizeof full)
        || ovf(snprintf(needle, sizeof needle, "\"%s\"", rel), sizeof needle))
        return 2;
    if (!(subset && !strstr(man, needle))) {
        if (*n >= cap) return ovf(*n + 1, (size_t)cap);
        if (ovf(snprintf(out[*n], RS_PATH, "%s", full), RS_PATH)) return 2;
        (*n)++;
    }
    return 0;
}
static int zps_scan_sub(const char *dir, const char *sub, int subset, const char *man,
                        char out[][RS_PATH], int cap, int *n)
{
    char path[4096];
    if (ovf(snprintf(path, sizeof path, "%s/%s", dir, sub), sizeof path)) return 2;
    struct dirent **names = NULL;
    int nd = scandir(path, &names, NULL, alphasort);
    if (nd < 0) return errno == ENOENT ? 0 : die("z23-lint: cannot scan %s\n", path);
    int rc = 0;
    for (int i = 0; i < nd; i++) {
        const char *nm = names[i]->d_name;
        size_t nl = strlen(nm);
        if (rc == 0 && nm[0] != '.' && nl > 2 && nm[nl - 2] == '.' && nm[nl - 1] == 'c')
            rc = zps_take_c_file(dir, sub, nm, subset, man, out, cap, n);
        free(names[i]);
    }
    free(names);
    return rc;
}
static int zps_pkg_sources(const char *dir, const char *man, char out[][RS_PATH], int cap, int *n)
{
    int subset = strstr(man, "\"files\"") != NULL, rc;
    *n = 0; rc = zps_scan_sub(dir, "src", subset, man, out, cap, n);
    return rc ? rc : zps_scan_sub(dir, "tests", subset, man, out, cap, n);
}
static int zps_print_errors(const char *errp)
{
    FILE *f = fopen(errp, "r");
    if (!f) return 0;
    char *line = NULL; size_t cap = 0; ssize_t n; int shown = 0, rc = 0;
    while ((n = getline(&line, &cap, f)) >= 0) {
        if (n > 0 && line[n - 1] == '\n') line[n - 1] = '\0';
        if (strstr(line, "error:") && printf("      %s\n", line) < 0)
            { rc = die("z23-lint: write failed\n", ""); break; }
        if (strstr(line, "error:") && ++shown >= 3) break;
    }
    return fin(f, line, errp, rc);
}
static int zps_exec(const char *const argv[], const char *errp, int *code)
{
    char *dump = zcl_malloc(ZCAP, "lint.package.compiler_diagnostics");
    if (!dump) return die("z23-lint: compiler diagnostic allocation failed\n", "");
    struct zcl_spawn_binary_observation ob = {0};
    struct zcl_result result = zcl_spawn_capture_binary_merged(argv, dump, ZCAP, 60000, &ob);
    /* The capture Result is success-only; a fully observed nonzero compiler
     * exit is a genuine refusal, not a missing observation. */
    if ((!result.ok && ob.exit_code == 0) || ob.exit_code < 0 ||
        !ob.exit_observed || !ob.eof || ob.overflow || ob.timed_out) {
        free(dump);
        return die("z23-lint: compiler observation incomplete\n", "");
    }
    FILE *file = fopen(errp, "wb");
    if (!file) { free(dump); return die("z23-lint: cannot open %s\n", errp); }
    int failed = fwrite(dump, 1, ob.output_len, file) != ob.output_len;
    if (fclose(file) != 0) failed = 1;
    free(dump);
    if (failed) return die("z23-lint: compiler diagnostic write failed: %s\n", errp);
    *code = ob.exit_code;
    return 0;
}

static int zps_cc(const char *cc, const struct zps_compile_flags *flags,
                  char incs[][RS_PATH], int ni,
                  const char *src, const char *obj, const char *errp, int *code)
{
    if (ni < 0 || ni > ZINC_MAX || flags->count > ZPS_FLAGS_MAX) return 2;
    char command[4096], *compiler[LINT_CC_MAX_ARGS];
    size_t n = 0;
    if (ovf(snprintf(command, sizeof command, "%s", cc), sizeof command) ||
        lint_parse_compiler_argv(command, compiler, &n))
        return die("z23-lint: unsupported package compiler command\n", "");
    const char *argv[LINT_CC_MAX_ARGS + ZPS_FLAGS_MAX + ZINC_MAX + 4];
    for (size_t i = 0; i < n; i++) argv[i] = compiler[i];
    for (size_t i = 0; i < flags->count; i++) argv[n++] = flags->argv[i];
    for (int i = 0; i < ni; i++) argv[n++] = incs[i];
    argv[n++] = src;
    argv[n++] = "-o";
    argv[n++] = obj;
    argv[n] = NULL;
    return zps_exec(argv, errp, code);
}
static int zps_collect_dep_incs(const char *name, char deps[][RS_PATH], int nd,
                                char incs[][RS_PATH], int *ni)
{
    int missing = 0;
    for (int i = 0; i < nd; i++) {
        if (strncmp(deps[i], "MISSINGDEP:", 11) == 0) {
            if (printf("  %s: declares dependency %s, which is not in %s\n",
                       name, deps[i] + 11, k_zpkg_defs_join) < 0)
                return die("z23-lint: write failed\n", "");
            missing = 1; continue;
        }
        if (!deps[i][0]) continue;
        if (*ni >= ZINC_MAX) return ovf(*ni + 1, (size_t)ZINC_MAX);
        memcpy(incs[(*ni)++], deps[i], RS_PATH);
    }
    return missing ? 1 : 0;
}
static int zps_compile_each_src(const char *name, const char *cc, const struct zps_compile_flags *flags,
                                char incs[][RS_PATH], int ni,
                                char srcs[][RS_PATH], int ns,
                                const char *obj, const char *errp, int *compiled)
{
    int fail = 0;
    for (int i = 0; i < ns; i++) {
        int code = 0;
        (*compiled)++;
        int rc = zps_cc(cc, flags, incs, ni, srcs[i], obj, errp, &code);
        if (rc) return rc;
        if (code != 0) {
            if (printf("  %s: %s does not compile from its declared dependencies\n", name, srcs[i]) < 0)
                return die("z23-lint: write failed\n", "");
            if ((rc = zps_print_errors(errp))) return rc;
            fail = 1;
        }
    }
    return fail;
}
static int zps_compile_package(const char *name, const char *dir, const char *cc,
                               const struct zps_compile_flags *flags, const struct zpkg_row *rows, int nr,
                               const char *work, int *compiled)
{
    char man[RS_PATH];
    if (ovf(snprintf(man, sizeof man, "%s/zcode-package.json", dir), sizeof man)) return 2;
    if (access(man, R_OK) != 0)
        return printf("  %s: no manifest at %s\n", name, man) < 0 ? die("z23-lint: write failed\n", "") : 1;
    char text[ZSLURP], incs[ZINC_MAX][RS_PATH], deps[ZINC_MAX][RS_PATH];
    int rc = zpkg_slurp_path(man, text, sizeof text), ni = 1, nd = 0;
    if (rc || ovf(snprintf(incs[0], RS_PATH, "-I%s/include", dir), RS_PATH)) return rc ? rc : 2;
    rc = zps_dep_includes(text, rows, nr, deps, ZINC_MAX, &nd);
    if (rc) return rc;
    rc = zps_collect_dep_incs(name, deps, nd, incs, &ni);
    if (rc) return rc;
    LINT_ARRAY(srcs, char, ZSRC_MAX, [RS_PATH]);
    int ns = 0;
    char obj[4096], errp[4096];
    if ((rc = zps_pkg_sources(dir, text, srcs, ZSRC_MAX, &ns))
        || ovf(snprintf(obj, sizeof obj, "%s/obj.o", work), sizeof obj)
        || ovf(snprintf(errp, sizeof errp, "%s/err.txt", work), sizeof errp))
        return rc ? rc : 2;
    return zps_compile_each_src(name, cc, flags, incs, ni, srcs, ns, obj, errp, compiled);
}

static int zps_run_prepare(struct zps_compile_flags *flags, struct zpkg_row *rows, int *nr,
                           const char **cc, char *tmpl, size_t tcap, char **work)
{
    char root[4096];
    if (cic_repo_root(root, sizeof root) || chdir(root) != 0) {
        fputs("FAIL: cannot reach repo root\n", stderr); return 2;
    }
    int rc = zps_quick_flags(flags);
    if (rc) return rc;
    if ((rc = zpkg_load_rows(rows, ZPKG_MAX, nr))) return rc;
    if (*nr == 0)
        return fprintf(stderr, "FAIL: no packages parsed from %s — hollow scan\n",
                       k_zpkg_defs_join) < 0 ? die("z23-lint: write failed\n", "") : 2;
    *cc = env_or("CC", "cc");
    if (ovf(snprintf(tmpl, tcap, "%s/z23-lint-zps-XXXXXX",
                     env_or("TMPDIR", "/tmp")), tcap))
        return 2;
    *work = mkdtemp(tmpl);
    if (!*work) return die("z23-lint: mkdir failed: %s\n", tmpl);
    return 0;
}
static int zps_run_compile_all(const struct zpkg_row *rows, int nr, const char *cc,
                               const struct zps_compile_flags *flags, const char *work,
                               int *compiled, int *violations)
{
    for (int i = 0; i < nr; i++) {
        int rc = zps_compile_package(rows[i].name, zpkg_dir_of(rows, nr, rows[i].name),
                                     cc, flags, rows, nr, work, compiled);
        if (rc == 2) { rap_rm_rf(work); return 2; }
        if (rc) (*violations)++;
    }
    return 0;
}
static int zps_run_report(int nr, int compiled, int violations)
{
    if (compiled == 0)
        return fprintf(stderr, "FAIL: parsed %d package(s) but compiled nothing — hollow scan\n",
                       nr) < 0 ? die("z23-lint: write failed\n", "") : 2;
    if (violations > 0) {
        if (printf("[check_zcode_package_standalone] %d package(s) cannot build from their declared dependencies\n", violations) < 0
            || fputs("[check_zcode_package_standalone] a package ships to a node that has only the packages its manifest names; move the shared code down or declare the edge\n", stdout) < 0)
            return die("z23-lint: write failed\n", "");
        return 1;
    }
    return printf("[check_zcode_package_standalone] %d package(s), %d source(s): all build from their declared dependencies\n",
                  nr, compiled) < 0 ? die("z23-lint: write failed\n", "") : 0;
}
int check_zcode_package_standalone_run(int argc, char **argv)
{
    (void)argc; (void)argv;
    struct zps_compile_flags flags;
    struct zpkg_row rows[ZPKG_MAX];
    int nr = 0, rc;
    const char *cc = NULL;
    char tmpl[4096], *work = NULL;
    if ((rc = zps_run_prepare(&flags, rows, &nr, &cc, tmpl, sizeof tmpl, &work)))
        return rc;
    int compiled = 0, violations = 0;
    if ((rc = zps_run_compile_all(rows, nr, cc, &flags, work, &compiled, &violations)))
        return rc;
    if ((rc = rap_rm_rf(work))) return rc;
    return zps_run_report(nr, compiled, violations);
}

static int zps_error_preview(const char *err, char *out, size_t cap)
{
    out[0] = '\0'; size_t used = 0; int shown = 0;
    for (const char *p = err; *p && shown < 3; ) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[1024];
        size_t n = len < sizeof line - 1 ? len : sizeof line - 1;
        memcpy(line, p, n); line[n] = '\0';
        if (strstr(line, "error:")) {
            int k = snprintf(out + used, cap - used, "      %s\n", line);
            if (ovf(k, cap - used)) return 2;
            used += (size_t)k; shown++;
        }
        p = eol ? eol + 1 : p + len;
    }
    return 0;
}

static int zps_st_parse_rows(struct zpkg_row *rows, int *nr, int *bad)
{
    const char *reg =
        "ZCODE_PACKAGE(\"zclassic23/base\", \"platform/modules/base\", 1,\n"
        "skip\n"
        "ZCODE_PACKAGE(\"zclassic23/codec\", \"platform/modules/codec\", 3,\n";
    if (zpkg_parse_rows(reg, rows, 4, nr)) return 2;
    *bad |= *nr != 2 || strcmp(rows[0].name, "zclassic23/base")
        || strcmp(rows[0].dir, "platform/modules/base")
        || strcmp(rows[1].name, "zclassic23/codec");
    return 0;
}
static int zps_st_filter_and_deps(const struct zpkg_row *rows, int nr, int *bad)
{
    const char *man_all = "{ \"dependencies\": [] }\n";
    const char *man_sub = "{ \"files\": [ \"src/keep.c\" ],\n  \"dependencies\": [\n"
        "  { \"name\": \"zclassic23/base\" },\n  { \"name\": \"zclassic23/missing\" }\n] }\n";
    const char *files[] = { "pkg/src/keep.c", "pkg/src/drop.c", "pkg/tests/t.c" };
    char out[8][RS_PATH], deps[8][RS_PATH];
    int n = 0, nd = 0;
    if (zps_filter_sources("pkg", man_all, files, 3, out, 8, &n)) return 2;
    *bad |= n != 3;
    if (zps_filter_sources("pkg", man_sub, files, 3, out, 8, &n)) return 2;
    *bad |= n != 1 || strcmp(out[0], "pkg/src/keep.c");
    if (zps_dep_includes(man_sub, rows, nr, deps, 8, &nd)) return 2;
    *bad |= nd != 2 || strcmp(deps[0], "-Iplatform/modules/base/include")
        || strcmp(deps[1], "MISSINGDEP:zclassic23/missing");
    return 0;
}
static int zps_st_message_shapes(int *bad)
{
    char msg[256];
    *bad |= ovf(snprintf(msg, sizeof msg, "  %s: no manifest at %s", "zclassic23/x",
                        "nowhere/zcode-package.json"), sizeof msg)
        || !strstr(msg, "no manifest at nowhere/zcode-package.json");
    *bad |= ovf(snprintf(msg, sizeof msg, "  %s: declares dependency %s, which is not in %s",
                        "zclassic23/codec", "zclassic23/missing", k_zpkg_defs_join), sizeof msg)
        || !strstr(msg, "declares dependency zclassic23/missing, which is not in ");
    return 0;
}
static int zps_st_write_fixtures(const char *work, char *okp, char *badp,
                                 char *obj, char *errp, size_t cap)
{
    if (ovf(snprintf(okp, cap, "%s/ok ; literal.c", work), cap)
        || ovf(snprintf(badp, cap, "%s/bad.c", work), cap)
        || ovf(snprintf(obj, cap, "%s/obj.o", work), cap)
        || ovf(snprintf(errp, cap, "%s/err.txt", work), cap)
        || csr_write(okp, "int z23_lint_zps_ok;\n") || csr_write(badp, "int {\n"))
        { rap_rm_rf(work); return 2; }
    return 0;
}
static int zps_st_native_flags(struct zps_compile_flags *flags, int *bad)
{
    if (zps_quick_flags(flags)) return 2;
    for (size_t i = 0; i < flags->count; i++)
        if (strchr(flags->argv[i], ';') || strchr(flags->argv[i], '%')) *bad = 1;
    return 0;
}

static int zps_st_compile_preview(int *bad)
{
    const char *cc = env_or("CC", "cc");
    char tmpl[4096];
    if (ovf(snprintf(tmpl, sizeof tmpl, "%s/z23-lint-zps-st-XXXXXX",
                     env_or("TMPDIR", "/tmp")), sizeof tmpl))
        return 2;
    char *work = mkdtemp(tmpl);
    if (!work) return die("z23-lint: mkdir failed: %s\n", tmpl);
    char okp[4096], badp[4096], obj[4096], errp[4096], incs[1][RS_PATH];
    incs[0][0] = '\0';
    if (zps_st_write_fixtures(work, okp, badp, obj, errp, sizeof okp))
        return 2;
    int code = 0;
    struct zps_compile_flags flags;
    if (zps_st_native_flags(&flags, bad)) { rap_rm_rf(work); return 2; }
    if (zps_cc(cc, &flags, incs, 0, okp, obj, errp, &code) || code != 0) *bad = 1;
    if (zps_cc(cc, &flags, incs, 0, badp, obj, errp, &code)) *bad = 1;
    else {
        char errb[ZSLURP], prev[2048];
        if (zpkg_slurp_path(errp, errb, sizeof errb) || zps_error_preview(errb, prev, sizeof prev))
            *bad = 1;
        else if (code == 0 || strncmp(prev, "      ", 6) || !strstr(prev, "error:"))
            *bad = 1;
    }
    rap_rm_rf(work);
    return 0;
}
int check_zcode_package_standalone_selftest(void)
{
    struct zpkg_row rows[4];
    int nr = 0, bad = 0;
    if (zps_st_parse_rows(rows, &nr, &bad)) return 2;
    if (zps_st_filter_and_deps(rows, nr, &bad)) return 2;
    if (zps_st_message_shapes(&bad)) return 2;
    if (zps_st_compile_preview(&bad)) return 2;
    return st_ok(bad, "check_zcode_package_standalone selftest: OK\n");
}
