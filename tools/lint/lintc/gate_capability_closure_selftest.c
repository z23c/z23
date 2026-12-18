/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: selftest of the capability-closure data layer. Parses nm records
 * in the GNU, Darwin and MinGW spellings, runs the real nm over compiled
 * objects (symbol-free, corrupt, batched), and loads symbol and module tables
 * from throwaway fixture trees (Windows aliases, platform overrides, sidecars).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "base/serialize_le.h"
#include "gate_capability_closure_priv.h"
#include "lintc.h"
#include "lintc_proc.h"
#include "lintc_sig.h"
#include "lintc_text.h"

static const char k_own[] = "contexts/commons/modules/vcs/src/owned.c";
static const char k_arm[] = "platform/modules/platform/src/os_sandbox_linux.c";

int ccs_say(int ok, const char *name)
{
    printf(ok ? "  selftest ok: %s\n" : "SELFTEST FAIL: %s\n", name);
    return ok ? 0 : 1;
}

static int ccs_eq(const struct ccd_map *m, const char *k, const char *v)
{
    const char *got = ccd_map_get(m, k);
    return got && strcmp(got, v) == 0;
}

static int ccs_row(const struct ccd_nm *nm, size_t i, const char *p, const char *t, const char *n)
{
    return i < nm->n && !strcmp(nm->row[i].path, p) && !strcmp(nm->row[i].type, t) && !strcmp(nm->row[i].name, n);
}

static int ccs_parse(const char *text, int strip, struct ccd_nm *nm)
{
    *nm = (struct ccd_nm){ 0 };
    return ccd_parse_nm(text, strip, nm);
}

static int ccs_parse_drive(void)
{
    struct ccd_nm a = {0};
    int ok = ccs_parse("C:/work/epoch/dialer.o:         U connect\nD:\\obj\\x.o:0000000000000000 T main\n", 0, &a) == 0;
    int f = ccs_say(ok && a.n == 2 && ccs_row(&a, 0, "C:/work/epoch/dialer.o", "U", "connect")
                    && ccs_row(&a, 1, "D:\\obj\\x.o", "T", "main"),
                    "H: Windows drive-letter nm records keep the whole object path");
    ccd_nm_free(&a);
    return f;
}

static int ccs_parse_tokens(void)
{
    struct ccd_nm b = {0};
    int ok = ccs_parse("a.o:0000000000000010 T main\na.o:                 w weak_one\nnm: warning: bad object file\n"
                       "no colon here\na.o: 1 2 3 4\nC:/x\n\nb.o:  v weak_obj\n", 0, &b) == 0;
    int f = ccs_say(ok && b.n == 3 && ccs_row(&b, 0, "a.o", "T", "main") && ccs_row(&b, 1, "a.o", "w", "weak_one")
                    && ccs_row(&b, 2, "b.o", "v", "weak_obj"), "nm: bare and address rows parse, other token counts drop");
    ccd_nm_free(&b);
    return f;
}

static int ccs_parse_strip(void)
{
    struct ccd_nm c = {0}, d = {0};
    const char *text = "a.o: U _open$UNIX2003\na.o: U _fopen$DARWIN_EXTSN\na.o: U _plain\na.o: U _x$lower\n";
    int ok = ccs_parse(text, 1, &c) == 0 && ccs_parse(text, 0, &d) == 0;
    int f = ccs_say(ok && c.n == 4 && !strcmp(c.row[0].name, "open") && !strcmp(c.row[1].name, "fopen")
                    && !strcmp(c.row[2].name, "plain") && !strcmp(c.row[3].name, "x$lower")
                    && !strcmp(d.row[0].name, "_open$UNIX2003"), "nm: Darwin decoration is stripped only when asked");
    ccd_nm_free(&c);
    ccd_nm_free(&d);
    return f;
}

static int ccs_case_parse(void)
{
    struct ccd_nm empty = {0};
    int f = ccs_parse_drive() + ccs_parse_tokens() + ccs_parse_strip();
    f += ccs_say(ccs_parse("", 0, &empty) == 0 && empty.n == 0 && !ccd_nm_failed(&empty),
                 "nm: empty output adds no rows and no failure");
    ccd_nm_free(&empty);
    return f;
}

int ccs_scratch(struct ccs_fx *fx)
{
    if (ccd_c_locale() != 0)
        return -1;
#if defined(_WIN32)
    char parent[CCD_PATH];
    return lct_scratch_base(parent, sizeof parent) ||
        lint_fixture_private_root(&fx->owned, parent, "capclosure-", fx->base, sizeof fx->base);
#else
    const char *tmp = getenv("TMPDIR");
    char parent[512];
    if (tmp && tmp[0] == '/')
        snprintf(parent, sizeof parent, "%s", tmp);
    else if (cic_repo_root(parent, 400) != 0 || !strcat(parent, "/test-tmp") || csr_mkdirs(parent) != 0)
        return -1;
    if (snprintf(fx->base, sizeof fx->base, "%s/capclosure-selftest.XXXXXX", parent) >= (int)sizeof fx->base)
        return -1;
    return mkdtemp(fx->base) ? 0 : -1;
#endif
}

int ccs_mkdirs(const struct ccs_fx *fx, char *path)
{
#if defined(_WIN32)
    size_t n = strlen(fx->base);
    if (strncmp(path, fx->base, n) != 0 || (path[n] && path[n] != '/'))
        return -1;
    if (!path[n])
        return 0;
    for (char *p = path + n + 1; ; p++) {
        if (*p && *p != '/')
            continue;
        char saved = *p;
        *p = '\0';
        int ok = platform_private_directory_ensure(path);
        *p = saved;
        if (!ok || !saved)
            return ok ? 0 : -1;
    }
#else
    (void)fx;
    return csr_mkdirs(path);
#endif
}

#if defined(_WIN32)
static bool ccs_time_target(HANDLE h, int dir)
{
    BY_HANDLE_FILE_INFORMATION info;
    return GetFileType(h) == FILE_TYPE_DISK && GetFileInformationByHandle(h, &info)
        && !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
        && !!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == dir
        && (dir || info.nNumberOfLinks == 1);
}
#endif

/* Only private fixture leaves. Never set times through a reparse point or
 * a multiply linked file. Preserve access time for the stale-object cases. */
int ccs_time(const char *path, time_t seconds, int dir)
{
#if defined(_WIN32)
    wchar_t wide[32768];
    if (seconds < 0 || (uint64_t)seconds > UINT64_MAX / 10000000 - 11644473600 ||
        !platform_windows_wide_path(path, wide))
        return -1;
    HANDLE h = CreateFileW(wide, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return -1;
    ULARGE_INTEGER ticks = { .QuadPart = ((uint64_t)seconds + 11644473600) * 10000000 };
    FILETIME ft = { ticks.LowPart, ticks.HighPart };
    bool ok = ccs_time_target(h, dir) && SetFileTime(h, NULL, dir ? &ft : NULL, &ft);
    return CloseHandle(h) && ok ? 0 : -1;
#else
    const struct timespec ts[2] = {{dir ? seconds : 0, dir ? 0 : UTIME_OMIT}, {seconds, 0}};
    return utimensat(AT_FDCWD, path, ts, 0);
#endif
}

int ccs_symlink(const char *target, const char *path)
{
#if defined(_WIN32)
    wchar_t wide[32768], leaf[256];
    if (platform_windows_wide_path(path, wide) &&
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, target, -1, leaf, 256) &&
        CreateSymbolicLinkW(wide, leaf, SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE))
        return 0;
    fprintf(stderr, "capability closure: cannot create fixture symlink (Windows error %lu)\n", GetLastError());
    return -1;
#else
    return symlink(target, path);
#endif
}

int ccs_unlink_symlink(const char *path)
{
#if defined(_WIN32)
    wchar_t wide[32768];
    enum lint_path_kind kind;
    return !lint_path_classify(path, &kind) && kind == LINT_PATH_LINK &&
        platform_windows_wide_path(path, wide) && DeleteFileW(wide) ? 0 : -1;
#else
    return unlink(path);
#endif
}

void ccs_path(const struct ccs_fx *fx, const char *rel, char *out)
{
    snprintf(out, CCD_PATH, "%s/%.1024s", fx->base, rel);
}

int ccs_put(const struct ccs_fx *fx, const char *rel, const char *text)
{
    char path[CCD_PATH];
    ccs_path(fx, rel, path);
#if defined(_WIN32)
    char *end = strrchr(path, '/');
    *end = '\0';
    if (ccs_mkdirs(fx, path))
        return -1;
    *end = '/';
#endif
    return lint_fixture_write(path, text);
}

static int ccs_cc(const struct ccs_fx *fx, const char *src, const char *obj)
{
    char s[CCD_PATH], o[CCD_PATH], *argv[] = { (char *)"cc", (char *)"-std=c23", (char *)"-c", s, (char *)"-o", o, NULL };
    struct lcp_spec sp = { .argv = argv, .mode = LCP_QUIET, .grace_ms = 1000 };
    int code = 1;
    ccs_path(fx, src, s);
    ccs_path(fx, obj, o);
    return lcp_run(&sp, NULL, &code) == 0 ? code : -1;
}

/* Compiles empty translation units, one with an export, and a corrupt file.
 * Mach-O empty units still carry compiler-generated local section labels. */
static int ccs_nm_objs(const struct ccs_fx *fx, char paths[5][CCD_PATH])
{
    static const char *const rel[] = { "o/empty.o", "o/fill.o", "o/empty2.o", "o/bad.o", "o/ref space.o" };
    for (size_t i = 0; i < sizeof rel / sizeof *rel; i++)
        ccs_path(fx, rel[i], paths[i]);
    return ccs_put(fx, "o/empty.c", "typedef int empty_not_on_this_platform;\n") == 0
        && ccs_put(fx, "o/fill.c", "static int g(int x) { return x + 1; }\nint filler_export(int x) { return g(x); }\n") == 0
        && ccs_put(fx, "o/ref.c", "extern int filler_export(int);\nint call(void) { return filler_export(3); }\n") == 0
        && ccs_put(fx, "o/bad.o", "this is not an object file\n") == 0
        && ccs_cc(fx, "o/empty.c", "o/empty.o") == 0 && ccs_cc(fx, "o/fill.c", "o/fill.o") == 0
        && ccs_cc(fx, "o/empty.c", "o/empty2.o") == 0 && ccs_cc(fx, "o/ref.c", "o/ref space.o") == 0;
}

/* Row i of the per-object scan must match the batch scan; empty-unit marker
 * rows are tolerated only on Mach-O (strip). Sets *named for the export row. */
static int ccs_nm_row_same(const struct ccd_nm *one, const struct ccd_nm *all, size_t i, const char *const p[3],
                           int strip, int *named)
{
    int filled = !strcmp(one->row[i].path, p[1]);
    int empty = !strcmp(one->row[i].path, p[0]) || !strcmp(one->row[i].path, p[2]);
    int marker = strip && empty && !strcmp(one->row[i].type, "t") && !strncmp(one->row[i].name, "ltmp", 4);
    *named = *named || (filled && !strcmp(one->row[i].name, "filler_export") && !strcmp(one->row[i].type, "T"));
    return (filled || marker) && ccs_row(all, i, one->row[i].path, one->row[i].type, one->row[i].name);
}

static int ccs_nm_equal(const struct ccd_nm *a, const struct ccd_nm *b)
{
    if (a->n != b->n || a->rc != b->rc || a->errlen != b->errlen)
        return 0;
    if (a->errlen && memcmp(a->err, b->err, a->errlen) != 0)
        return 0;
    for (size_t i = 0; i < a->n; i++)
        if (!ccs_row(b, i, a->row[i].path, a->row[i].type, a->row[i].name))
            return 0;
    return 1;
}

static int ccs_nm_batches(char *const objs[], size_t n, int strip, struct ccd_nm *serial, struct ccd_nm *split)
{
    for (size_t i = 0; i < n; i++)
        if (ccd_run_nm(objs + i, 1, 0, 1, strip, serial) != 0)
            return 0;
    return ccd_run_nm(objs, n, 0, 1, strip, split) == 0 && ccs_nm_equal(serial, split);
}

static int ccs_case_nm_batches(char p[5][CCD_PATH], int strip)
{
    char *objs[] = {p[0], p[1], p[4], p[2], p[3]};
    struct ccd_nm serial = {0}, split = {0};
    int same = ccs_nm_batches(objs, 5, strip, &serial, &split);
    int def = 0, undef = 0;
    for (size_t i = 0; i < split.n; i++) {
        def |= ccs_row(&split, i, p[1], "T", "filler_export");
        undef |= ccs_row(&split, i, p[4], "U", "filler_export");
    }
    int failures = ccs_say(same && def && undef,
                           "nm: split batches retain exact ordered rows, including a spaced object path and a cross-object reference");
    failures += ccs_say(ccd_nm_failed(&split) && split.err && strstr(split.err, p[3]),
                        "nm: a failed batch retains the corrupt object's diagnostic");
    ccd_nm_free(&serial);
    ccd_nm_free(&split);
    return failures;
}

static int ccs_case_nm(const struct ccs_fx *fx)
{
    char p[5][CCD_PATH];
    int ok = ccs_nm_objs(fx, p);
    char *objs[] = { p[0], p[1], p[2] }, *badv[] = { p[1], p[3] };
    const char *const rows[3] = { p[0], p[1], p[2] };
    struct ccd_nm one = { 0 }, all = { 0 }, broken = { 0 };
#if defined(__APPLE__)
    const int strip = 1;
#else
    const int strip = 0;
#endif
    ok = ok && ccd_run_nm(objs, 3, 0, 1, strip, &one) == 0 && ccd_run_nm(objs, 3, 0, 0, strip, &all) == 0;
    int same = ok && one.n == all.n, named = 0;
    for (size_t i = 0; ok && i < one.n; i++)
        same = ccs_nm_row_same(&one, &all, i, rows, strip, &named) && same;
    int fail = ok && ccd_run_nm(badv, 2, 0, 1, strip, &broken) == 0 && ccd_nm_failed(&broken);
    int s = ccs_say(ok && !ccd_nm_failed(&one) && !ccd_nm_failed(&all) && named,
                    "M: native empty units parse without failure; the export is a T row");
    s += ccs_say(same, "nm: one object per call yields the same rows as one batch");
    s += ccs_say(fail, "nm: a corrupt object makes the scan failed (caller reports UNPROVEN)");
    s += ok ? ccs_case_nm_batches(p, strip) : 1;
    ccd_nm_free(&one);
    ccd_nm_free(&all);
    ccd_nm_free(&broken);
    return s;
}

static int ccs_case_symbols(const struct ccs_fx *fx)
{
    char file[CCD_PATH];
    struct ccd_map plain = { 0 }, win = { 0 };
    size_t np = 0, nw = 0;
    int ok = ccs_put(fx, "i/capability_symbols.def",
                     "/* header */\nZCL_CAPABILITY_SYMBOL(\"connect\", CAP_NETWORK, \"\")\n"
                     "ZCL_CAPABILITY_SYMBOL(\n    \"a_long_wrapped_name\",\n    CAP_FILESYSTEM_WRITE, \"x\")\n") == 0;
    ccs_path(fx, "i/capability_symbols.def", file);
    ok = ok && ccd_symbols_load(file, 0, &plain, &np) == 0 && ccd_symbols_load(file, 1, &win, &nw) == 0;
    int f = ccs_say(ok && np == 2 && nw == 2 && plain.n == 2 && ccs_eq(&plain, "connect", "CAP_NETWORK")
                    && ccs_eq(&plain, "a_long_wrapped_name", "CAP_FILESYSTEM_WRITE"),
                    "symbols: a call wrapped across lines loads; the count is the row count");
    f += ccs_say(ok && win.n == 8 && !ccd_map_get(&plain, "__imp_connect") && ccs_eq(&win, "__imp_connect", "CAP_NETWORK")
                 && ccs_eq(&win, "__imp__connect", "CAP_NETWORK") && ccs_eq(&win, "__mingw_connect", "CAP_NETWORK"),
                 "I: MinGW import and wrapper decorations inherit the base symbol class");
    ccd_map_free(&plain);
    ccd_map_free(&win);
    return f;
}

static int ccs_case_platform(const struct ccs_fx *fx)
{
    char cent[CCD_PATH], plat[CCD_PATH], root[CCD_PATH];
    struct ccd_mods m = {0};
    ccs_path(fx, "j/engine/composition/module_capabilities.def", cent);
    ccs_path(fx, "j/engine/composition/module_capabilities_windows.def", plat);
    ccs_path(fx, "j", root);
    int ok = ccs_put(fx, "j/engine/composition/module_capabilities.def",
                     "ZCL_MODULE_CAPABILITY(\"fixture_src/platform_user.c\", CAP_NETWORK, \"portable arm\")\n"
                     "ZCL_MODULE_CAPABILITY(\"platform/modules/platform/src/os_sandbox_linux.c\",\n"
                     "                      CAP_NETWORK|CAP_PROCESS, \"Linux-only arm\")\n") == 0
          && ccs_put(fx, "j/engine/composition/module_capabilities_windows.def",
                     "ZCL_MODULE_CAPABILITY(\"fixture_src/platform_user.c\", CAP_NONE, \"exact empty arm\")\n") == 0;
    int rc = ok ? ccd_modules_load(cent, plat, root, &m) : 1;
    int f = ccs_say(rc == 0 && m.count == 2 && m.platform_count == 1 && ccs_eq(&m.raw, "fixture_src/platform_user.c", "CAP_NONE")
                    && ccs_eq(&m.uni, "fixture_src/platform_user.c", "CAP_NETWORK")
                    && ccs_eq(&m.raw, k_arm, "CAP_NETWORK|CAP_PROCESS") && ccs_eq(&m.uni, k_arm, "CAP_NETWORK|CAP_PROCESS"),
                    "J/K: an exact CAP_NONE platform row replaces the active class and keeps the portable union");
    ccd_mods_free(&m);
    ccs_put(fx, "j/engine/composition/module_capabilities.def",
            "ZCL_MODULE_CAPABILITY(\"a.c\", CAP_A, \"x\")\nZCL_MODULE_CAPABILITY(\"a.c\", CAP_B, \"y\")\n");
    rc = ccd_modules_load(cent, NULL, root, &m);
    f += ccs_say(rc == 0 && m.count == 1 && ccs_eq(&m.raw, "a.c", "CAP_B") && ccs_eq(&m.uni, "a.c", "CAP_A|CAP_B"),
                 "modules: a repeated central row keeps the last class and unions both");
    ccd_mods_free(&m);
    ccs_path(fx, "j/none.def", plat);
    f += ccs_say(ccd_modules_load(plat, NULL, root, &m) == 1, "modules: a missing central table reports 1");
    ccd_mods_free(&m);
    return f;
}

static int ccs_sidecar(const struct ccs_fx *fx, const char *name, const char *why, int want)
{
    char cent[CCD_PATH], root[CCD_PATH], msg[CCD_ERR];
    struct ccd_mods m = {0};
    ccs_path(fx, "p/engine/composition/module_capabilities.def", cent);
    ccs_path(fx, "p", root);
    int rc = ccd_modules_load(cent, NULL, root, &m);
    snprintf(msg, sizeof msg, "check_capability_closure: FATAL \xe2\x80\x94 invalid source-owned capability sidecar: "
             "%s/p/%s.capabilities.def%s", fx->base, k_own, why);
    int ok = rc == want && (want ? !strcmp(m.error, msg) : m.count == 1 && ccs_eq(&m.uni, k_own, "CAP_NETWORK"));
    ccd_mods_free(&m);
    return ccs_say(ok, name);
}

static int ccs_case_sidecar(const struct ccs_fx *fx)
{
    char own[256], other[256], longer[256];
    snprintf(own, sizeof own, "ZCL_MODULE_CAPABILITY(\"%s\", CAP_NETWORK, \"fixture\")\n", k_own);
    snprintf(other, sizeof other, "ZCL_MODULE_CAPABILITY(\"%s\", CAP_NETWORK, \"fixture\")\n", "contexts/commons/modules/vcs/src/other.c");
    snprintf(longer, sizeof longer, "ZCL_MODULE_CAPABILITY(\"%sx\", CAP_NETWORK, \"fixture\")\n", k_own);
    int f = ccs_put(fx, "p/engine/composition/module_capabilities.def", "") != 0
         || ccs_put(fx, "p/contexts/commons/modules/vcs/src/owned.c.capabilities.def", own) != 0;
    f += ccs_sidecar(fx, "P1: a source-owned declaration becomes the module row", "", 0);
    ccs_put(fx, "p/contexts/commons/modules/vcs/src/owned.c.capabilities.def", other);
    f += ccs_sidecar(fx, "P2: a misplaced source-owned declaration refuses with the exact message", "", 1);
    ccs_put(fx, "p/contexts/commons/modules/vcs/src/owned.c.capabilities.def", longer);
    f += ccs_sidecar(fx, "P2: a declaration naming a longer path refuses", "", 1);
    ccs_put(fx, "p/contexts/commons/modules/vcs/src/owned.c.capabilities.def", own);
    ccs_put(fx, "p/engine/composition/module_capabilities.def", own);
    return f + ccs_sidecar(fx, "P3: a central and source-owned duplicate refuses with the exact message",
                           " (duplicate central row)", 1);
}

static int ccs_case_expression(const struct ccs_fx *fx)
{
    char cent[CCD_PATH], root[CCD_PATH], row[512];
    const char *side = "expr/contexts/commons/modules/vcs/src/owned.c.capabilities.def";
    const char *bad[] = { "", " \t", "CAP_NET WORK", "CAP_NETWORK||CAP_PROCESS", "|CAP_NETWORK",
                          "CAP_NETWORK|", NULL };
    int failures = ccs_put(fx, "expr/engine/composition/module_capabilities.def", "") != 0;
    ccs_path(fx, "expr/engine/composition/module_capabilities.def", cent);
    ccs_path(fx, "expr", root);
    snprintf(row, sizeof row, "ZCL_MODULE_CAPABILITY(\"%s\", CAP_NETWORK \t|\n CAP_PROCESS, \"x\")\n", k_own);
    failures += ccs_put(fx, side, row) != 0;
    struct ccd_mods m = {0};
    int rc = ccd_modules_load(cent, NULL, root, &m);
    failures += ccs_say(rc == 0 && ccs_eq(&m.uni, k_own, "CAP_NETWORK|CAP_PROCESS"),
                        "sidecar: whitespace-delimited union retains both grants");
    ccd_mods_free(&m);
    for (size_t i = 0; bad[i]; i++) {
        snprintf(row, sizeof row, "ZCL_MODULE_CAPABILITY(\"%s\", %s, \"x\")\n", k_own, bad[i]);
        failures += ccs_put(fx, side, row) != 0;
        rc = ccd_modules_load(cent, NULL, root, &m);
        failures += ccs_say(rc != 0, "sidecar: malformed or unknown expression refuses");
        ccd_mods_free(&m);
    }
    failures += ccs_put(fx, side, "ZCL_MODULE_CAPABILITY(\"contexts/commons/modules/vcs/src/owned.c\", CAP_NETWORK, \"x\")\n") != 0;
    failures += ccs_put(fx, "expr/engine/composition/module_capabilities.def",
        "/*\nZCL_MODULE_CAPABILITY(\"example.c\", CAP_NETWORK |, \"x\")\n*/\n"
        "#define ZCL_MODULE_CAPABILITY(path, caps, why)\n"
        "\vZCL_MODULE_CAPABILITY(\"valid,part.c\", CAP_NETWORK | CAP_PROCESS, \"x\")\n") != 0;
    rc = ccd_modules_load(cent, NULL, root, &m);
    failures += ccs_say(rc == 0 && ccs_eq(&m.raw, "valid,part.c", "CAP_NETWORK|CAP_PROCESS"),
                        "central: comments ignored and comma path with spaced union survives");
    ccd_mods_free(&m);
    failures += ccs_put(fx, "expr/engine/composition/module_capabilities.def",
        "/* ZCL_MODULE_CAPABILITY(\"fake.c\", CAP_PROCESS, \"x\") */ "
        "ZCL_MODULE_CAPABILITY(\"real.c\", CAP_NETWORK | CAP_PROCESS, \"x\")\n") != 0;
    rc = ccd_modules_load(cent, NULL, root, &m);
    failures += ccs_say(rc == 0 && !ccd_map_get(&m.raw, "fake.c") &&
                        ccs_eq(&m.raw, "real.c", "CAP_NETWORK|CAP_PROCESS"),
                        "central: leading comment cannot replace real row");
    ccd_mods_free(&m);
    failures += ccs_put(fx, "expr/engine/composition/module_capabilities.def",
        "ZCL_MODULE_CAPABILITY(\"bad.c\", CAP_NETWORK |, \"x\")\n"
        "/* ZCL_MODULE_CAPABILITY(\"fake.c\", CAP_NETWORK, \"x\") */\n") != 0;
    rc = ccd_modules_load(cent, NULL, root, &m);
    failures += ccs_say(rc != 0, "central: later comment cannot hide malformed row");
    ccd_mods_free(&m);
    failures += ccs_put(fx, "expr/engine/composition/module_capabilities.def",
        "ZCL_MODULE_CAPABILITY(\"valid.c\", CAP_NETWORK, \"x\")\n"
        "ZCL_MODULE_CAPABILITY(\"bad.c\", CAP_NETWORK |, \"x\")\n") != 0;
    rc = ccd_modules_load(cent, NULL, root, &m);
    failures += ccs_say(rc != 0, "central: malformed row after valid row refuses");
    ccd_mods_free(&m);
    failures += ccs_put(fx, "expr/engine/composition/module_capabilities.def",
        "ZCL_MODULE_CAPABILITY(\"valid.c\", CAP_NETWORK, \"x\")\n"
        "ZCL_MODULE_CAPABILITY(\"empty.c\",  , \"x\")\n") != 0;
    rc = ccd_modules_load(cent, NULL, root, &m);
    failures += ccs_say(rc != 0, "central: empty row after valid row refuses");
    ccd_mods_free(&m);
    return failures;
}

/* Repeated valid tokens make the exact declaration exceed the old buffer;
 * the distinct final grant must survive both raw storage and normalized union. */
static int ccs_case_long_class(const struct ccs_fx *fx)
{
    static const char prefix[] = "CAP_NETWORK|", tail[] = "CAP_PROCESS";
    char raw[512], declaration[1024], cent[CCD_PATH], root[CCD_PATH];
    size_t used = 0;
    for (unsigned i = 0; i < 32; ++i) {
        memcpy(raw + used, prefix, sizeof prefix - 1);
        used += sizeof prefix - 1;
    }
    memcpy(raw + used, tail, sizeof tail);
    int length = snprintf(declaration, sizeof declaration,
        "ZCL_MODULE_CAPABILITY(\"%s\", %s, \"long union\")\n", k_own, raw);
    int ok = length > 0 && (size_t)length < sizeof declaration && strlen(raw) > 255 &&
        ccs_put(fx, "q/engine/composition/module_capabilities.def", "") == 0 &&
        ccs_put(fx, "q/contexts/commons/modules/vcs/src/owned.c.capabilities.def", declaration) == 0;
    ccs_path(fx, "q/engine/composition/module_capabilities.def", cent);
    ccs_path(fx, "q", root);
    struct ccd_mods m = {0};
    int rc = ok ? ccd_modules_load(cent, NULL, root, &m) : 1;
    int failures = ccs_say(rc == 0 && m.count == 1 && ccs_eq(&m.raw, k_own, raw) &&
        ccs_eq(&m.uni, k_own, "CAP_NETWORK|CAP_PROCESS") &&
        ccd_grants(ccd_map_get(&m.uni, k_own), "CAP_PROCESS"),
        "sidecar: long raw class and final grant survive without truncation");
    ccd_mods_free(&m);
    return failures;
}

#ifdef ZCL_TESTING
/* All faults hit real owned tools paths, independent of uid/permissions. */
static int ccs_scan_case(const char *cent, const char *root, const char *tools,
                         const char *leaf, enum ccd_scan_fault fault)
{
    struct ccd_mods m = {0};
    ccd_scan_test = (struct ccd_scan_test){.fault = fault,
        .path = fault == CCD_SCAN_LSTAT ? leaf : tools};
    int rc = ccd_modules_load(cent, NULL, root, &m);
    int accepts = fault == CCD_SCAN_NONE || fault == CCD_SCAN_DIRTY;
    int ok = accepts ? rc == 0 && m.count == 1 && ccs_eq(&m.raw, "tools/owned.c", "CAP_NETWORK") :
                      rc != 0 && m.raw.n == 0 && m.count == 0;
    ok = ok && ccd_scan_test.opened == ccd_scan_test.closed;
    ccd_scan_test = (struct ccd_scan_test){0};
    ccd_mods_free(&m);
    return ccs_say(ok, accepts ? "census: complete scan and cleared stale errno retain sidecar" :
                                "census: injected I/O refuses partial rows and closes directories");
}

static int ccs_case_scan(const struct ccs_fx *fx)
{
    char cent[CCD_PATH], root[CCD_PATH], tools[CCD_PATH], leaf[CCD_PATH];
    ccs_path(fx, "w/engine/composition/module_capabilities.def", cent);
    ccs_path(fx, "w", root);
    ccs_path(fx, "w/tools", tools);
    ccs_path(fx, "w/tools/owned.c.capabilities.def", leaf);
    int made = ccs_put(fx, "w/core", "non-directory optional root\n") == 0 &&
        ccs_put(fx, "w/engine/composition/module_capabilities.def", "") == 0 &&
        ccs_put(fx, "w/tools/owned.c.capabilities.def",
            "ZCL_MODULE_CAPABILITY(\"tools/owned.c\", CAP_NETWORK, \"fixture\")\n") == 0;
    if (!made) return ccs_say(0, "census: create owned fixture");
    int failures = 0;
    for (int fault = CCD_SCAN_NONE; fault <= CCD_SCAN_DIRTY; ++fault)
        failures += ccs_scan_case(cent, root, tools, leaf, (enum ccd_scan_fault)fault);
    char overlong[CCD_PATH + 32];
    memset(overlong, 'x', sizeof overlong - 1);
    overlong[sizeof overlong - 1] = '\0';
    struct ccd_mods m = {0};
    int rc = ccd_modules_load(cent, NULL, overlong, &m);
    failures += ccs_say(rc != 0 && m.raw.n == 0 && m.count == 0,
                        "census: root path overflow refuses without accepting partial map");
    ccd_mods_free(&m);
    return failures;
}
#else
static int ccs_case_scan(const struct ccs_fx *fx)
{
    (void)fx;
    return ccs_say(0, "census: missing ZCL_TESTING fault seam");
}
#endif

static int ccs_case_sets(void)
{
    char *u1 = ccd_union_caps("CAP_A", "CAP_B|CAP_A|CAP_NONE||CAP_C"), *u2 = ccd_union_caps("", "CAP_NONE|CAP_X");
    int f = ccs_say(u1 && u2 && !strcmp(u1, "CAP_A|CAP_B|CAP_C") && !strcmp(u2, "CAP_X"),
                    "union: skips empty tokens, CAP_NONE and members already present");
    free(u1);
    free(u2);
    return f + ccs_say(ccd_grants("CAP_A|CAP_NETWORK_X", "CAP_A") && !ccd_grants("CAP_NETWORK_X", "CAP_NETWORK")
                       && !ccd_grants("", "CAP_A"), "grants: whole-token membership only");
}

static int ccs_case_coverage(void)
{
    int f = ccs_say(!ccd_coverage_applicable(CCD_LINUX, "platform/modules/platform/src/os_sandbox_stub.c")
                    && ccd_coverage_applicable(CCD_LINUX, "tests/harness/src/test_thread_qos.c")
                    && ccd_coverage_applicable(CCD_LINUX, "tools/rebuild_recent.c"),
                    "L: Linux drops only the sandbox stub; standalone rows stay applicable");
    return f + ccs_say(!ccd_coverage_applicable(CCD_DARWIN, k_arm)
                       && !ccd_coverage_applicable(CCD_DARWIN, "tools/dev/wallet_gui_load.c")
                       && ccd_coverage_applicable(CCD_DARWIN, "tools/package_verify.c")
                       && !ccd_coverage_applicable(CCD_WINDOWS, "tools/package_verify.c")
                       && !ccd_coverage_applicable(CCD_WINDOWS, "contexts/commons/modules/vcs/src/vcs_devloop.c")
                       && ccd_coverage_applicable(CCD_WINDOWS, "tools/dev/wallet_gui_load.c")
                       && ccd_coverage_applicable(CCD_OTHER, k_arm),
                       "coverage: Darwin and Windows drop exactly their named arms");
}

static int ccs_epoch_dir(const struct ccs_fx *fx, const char *name, long age)
{
    char dir[CCD_PATH], file[CCD_PATH];
    snprintf(file, sizeof file, "e/build/dev-obj/epochs/%s/x", name);
    snprintf(dir, sizeof dir, "%s/e/build/dev-obj/epochs/%s", fx->base, name);
    return ccs_put(fx, file, "x") == 0 && ccs_time(dir, 1700000000 + age, 1) == 0;
}

static int ccs_case_epoch(const struct ccs_fx *fx)
{
    char root[CCD_PATH], out[CCD_PATH];
    ccs_path(fx, "e", root);
    int none = ccd_find_epoch(root, out, sizeof out) == 0;
    int made = ccs_epoch_dir(fx, "old", 0) && ccs_epoch_dir(fx, "new", 50) && ccs_epoch_dir(fx, ".hidden", 900)
            && ccs_epoch_dir(fx, "tie", 50);
    char *tail = ccd_find_epoch(root, out, sizeof out) == 1 ? strrchr(out, '/') : NULL;
    return ccs_say(none, "epoch: a tree without build/dev-obj/epochs has none")
         + ccs_say(made && tail && !strcmp(tail, "/new"),
                   "epoch: the newest directory wins, dot directories are ignored, ties take the smaller name");
}

static int ccs_case_epoch_refusal(struct ccs_fx *fx)
{
    char root[CCD_PATH], out[CCD_PATH], linkp[CCD_PATH];
    ccs_path(fx, "r", root);
    if (ccs_put(fx, "r/build/dev-obj/epochs/stale/x", "x") != 0)
        return ccs_say(0, "epoch refusal: fixture setup");
    /* The newest entry is a dangling symlink: stat(2) fails. A partial
     * epoch census must refuse, never silently freeze on the older
     * epoch and grade it as newest. */
    ccs_path(fx, "r/build/dev-obj/epochs/fresh", linkp);
    if (ccs_symlink("no-such-target", linkp) != 0)
        return ccs_say(0, "epoch refusal: fixture symlink");
    int rc = ccd_find_epoch(root, out, sizeof out);
    return ccs_say(ccs_unlink_symlink(linkp) == 0 && rc == -2,
                   "epoch: an unstatable newest entry refuses (-2), never silently freezes on an older epoch");
}

static int ccs_case_epoch_unreadable(struct ccs_fx *fx)
{
    char root[CCD_PATH], out[CCD_PATH], dir[CCD_PATH];
    if (lint_fixture_root()) {
        printf("  SKIP epoch: unreadable epochs directory: running as root, chmod 0000 does not deny the read\n");
        return 0;
    }
    ccs_path(fx, "u", root);
    if (ccs_put(fx, "u/build/dev-obj/epochs/sub/x", "x") != 0)
        return ccs_say(0, "epoch unreadable: fixture setup");
    ccs_path(fx, "u/build/dev-obj/epochs", dir);
    lint_denial held;
    if (lint_fixture_deny(dir, 1, &held))
        return ccs_say(0, "epoch unreadable: fixture denial");
    int denied = lint_fixture_denied(dir, 1);
    int rc = ccd_find_epoch(root, out, sizeof out);
    return ccs_say(!lint_fixture_restore(held) && denied && rc == -2,
                   "epoch: an unreadable epochs directory refuses (-2), never reads as none");
}

/* Feature-conditional rows: parse and conservative union at load, selection
 * against the graded build's macros, ambiguous and uncovered fail-closed
 * states, and a malformed feature list. Split into state, refusal and rank
 * helpers, each under the complexity cap. */
static const char k_ccs_when_path[] = "fixture_src/when_user.c";
static const char k_ccs_when_cent[] = "wn/engine/composition/module_capabilities.def";
static const char k_ccs_when_plat[] = "wn/engine/composition/module_capabilities_linux.def";
static const char k_ccs_when_root[] = "wn";

/* W1..W5: load-time union and selection across the macro states. */
static int ccs_when_states(const struct ccs_fx *fx)
{
    char cent[CCD_PATH], plat[CCD_PATH], root[CCD_PATH];
    struct ccd_mods m = {0};
    struct ccg_macros mac = {0};
    int failures = 0, rc;
    ccs_path(fx, k_ccs_when_cent, cent);
    ccs_path(fx, k_ccs_when_plat, plat);
    ccs_path(fx, k_ccs_when_root, root);
    int made = ccs_put(fx, k_ccs_when_cent,
                       "ZCL_MODULE_CAPABILITY(\"fixture_src/when_user.c\", CAP_NETWORK|CAP_PROCESS, \"portable arm\")\n") == 0
            && ccs_put(fx, k_ccs_when_plat,
                       "ZCL_MODULE_CAPABILITY(\"fixture_src/when_user.c\", CAP_FS_WRITE, \"fallback arm\")\n"
                       "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_GTK\", \"fixture_src/when_user.c\",\n"
                       "                           CAP_FS_WRITE|CAP_NETWORK, \"gtk arm\")\n"
                       "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_GTK,HAVE_WEBKIT\", \"fixture_src/when_user.c\",\n"
                       "                           CAP_FS_WRITE|CAP_DYNLOAD, \"webkit arm\")\n") == 0;
    rc = made ? ccd_modules_load(cent, plat, root, &m) : 1;
    failures += ccs_say(rc == 0 && m.when_n == 2 && ccs_eq(&m.raw, k_ccs_when_path, "CAP_FS_WRITE")
                        && ccs_eq(&m.uni, k_ccs_when_path, "CAP_NETWORK|CAP_PROCESS|CAP_FS_WRITE|CAP_DYNLOAD"),
                        "W1: when rows load beside the fallback and every arm joins the union");
    rc = ccd_when_select(&m, &mac);
    failures += ccs_say(rc == 0 && m.when_selected == 0 && ccs_eq(&m.raw, k_ccs_when_path, "CAP_FS_WRITE"),
                        "W2: with no feature macros defined the unconditional fallback stays exact");
    ccd_map_put(&mac.def, "HAVE_GTK", "1");
    rc = ccd_when_select(&m, &mac);
    failures += ccs_say(rc == 0 && m.when_selected == 1 && ccs_eq(&m.raw, k_ccs_when_path, "CAP_FS_WRITE|CAP_NETWORK")
                        && ccs_eq(&m.uni, k_ccs_when_path, "CAP_NETWORK|CAP_PROCESS|CAP_FS_WRITE|CAP_DYNLOAD"),
                        "W3: a single defined feature selects its arm and the unapplied arm stays unioned");
    ccd_map_put(&mac.def, "HAVE_WEBKIT", "1");
    rc = ccd_when_select(&m, &mac);
    failures += ccs_say(rc == 0 && m.when_selected == 1 && ccs_eq(&m.raw, k_ccs_when_path, "CAP_FS_WRITE|CAP_DYNLOAD"),
                        "W4: with every feature defined the most specific arm wins");
    ccd_mods_free(&m);
    ccd_map_free(&mac.def);
    return failures;
}

/* W6, W7, W8 and W11: the ambiguity message and the malformed-list refusals. */
static int ccs_when_refusals(const struct ccs_fx *fx)
{
    char cent[CCD_PATH], plat[CCD_PATH], root[CCD_PATH];
    struct ccd_mods m = {0};
    struct ccg_macros mac = {0};
    int failures = 0, rc;
    static const char *const bad_lists[] = { "HAVE_A,", ",HAVE_A", "HAVE_A,,HAVE_B", NULL };
    ccs_path(fx, k_ccs_when_cent, cent);
    ccs_path(fx, k_ccs_when_plat, plat);
    ccs_path(fx, k_ccs_when_root, root);
    rc = ccd_modules_load(cent, plat, root, &m);
    ccd_mods_free(&m);
    (void)rc;
    int made = ccs_put(fx, k_ccs_when_plat,
                   "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A\", \"fixture_src/when_user.c\", CAP_NETWORK, \"a arm\")\n"
                   "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_B\", \"fixture_src/when_user.c\", CAP_PROCESS, \"b arm\")\n") == 0;
    rc = made ? ccd_modules_load(cent, plat, root, &m) : 1;
    ccd_map_put(&mac.def, "HAVE_A", "1");
    ccd_map_put(&mac.def, "HAVE_B", "1");
    rc = rc == 0 ? ccd_when_select(&m, &mac) : rc;
    failures += ccs_say(rc == 1 && !strcmp(m.error,
                        "check_capability_closure: FATAL \xe2\x80\x94 ambiguous feature rows: fixture_src/when_user.c has two\n"
                        "  applicable ZCL_MODULE_CAPABILITY_WHEN rows of equal specificity; make\n"
                        "  one strictly more specific or drop an arm"),
                        "W6: two applicable arms of equal specificity refuse with the exact message");
    ccd_mods_free(&m);
    ccd_map_free(&mac.def);
    static const char *const refuse[] = {
        "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE A!\", \"fixture_src/when_user.c\", CAP_NETWORK, \"bad arm\")\n",
        "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A,HAVE_A\", \"fixture_src/when_user.c\", CAP_NETWORK, \"dup arm\")\n",
        NULL,
    };
    for (size_t i = 0; refuse[i]; i++) {
        made = ccs_put(fx, k_ccs_when_plat, refuse[i]) == 0
            && ccd_modules_load(cent, plat, root, &m) != 0;
        ccd_mods_free(&m);
        if (!made)
            return failures + 1;
    }
    failures += ccs_say(made, "W7/W8: a non-identifier or duplicate feature list refuses at load");
    int bad_ok = 1;
    for (size_t i = 0; bad_lists[i]; i++) {
        char row[256];
        snprintf(row, sizeof row, "ZCL_MODULE_CAPABILITY_WHEN(\"%s\", \"fixture_src/when_user.c\", CAP_NETWORK, \"x\")\n",
                 bad_lists[i]);
        bad_ok &= ccs_put(fx, k_ccs_when_plat, row) == 0
               && ccd_modules_load(cent, plat, root, &m) != 0;
        ccd_mods_free(&m);
    }
    failures += ccs_say(bad_ok, "W11: trailing, leading and doubled commas leave an empty identifier and refuse");
    return failures;
}

/* W9: row order never decides which top-specificity arm a strict table selects. */
static int ccs_when_permutations(const struct ccs_fx *fx)
{
    static const char *const perm[][3] = {
        { "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A,HAVE_B\", \"fixture_src/when_user.c\", CAP_DYNLOAD, \"top arm\")\n",
          "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A\", \"fixture_src/when_user.c\", CAP_NETWORK, \"a arm\")\n",
          "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_B\", \"fixture_src/when_user.c\", CAP_PROCESS, \"b arm\")\n" },
        { "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A\", \"fixture_src/when_user.c\", CAP_NETWORK, \"a arm\")\n",
          "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_B\", \"fixture_src/when_user.c\", CAP_PROCESS, \"b arm\")\n",
          "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A,HAVE_B\", \"fixture_src/when_user.c\", CAP_DYNLOAD, \"top arm\")\n" },
        { "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_B\", \"fixture_src/when_user.c\", CAP_PROCESS, \"b arm\")\n",
          "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A,HAVE_B\", \"fixture_src/when_user.c\", CAP_DYNLOAD, \"top arm\")\n",
          "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A\", \"fixture_src/when_user.c\", CAP_NETWORK, \"a arm\")\n" },
    };
    char cent[CCD_PATH], plat[CCD_PATH], root[CCD_PATH];
    struct ccd_mods m = {0};
    struct ccg_macros mac = {0};
    int perm_ok = 1;
    ccs_path(fx, k_ccs_when_cent, cent);
    ccs_path(fx, k_ccs_when_plat, plat);
    ccs_path(fx, k_ccs_when_root, root);
    ccd_map_put(&mac.def, "HAVE_A", "1");
    ccd_map_put(&mac.def, "HAVE_B", "1");
    for (size_t p = 0; p < sizeof perm / sizeof *perm; p++) {
        char joined[3 * 160];
        snprintf(joined, sizeof joined, "%s%s%s", perm[p][0], perm[p][1], perm[p][2]);
        perm_ok &= ccs_put(fx, k_ccs_when_plat, joined) == 0
                && ccd_modules_load(cent, plat, root, &m) == 0
                && ccd_when_select(&m, &mac) == 0 && m.when_selected == 1
                && ccs_eq(&m.raw, k_ccs_when_path, "CAP_DYNLOAD");
        ccd_mods_free(&m);
    }
    ccd_map_free(&mac.def);
    return ccs_say(perm_ok, "W9: every row permutation selects the same top-specificity arm");
}

/* W10: a tie at the top specificity rank refuses in every order, lower rows
 * notwithstanding. */
static int ccs_when_ties(const struct ccs_fx *fx)
{
    static const char *const ties[][3] = {
        { "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A,HAVE_B\", \"fixture_src/when_user.c\", CAP_DYNLOAD, \"top one\")\n",
          "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A,HAVE_C\", \"fixture_src/when_user.c\", CAP_CLOCK, \"top two\")\n",
          "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A\", \"fixture_src/when_user.c\", CAP_NETWORK, \"lower arm\")\n" },
        { "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A\", \"fixture_src/when_user.c\", CAP_NETWORK, \"lower arm\")\n",
          "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A,HAVE_C\", \"fixture_src/when_user.c\", CAP_CLOCK, \"top two\")\n",
          "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_A,HAVE_B\", \"fixture_src/when_user.c\", CAP_DYNLOAD, \"top one\")\n" },
    };
    char cent[CCD_PATH], plat[CCD_PATH], root[CCD_PATH];
    struct ccd_mods m = {0};
    struct ccg_macros mac = {0};
    int tie_ok = 1;
    ccs_path(fx, k_ccs_when_cent, cent);
    ccs_path(fx, k_ccs_when_plat, plat);
    ccs_path(fx, k_ccs_when_root, root);
    ccd_map_put(&mac.def, "HAVE_A", "1");
    ccd_map_put(&mac.def, "HAVE_B", "1");
    ccd_map_put(&mac.def, "HAVE_C", "1");
    for (size_t p = 0; p < sizeof ties / sizeof *ties; p++) {
        char joined[3 * 160];
        snprintf(joined, sizeof joined, "%s%s%s", ties[p][0], ties[p][1], ties[p][2]);
        tie_ok &= ccs_put(fx, k_ccs_when_plat, joined) == 0
               && ccd_modules_load(cent, plat, root, &m) == 0
               && ccd_when_select(&m, &mac) == 1 && m.when_selected == 0;
        ccd_mods_free(&m);
    }
    ccd_map_free(&mac.def);
    return ccs_say(tie_ok, "W10: a tie at the top specificity rank refuses in every order, lower rows notwithstanding");
}

/* W5: a path whose only arm never applies keeps no exact row. */
static int ccs_when_uncovered(const struct ccs_fx *fx)
{
    char cent[CCD_PATH], plat[CCD_PATH], root[CCD_PATH];
    struct ccd_mods m = {0};
    struct ccg_macros mac = {0};
    int rc;
    ccs_path(fx, k_ccs_when_cent, cent);
    ccs_path(fx, k_ccs_when_plat, plat);
    ccs_path(fx, k_ccs_when_root, root);
    int made = ccs_put(fx, k_ccs_when_cent, "") == 0
        && ccs_put(fx, k_ccs_when_plat,
                   "ZCL_MODULE_CAPABILITY_WHEN(\"HAVE_GTK,HAVE_WEBKIT\", \"fixture_src/when_user.c\",\n"
                   "                           CAP_FS_WRITE|CAP_DYNLOAD, \"only arm\")\n") == 0;
    rc = made ? ccd_modules_load(cent, plat, root, &m) : 1;
    ccd_map_put(&mac.def, "HAVE_WEBKIT", "1");
    rc = rc == 0 ? ccd_when_select(&m, &mac) : rc;
    int failures = ccs_say(rc == 0 && !ccd_map_get(&m.raw, k_ccs_when_path),
                        "W5: arms that never apply leave the path with no exact row (missing-row stays fail-closed)");
    ccd_mods_free(&m);
    ccd_map_free(&mac.def);
    return failures;
}

static int ccs_case_when(const struct ccs_fx *fx)
{
    return ccs_when_states(fx) + ccs_when_uncovered(fx) + ccs_when_refusals(fx)
         + ccs_when_permutations(fx) + ccs_when_ties(fx);
}

static int ccs_elf_build_synth(uint8_t *buf, size_t cap)
{
    /* Layout: [0..63] Ehdr, [64..319] 4 Shdrs (NULL, .text, .symtab, .strtab),
     * [320..415] 4 Elf64_Syms (UNDEF, entry/T, connect/U, weak_sym/w),
     * [416..440] .strtab "\0entry\0connect\0weak_sym\0". */
    static const char strs[] = "\0entry\0connect\0weak_sym";
    if (cap < 416 + sizeof strs)
        return -1;
    memset(buf, 0, 416 + sizeof strs);
    buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 2; buf[5] = 1; buf[6] = 1;
    zcl_write_u16_le(buf + 16, 1);   /* ET_REL */
    zcl_write_u16_le(buf + 18, 62);  /* EM_X86_64 */
    zcl_write_u32_le(buf + 20, 1);   /* EV_CURRENT */
    zcl_write_u64_le(buf + 40, 64);  /* e_shoff */
    zcl_write_u16_le(buf + 58, 64);  /* e_shentsize */
    zcl_write_u16_le(buf + 60, 4);   /* e_shnum */
    /* Shdr[1]: .text (SHT_PROGBITS=1, SHF_ALLOC|SHF_EXECINSTR=6) */
    zcl_write_u32_le(buf + 64 + 64 + 4, 1);
    zcl_write_u64_le(buf + 64 + 64 + 8, 6);
    /* Shdr[2]: .symtab (SHT_SYMTAB=2, off=320, size=96, link=3, entsize=24) */
    zcl_write_u32_le(buf + 64 + 128 + 4, 2);
    zcl_write_u64_le(buf + 64 + 128 + 24, 320);
    zcl_write_u64_le(buf + 64 + 128 + 32, 96);
    zcl_write_u32_le(buf + 64 + 128 + 40, 3);
    zcl_write_u64_le(buf + 64 + 128 + 56, 24);
    /* Shdr[3]: .strtab (SHT_STRTAB=3, off=416, size=sizeof strs) */
    zcl_write_u32_le(buf + 64 + 192 + 4, 3);
    zcl_write_u64_le(buf + 64 + 192 + 24, 416);
    zcl_write_u64_le(buf + 64 + 192 + 32, sizeof strs);
    /* Sym[1]: entry (STB_GLOBAL|STT_FUNC=0x12, shndx=1) */
    zcl_write_u32_le(buf + 320 + 24, 1);
    buf[320 + 24 + 4] = 0x12;
    zcl_write_u16_le(buf + 320 + 24 + 6, 1);
    /* Sym[2]: connect (STB_GLOBAL|STT_NOTYPE=0x10, shndx=0) */
    zcl_write_u32_le(buf + 320 + 48, 7);
    buf[320 + 48 + 4] = 0x10;
    /* Sym[3]: weak_sym (STB_WEAK|STT_NOTYPE=0x20, shndx=0) */
    zcl_write_u32_le(buf + 320 + 72, 15);
    buf[320 + 72 + 4] = 0x20;
    memcpy(buf + 416, strs, sizeof strs);
    return (int)(416 + sizeof strs);
}

static int ccs_elf_rejects(const uint8_t *buf, size_t len)
{
    struct ccd_nm nm = { 0 };
    int rc = ccd_elf64_parse_buf(buf, len, "bad.o", 0, &nm);
    int ok = rc == 1 && nm.n == 0;
    ccd_nm_free(&nm);
    return ok;
}

static int ccs_case_elf64_malformed(void)
{
    uint8_t base[512], mut[512];
    int n = ccs_elf_build_synth(base, sizeof base);
    struct ccd_nm good = { 0 };
    int ok = n > 0 && ccd_elf64_parse_buf(base, (size_t)n, "synth.o", 0, &good) == 0
             && good.n == 3
             && ccs_row(&good, 0, "synth.o", "U", "connect")
             && ccs_row(&good, 1, "synth.o", "T", "entry")
             && ccs_row(&good, 2, "synth.o", "w", "weak_sym");
    ccd_nm_free(&good);
    int f = ccs_say(ok, "elf64: synthetic ELF64 object yields exact sorted U/T/w rows");
    int bad_ok = n > 0 && ccs_elf_rejects(base, 0) && ccs_elf_rejects(base, 7)
                 && ccs_elf_rejects(base, 63) && ccs_elf_rejects(base, 64)
                 && ccs_elf_rejects(base, (size_t)n - 1);
    /* Wrong class, endian, type, machine, shstrndx, overflowing e_shoff. */
    memcpy(mut, base, (size_t)n); mut[4] = 1; bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    memcpy(mut, base, (size_t)n); mut[5] = 2; bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    memcpy(mut, base, (size_t)n); zcl_write_u16_le(mut + 16, 2); bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    memcpy(mut, base, (size_t)n); zcl_write_u16_le(mut + 18, 243); bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    memcpy(mut, base, (size_t)n); zcl_write_u16_le(mut + 62, 4); bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    memcpy(mut, base, (size_t)n); zcl_write_u64_le(mut + 40, UINT64_MAX - 8); bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    /* Bad sh_entsize, 1-entry empty symtab, sh_link=0, missing strtab NUL, OOB st_name. */
    memcpy(mut, base, (size_t)n); zcl_write_u64_le(mut + 64 + 128 + 56, 16); bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    memcpy(mut, base, (size_t)n); zcl_write_u64_le(mut + 64 + 128 + 32, 24); bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    memcpy(mut, base, (size_t)n); zcl_write_u32_le(mut + 64 + 128 + 40, 0); bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    memcpy(mut, base, (size_t)n); mut[n - 1] = 'X'; bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    memcpy(mut, base, (size_t)n); zcl_write_u32_le(mut + 320 + 48, 9999); bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    /* Malformed st_shndx on a weak defined symbol; empty name on regular symbol. */
    memcpy(mut, base, (size_t)n); mut[320 + 24 + 4] = 0x22; zcl_write_u16_le(mut + 320 + 24 + 6, 99);
    bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    memcpy(mut, base, (size_t)n); zcl_write_u32_le(mut + 320 + 24, 0); bad_ok &= ccs_elf_rejects(mut, (size_t)n);
    return f + ccs_say(bad_ok, "elf64: truncated, non-ELF64, overflow, and malformed buffers fail closed with 0 rows");
}

static int ccs_elf_write_trunc(const char *path)
{
    static const uint8_t hdr[40] = { 0x7f, 'E', 'L', 'F', 2, 1, 1 };
    FILE *f = fopen(path, "wb");
    if (!f)
        return -1;
    int wrote = fwrite(hdr, 1, sizeof hdr, f) == sizeof hdr;
    return fclose(f) == 0 && wrote ? 0 : -1;
}

static int ccs_elf_stage_objs(const struct ccs_fx *fx, char p_rich[CCD_PATH],
                              char p_empty[CCD_PATH], char p_trunc[CCD_PATH])
{
    static const char rich_src[] =
        "extern int connect(int, int, int);\n"
        "extern __attribute__((weak)) int weak_ext(void);\n"
        "__attribute__((weak)) int def_weak_fn(void) { return 1; }\n"
        "__attribute__((weak)) int def_weak_obj = 2;\n"
        "static int loc_bss;\nint glob_bss;\n"
        "static const int loc_ro = 3;\nconst int glob_ro = 4;\n"
        "int use_all(void) { return connect(1, 2, 3) + (weak_ext ? weak_ext() : 0) + loc_bss + loc_ro; }\n";
    ccs_path(fx, "elf/rich.o", p_rich);
    ccs_path(fx, "elf/empty.o", p_empty);
    ccs_path(fx, "elf/trunc.o", p_trunc);
    if (ccs_put(fx, "elf/rich.c", rich_src) != 0 || ccs_put(fx, "elf/empty.c", "typedef int empty_elf_tu;\n") != 0)
        return -1;
    if (ccs_cc(fx, "elf/rich.c", "elf/rich.o") != 0 || ccs_cc(fx, "elf/empty.c", "elf/empty.o") != 0)
        return -1;
    return ccs_elf_write_trunc(p_trunc);
}

static int ccs_elf_has_undefs(const struct ccd_nm *nm, const char *path)
{
    int has_u = 0, has_w = 0;
    for (size_t i = 0; i < nm->n; i++) {
        has_u |= ccs_row(nm, i, path, "U", "connect");
        has_w |= ccs_row(nm, i, path, "w", "weak_ext");
    }
    return has_u && has_w;
}

static int ccs_case_elf64_parity(const struct ccs_fx *fx)
{
    char p_rich[CCD_PATH], p_empty[CCD_PATH], p_trunc[CCD_PATH];
    if (ccs_elf_stage_objs(fx, p_rich, p_empty, p_trunc) != 0)
        return ccs_say(0, "elf64: stage parity fixture") + ccs_case_elf64_malformed();
    char *objs[] = { p_empty, p_rich }, *trunc_v[] = { p_rich, p_trunc };
    struct ccd_nm elf_all = { 0 }, tool_all = { 0 }, elf_def = { 0 }, tool_def = { 0 }, direct = { 0 }, bad = { 0 };
#if defined(__APPLE__)
    const int strip = 1;
#else
    const int strip = 0;
#endif
    int r_all = ccd_run_nm(objs, 2, 0, 0, strip, &elf_all) == 0
                && ccd_run_nm_tool(objs, 2, 0, 0, strip, &tool_all) == 0;
    int r_def = ccd_run_nm(objs, 2, 1, 0, strip, &elf_def) == 0
                && ccd_run_nm_tool(objs, 2, 1, 0, strip, &tool_def) == 0;
    int r_bad = ccd_run_nm(trunc_v, 2, 0, 0, strip, &bad) == 0;
    int used_native = 1;
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    used_native = ccd_elf64_looks_elf(p_rich) && ccd_elf64_scan_file(p_rich, 0, &direct) == 0 && direct.n > 0;
#endif
    int f = ccs_say(r_all && used_native && ccs_nm_equal(&elf_all, &tool_all) && ccs_elf_has_undefs(&elf_all, p_rich),
                    "elf64: native ELF64 reader matches nm 100% identically on real compiled objects (U, w, defined)");
    f += ccs_say(r_def && ccs_nm_equal(&elf_def, &tool_def),
                 "elf64: native ELF64 defined-only (-U) scan matches nm 100% identically");
    f += ccs_say(r_bad && ccd_nm_failed(&bad),
                 "elf64: truncated on-disk ELF64 object falls back cleanly to nm failure (UNPROVEN)");
    ccd_nm_free(&elf_all);
    ccd_nm_free(&tool_all);
    ccd_nm_free(&elf_def);
    ccd_nm_free(&tool_def);
    ccd_nm_free(&direct);
    ccd_nm_free(&bad);
    return f + ccs_case_elf64_malformed();
}

int capability_closure_data_selftest(void)
{
    struct ccs_fx fx;
    if (lsc_install() != 0 || ccs_scratch(&fx) != 0) {
        fputs("capability_closure_data selftest: cannot prepare the scratch directory\n", stderr);
        return 2;
    }
    int fails = ccs_case_parse() + ccs_case_nm(&fx) + ccs_case_elf64_parity(&fx) + ccs_case_symbols(&fx) + ccs_case_platform(&fx)
              + ccs_case_scan(&fx) + ccs_case_sidecar(&fx) + ccs_case_expression(&fx) + ccs_case_long_class(&fx) + ccs_case_sets() + ccs_case_coverage() + ccs_case_epoch(&fx)
              + ccs_case_epoch_refusal(&fx) + ccs_case_epoch_unreadable(&fx) + ccs_case_when(&fx);
    lsc_unblock();
    fails += lint_fixture_cleanup(&fx.owned, fx.base) != 0;
    puts(fails == 0 ? "== selftest: PASS ==" : "== selftest: FAIL ==");
    return fails == 0 ? 0 : 1;
}
