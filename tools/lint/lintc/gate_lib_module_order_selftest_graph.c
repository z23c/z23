/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: fixtures for the lib module link-graph measurement
 * (gate_lib_module_order_graph.c). Writes tiny relocatable ELF64 objects
 * with a real symbol table (one defined function, any number of undefined
 * references) so the real nm joins them, then checks the object-tree rules
 * (newest epoch, stale-source filter) and the --edges / --modules / --fas
 * reports against the expected text. Used by
 * gate_lib_module_order_selftest.c.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include "base/serialize_le.h"
#include "lintc.h"
#include "lintc_denied_fixture.h"
#include "lintc_stream.h"
#include "gate_lib_module_order_graph.h"
#include "gate_lib_module_order_priv.h"

enum { LMSG_PATH = 1024, LMSG_IMG = 4096, LMSG_REPORT = 8192, LMSG_SYMS = 8,
       LMSG_SHNUM = 5 };

/* Appends s to the string table at *used; returns its offset. */
static uint32_t lmsg_str(unsigned char *tab, size_t *used, const char *s)
{
    uint32_t at = (uint32_t)*used;
    size_t n = strlen(s) + 1;
    memcpy(tab + *used, s, n);
    *used += n;
    return at;
}

static void lmsg_shdr(unsigned char *b, size_t at, const uint64_t f[8])
{
    zcl_write_u32_le(b + at, (uint32_t)f[0]);
    zcl_write_u32_le(b + at + 4, (uint32_t)f[1]);
    zcl_write_u64_le(b + at + 8, f[2]);
    zcl_write_u64_le(b + at + 24, f[3]);
    zcl_write_u64_le(b + at + 32, f[4]);
    zcl_write_u32_le(b + at + 40, (uint32_t)f[5]);
    zcl_write_u32_le(b + at + 44, (uint32_t)f[6]);
    zcl_write_u64_le(b + at + 56, f[7]);
}

static void lmsg_ehdr(unsigned char *b, size_t shoff)
{
    memcpy(b, "\177ELF\2\1\1", 7);
    zcl_write_u16_le(b + 16, (uint16_t)(1));       /* ET_REL */
    zcl_write_u16_le(b + 18, (uint16_t)(62));      /* EM_X86_64 */
    zcl_write_u32_le(b + 20, 1);
    zcl_write_u64_le(b + 40, shoff);
    zcl_write_u16_le(b + 52, (uint16_t)(64));
    zcl_write_u16_le(b + 58, (uint16_t)(64));
    zcl_write_u16_le(b + 60, (uint16_t)(LMSG_SHNUM));
    zcl_write_u16_le(b + 62, (uint16_t)(LMSG_SHNUM - 1));
}

/* Builds the object image: .text (empty), .symtab, .strtab, .shstrtab.
 * Symbol 1 is the defined function def, the rest are undefined globals.
 * Returns the image size. */
static size_t lmsg_image(unsigned char *b, const char *def,
                         const char *const *undef, int nundef)
{
    static const char shs[] = "\0.text\0.symtab\0.strtab\0.shstrtab";
    unsigned char strtab[512] = { 0 };
    size_t su = 1;
    int nsym = 2 + nundef;
    uint32_t name[LMSG_SYMS + 2] = { 0 };
    name[1] = lmsg_str(strtab, &su, def);
    for (int i = 0; i < nundef; i++)
        name[2 + i] = lmsg_str(strtab, &su, undef[i]);
    size_t sto = 64, sym = (sto + su + 7) & ~(size_t)7;
    size_t shso = sym + 24 * (size_t)nsym;
    size_t shdr = (shso + sizeof shs + 7) & ~(size_t)7;
    memset(b, 0, shdr + 64 * LMSG_SHNUM);
    memcpy(b + sto, strtab, su);
    memcpy(b + shso, shs, sizeof shs);
    for (int i = 1; i < nsym; i++) {
        size_t at = sym + 24 * (size_t)i;
        zcl_write_u32_le(b + at, name[i]);
        b[at + 4] = i == 1 ? 0x12 : 0x10; /* GLOBAL FUNC / GLOBAL NOTYPE */
        zcl_write_u16_le(b + at + 6, (uint16_t)(i == 1 ? 1 : 0));
    }
    lmsg_ehdr(b, shdr);
    const uint64_t t[8] = { 1, 1, 6, 64, 0, 0, 0, 0 };
    const uint64_t s[8] = { 7, 2, 0, sym, 24 * (uint64_t)nsym, 3, 1, 24 };
    const uint64_t r[8] = { 15, 3, 0, sto, su, 0, 0, 0 };
    const uint64_t h[8] = { 23, 3, 0, shso, sizeof shs, 0, 0, 0 };
    lmsg_shdr(b, shdr + 64, t);
    lmsg_shdr(b, shdr + 128, s);
    lmsg_shdr(b, shdr + 192, r);
    lmsg_shdr(b, shdr + 256, h);
    return shdr + 64 * LMSG_SHNUM;
}

static int lmsg_write_obj(const char *path, const char *def,
                          const char *const *undef, int nundef)
{
    static unsigned char img[LMSG_IMG];
    size_t n = lmsg_image(img, def, undef, nundef);
    FILE *f = lint_fixture_output(path, false);
    if (!f)
        return die("z23-lint: cannot write %s\n", path);
    int bad = fwrite(img, 1, n, f) != n;
    bad |= fclose(f) != 0;
    return bad ? die("z23-lint: cannot write %s\n", path) : 0;
}

/* Only the suffix below the owned fixture is created here. Sibling modules
 * share their lib/ directory, which must remain private on Windows. */
static int lmsg_mkdirs(const char *base, char *path)
{
#if defined(_WIN32)
    for (char *p = path + strlen(base) + 1; ; p++) {
        if (*p && *p != '/')
            continue;
        char saved = *p;
        *p = '\0';
        if (!platform_private_directory_ensure(path))
            return die("z23-lint: cannot create private fixture %s\n", path);
        if (!saved)
            return 0;
        *p = saved;
    }
#else
    (void)base;
    return csr_mkdirs(path);
#endif
}

/* Lays down lib/<mod>/src/<mod>.o under dir: it defines def_<mod> and
 * references def_<t> for each target t. */
static int lmsg_module(const char *dir, const char *mod,
                       const char *const *to, int nto)
{
    char path[LMSG_PATH], def[LMSG_PATH], sub[LMSG_PATH];
    char refs[LMSG_SYMS][128];
    const char *undef[LMSG_SYMS];
    if (nto > LMSG_SYMS)
        return 2;
    for (int i = 0; i < nto; i++) {
        if (ovf(snprintf(refs[i], sizeof refs[i], "def_%s", to[i]),
                sizeof refs[i]))
            return 2;
        undef[i] = refs[i];
    }
    if (ovf(snprintf(sub, sizeof sub, "%s/lib/%s/src", dir, mod), sizeof sub) ||
        ovf(snprintf(path, sizeof path, "%s/%s.o", sub, mod), sizeof path) ||
        ovf(snprintf(def, sizeof def, "def_%s", mod), sizeof def))
        return 2;
    int rc = lmsg_mkdirs(dir, sub);
    return rc ? rc : lmsg_write_obj(path, def, undef, nto);
}

/* Index of name in the module table, adding it when new; -1 when full. */
static int lmsg_mod_index(char mods[][64], int *nm, const char *name)
{
    for (int i = 0; i < *nm; i++)
        if (strcmp(mods[i], name) == 0)
            return i;
    if (*nm >= LMSG_SYMS)
        return -1;
    snprintf(mods[*nm], 64, "%s", name);
    return (*nm)++;
}

/* Spec "a>b;a>c;d": one module per distinct name, with an edge per "x>y".
 * Returns 0, or non-zero after a message. */
int lmos_write_graph(const char *dir, const char *spec)
{
    char mods[LMSG_SYMS][64], to[LMSG_SYMS][LMSG_SYMS][64];
    int nto[LMSG_SYMS] = { 0 }, nm = 0;
    char buf[256];
    if (ovf(snprintf(buf, sizeof buf, "%s", spec), sizeof buf))
        return 2;
    for (char *tok = strtok(buf, ";"); tok; tok = strtok(NULL, ";")) {
        char *gt = strchr(tok, '>');
        if (gt)
            *gt++ = '\0';
        int m = lmsg_mod_index(mods, &nm, tok);
        if (gt && m >= 0 && nto[m] < LMSG_SYMS) {
            snprintf(to[m][nto[m]++], sizeof to[0][0], "%s", gt);
            (void)lmsg_mod_index(mods, &nm, gt); /* every target is a module */
        }
    }
    for (int m = 0; m < nm; m++) {
        const char *tp[LMSG_SYMS];
        for (int i = 0; i < nto[m]; i++)
            tp[i] = to[m][i];
        int rc = lmsg_module(dir, mods[m], tp, nto[m]);
        if (rc)
            return rc;
    }
    return 0;
}

/* ── report checks ────────────────────────────────────────────────────── */

static int lmsg_report(int mode, const char *root, const char *objroot,
                       char *buf, size_t cap)
{
    struct lmg_req rq = { mode, root, NULL, objroot };
    memset(buf, 0, cap);
    FILE *f = lintc_tmpfile();
    if (!f)
        return -1;
    int rc = lmg_run(&rq, f, NULL);
    size_t n;
    if (lintc_close_report(f, buf, cap, &n) || memchr(buf, '\0', n))
        return -1;
    return rc;
}

static int lmsg_expect(const char *what, int mode, const char *root,
                       const char *objroot, int want_rc, const char *want,
                       const char *forbid)
{
    char buf[LMSG_REPORT];
    int rc = lmsg_report(mode, root, objroot, buf, sizeof buf);
    if (rc != want_rc || (want && !strstr(buf, want)) ||
        (forbid && strstr(buf, forbid))) {
        fprintf(stderr, "check_lib_module_order selftest: %s: rc=%d (want "
                "%d), report lacks \"%s\" or holds \"%s\"\n%s", what, rc,
                want_rc, want ? want : "", forbid ? forbid : "", buf);
        return 1;
    }
    printf("  selftest ok: %s\n", what);
    return 0;
}

/* Writes root/lib/<mod>/src/<mod>.c, the source that keeps mod's object. */
static int lmsg_source(const char *root, const char *mod)
{
    char dir[LMSG_PATH], path[LMSG_PATH], text[128];
    if (ovf(snprintf(dir, sizeof dir, "%s/lib/%s/src", root, mod), sizeof dir) ||
        ovf(snprintf(path, sizeof path, "%s/%s.c", dir, mod), sizeof path) ||
        ovf(snprintf(text, sizeof text, "int def_%s;\n", mod), sizeof text))
        return 2;
    int rc = lmsg_mkdirs(root, dir);
    return rc ? rc : lint_fixture_write(path, text);
}

/* Pin the old epoch to Unix time 1000. Directory transactions do not grant
 * FILE_WRITE_ATTRIBUTES. Check the extra handle against the retained one
 * before setting either timestamp. */
static bool lmsg_backdate(const char *old)
{
#if defined(_WIN32)
    lint_fixture_dir dir;
    wchar_t wide[32768];
    platform_directory_transaction_init(&dir);
    if (!platform_windows_wide_path(old, wide) ||
        !platform_directory_transaction_open_confined(&dir, old))
        return false;
    HANDLE h = CreateFileW(wide, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    lint_fixture_dir writable = { (uintptr_t)h };
    struct platform_directory_identity a, b;
    const SYSTEMTIME then = { .wYear = 1970, .wMonth = 1, .wDay = 1,
                              .wMinute = 16, .wSecond = 40 };
    FILETIME ft;
    bool ok = platform_directory_transaction_identity(&dir, &a) &&
              platform_directory_transaction_identity(&writable, &b) &&
              a.volume == b.volume && a.file_low == b.file_low &&
              a.file_high == b.file_high && SystemTimeToFileTime(&then, &ft) &&
              SetFileTime(h, NULL, &ft, &ft);
    platform_directory_transaction_close(&dir);
    return h != INVALID_HANDLE_VALUE && CloseHandle(h) && ok;
#else
    struct timeval tv[2] = { { 1000, 0 }, { 1000, 0 } };
    return utimes(old, tv) == 0;
#endif
}

/* Two epochs (the newer one wins) plus an object whose source is gone. */
static int lmsg_tree(const char *root)
{
    char old[LMSG_PATH], cur[LMSG_PATH];
    if (ovf(snprintf(old, sizeof old, "%s/build/obj/epochs/old", root),
            sizeof old) ||
        ovf(snprintf(cur, sizeof cur, "%s/build/obj/epochs/new", root),
            sizeof cur))
        return 2;
    int rc = lmsg_mkdirs(root, old) || lmsg_mkdirs(root, cur);
    rc = rc ? rc : lmos_write_graph(old, "zeta>alpha");
    rc = rc ? rc : lmos_write_graph(cur, "alpha>beta;beta>alpha;gone>alpha");
    rc = rc ? rc : lmsg_source(root, "alpha");
    rc = rc ? rc : lmsg_source(root, "beta");
    if (rc)
        return rc;
    if (!lmsg_backdate(old))
        return die("z23-lint: cannot set mtime on %s\n", old);
    return 0;
}

int lmos_graph_selftest(const char *root)
{
#if defined(_WIN32)
    if (!platform_private_directory_create(root))
        return die("z23-lint: cannot create graph fixture %s\n", root);
#endif
    int rc = lmsg_tree(root);
    if (rc)
        return rc;
    int bad = 0;
    bad |= lmsg_expect("edges: newest epoch, stale source dropped",
                       LMG_EDGES, root, "build/obj", 0,
                       "lib/alpha\tlib/beta\tdef_beta\tlib/alpha/src/alpha.c",
                       "lib/gone");
    bad |= lmsg_expect("edges: the older epoch is not measured", LMG_EDGES,
                       root, "build/obj", 0, NULL, "lib/zeta");
    bad |= lmsg_expect("modules: stale object leaves no module", LMG_MODULES,
                       root, "build/obj", 0, "lib/beta\n", "lib/gone");
    bad |= lmsg_expect("fas: a two-module cycle needs one back edge", LMG_FAS,
                       root, "build/obj", 0,
                       "MINIMUM FEEDBACK ARC SET over the whole lib/ subgraph "
                       "= 1", NULL);
    bad |= lmsg_expect("summary: unknown root measures nothing", LMG_SUMMARY,
                       root, "build/missing", LMG_NONE, NULL, NULL);
    return bad;
}
