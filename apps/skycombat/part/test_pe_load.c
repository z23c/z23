/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Purpose: prove PE32+ DLL admission, shadow staging and the POSIX load refusal on Linux.
 * Build (Linux host):
 *   cc -std=c23 -Wall -Wextra -Werror -pedantic -Iapps/skycombat/part \
 *      -Icontexts/commons/packages/zsha256/include apps/skycombat/part/test_pe_load.c \
 *      apps/skycombat/part/pe_admit.c apps/skycombat/part/pe_load.c \
 *      contexts/commons/packages/zsha256/src/zsha256.c -o test_pe_load
 * Run: test_pe_load [zero_import.dll kernel32_only.dll crt_default.dll], where the
 * optional DLLs are x86_64-w64-mingw32-gcc builds of pe_fixture_dll.c. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "pe_load.h"
#include "zsha256/zsha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define IMG 0xA00u
#define OPT 0x98u
#define SEC 0x188u
static unsigned checks, failures;
static void expect(const char *what, enum sky_pe_verdict got, enum sky_pe_verdict want)
{
    ++checks;
    if (got == want) return;
    ++failures;
    printf("FAIL %s: got %s want %s\n", what, sky_pe_verdict_name(got), sky_pe_verdict_name(want));
}
static void truth(const char *what, bool ok)
{
    ++checks;
    if (!ok) { ++failures; printf("FAIL %s\n", what); }
}
static void w16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v); w16(p + 2, v >> 16); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }
/* .rdata maps RVA 0x2000.. to file 0x400.. */
static uint8_t *rd(uint8_t *img, uint32_t rva) { return img + 0x400u + (rva - 0x2000u); }
static uint8_t *section(uint8_t *img, unsigned i) { return img + SEC + i * 40u; }
static uint8_t *dir(uint8_t *img, unsigned i) { return img + OPT + 112u + i * 8u; }

struct spec { const char *dlls[2]; bool ordinal; };
static void put_section(uint8_t *img, unsigned i, const char *name, uint32_t va, uint32_t size,
                        uint32_t raw, uint32_t flags)
{
    uint8_t *s = section(img, i);
    memcpy(s, name, strlen(name));
    w32(s + 8, size); w32(s + 12, va); w32(s + 16, size); w32(s + 20, raw); w32(s + 36, flags);
}
static void put_imports(uint8_t *img, const struct spec *sp)
{
    unsigned n = 0;
    for (; n < 2u && sp->dlls[n]; ++n) {
        uint8_t *d = rd(img, 0x2100u + n * 20u);
        uint32_t hint = 0x21C0u + n * 32u, name = 0x2200u + n * 32u;
        w32(d, 0x2140u + n * 16u); w32(d + 12, name); w32(d + 16, 0x2180u + n * 16u);
        uint64_t thunk = sp->ordinal ? (UINT64_C(1) << 63) | 5u : hint;
        w64(rd(img, 0x2140u + n * 16u), thunk);
        w64(rd(img, 0x2180u + n * 16u), thunk);
        memcpy(rd(img, hint) + 2, "GetTickCount", 13);
        memcpy(rd(img, name), sp->dlls[n], strlen(sp->dlls[n]) + 1);
    }
    if (n) { w32(dir(img, 1), 0x2100u); w32(dir(img, 1) + 4, (n + 1u) * 20u); }
}
static void build(uint8_t img[IMG], const struct spec *sp)
{
    memset(img, 0, IMG);
    img[0] = 'M'; img[1] = 'Z'; w32(img + 0x3c, 0x80u);
    memcpy(img + 0x80, "PE\0\0", 4);
    w16(img + 0x84, 0x8664u); w16(img + 0x86, 3u); w16(img + 0x94, 0xF0u); w16(img + 0x96, 0x2022u);
    uint8_t *o = img + OPT;
    w16(o, 0x20bu); w32(o + 16, 0x1000u); w32(o + 32, 0x1000u); w32(o + 36, 0x200u);
    w32(o + 56, 0x4000u); w32(o + 60, 0x200u); w32(o + 108, 16u);
    put_section(img, 0, ".text", 0x1000u, 0x200u, 0x200u, 0x60000020u);
    put_section(img, 1, ".rdata", 0x2000u, 0x400u, 0x400u, 0x40000040u);
    put_section(img, 2, ".data", 0x3000u, 0x200u, 0x800u, 0xC0000040u);
    img[0x200] = 0xC3;
    uint8_t *e = rd(img, 0x2000u);
    w32(e + 20, 1u); w32(e + 24, 1u); w32(e + 28, 0x2028u); w32(e + 32, 0x202Cu); w32(e + 36, 0x2030u);
    w32(rd(img, 0x2028u), 0x1000u); w32(rd(img, 0x202Cu), 0x2040u);
    memcpy(rd(img, 0x2040u), SKY_PE_DEFAULT_ENTRY, sizeof(SKY_PE_DEFAULT_ENTRY));
    w32(dir(img, 0), 0x2000u); w32(dir(img, 0) + 4, 0x60u);
    put_imports(img, sp);
}
static enum sky_pe_verdict check(const uint8_t *img, unsigned flags)
{ return sky_pe_validate(img, IMG, NULL, flags, NULL); }

static void test_valid(void)
{
    uint8_t img[IMG];
    struct sky_pe_report r;
    build(img, &(struct spec){0});
    expect("zero-import dll", sky_pe_validate(img, IMG, NULL, 0, &r), SKY_PE_OK);
    truth("export rva reported", r.export_rva == 0x1000u && r.sections == 3u && r.import_dlls == 0u);
    expect("zero-import dll under zero-import flag", check(img, SKY_PE_REQUIRE_ZERO_IMPORTS), SKY_PE_OK);
    expect("caller-specified symbol", sky_pe_validate(img, IMG, "zgm_module_manifest", 0, NULL), SKY_PE_OK);
    build(img, &(struct spec){{"KERNEL32.dll"}, false});
    expect("kernel32-only dll", sky_pe_validate(img, IMG, NULL, 0, &r), SKY_PE_OK);
    truth("kernel32 import counted", r.import_dlls == 1u && r.import_functions == 1u);
    expect("kernel32 under zero-import flag", check(img, SKY_PE_REQUIRE_ZERO_IMPORTS),
           SKY_PE_ERR_IMPORT_FORBIDDEN);
    build(img, &(struct spec){{"kernel32.DLL"}, false});
    expect("kernel32 case-insensitive", check(img, 0), SKY_PE_OK);
}
static void test_write_execute(void)
{
    uint8_t img[IMG];
    build(img, &(struct spec){0});
    w32(section(img, 2) + 36, 0xE0000040u);
    expect("writable+executable .data", check(img, 0), SKY_PE_ERR_WRITE_EXECUTE);
    build(img, &(struct spec){0});
    w32(section(img, 0) + 36, 0xE0000020u);
    expect("writable+executable .text", check(img, 0), SKY_PE_ERR_WRITE_EXECUTE);
    build(img, &(struct spec){0});
    w32(section(img, 2) + 36, 0xD0000040u);
    expect("shared writable section", check(img, 0), SKY_PE_ERR_SECTION);
    build(img, &(struct spec){0});
    w32(img + OPT + 16, 0x3000u);
    expect("entry point in data", check(img, 0), SKY_PE_ERR_ENTRY_POINT);
}
static void test_imports(void)
{
    static const char *const forbidden[] = {
        "WS2_32.dll", "SHELL32.dll", "ADVAPI32.dll", "USER32.dll", "NTDLL.dll", "MSVCRT.dll",
        "WININET.dll", "KERNEL32.dll.evil", "KERNEL3"
    };
    uint8_t img[IMG];
    for (size_t i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); ++i) {
        build(img, &(struct spec){{forbidden[i]}, false});
        expect(forbidden[i], check(img, 0), SKY_PE_ERR_IMPORT_FORBIDDEN);
    }
    build(img, &(struct spec){{"KERNEL32.dll", "WS2_32.dll"}, false});
    expect("kernel32 then ws2_32", check(img, 0), SKY_PE_ERR_IMPORT_FORBIDDEN);
    build(img, &(struct spec){{"KERNEL32.dll"}, true});
    expect("ordinal-only import", check(img, 0), SKY_PE_ERR_IMPORT_ORDINAL);
    build(img, &(struct spec){{"KERNEL32.dll"}, false});
    w32(dir(img, 1), 0x23F0u);
    expect("import descriptor past section", check(img, 0), SKY_PE_ERR_IMPORT_MALFORMED);
    build(img, &(struct spec){{"KERNEL32.dll"}, false});
    memset(rd(img, 0x2200u), 'A', 0x200u);
    expect("unterminated dll name", check(img, 0), SKY_PE_ERR_IMPORT_MALFORMED);
    build(img, &(struct spec){{"KERNEL32.dll"}, false});
    w64(rd(img, 0x2140u), 0x9000u);
    expect("hint/name outside image", check(img, 0), SKY_PE_ERR_IMPORT_MALFORMED);
    build(img, &(struct spec){0});
    w32(dir(img, 13), 0x2300u); w32(dir(img, 13) + 4, 0x20u);
    expect("delay import table", check(img, 0), SKY_PE_ERR_DELAY_IMPORT);
}
static void test_headers(void)
{
    uint8_t img[IMG];
    build(img, &(struct spec){0});
    for (size_t n = 0; n < IMG; ++n)
        if (sky_pe_validate(img, n, NULL, 0, NULL) == SKY_PE_OK) { truth("every prefix refused", false); break; }
    expect("truncated dos header", sky_pe_validate(img, 32, NULL, 0, NULL), SKY_PE_ERR_TRUNCATED);
    expect("truncated section data", sky_pe_validate(img, IMG - 1u, NULL, 0, NULL), SKY_PE_ERR_SECTION);
    expect("null bytes", sky_pe_validate(NULL, IMG, NULL, 0, NULL), SKY_PE_ERR_ARGUMENT);
    expect("unknown flag", check(img, 2u), SKY_PE_ERR_ARGUMENT);
    img[0] = 'Z';
    expect("bad MZ", check(img, 0), SKY_PE_ERR_DOS_HEADER);
    build(img, &(struct spec){0});
    w32(img + 0x3c, 0xFFFFFFF0u);
    expect("bogus e_lfanew far", check(img, 0), SKY_PE_ERR_DOS_HEADER);
    w32(img + 0x3c, 0x10u);
    expect("bogus e_lfanew inside dos header", check(img, 0), SKY_PE_ERR_DOS_HEADER);
    build(img, &(struct spec){0});
    img[0x82] = 'X';
    expect("bad PE signature", check(img, 0), SKY_PE_ERR_SIGNATURE);
    build(img, &(struct spec){0});
    w16(img + 0x84, 0x14cu);
    expect("i386 machine", check(img, 0), SKY_PE_ERR_MACHINE);
    build(img, &(struct spec){0});
    w16(img + 0x96, 0x0022u);
    expect("exe, not dll", check(img, 0), SKY_PE_ERR_NOT_DLL);
    build(img, &(struct spec){0});
    w16(img + OPT, 0x10bu);
    expect("PE32 optional header", check(img, 0), SKY_PE_ERR_OPTIONAL_HEADER);
    build(img, &(struct spec){0});
    w32(section(img, 1) + 12, 0x1100u);
    expect("overlapping section rva", check(img, 0), SKY_PE_ERR_SECTION);
    build(img, &(struct spec){0});
    w32(section(img, 2) + 20, 0x900u);
    expect("section raw data past file", check(img, 0), SKY_PE_ERR_SECTION);
    build(img, &(struct spec){0});
    w32(img + OPT + 56, 0x3100u);
    expect("section past SizeOfImage", check(img, 0), SKY_PE_ERR_SECTION);
}
static void test_alignment(void)
{
    uint8_t img[IMG];
    build(img, &(struct spec){0});
    w32(img + OPT + 36, 1u);
    expect("file alignment 1", check(img, 0), SKY_PE_ERR_OPTIONAL_HEADER);
    build(img, &(struct spec){0});
    w32(img + OPT + 32, 0x200u);
    expect("sub-page section alignment", check(img, 0), SKY_PE_ERR_OPTIONAL_HEADER);
    build(img, &(struct spec){0});
    memmove(img + 0x810, img + 0x800, 0x1F0u);
    w32(section(img, 2) + 20, 0x810u);
    w32(section(img, 2) + 16, 0x1F0u);
    expect("unaligned raw pointer", check(img, 0), SKY_PE_ERR_SECTION);
    build(img, &(struct spec){0});
    w32(section(img, 2) + 12, 0x3100u);
    expect("unaligned section rva", check(img, 0), SKY_PE_ERR_SECTION);
}
/* Two names at 0x2060 with both ordinals 0; GetProcAddress binary-searches them. */
static enum sky_pe_verdict two_names(const char *second)
{
    uint8_t img[IMG];
    build(img, &(struct spec){0});
    w32(rd(img, 0x2000u) + 24, 2u); w32(rd(img, 0x2000u) + 32, 0x2060u); w32(rd(img, 0x2000u) + 36, 0x2068u);
    w32(rd(img, 0x2060u), 0x2040u); w32(rd(img, 0x2064u), 0x2070u);
    memcpy(rd(img, 0x2070u), second, strlen(second) + 1);
    return check(img, 0);
}
static void test_exports(void)
{
    expect("sorted export names", two_names("zzz"), SKY_PE_OK);
    expect("unsorted export names", two_names("aaa"), SKY_PE_ERR_EXPORT_MALFORMED);
    expect("duplicate export names", two_names(SKY_PE_DEFAULT_ENTRY), SKY_PE_ERR_EXPORT_MALFORMED);
    uint8_t img[IMG];
    build(img, &(struct spec){0});
    expect("missing symbol", sky_pe_validate(img, IMG, "zgm_other", 0, NULL), SKY_PE_ERR_EXPORT_MISSING);
    w32(rd(img, 0x2028u), 0x2050u);
    expect("forwarded export", check(img, 0), SKY_PE_ERR_EXPORT_FORWARDED);
    build(img, &(struct spec){0});
    w32(dir(img, 0), 0); w32(dir(img, 0) + 4, 0);
    expect("no export directory", check(img, 0), SKY_PE_ERR_EXPORT_MISSING);
    build(img, &(struct spec){0});
    w16(rd(img, 0x2030u), 7u);
    expect("ordinal past function table", check(img, 0), SKY_PE_ERR_EXPORT_MALFORMED);
    build(img, &(struct spec){0});
    w32(rd(img, 0x2000u) + 24, 0x40000000u);
    expect("export name count overflow", check(img, 0), SKY_PE_ERR_EXPORT_MALFORMED);
}

static void test_shadow_path(void)
{
    static const char *const bad[] = {"../evil", "a/b", "a\\b", "c:x", "", ".", "a.b",
        "x123456789012345678901234567890123456789012345678901234567890abcd"};
    uint8_t digest[32] = {0xde, 0xad, 0xbe, 0xef, 0x01};
    char out[SKY_PE_PATH_MAX];
    expect("shadow path", sky_pe_shadow_path(out, sizeof(out), "/tmp/m", "hud", 7, digest), SKY_PE_OK);
    truth("shadow path format", !strcmp(out, "/tmp/m/hud_gen7_deadbeef.dll"));
    expect("shadow path trailing separator", sky_pe_shadow_path(out, sizeof(out), "/tmp/m/", "hud-2", 1, digest), SKY_PE_OK);
    truth("no doubled separator", !strcmp(out, "/tmp/m/hud-2_gen1_deadbeef.dll"));
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        expect(bad[i], sky_pe_shadow_path(out, sizeof(out), "/tmp", bad[i], 1, digest), SKY_PE_ERR_MODULE_NAME);
    expect("generation zero", sky_pe_shadow_path(out, sizeof(out), "/tmp", "hud", 0, digest), SKY_PE_ERR_ARGUMENT);
    expect("tiny buffer", sky_pe_shadow_path(out, 8, "/tmp", "hud", 1, digest), SKY_PE_ERR_PATH);
    truth("tiny buffer cleared", out[0] == '\0');
}
static bool read_file(const char *path, uint8_t **out, size_t *n)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    *out = malloc(SKY_PE_MAX_BYTES);
    *n = *out ? fread(*out, 1, SKY_PE_MAX_BYTES, f) : 0;
    bool ok = *out && !ferror(f);
    fclose(f);
    return ok;
}
static bool same_file(const char *path, const uint8_t *bytes, size_t n)
{
    uint8_t *got = NULL;
    size_t m = 0;
    bool ok = read_file(path, &got, &m) && m == n && !memcmp(got, bytes, n);
    free(got);
    return ok;
}
static void test_stage(const char *dir)
{
    uint8_t one[IMG], two[IMG], d1[32], d2[32];
    char p1[SKY_PE_PATH_MAX], p2[SKY_PE_PATH_MAX], again[SKY_PE_PATH_MAX];
    build(one, &(struct spec){0});
    build(two, &(struct spec){{"KERNEL32.dll"}, false});
    zsha256(one, IMG, d1); zsha256(two, IMG, d2);
    struct sky_pe_stage s = {.dir = dir, .module = "hud", .generation = 1, .digest = d1, .bytes = one, .length = IMG};
    expect("stage gen1", sky_pe_stage_shadow(&s, p1, sizeof(p1)), SKY_PE_OK);
    struct sky_pe_stage t = {.dir = dir, .module = "hud", .generation = 2, .digest = d2, .bytes = two, .length = IMG};
    expect("stage gen2", sky_pe_stage_shadow(&t, p2, sizeof(p2)), SKY_PE_OK);
    truth("generations distinct", strcmp(p1, p2) && strstr(p1, "_gen1_") && strstr(p2, "_gen2_"));
    truth("gen1 content parity", same_file(p1, one, IMG));
    truth("gen2 content parity", same_file(p2, two, IMG));
    s.bytes = two;
    expect("gen1 is immutable", sky_pe_stage_shadow(&s, again, sizeof(again)), SKY_PE_ERR_EXISTS);
    truth("gen1 unchanged after refusal", same_file(p1, one, IMG));
    char tmp[SKY_PE_PATH_MAX + 8];
    snprintf(tmp, sizeof(tmp), "%s.tmp", p1);
    truth("no temp left behind", access(tmp, F_OK) != 0);
    struct sky_pe_stage evil = t;
    evil.module = "../evil"; evil.generation = 3;
    expect("stage traversal", sky_pe_stage_shadow(&evil, again, sizeof(again)), SKY_PE_ERR_MODULE_NAME);
    uint8_t bad[IMG];
    build(bad, &(struct spec){{"WS2_32.dll"}, false});
    struct sky_pe_stage refused = {.dir = dir, .module = "hud", .generation = 4, .digest = d1, .bytes = bad, .length = IMG};
    expect("stage refuses forbidden import", sky_pe_stage_shadow(&refused, again, sizeof(again)), SKY_PE_ERR_IMPORT_FORBIDDEN);
    truth("refused stage wrote nothing", again[0] == '\0');

    struct sky_pe_module m;
    expect("load admitted gen1 on POSIX", sky_pe_load_shadow(p1, NULL, 0, &m), SKY_PE_ERR_UNSUPPORTED_HOST);
    expect("load gen2 under zero-import flag", sky_pe_load_shadow(p2, NULL, SKY_PE_REQUIRE_ZERO_IMPORTS, &m),
           SKY_PE_ERR_IMPORT_FORBIDDEN);
    expect("load missing file", sky_pe_load_shadow("/nonexistent/x.dll", NULL, 0, &m), SKY_PE_ERR_IO);
    expect("unload nothing", sky_pe_unload_shadow(NULL, true), SKY_PE_ERR_ARGUMENT);
    m = (struct sky_pe_module){.handle = &m};
    expect("unload before drain fence", sky_pe_unload_shadow(&m, false), SKY_PE_ERR_FENCE);
    expect("unload on POSIX", sky_pe_unload_shadow(&m, true), SKY_PE_ERR_UNSUPPORTED_HOST);
    truth("failed unload keeps module", m.handle == &m);
    remove(p1); remove(p2);
}
static void test_fixture(const char *path, unsigned flags, enum sky_pe_verdict want)
{
    uint8_t *bytes = NULL;
    size_t n = 0;
    truth(path, read_file(path, &bytes, &n));
    if (bytes) expect(path, sky_pe_validate(bytes, n, NULL, flags, NULL), want);
    free(bytes);
}
int main(int argc, char **argv)
{
    test_valid(); test_write_execute(); test_imports(); test_headers(); test_alignment(); test_exports(); test_shadow_path();
    const char *base = getenv("TMPDIR");
    char dir[SKY_PE_PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/sky_pe_XXXXXX", base && *base ? base : ".");
    truth("scratch directory", mkdtemp(dir) != NULL);
    test_stage(dir);
    rmdir(dir);
    if (argc == 4) {
        test_fixture(argv[1], SKY_PE_REQUIRE_ZERO_IMPORTS, SKY_PE_OK);
        test_fixture(argv[2], 0, SKY_PE_OK);
        test_fixture(argv[2], SKY_PE_REQUIRE_ZERO_IMPORTS, SKY_PE_ERR_IMPORT_FORBIDDEN);
        test_fixture(argv[3], 0, SKY_PE_ERR_IMPORT_FORBIDDEN);
    }
    printf("test_pe_load: %u checks, %u failures%s\n", checks, failures,
           argc == 4 ? " (with MinGW fixtures)" : "");
    return failures ? 1 : 0;
}
