/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Purpose: fail-closed PE32+ AMD64 DLL admission by byte inspection on every host. */
#include "pe_load.h"
#include <string.h>

#define PE_MAX_SECTIONS 96u
#define PE_MAX_IMPORT_DLLS 16u
#define PE_MAX_IMPORT_FUNCS 4096u
#define PE_MAX_EXPORT_NAMES 65536u
#define PE_MAX_NAME 256u
#define SCN_EXECUTE 0x20000000u
#define SCN_WRITE 0x80000000u
#define SCN_SHARED 0x10000000u
#define SCN_CODE 0x00000020u

struct pe_image {
    const uint8_t *b;
    size_t n, opt, sec;
    uint32_t dirs, image_size, headers_size, entry, salign, falign;
    uint16_t nsec;
};

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (unsigned)p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return rd16(p) | (uint32_t)rd16(p + 2) << 16; }
static uint64_t rd64(const uint8_t *p) { return rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static bool span(const struct pe_image *im, uint64_t off, uint64_t len)
{ return off <= im->n && len <= im->n - off; }
static const uint8_t *section(const struct pe_image *im, unsigned i)
{ return im->b + im->sec + (size_t)i * 40u; }
/* Bytes a loader maps from file data: the raw size, clipped by a nonzero VirtualSize. */
static uint32_t raw_extent(const uint8_t *s)
{
    uint32_t vsize = rd32(s + 8), raw = rd32(s + 16);
    return vsize && vsize < raw ? vsize : raw;
}
static uint32_t virtual_extent(const uint8_t *s)
{
    uint32_t vsize = rd32(s + 8), raw = rd32(s + 16);
    return vsize ? vsize : raw;
}
/* Pointer to len file bytes at rva and the bytes left in that section's data. */
static const uint8_t *rva_ptr(const struct pe_image *im, uint64_t rva, uint64_t len, size_t *avail)
{
    for (unsigned i = 0; i < im->nsec; ++i) {
        const uint8_t *s = section(im, i);
        uint64_t va = rd32(s + 12), raw = raw_extent(s);
        if (rva < va || rva - va >= raw || len > raw - (rva - va)) continue;
        if (avail) *avail = (size_t)(raw - (rva - va));
        return im->b + rd32(s + 20) + (rva - va);
    }
    return NULL;
}
static const char *rva_cstr(const struct pe_image *im, uint64_t rva)
{
    size_t avail = 0;
    const uint8_t *p = rva_ptr(im, rva, 1, &avail);
    if (!p) return NULL;
    if (avail > PE_MAX_NAME) avail = PE_MAX_NAME;
    return memchr(p, 0, avail) && p[0] ? (const char *)p : NULL;
}
static void directory(const struct pe_image *im, unsigned index, uint32_t *rva, uint32_t *size)
{
    *rva = *size = 0;
    if (index >= im->dirs) return;
    const uint8_t *d = im->b + im->opt + 112u + (size_t)index * 8u;
    *rva = rd32(d);
    *size = rd32(d + 4);
}

static enum sky_pe_verdict check_file_header(struct pe_image *im)
{
    if (im->n < 64u) return SKY_PE_ERR_TRUNCATED;
    if (im->b[0] != 'M' || im->b[1] != 'Z') return SKY_PE_ERR_DOS_HEADER;
    uint32_t lfanew = rd32(im->b + 0x3c);
    if (lfanew < 64u || lfanew % 4u || lfanew >= im->n) return SKY_PE_ERR_DOS_HEADER;
    if (!span(im, lfanew, 24u)) return SKY_PE_ERR_TRUNCATED;
    const uint8_t *pe = im->b + lfanew;
    if (memcmp(pe, "PE\0\0", 4)) return SKY_PE_ERR_SIGNATURE;
    if (rd16(pe + 4) != 0x8664u) return SKY_PE_ERR_MACHINE;
    uint16_t characteristics = rd16(pe + 22);
    if ((characteristics & 0x2002u) != 0x2002u) return SKY_PE_ERR_NOT_DLL;
    im->nsec = rd16(pe + 6);
    if (!im->nsec || im->nsec > PE_MAX_SECTIONS) return SKY_PE_ERR_SECTION;
    uint16_t opt_size = rd16(pe + 20);
    im->opt = (size_t)lfanew + 24u;
    if (opt_size < 112u + 16u || !span(im, im->opt, opt_size)) return SKY_PE_ERR_OPTIONAL_HEADER;
    im->sec = im->opt + opt_size;
    return SKY_PE_OK;
}
/* Refuse layouts the Windows loader reinterprets: sub-sector file alignment
 * rounds raw pointers down and sub-page section alignment aliases file and
 * virtual offsets, so the validator could read other bytes than are mapped. */
static bool alignment_ok(uint32_t salign, uint32_t falign)
{
    bool pow2 = salign && falign && !(salign & (salign - 1u)) && !(falign & (falign - 1u));
    return pow2 && falign >= 0x200u && falign <= 0x10000u && salign >= 0x1000u && falign <= salign;
}
static enum sky_pe_verdict check_optional_header(struct pe_image *im)
{
    const uint8_t *o = im->b + im->opt;
    size_t opt_size = im->sec - im->opt;
    if (rd16(o) != 0x20bu) return SKY_PE_ERR_OPTIONAL_HEADER;
    im->dirs = rd32(o + 108);
    if (im->dirs < 2u || im->dirs > 16u || opt_size < 112u + (size_t)im->dirs * 8u)
        return SKY_PE_ERR_OPTIONAL_HEADER;
    im->salign = rd32(o + 32);
    im->falign = rd32(o + 36);
    if (!alignment_ok(im->salign, im->falign)) return SKY_PE_ERR_OPTIONAL_HEADER;
    im->entry = rd32(o + 16);
    im->image_size = rd32(o + 56);
    im->headers_size = rd32(o + 60);
    if (!span(im, im->sec, (uint64_t)im->nsec * 40u)) return SKY_PE_ERR_TRUNCATED;
    if (im->headers_size < im->sec + (size_t)im->nsec * 40u || im->headers_size > im->image_size)
        return SKY_PE_ERR_OPTIONAL_HEADER;
    return SKY_PE_OK;
}
static enum sky_pe_verdict check_one_section(const struct pe_image *im, const uint8_t *s,
                                             uint64_t *next_va)
{
    uint32_t flags = rd32(s + 36);
    if ((flags & SCN_WRITE) && (flags & SCN_EXECUTE)) return SKY_PE_ERR_WRITE_EXECUTE;
    if (flags & SCN_SHARED) return SKY_PE_ERR_SECTION;
    uint64_t va = rd32(s + 12), extent = virtual_extent(s);
    if (!extent || va < *next_va || va + extent > im->image_size) return SKY_PE_ERR_SECTION;
    if (va % im->salign || rd32(s + 20) % im->falign) return SKY_PE_ERR_SECTION;
    if (rd32(s + 16) && !span(im, rd32(s + 20), rd32(s + 16))) return SKY_PE_ERR_SECTION;
    *next_va = va + extent;
    return SKY_PE_OK;
}
static enum sky_pe_verdict check_sections(const struct pe_image *im)
{
    uint64_t next_va = im->headers_size;
    bool entry_ok = im->entry == 0;
    for (unsigned i = 0; i < im->nsec; ++i) {
        const uint8_t *s = section(im, i);
        enum sky_pe_verdict v = check_one_section(im, s, &next_va);
        if (v != SKY_PE_OK) return v;
        uint64_t va = rd32(s + 12);
        if ((rd32(s + 36) & SCN_EXECUTE) && im->entry >= va && im->entry - va < raw_extent(s))
            entry_ok = true;
    }
    return entry_ok ? SKY_PE_OK : SKY_PE_ERR_ENTRY_POINT;
}

static bool ascii_ieq(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b) {
        unsigned ca = (unsigned char)*a, cb = (unsigned char)*b;
        if (ca >= 'a' && ca <= 'z') ca -= 32u;
        if (cb >= 'a' && cb <= 'z') cb -= 32u;
        if (ca != cb) return false;
    }
    return *a == *b;
}
static enum sky_pe_verdict import_functions(const struct pe_image *im, uint32_t thunks,
                                            struct sky_pe_report *r)
{
    for (uint64_t i = 0; i <= PE_MAX_IMPORT_FUNCS; ++i) {
        const uint8_t *t = rva_ptr(im, thunks + i * 8u, 8u, NULL);
        if (!t) return SKY_PE_ERR_IMPORT_MALFORMED;
        uint64_t thunk = rd64(t);
        if (!thunk) return i ? SKY_PE_OK : SKY_PE_ERR_IMPORT_MALFORMED;
        if (thunk >> 63) return SKY_PE_ERR_IMPORT_ORDINAL;
        if (thunk >> 31 || !rva_ptr(im, thunk, 2u, NULL) || !rva_cstr(im, thunk + 2u))
            return SKY_PE_ERR_IMPORT_MALFORMED;
        ++r->import_functions;
    }
    return SKY_PE_ERR_IMPORT_MALFORMED;
}
static bool descriptor_end(const uint8_t *d)
{
    for (unsigned i = 0; i < 20u; ++i) if (d[i]) return false;
    return true;
}
/* One non-terminator descriptor: KERNEL32.dll by name, with a valid name thunk list. */
static enum sky_pe_verdict import_descriptor(const struct pe_image *im, const uint8_t *d,
                                             unsigned flags, struct sky_pe_report *r)
{
    if (flags & SKY_PE_REQUIRE_ZERO_IMPORTS) return SKY_PE_ERR_IMPORT_FORBIDDEN;
    const char *name = rva_cstr(im, rd32(d + 12));
    if (!name) return SKY_PE_ERR_IMPORT_MALFORMED;
    if (!ascii_ieq(name, "KERNEL32.dll")) return SKY_PE_ERR_IMPORT_FORBIDDEN;
    uint32_t thunks = rd32(d) ? rd32(d) : rd32(d + 16);
    if (!thunks || !rd32(d + 16)) return SKY_PE_ERR_IMPORT_MALFORMED;
    enum sky_pe_verdict v = import_functions(im, thunks, r);
    if (v == SKY_PE_OK) ++r->import_dlls;
    return v;
}
static enum sky_pe_verdict check_imports(const struct pe_image *im, unsigned flags,
                                         struct sky_pe_report *r)
{
    uint32_t rva, size;
    directory(im, 13, &rva, &size);
    if (rva || size) return SKY_PE_ERR_DELAY_IMPORT;
    directory(im, 1, &rva, &size);
    if (!rva && !size) return SKY_PE_OK;
    if (!rva || size < 20u) return SKY_PE_ERR_IMPORT_MALFORMED;
    for (uint64_t i = 0; i <= PE_MAX_IMPORT_DLLS; ++i) {
        const uint8_t *d = rva_ptr(im, rva + i * 20u, 20u, NULL);
        if (!d) return SKY_PE_ERR_IMPORT_MALFORMED;
        if (descriptor_end(d)) return SKY_PE_OK; /* a lone terminator names no DLL */
        enum sky_pe_verdict v = import_descriptor(im, d, flags, r);
        if (v != SKY_PE_OK) return v;
    }
    return SKY_PE_ERR_IMPORT_MALFORMED;
}

struct export_table { const uint8_t *functions, *names, *ordinals; uint32_t nfunc, nnames; };
static bool export_table(const struct pe_image *im, const uint8_t *e, struct export_table *t)
{
    t->nfunc = rd32(e + 20);
    t->nnames = rd32(e + 24);
    if (t->nfunc > PE_MAX_EXPORT_NAMES || t->nnames > PE_MAX_EXPORT_NAMES || !t->nnames) return false;
    t->functions = rva_ptr(im, rd32(e + 28), (uint64_t)t->nfunc * 4u, NULL);
    t->names = rva_ptr(im, rd32(e + 32), (uint64_t)t->nnames * 4u, NULL);
    t->ordinals = rva_ptr(im, rd32(e + 36), (uint64_t)t->nnames * 2u, NULL);
    return t->functions && t->names && t->ordinals;
}
static bool rva_in_section(const struct pe_image *im, uint32_t rva)
{
    for (unsigned i = 0; i < im->nsec; ++i) {
        const uint8_t *s = section(im, i);
        if (rva >= rd32(s + 12) && rva - rd32(s + 12) < virtual_extent(s)) return true;
    }
    return false;
}
static enum sky_pe_verdict export_target(const struct pe_image *im, const struct export_table *t,
                                         uint32_t i, uint32_t rva, uint32_t size,
                                         struct sky_pe_report *r)
{
    uint16_t ordinal = rd16(t->ordinals + (size_t)i * 2u);
    if (ordinal >= t->nfunc) return SKY_PE_ERR_EXPORT_MALFORMED;
    uint32_t target = rd32(t->functions + (size_t)ordinal * 4u);
    if (target >= rva && target - rva < size) return SKY_PE_ERR_EXPORT_FORWARDED;
    if (!target || !rva_in_section(im, target)) return SKY_PE_ERR_EXPORT_MALFORMED;
    r->export_rva = target;
    return SKY_PE_OK;
}
/* Names must ascend strictly: GetProcAddress binary-searches them, so an
 * unsorted table could resolve another export than this linear scan found. */
static enum sky_pe_verdict check_exports(const struct pe_image *im, const char *symbol,
                                         struct sky_pe_report *r)
{
    uint32_t rva, size;
    directory(im, 0, &rva, &size);
    if (!rva && !size) return SKY_PE_ERR_EXPORT_MISSING;
    const uint8_t *e = rva_ptr(im, rva, 40u, NULL);
    struct export_table t;
    if (size < 40u || !e || !export_table(im, e, &t)) return SKY_PE_ERR_EXPORT_MALFORMED;
    enum sky_pe_verdict found = SKY_PE_ERR_EXPORT_MISSING;
    const char *prev = NULL;
    for (uint32_t i = 0; i < t.nnames; ++i) {
        const char *name = rva_cstr(im, rd32(t.names + (size_t)i * 4u));
        if (!name || (prev && strcmp(prev, name) >= 0)) return SKY_PE_ERR_EXPORT_MALFORMED;
        prev = name;
        if (strcmp(name, symbol)) continue;
        found = export_target(im, &t, i, rva, size, r);
        if (found != SKY_PE_OK) return found;
    }
    return found;
}

enum sky_pe_verdict sky_pe_validate(const uint8_t *bytes, size_t length, const char *symbol,
                                    unsigned flags, struct sky_pe_report *report)
{
    struct sky_pe_report local = {0};
    struct pe_image im = {.b = bytes, .n = length};
    if (report) *report = local;
    if (!bytes || length > SKY_PE_MAX_BYTES || (flags & ~SKY_PE_REQUIRE_ZERO_IMPORTS))
        return SKY_PE_ERR_ARGUMENT;
    if (!symbol) symbol = SKY_PE_DEFAULT_ENTRY;
    if (!*symbol || strlen(symbol) >= PE_MAX_NAME) return SKY_PE_ERR_ARGUMENT;
    enum sky_pe_verdict v = check_file_header(&im);
    if (v == SKY_PE_OK) v = check_optional_header(&im);
    if (v == SKY_PE_OK) v = check_sections(&im);
    if (v == SKY_PE_OK) v = check_imports(&im, flags, &local);
    if (v == SKY_PE_OK) v = check_exports(&im, symbol, &local);
    if (v != SKY_PE_OK) return v;
    local.sections = im.nsec;
    local.image_size = im.image_size;
    if (report) *report = local;
    return SKY_PE_OK;
}
const char *sky_pe_verdict_name(enum sky_pe_verdict verdict)
{
    static const char *const names[] = {
        "ok", "argument", "truncated", "dos_header", "signature", "machine", "not_dll",
        "optional_header", "section", "write_execute", "entry_point", "import_malformed",
        "import_forbidden", "import_ordinal", "delay_import", "export_malformed",
        "export_missing", "export_forwarded", "module_name", "path", "exists", "io", "fence",
        "unsupported_host", "load", "symbol", "unload"
    };
    static_assert(sizeof(names) / sizeof(names[0]) == SKY_PE_ERR_UNLOAD + 1, "verdict names");
    unsigned i = (unsigned)verdict;
    return i < sizeof(names) / sizeof(names[0]) ? names[i] : "unknown";
}
