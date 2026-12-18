/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: in-process ELF64 little-endian relocatable-object (.o) symbol-table
 * decoder for the capability-closure gate. Produces rows identical to
 * `nm --print-file-name` (and `-U`) for valid ELF64 ET_REL objects while
 * failing closed with return 1 on any non-ELF, truncated, malformed, or
 * unsupported object so the caller falls back transparently to `nm`.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "gate_capability_closure_priv.h"

enum {
    CCE_EHDR_SIZE = 64,
    CCE_SHDR_SIZE = 64,
    CCE_SYM_SIZE  = 24,
    CCE_CLASS_64  = 2,
    CCE_DATA_LSB  = 1,
    CCE_VER_CUR   = 1,
    CCE_TYPE_REL  = 1,
    CCE_EM_X86_64  = 62,
    CCE_EM_AARCH64 = 183,
    CCE_SHT_SYMTAB       = 2,
    CCE_SHT_STRTAB       = 3,
    CCE_SHT_NOBITS       = 8,
    CCE_SHT_SYMTAB_SHNDX = 18,
    CCE_SHF_WRITE     = 0x1,
    CCE_SHF_ALLOC     = 0x2,
    CCE_SHF_EXECINSTR = 0x4,
    CCE_SHN_UNDEF     = 0,
    CCE_SHN_LORESERVE = 0xff00,
    CCE_SHN_ABS       = 0xfff1,
    CCE_SHN_COMMON    = 0xfff2,
    CCE_SHN_XINDEX    = 0xffff,
    CCE_STB_LOCAL      = 0,
    CCE_STB_GLOBAL     = 1,
    CCE_STB_WEAK       = 2,
    CCE_STB_GNU_UNIQUE = 10,
    CCE_STT_OBJECT     = 1,
    CCE_STT_SECTION    = 3,
    CCE_STT_FILE       = 4,
    CCE_STT_GNU_IFUNC  = 10,
    CCE_STACK_SHDR = 4096,
    CCE_STACK_SEC  = 8192,
    CCE_MAX_FILE   = 256 * 1024 * 1024,
    CCE_MAX_SEC    = 64 * 1024 * 1024
};

struct cce_hdr {
    uint64_t shoff;
    uint16_t shnum;
    uint16_t machine;
    size_t shbytes;
};

struct cce_loc {
    uint64_t sym_off;
    size_t sym_size;
    uint64_t str_off;
    size_t str_size;
};

struct cce_view {
    const uint8_t *shdrs;
    uint16_t shnum;
    uint16_t machine;
    const uint8_t *syms;
    size_t sym_count;
    const uint8_t *strs;
    size_t str_size;
};

static bool cce_span_ok(uint64_t off, uint64_t size, uint64_t limit)
{
    return off <= limit && size <= limit - off;
}

static bool cce_ident_ok(const uint8_t *eh)
{
    static const uint8_t want[7] = {
        0x7f, 'E', 'L', 'F', CCE_CLASS_64, CCE_DATA_LSB, CCE_VER_CUR
    };
    return memcmp(eh, want, sizeof want) == 0;
}

static bool cce_arch_ok(const uint8_t eh[CCE_EHDR_SIZE], uint16_t *machine)
{
    if (!cce_ident_ok(eh))
        return false;
    if (zcl_read_u16_le(eh + 16) != CCE_TYPE_REL || zcl_read_u32_le(eh + 20) != CCE_VER_CUR)
        return false;
    uint16_t mach = zcl_read_u16_le(eh + 18);
    if (mach != CCE_EM_X86_64 && mach != CCE_EM_AARCH64)
        return false;
    *machine = mach;
    return true;
}

static bool cce_parse_ehdr(const uint8_t eh[CCE_EHDR_SIZE], uint64_t fsize, struct cce_hdr *h)
{
    uint16_t mach = 0;
    if (!cce_arch_ok(eh, &mach))
        return false;
    uint64_t shoff = zcl_read_u64_le(eh + 40);
    uint16_t shent = zcl_read_u16_le(eh + 58);
    uint16_t shnum = zcl_read_u16_le(eh + 60);
    uint16_t shstr = zcl_read_u16_le(eh + 62);
    if (!shoff || shent != CCE_SHDR_SIZE || !shnum || shnum >= CCE_SHN_LORESERVE || shstr >= shnum)
        return false;
    uint64_t shbytes = (uint64_t)shnum * CCE_SHDR_SIZE;
    if (shbytes > CCE_MAX_SEC || !cce_span_ok(shoff, shbytes, fsize))
        return false;
    h->shoff = shoff;
    h->shnum = shnum;
    h->machine = mach;
    h->shbytes = (size_t)shbytes;
    return true;
}

static bool cce_take_symtab(const uint8_t *sh, uint16_t shnum, uint64_t fsize,
                            struct cce_loc *loc, uint32_t *str_idx)
{
    uint64_t off = zcl_read_u64_le(sh + 24);
    uint64_t sz = zcl_read_u64_le(sh + 32);
    uint32_t link = zcl_read_u32_le(sh + 40);
    uint64_t esz = zcl_read_u64_le(sh + 56);
    if (esz != CCE_SYM_SIZE || sz < 2 * CCE_SYM_SIZE || (sz % CCE_SYM_SIZE) != 0 || sz > CCE_MAX_SEC)
        return false;
    if (!cce_span_ok(off, sz, fsize) || link == 0 || link >= shnum)
        return false;
    loc->sym_off = off;
    loc->sym_size = (size_t)sz;
    *str_idx = link;
    return true;
}

static bool cce_take_strtab(const uint8_t *sh, uint64_t fsize, struct cce_loc *loc)
{
    uint32_t stype = zcl_read_u32_le(sh + 4);
    uint64_t soff = zcl_read_u64_le(sh + 24);
    uint64_t ssz = zcl_read_u64_le(sh + 32);
    if (stype != CCE_SHT_STRTAB || ssz < 1 || ssz > CCE_MAX_SEC || !cce_span_ok(soff, ssz, fsize))
        return false;
    loc->str_off = soff;
    loc->str_size = (size_t)ssz;
    return true;
}

static bool cce_find_tables(const uint8_t *shdrs, uint16_t shnum, uint64_t fsize, struct cce_loc *loc)
{
    uint32_t str_idx = 0;
    int symtabs = 0;
    for (uint16_t i = 0; i < shnum; i++) {
        const uint8_t *sh = shdrs + (size_t)i * CCE_SHDR_SIZE;
        uint32_t stype = zcl_read_u32_le(sh + 4);
        if (stype == CCE_SHT_SYMTAB_SHNDX)
            return false;
        if (stype != CCE_SHT_SYMTAB)
            continue;
        if (++symtabs > 1 || !cce_take_symtab(sh, shnum, fsize, loc, &str_idx))
            return false;
    }
    if (symtabs != 1)
        return false;
    return cce_take_strtab(shdrs + (size_t)str_idx * CCE_SHDR_SIZE, fsize, loc);
}

static int cce_undef_char(uint8_t bind, uint8_t type, int defined_only)
{
    if (bind != CCE_STB_GLOBAL && bind != CCE_STB_WEAK)
        return -1;
    if (defined_only)
        return 0;
    if (bind == CCE_STB_GLOBAL)
        return 'U';
    return type == CCE_STT_OBJECT ? 'v' : 'w';
}

static int cce_sec_char(const uint8_t *shdrs, uint16_t shndx, uint8_t bind)
{
    if (bind != CCE_STB_LOCAL && bind != CCE_STB_GLOBAL)
        return -1;
    const uint8_t *sh = shdrs + (size_t)shndx * CCE_SHDR_SIZE;
    uint32_t stype = zcl_read_u32_le(sh + 4);
    uint64_t sflags = zcl_read_u64_le(sh + 8);
    if (!(sflags & CCE_SHF_ALLOC))
        return -1;
    if (stype == CCE_SHT_NOBITS && (sflags & CCE_SHF_EXECINSTR))
        return -1;
    if (stype == CCE_SHT_NOBITS)
        return bind == CCE_STB_LOCAL ? 'b' : 'B';
    if (sflags & CCE_SHF_EXECINSTR)
        return bind == CCE_STB_LOCAL ? 't' : 'T';
    if (sflags & CCE_SHF_WRITE)
        return bind == CCE_STB_LOCAL ? 'd' : 'D';
    return bind == CCE_STB_LOCAL ? 'r' : 'R';
}

static int cce_special_char(uint8_t bind, uint16_t shndx)
{
    if (shndx == CCE_SHN_ABS)
        return bind == CCE_STB_LOCAL ? 'a' : (bind == CCE_STB_GLOBAL ? 'A' : -1);
    if (shndx == CCE_SHN_COMMON)
        return bind == CCE_STB_GLOBAL ? 'C' : -1;
    return -1;
}

static int cce_def_char(const uint8_t *shdrs, uint16_t shnum, uint8_t bind, uint8_t type, uint16_t shndx)
{
    if (shndx >= shnum && shndx != CCE_SHN_ABS && shndx != CCE_SHN_COMMON)
        return -1;
    if (type == CCE_STT_GNU_IFUNC)
        return 'i';
    if (bind == CCE_STB_WEAK)
        return type == CCE_STT_OBJECT ? 'V' : 'W';
    if (bind == CCE_STB_GNU_UNIQUE)
        return 'u';
    if (shndx >= CCE_SHN_LORESERVE)
        return cce_special_char(bind, shndx);
    return cce_sec_char(shdrs, shndx, bind);
}

static int cce_sym_char(const struct cce_view *v, uint8_t info, uint16_t shndx, int defined_only)
{
    uint8_t bind = info >> 4;
    uint8_t type = info & 0x0f;
    if (type == CCE_STT_SECTION)
        return shndx < v->shnum ? 0 : -1;
    if (type == CCE_STT_FILE)
        return (shndx == CCE_SHN_ABS || shndx < v->shnum) ? 0 : -1;
    if (shndx == CCE_SHN_UNDEF)
        return cce_undef_char(bind, type, defined_only);
    return cce_def_char(v->shdrs, v->shnum, bind, type, shndx);
}

static bool cce_is_aarch64_mapping(uint16_t machine, uint8_t bind, const char *name)
{
    return machine == CCE_EM_AARCH64 && bind == CCE_STB_LOCAL
           && name[0] == '$' && (name[1] == 'x' || name[1] == 'd')
           && (name[2] == '\0' || name[2] == '.');
}

static bool cce_name_ok(const char *name)
{
    if (strncmp(name, "__gnu_lto_", 10) == 0)
        return false;
    return strpbrk(name, " \t\n\r") == NULL;
}

static int cce_row_cmp(const void *a, const void *b)
{
    const struct ccd_nmrow *ra = a, *rb = b;
    int c = strcmp(ra->name, rb->name);
    return c ? c : strcmp(ra->type, rb->type);
}

/* Validates one symbol entry: 0 skip, 1 keep (need set), -1 fallback to nm. */
static int cce_check_sym(const struct cce_view *v, const uint8_t *sym, int defined_only, size_t *need)
{
    uint32_t st_name = zcl_read_u32_le(sym);
    if (st_name >= v->str_size)
        return -1;
    int tc = cce_sym_char(v, sym[4], zcl_read_u16_le(sym + 6), defined_only);
    if (tc <= 0)
        return tc;
    const char *name = (const char *)(v->strs + st_name);
    if (!name[0])
        return -1;
    if (cce_is_aarch64_mapping(v->machine, sym[4] >> 4, name))
        return 0;
    if (!cce_name_ok(name))
        return -1;
    *need = strlen(name) + 3;
    return 1;
}

/* Pass 1: validate every symbol entry and compute exact row count and slab bytes.
 * Returns 0 on valid ELF64 symtab, 1 if any entry requires fallback to nm. */
static int cce_measure(const struct cce_view *v, int defined_only, size_t *rows_out, size_t *bytes_out)
{
    if (v->str_size < 1 || v->strs[v->str_size - 1] != '\0')
        return 1;
    if (zcl_read_u32_le(v->syms) != 0 || zcl_read_u16_le(v->syms + 6) != CCE_SHN_UNDEF)
        return 1;
    size_t rows = 0, bytes = 0;
    for (size_t i = 1; i < v->sym_count; i++) {
        size_t need = 0;
        int st = cce_check_sym(v, v->syms + i * CCE_SYM_SIZE, defined_only, &need);
        if (st < 0 || (st > 0 && need > SIZE_MAX - bytes))
            return 1;
        if (st > 0) {
            bytes += need;
            rows++;
        }
    }
    *rows_out = rows;
    *bytes_out = bytes;
    return 0;
}

static void cce_fill_rows(const struct cce_view *v, int defined_only, char *slab,
                          char *dst, struct ccd_nm *out)
{
    for (size_t i = 1; i < v->sym_count; i++) {
        const uint8_t *sym = v->syms + i * CCE_SYM_SIZE;
        uint32_t st_name = zcl_read_u32_le(sym);
        int tc = cce_sym_char(v, sym[4], zcl_read_u16_le(sym + 6), defined_only);
        if (tc <= 0)
            continue;
        const char *name = (const char *)(v->strs + st_name);
        if (!name[0] || cce_is_aarch64_mapping(v->machine, sym[4] >> 4, name))
            continue;
        size_t nlen = strlen(name) + 1;
        char *tptr = dst;
        dst[0] = (char)tc;
        dst[1] = '\0';
        dst += 2;
        memcpy(dst, name, nlen);
        out->row[out->n++] = (struct ccd_nmrow){ slab, tptr, dst };
        dst += nlen;
    }
}

static int cce_emit(const struct cce_view *v, const char *path, int defined_only, struct ccd_nm *out)
{
    size_t rows = 0, bytes = 0;
    if (cce_measure(v, defined_only, &rows, &bytes) != 0)
        return 1;
    if (rows == 0)
        return 0;
    size_t plen = strlen(path) + 1;
    if (plen > SIZE_MAX - bytes)
        return -1;
    char *slab = zcl_malloc(plen + bytes, "ccg_elf slab");
    if (!slab)
        return -1;
    if (ccd_nm_reserve(out, rows) != 0 || ccd_nm_own_buf(out, slab) != 0) {
        free(slab);
        return -1;
    }
    memcpy(slab, path, plen);
    size_t start = out->n;
    cce_fill_rows(v, defined_only, slab, slab + plen, out);
    if (rows > 1)
        qsort(out->row + start, rows, sizeof *out->row, cce_row_cmp);
    return 0;
}

int ccd_elf64_parse_buf(const uint8_t *buf, size_t len, const char *path, int defined_only, struct ccd_nm *out)
{
    struct cce_hdr h;
    struct cce_loc loc;
    if (!buf || !path || !out || len < CCE_EHDR_SIZE)
        return 1;
    if (!cce_parse_ehdr(buf, (uint64_t)len, &h))
        return 1;
    const uint8_t *shdrs = buf + (size_t)h.shoff;
    if (!cce_find_tables(shdrs, h.shnum, (uint64_t)len, &loc))
        return 1;
    struct cce_view v = {
        .shdrs = shdrs,
        .shnum = h.shnum,
        .machine = h.machine,
        .syms = buf + (size_t)loc.sym_off,
        .sym_count = loc.sym_size / CCE_SYM_SIZE,
        .strs = buf + (size_t)loc.str_off,
        .str_size = loc.str_size
    };
    return cce_emit(&v, path, defined_only, out);
}

#if !defined(_WIN32)
static bool cce_pread_exact(int fd, uint8_t *dst, size_t n, uint64_t off)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, dst + got, n - got, (off_t)(off + got));
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return false;
        got += (size_t)r;
    }
    return true;
}

static uint8_t *cce_load_part(int fd, uint64_t off, size_t sz, uint8_t *stack,
                              size_t stack_cap, uint8_t **heap, int *oom)
{
    uint8_t *buf = stack;
    if (sz > stack_cap) {
        buf = zcl_malloc(sz, "ccg_elf section");
        if (!buf) {
            *oom = 1;
            return NULL;
        }
        *heap = buf;
    }
    return cce_pread_exact(fd, buf, sz, off) ? buf : NULL;
}

static bool cce_read_header(int fd, uint64_t *fsize, struct cce_hdr *h)
{
    uint8_t eh[CCE_EHDR_SIZE];
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
        return false;
    if (st.st_size < CCE_EHDR_SIZE || (uint64_t)st.st_size > CCE_MAX_FILE)
        return false;
    *fsize = (uint64_t)st.st_size;
    return cce_pread_exact(fd, eh, CCE_EHDR_SIZE, 0) && cce_parse_ehdr(eh, *fsize, h);
}
#endif

int ccd_elf64_scan_file(const char *path, int defined_only, struct ccd_nm *out)
{
#if defined(_WIN32)
    (void)path;
    (void)defined_only;
    (void)out;
    return 1;
#else
    uint8_t sh_stk[CCE_STACK_SHDR], sym_stk[CCE_STACK_SEC], str_stk[CCE_STACK_SEC];
    uint8_t *sh_heap = NULL, *sym_heap = NULL, *str_heap = NULL;
    uint64_t fsize = 0;
    struct cce_hdr h;
    struct cce_loc loc;
    int rc = 1, oom = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 1;
    uint8_t *shdrs = cce_read_header(fd, &fsize, &h)
        ? cce_load_part(fd, h.shoff, h.shbytes, sh_stk, sizeof sh_stk, &sh_heap, &oom) : NULL;
    uint8_t *syms = shdrs && cce_find_tables(shdrs, h.shnum, fsize, &loc)
        ? cce_load_part(fd, loc.sym_off, loc.sym_size, sym_stk, sizeof sym_stk, &sym_heap, &oom) : NULL;
    uint8_t *strs = syms
        ? cce_load_part(fd, loc.str_off, loc.str_size, str_stk, sizeof str_stk, &str_heap, &oom) : NULL;
    if (close(fd) == 0 && strs) {
        struct cce_view v = {
            shdrs, h.shnum, h.machine, syms, loc.sym_size / CCE_SYM_SIZE, strs, loc.str_size
        };
        rc = cce_emit(&v, path, defined_only, out);
    }
    free(sh_heap);
    free(sym_heap);
    free(str_heap);
    return oom ? -1 : rc;
#endif
}

bool ccd_elf64_looks_elf(const char *path)
{
#if defined(_WIN32)
    (void)path;
    return false;
#else
    uint8_t magic[7];
    struct stat st;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= CCE_EHDR_SIZE
              && cce_pread_exact(fd, magic, sizeof magic, 0) && cce_ident_ok(magic);
    return close(fd) == 0 && ok;
#endif
}
