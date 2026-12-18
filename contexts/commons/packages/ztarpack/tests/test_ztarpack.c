/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "ztarpack/ztarpack.h"

static uint8_t one_byte[1];
static uint8_t block[512];
static uint8_t wide[1300];
static uint8_t arch[8192];
static uint8_t alt[8192];
static ztarpack_table idx;

static ztarpack_file mk(const char *path, const uint8_t *data, size_t n, uint64_t mtime)
{
    ztarpack_file f;
    memset(&f, 0, sizeof f);
    f.path = path;
    f.data = data;
    f.size = n;
    f.mode = 0644;
    f.mtime = mtime;
    return f;
}

static void restamp(uint8_t *hdr)
{
    uint32_t sum = ztarpack_checksum(hdr);
    int i;
    for (i = 5; i >= 0; i--) {
        hdr[148 + i] = (uint8_t)('0' + (sum & 7u));
        sum >>= 3;
    }
    hdr[154] = 0;
    hdr[155] = ' ';
}

static uint64_t fnv_mem(uint64_t h, const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) h = (h ^ p[i]) * UINT64_C(1099511628211);
    return h;
}

static void test_round(uint64_t *h)
{
    ztarpack_file files[4];
    ztarpack_entry ent;
    const uint8_t *p = NULL;
    size_t n = 0;
    size_t i;
    static const char *names[] = {"blk", "empty", "one", "wide"};
    static const size_t sizes[] = {512, 0, 1, 1300};
    static const uint8_t *datas[] = {block, NULL, one_byte, wide};

    one_byte[0] = 0x5A;
    for (i = 0; i < 512; i++) block[i] = (uint8_t)i;
    for (i = 0; i < 1300; i++) wide[i] = (uint8_t)(3u + i * 17u);
    files[0] = mk("wide", wide, 1300, 9);
    files[1] = mk("empty", NULL, 0, 4);
    files[2] = mk("one", one_byte, 1, 8);
    files[3] = mk("blk", block, 512, 1);
    assert(ztarpack_pack(files, 4, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_OK);
    assert(ztarpack_index(arch, n, &idx) == ZTARPACK_OK);
    assert(idx.count == 4);
    for (i = 0; i < 4; i++) {
        assert(strcmp(idx.entries[i].path, names[i]) == 0);
        assert(idx.entries[i].size == sizes[i]);
        assert(idx.entries[i].uid == 0);
        assert(idx.entries[i].gid == 0);
        assert(idx.entries[i].mtime == 0);
        assert(idx.entries[i].mode == 0644);
        assert(ztarpack_extract(&idx, names[i], &p, &n) == ZTARPACK_OK);
        assert(n == sizes[i]);
        assert(p != NULL);
        assert(p >= arch && p < arch + idx.size);
        if (sizes[i]) assert(memcmp(p, datas[i], sizes[i]) == 0);
    }
    assert(ztarpack_extract(&idx, "missing", &p, &n) == ZTARPACK_ERR_PATH);
    assert(memcmp(arch + 257, "ustar", 5) == 0);
    assert(arch[262] == 0);
    assert(arch[263] == '0');
    assert(arch[264] == '0');
    assert(arch[154] == 0);
    assert(arch[155] == ' ');
    assert(ztarpack_header_read(arch, &ent) == ZTARPACK_OK);
    assert(strcmp(ent.path, "blk") == 0);
    *h = fnv_mem(*h, arch, idx.size);
}

static void test_order(void)
{
    ztarpack_file a[3], b[3], one;
    ztarpack_entry ent;
    size_t na = 0, nb = 0;
    uint8_t x = 1, y = 2, z = 3;
    a[0] = mk("c", &z, 1, 10);
    a[1] = mk("a", &x, 1, 20);
    a[2] = mk("b", &y, 1, 30);
    b[0] = mk("b", &y, 1, 99);
    b[1] = mk("c", &z, 1, 98);
    b[2] = mk("a", &x, 1, 97);
    assert(ztarpack_pack(a, 3, ZTARPACK_CANON, arch, sizeof arch, &na) == ZTARPACK_OK);
    assert(ztarpack_pack(b, 3, ZTARPACK_CANON, alt, sizeof alt, &nb) == ZTARPACK_OK);
    assert(na == nb);
    assert(memcmp(arch, alt, na) == 0);
    one = mk("m", &x, 1, 123456);
    one.uid = 4;
    one.gid = 5;
    assert(ztarpack_pack(&one, 1, 0, arch, sizeof arch, &na) == ZTARPACK_OK);
    assert(ztarpack_header_read(arch, &ent) == ZTARPACK_OK);
    assert(ent.mtime == 123456);
    assert(ent.uid == 4);
    assert(ent.gid == 5);
    assert(ztarpack_pack(&one, 1, ZTARPACK_CANON, alt, sizeof alt, &nb) == ZTARPACK_OK);
    assert(ztarpack_header_read(alt, &ent) == ZTARPACK_OK);
    assert(ent.mtime == 0);
    assert(ent.uid == 0);
    assert(ent.gid == 0);
    assert(na == nb);
    assert(memcmp(arch, alt, na) != 0);
}

static void test_paths(void)
{
    char ctl[3] = {'a', 1, 'b'};
    char nul[3] = {'a', 0, 'b'};
    char longp[110];
    uint8_t byte = 1;
    ztarpack_file bad;
    ztarpack_entry ent;
    size_t n = 0, i;
    assert(ztarpack_path_check("/etc/passwd", 11) == ZTARPACK_ERR_PATH);
    assert(ztarpack_path_check("../escape", 9) == ZTARPACK_ERR_PATH);
    assert(ztarpack_path_check("a/../b", 6) == ZTARPACK_ERR_PATH);
    assert(ztarpack_path_check("C:/win", 6) == ZTARPACK_ERR_PATH);
    assert(ztarpack_path_check(ctl, 3) == ZTARPACK_ERR_PATH);
    assert(ztarpack_path_check(nul, 3) == ZTARPACK_ERR_PATH);
    assert(ztarpack_path_check("ok/name.txt", 11) == ZTARPACK_OK);
    assert(ztarpack_path_check(NULL, 1) == ZTARPACK_ERR_ARG);
    bad = mk("../escape", &byte, 1, 0);
    assert(ztarpack_pack(&bad, 1, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_ERR_PATH);
    bad = mk("/etc/passwd", &byte, 1, 0);
    assert(ztarpack_pack(&bad, 1, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_ERR_PATH);
    bad = mk("a/../b", &byte, 1, 0);
    assert(ztarpack_pack(&bad, 1, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_ERR_PATH);
    bad = mk("C:/win", &byte, 1, 0);
    assert(ztarpack_pack(&bad, 1, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_ERR_PATH);
    memcpy(longp, "dir/", 4);
    for (i = 0; i < 97; i++) longp[4 + i] = 'a';
    longp[101] = 0;
    bad = mk(longp, &byte, 1, 0);
    assert(ztarpack_pack(&bad, 1, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_OK);
    assert(ztarpack_header_read(arch, &ent) == ZTARPACK_OK);
    assert(strcmp(ent.path, longp) == 0);
    assert(memcmp(arch + 345, "dir", 3) == 0);
}

static void test_trunc(void)
{
    ztarpack_file f;
    size_t n = 0, i;
    static const size_t cuts[] = {100, 512, 513, 1023, 1024, 2047};
    uint8_t byte = 0x5A;
    f = mk("one", &byte, 1, 0);
    assert(ztarpack_pack(&f, 1, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_OK);
    assert(n == 2048);
    assert(ztarpack_index(arch, n, &idx) == ZTARPACK_OK);
    for (i = 0; i < 6; i++)
        assert(ztarpack_index(arch, cuts[i], &idx) == ZTARPACK_ERR_TRUNC);
}

static void test_checksum(void)
{
    ztarpack_file f;
    ztarpack_entry ent;
    size_t n = 0;
    uint8_t byte = 1;
    f = mk("one", &byte, 1, 0);
    assert(ztarpack_pack(&f, 1, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_OK);
    arch[150] ^= 1;
    assert(ztarpack_index(arch, n, &idx) == ZTARPACK_ERR_CHECKSUM);
    assert(ztarpack_header_read(arch, &ent) == ZTARPACK_ERR_CHECKSUM);
}

static void test_octal(void)
{
    ztarpack_file f;
    ztarpack_entry ent;
    size_t n = 0;
    uint8_t byte = 1;
    f = mk("big", &byte, 1, 0);
    f.size = (size_t)1 << 33;
    assert(ztarpack_pack(&f, 1, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_ERR_RANGE);
    f.size = 1;
    f.mode = 1u << 21;
    assert(ztarpack_pack(&f, 1, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_ERR_RANGE);
    f.mode = 0644;
    f.size = 0;
    f.data = NULL;
    assert(ztarpack_pack(&f, 1, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_OK);
    memset(arch + 124, '7', 12);
    restamp(arch);
    assert(ztarpack_header_read(arch, &ent) == ZTARPACK_ERR_RANGE);
}

static void test_dup(void)
{
    ztarpack_file files[2];
    size_t n = 0;
    uint8_t a = 1, b = 2;
    files[0] = mk("same", &a, 1, 0);
    files[1] = mk("same", &b, 1, 0);
    assert(ztarpack_pack(files, 2, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_ERR_DUP);
    files[0] = mk("aa", NULL, 0, 0);
    files[1] = mk("bb", NULL, 0, 0);
    assert(ztarpack_pack(files, 2, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_OK);
    memcpy(arch + 512, arch, 100);
    restamp(arch + 512);
    assert(ztarpack_index(arch, n, &idx) == ZTARPACK_ERR_DUP);
}

static void test_null_alias(void)
{
    ztarpack_file f;
    ztarpack_entry ent;
    const uint8_t *p = NULL;
    size_t n = 0;
    uint8_t byte = 1;
    union { uint8_t b[ZTARPACK_BLOCK]; ztarpack_entry e; } hu;
    union { uint8_t b[64]; size_t n; } lu;
    f = mk("a", &byte, 1, 0);
    assert(ztarpack_pack(NULL, 1, 0, arch, sizeof arch, &n) == ZTARPACK_ERR_ARG);
    assert(ztarpack_pack(&f, 1, 0, NULL, 8, &n) == ZTARPACK_ERR_ARG);
    assert(ztarpack_pack(&f, 1, 0, arch, sizeof arch, NULL) == ZTARPACK_ERR_ARG);
    assert(ztarpack_index(NULL, 4, &idx) == ZTARPACK_ERR_ARG);
    assert(ztarpack_index(arch, 4, NULL) == ZTARPACK_ERR_ARG);
    assert(ztarpack_extract(NULL, "a", &p, &n) == ZTARPACK_ERR_ARG);
    assert(ztarpack_extract(&idx, NULL, &p, &n) == ZTARPACK_ERR_ARG);
    assert(ztarpack_extract(&idx, "a", NULL, &n) == ZTARPACK_ERR_ARG);
    assert(ztarpack_extract(&idx, "a", &p, NULL) == ZTARPACK_ERR_ARG);
    assert(ztarpack_header_write(NULL, 0, arch) == ZTARPACK_ERR_ARG);
    assert(ztarpack_header_read(NULL, &ent) == ZTARPACK_ERR_ARG);
    assert(ztarpack_header_read(arch, NULL) == ZTARPACK_ERR_ARG);
    assert(ztarpack_checksum(NULL) == 0);
    f.data = arch;
    f.size = 4;
    assert(ztarpack_pack(&f, 1, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_ERR_ALIAS);
    f = mk("a", &byte, 1, 0);
    assert(ztarpack_pack(&f, 1, ZTARPACK_CANON, lu.b, sizeof lu.b, &lu.n) == ZTARPACK_ERR_ALIAS);
    memset(hu.b, 0, sizeof hu.b);
    assert(ztarpack_header_read(hu.b, &hu.e) == ZTARPACK_ERR_ALIAS);
    assert(ztarpack_index((const uint8_t *)&idx, sizeof idx, &idx) == ZTARPACK_ERR_ALIAS);
    assert(ztarpack_pack(NULL, 0, ZTARPACK_CANON, arch, sizeof arch, &n) == ZTARPACK_OK);
    assert(n == ZTARPACK_TRAILER);
    assert(ztarpack_index(arch, n, &idx) == ZTARPACK_OK);
    assert(idx.count == 0);
}

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    unsigned i;
    test_round(&digest);
    test_order();
    test_paths();
    test_trunc();
    test_checksum();
    test_octal();
    test_dup();
    test_null_alias();
    for (i = 0; i < 256; i++) {
        assert(ztarpack_value(i) == i);
        digest = (digest ^ (uint8_t)i) * UINT64_C(1099511628211);
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
