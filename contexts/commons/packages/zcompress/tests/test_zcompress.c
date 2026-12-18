/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcompress/zcompress.h"

#include <stdio.h>
#include <string.h>

static int g_fail;

static void expect_eq(int cond, const char *msg, int line) {
    if (cond) return;
    fprintf(stderr, "FAIL test_zcompress.c:%d %s\n", line, msg);
    g_fail = 1;
}

static int round_lz(const uint8_t *src, size_t n, uint8_t *comp, size_t ccap,
                    uint8_t *back, size_t bcap, zcomp_hash *hash) {
    size_t cn = 0;
    size_t bn = 0;
    int rc = zcomp_lz_compress(src, n, comp, ccap, &cn, hash);
    if (rc) return rc;
    rc = zcomp_lz_decompress(comp, cn, back, bcap, &bn);
    if (rc) return rc;
    if (bn != n) return ZCOMP_ERR_FORMAT;
    if (n && memcmp(src, back, n) != 0) return ZCOMP_ERR_CHECK;
    return ZCOMP_OK;
}

static int round_rle(const uint8_t *src, size_t n, uint8_t *comp, size_t ccap,
                     uint8_t *back, size_t bcap) {
    size_t cn = 0;
    size_t bn = 0;
    int rc = zcomp_rle_compress(src, n, comp, ccap, &cn);
    if (rc) return rc;
    rc = zcomp_rle_decompress(comp, cn, back, bcap, &bn);
    if (rc) return rc;
    if (bn != n) return ZCOMP_ERR_FORMAT;
    if (n && memcmp(src, back, n) != 0) return ZCOMP_ERR_CHECK;
    return ZCOMP_OK;
}

static int round_frame(const uint8_t *src, size_t n, uint8_t *frame, size_t fcap,
                       uint8_t *back, size_t bcap, size_t *fn, uint16_t *flags) {
    size_t bn = 0;
    int rc = zcomp_frame_encode(src, n, frame, fcap, fn, 0);
    if (rc) return rc;
    if (*fn < ZCOMP_FRAME_BYTES) return ZCOMP_ERR_FORMAT;
    *flags = (uint16_t)(frame[2] | ((uint16_t)frame[3] << 8));
    rc = zcomp_frame_decode(frame, *fn, back, bcap, &bn);
    if (rc) return rc;
    if (bn != n) return ZCOMP_ERR_FORMAT;
    if (n && memcmp(src, back, n) != 0) return ZCOMP_ERR_CHECK;
    return ZCOMP_OK;
}

static void test_fnv(void) {
    const uint8_t a[] = { 'a' };
    expect_eq(zcomp_fnv1a64(0, 0) == UINT64_C(0xcbf29ce484222325), "fnv empty",
              __LINE__);
    expect_eq(zcomp_fnv1a64(a, 1) == UINT64_C(0xaf63dc4c8601ec8c), "fnv a",
              __LINE__);
    expect_eq(zcomp_fnv1a64(0, 4) == 0, "fnv null", __LINE__);
}

static void test_null_empty(void) {
    size_t n = 99;
    expect_eq(zcomp_lz_compress(0, 0, 0, 0, &n, 0) == ZCOMP_OK && n == 0,
              "lz null empty", __LINE__);
    n = 99;
    expect_eq(zcomp_lz_decompress(0, 0, 0, 0, &n) == ZCOMP_OK && n == 0,
              "lz null empty dec", __LINE__);
    n = 99;
    expect_eq(zcomp_rle_compress(0, 0, 0, 0, &n) == ZCOMP_OK && n == 0,
              "rle null empty", __LINE__);
    n = 99;
    expect_eq(zcomp_rle_decompress(0, 0, 0, 0, &n) == ZCOMP_OK && n == 0,
              "rle null empty dec", __LINE__);
    n = 99;
    expect_eq(zcomp_frame_encode(0, 0, 0, 0, &n, 0) == ZCOMP_ERR_NOSPACE,
              "frame null empty enc", __LINE__);
    n = 99;
    expect_eq(zcomp_frame_decode(0, 0, 0, 0, &n) == ZCOMP_ERR_FORMAT,
              "frame null empty dec", __LINE__);
}

static void test_empty(void) {
    uint8_t comp[8];
    uint8_t back[8];
    uint8_t frame[32];
    size_t n = 99;
    uint16_t flags = 0;
    expect_eq(zcomp_lz_compress(0, 0, 0, 0, &n, 0) == ZCOMP_OK && n == 0,
              "lz empty", __LINE__);
    expect_eq(zcomp_lz_decompress(0, 0, 0, 0, &n) == ZCOMP_OK && n == 0,
              "lz empty dec", __LINE__);
    expect_eq(zcomp_rle_compress(0, 0, comp, sizeof comp, &n) == ZCOMP_OK &&
                  n == 0,
              "rle empty", __LINE__);
    expect_eq(round_frame(0, 0, frame, sizeof frame, back, sizeof back, &n,
                          &flags) == ZCOMP_OK,
              "frame empty", __LINE__);
    expect_eq(n == ZCOMP_FRAME_BYTES, "frame empty size", __LINE__);
}

static void test_round(void) {
    uint8_t src[2048];
    uint8_t comp[4096];
    uint8_t back[2048];
    uint8_t frame[4096];
    zcomp_hash hash;
    size_t i;
    size_t fn = 0;
    uint16_t flags = 0;
    const char *period = "abcabcabcabc";
    for (i = 0; i < sizeof src; i++) src[i] = 0;
    expect_eq(round_lz(src, sizeof src, comp, sizeof comp, back, sizeof back,
                       0) == ZCOMP_OK,
              "lz zeros", __LINE__);
    expect_eq(round_lz(src, sizeof src, comp, sizeof comp, back, sizeof back,
                       &hash) == ZCOMP_OK,
              "lz zeros hash", __LINE__);
    expect_eq(round_rle(src, sizeof src, comp, sizeof comp, back, sizeof back) ==
                  ZCOMP_OK,
              "rle zeros", __LINE__);
    expect_eq(round_lz((const uint8_t *)period, 12, comp, sizeof comp, back,
                       sizeof back, 0) == ZCOMP_OK,
              "lz period", __LINE__);
    for (i = 0; i < 64; i++) src[i] = (uint8_t)i;
    expect_eq(round_lz(src, 64, comp, sizeof comp, back, sizeof back, 0) ==
                  ZCOMP_OK,
              "lz ramp", __LINE__);
    expect_eq(round_rle(src, 64, comp, sizeof comp, back, sizeof back) ==
                  ZCOMP_OK,
              "rle ramp", __LINE__);
    for (i = 0; i < sizeof src; i++) src[i] = 0;
    expect_eq(round_frame(src, 2048, frame, sizeof frame, back, sizeof back, &fn,
                          &flags) == ZCOMP_OK,
              "frame zeros", __LINE__);
    expect_eq((flags & ZCOMP_FLAG_STORE) == 0, "zeros compressed", __LINE__);
    expect_eq(fn < ZCOMP_FRAME_BYTES + 2048, "zeros shrank", __LINE__);
    for (i = 0; i < 64; i++) src[i] = (uint8_t)i;
    expect_eq(round_frame(src, 64, frame, sizeof frame, back, sizeof back, &fn,
                          &flags) == ZCOMP_OK,
              "frame ramp", __LINE__);
    expect_eq(flags == ZCOMP_FLAG_STORE, "ramp stored", __LINE__);
}

static void test_overlap_craft(void) {
    uint8_t comp[8];
    uint8_t back[16];
    size_t n = 0;
    uint32_t i;
    comp[0] = 1;
    comp[1] = 'a';
    comp[2] = (uint8_t)(0x80u | (8u - 4u));
    comp[3] = 1;
    comp[4] = 0;
    expect_eq(zcomp_lz_decompress(comp, 5, back, sizeof back, &n) == ZCOMP_OK,
              "overlap ok", __LINE__);
    expect_eq(n == 9, "overlap len", __LINE__);
    for (i = 0; i < 9; i++) expect_eq(back[i] == 'a', "overlap byte", __LINE__);
    expect_eq(zcomp_lz_decompress(comp, 5, back, 8, &n) == ZCOMP_ERR_NOSPACE,
              "overlap tight", __LINE__);
    comp[3] = 0;
    expect_eq(zcomp_lz_decompress(comp, 5, back, sizeof back, &n) ==
                  ZCOMP_ERR_FORMAT,
              "offset zero", __LINE__);
    comp[3] = 1;
    expect_eq(zcomp_lz_decompress(comp, 3, back, sizeof back, &n) ==
                  ZCOMP_ERR_FORMAT,
              "truncated match", __LINE__);
    comp[0] = 5;
    comp[1] = 'x';
    expect_eq(zcomp_lz_decompress(comp, 2, back, sizeof back, &n) ==
                  ZCOMP_ERR_FORMAT,
              "truncated lit", __LINE__);
    comp[0] = 0x80u;
    expect_eq(zcomp_lz_decompress(comp, 1, back, sizeof back, &n) ==
                  ZCOMP_ERR_FORMAT,
              "bare match", __LINE__);
}

static void test_rle_malformed(void) {
    uint8_t comp[4];
    uint8_t back[8];
    size_t n = 0;
    comp[0] = 0;
    comp[1] = 4;
    comp[2] = 'z';
    expect_eq(zcomp_rle_decompress(comp, 3, back, sizeof back, &n) == ZCOMP_OK &&
                  n == 4 && back[3] == 'z',
              "rle rep", __LINE__);
    expect_eq(zcomp_rle_decompress(comp, 3, back, 3, &n) == ZCOMP_ERR_NOSPACE,
              "rle tight", __LINE__);
    comp[1] = 0;
    expect_eq(zcomp_rle_decompress(comp, 3, back, sizeof back, &n) ==
                  ZCOMP_ERR_FORMAT,
              "rle zero", __LINE__);
    expect_eq(zcomp_rle_decompress(comp, 1, back, sizeof back, &n) ==
                  ZCOMP_ERR_FORMAT,
              "rle trunc", __LINE__);
}

static void test_frame_bad(void) {
    uint8_t src[32];
    uint8_t frame[128];
    uint8_t back[32];
    uint8_t again[128];
    zcomp_hash hash;
    size_t n = 0;
    size_t n2 = 0;
    uint16_t flags = 0;
    uint32_t i;
    for (i = 0; i < sizeof src; i++) src[i] = (uint8_t)('A' + (i % 3));
    expect_eq(round_frame(src, sizeof src, frame, sizeof frame, back,
                          sizeof back, &n, &flags) == ZCOMP_OK,
              "frame text", __LINE__);
    expect_eq(zcomp_frame_encode(src, sizeof src, again, sizeof again, &n2,
                                 &hash) == ZCOMP_OK &&
                  n2 == n && memcmp(frame, again, n) == 0,
              "deterministic", __LINE__);
    frame[19] ^= 0x01u;
    expect_eq(zcomp_frame_decode(frame, n, back, sizeof back, &n2) ==
                  ZCOMP_ERR_CHECK,
              "bad sum", __LINE__);
    frame[19] ^= 0x01u;
    frame[0] ^= 0x01u;
    expect_eq(zcomp_frame_decode(frame, n, back, sizeof back, &n2) ==
                  ZCOMP_ERR_FORMAT,
              "bad magic", __LINE__);
    expect_eq(zcomp_frame_decode(frame, 10, back, sizeof back, &n2) ==
                  ZCOMP_ERR_FORMAT,
              "short hdr", __LINE__);
    expect_eq(zcomp_frame_encode(src, sizeof src, frame, 8, &n, 0) ==
                  ZCOMP_ERR_NOSPACE,
              "tiny out", __LINE__);
    expect_eq(zcomp_lz_compress(src, 4, 0, 0, 0, 0) == ZCOMP_ERR_ARG, "null out",
              __LINE__);
    expect_eq(zcomp_lz_compress(0, 4, frame, sizeof frame, &n, 0) ==
                  ZCOMP_ERR_ARG,
              "null src", __LINE__);
}

static void test_args_and_store_bound(void) {
    uint8_t src[64];
    uint8_t frame[ZCOMP_FRAME_BYTES + sizeof src - 1];
    size_t n = 0;
    uint32_t i;
    for (i = 0; i < sizeof src; i++) src[i] = (uint8_t)(i * 17u + 3u);
    expect_eq(zcomp_frame_encode(src, sizeof src, frame, sizeof frame, &n, 0) ==
                  ZCOMP_ERR_NOSPACE,
              "store bound", __LINE__);
    expect_eq(zcomp_frame_decode(0, 0, frame, sizeof frame, &n) ==
                  ZCOMP_ERR_FORMAT,
              "decode empty", __LINE__);
}

static void test_regress_offset_trail_store(void) {
    uint8_t comp[8];
    uint8_t back[16];
    uint8_t src[64];
    uint8_t frame[ZCOMP_FRAME_BYTES + sizeof src + 1];
    uint8_t extra[ZCOMP_FRAME_BYTES + sizeof src + 1];
    size_t n = 0;
    size_t fn = 0;
    uint16_t flags = 0;
    uint32_t i;
    comp[0] = 1;
    comp[1] = 'a';
    comp[2] = 0x80u;
    comp[3] = 2;
    comp[4] = 0;
    expect_eq(zcomp_lz_decompress(comp, 5, back, sizeof back, &n) ==
                  ZCOMP_ERR_FORMAT,
              "offset past produced", __LINE__);
    for (i = 0; i < sizeof src; i++) src[i] = (uint8_t)i;
    expect_eq(zcomp_frame_encode(src, sizeof src, frame, sizeof frame, &fn, 0) ==
                  ZCOMP_OK,
              "store frame", __LINE__);
    flags = (uint16_t)(frame[2] | ((uint16_t)frame[3] << 8));
    expect_eq(flags == ZCOMP_FLAG_STORE, "store flag", __LINE__);
    memcpy(extra, frame, fn);
    extra[fn] = 0x5a;
    expect_eq(zcomp_frame_decode(extra, fn + 1, back, sizeof back, &n) ==
                  ZCOMP_ERR_FORMAT,
              "trailing byte", __LINE__);
    frame[ZCOMP_FRAME_BYTES] ^= 0x01u;
    expect_eq(zcomp_frame_decode(frame, fn, src, sizeof src, &n) ==
                  ZCOMP_ERR_CHECK,
              "stored payload corrupt", __LINE__);
}

static const uint8_t k_ktx2_ident[12] = {
    0xABu, 0x4Bu, 0x54u, 0x58u, 0x20u, 0x32u, 0x30u,
    0xBBu, 0x0Du, 0x0Au, 0x1Au, 0x0Au};

static size_t ktx2_sample(uint8_t *dst, size_t cap) {
    zcomp_ktx2_header h;
    zcomp_ktx2_level lv;
    uint8_t pay[4] = {9, 8, 7, 6};
    size_t total = (size_t)ZCOMP_KTX2_HEADER_BYTES + ZCOMP_KTX2_LEVEL_BYTES + 4u;
    if (!dst || cap < total) return 0u;
    memset(&h, 0, sizeof h);
    h.vk_format = 37u;
    h.type_size = 4u;
    h.pixel_width = 2u;
    h.pixel_height = 2u;
    h.face_count = 1u;
    h.level_count = 1u;
    lv.byte_offset = total - 4u;
    lv.byte_length = 4u;
    lv.uncompressed_byte_length = 4u;
    if (zcomp_ktx2_build_header(&h, dst, cap) != ZCOMP_OK) return 0u;
    if (zcomp_ktx2_build_level(&lv, dst + ZCOMP_KTX2_HEADER_BYTES,
                               cap - ZCOMP_KTX2_HEADER_BYTES) != ZCOMP_OK)
        return 0u;
    memcpy(dst + (total - 4u), pay, 4u);
    return total;
}

static void poke_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void poke_u64(uint8_t *p, uint64_t v) {
    uint32_t i;
    for (i = 0; i < 8u; i++) p[i] = (uint8_t)(v >> (8u * i));
}

static void ktx2_expect_bad(const uint8_t *file, size_t n, const char *msg,
                            int line) {
    zcomp_ktx2_header h;
    zcomp_ktx2_level lv[2];
    int rc = zcomp_ktx2_parse(file, n, &h, lv, 2);
    expect_eq(rc != ZCOMP_OK, msg, line);
}

static void test_ktx2_round(void) {
    uint8_t file[160];
    uint8_t again[ZCOMP_KTX2_HEADER_BYTES];
    zcomp_ktx2_header h;
    zcomp_ktx2_level lv;
    size_t n = ktx2_sample(file, sizeof file);
    int rc;
    expect_eq(n == 108u, "ktx2 size", __LINE__);
    expect_eq(memcmp(file, k_ktx2_ident, 12) == 0, "ktx2 magic", __LINE__);
    rc = zcomp_ktx2_parse(file, n, &h, &lv, 1);
    expect_eq(rc == ZCOMP_OK, "ktx2 parse", __LINE__);
    expect_eq(h.vk_format == 37u, "ktx2 format", __LINE__);
    expect_eq(h.type_size == 4u, "ktx2 type", __LINE__);
    expect_eq(h.pixel_width == 2u, "ktx2 width", __LINE__);
    expect_eq(h.pixel_height == 2u, "ktx2 height", __LINE__);
    expect_eq(h.pixel_depth == 0u, "ktx2 depth", __LINE__);
    expect_eq(h.layer_count == 0u, "ktx2 layers", __LINE__);
    expect_eq(h.face_count == 1u, "ktx2 faces", __LINE__);
    expect_eq(h.level_count == 1u, "ktx2 levels", __LINE__);
    expect_eq(h.supercompression == 0u, "ktx2 scheme", __LINE__);
    expect_eq(h.dfd_byte_length == 0u, "ktx2 dfd", __LINE__);
    expect_eq(h.kvd_byte_offset == 0u, "ktx2 kvd", __LINE__);
    expect_eq(h.sgd_byte_length == 0u, "ktx2 sgd", __LINE__);
    expect_eq(lv.byte_offset == 104u, "ktx2 offset", __LINE__);
    expect_eq(lv.byte_length == 4u, "ktx2 length", __LINE__);
    expect_eq(lv.uncompressed_byte_length == 4u, "ktx2 raw", __LINE__);
    expect_eq(file[104] == 9u, "ktx2 pay0", __LINE__);
    expect_eq(file[107] == 6u, "ktx2 pay3", __LINE__);
    expect_eq(zcomp_ktx2_build_header(&h, again, sizeof again) == ZCOMP_OK,
              "ktx2 rebuild", __LINE__);
    expect_eq(memcmp(file, again, sizeof again) == 0, "ktx2 bytes", __LINE__);
    expect_eq(zcomp_ktx2_build_header(0, file, sizeof file) == ZCOMP_ERR_ARG,
              "ktx2 arg", __LINE__);
    expect_eq(zcomp_ktx2_build_header(&h, file, 79) == ZCOMP_ERR_NOSPACE,
              "ktx2 space", __LINE__);
    expect_eq(zcomp_ktx2_parse(0, n, &h, &lv, 1) == ZCOMP_ERR_ARG, "ktx2 null",
              __LINE__);
}

static void test_ktx2_reject(void) {
    uint8_t file[160];
    size_t n = ktx2_sample(file, sizeof file);
    if (n < ZCOMP_KTX2_HEADER_BYTES) {
        expect_eq(0, "ktx2 fixture", __LINE__);
        return;
    }
    file[0] ^= 0x01u;
    ktx2_expect_bad(file, n, "bad magic", __LINE__);
    n = ktx2_sample(file, sizeof file);
    ktx2_expect_bad(file, ZCOMP_KTX2_HEADER_BYTES - 1u, "short header", __LINE__);
    ktx2_expect_bad(file, ZCOMP_KTX2_HEADER_BYTES, "no index", __LINE__);
    ktx2_expect_bad(file, n - 1u, "trimmed", __LINE__);
    poke_u64(file + ZCOMP_KTX2_HEADER_BYTES, UINT64_MAX - 3u);
    ktx2_expect_bad(file, n, "level overflow", __LINE__);
    n = ktx2_sample(file, sizeof file);
    poke_u32(file + 40u, 0xffffffffu);
    ktx2_expect_bad(file, n, "level count", __LINE__);
    n = ktx2_sample(file, sizeof file);
    poke_u32(file + 48u, 0xfffffff0u);
    poke_u32(file + 52u, 0x20u);
    ktx2_expect_bad(file, n, "dfd overflow", __LINE__);
    n = ktx2_sample(file, sizeof file);
    poke_u32(file + 48u, 12u);
    poke_u32(file + 52u, 4u);
    ktx2_expect_bad(file, n, "dfd in prologue", __LINE__);
    n = ktx2_sample(file, sizeof file);
    poke_u32(file + 36u, 3u);
    ktx2_expect_bad(file, n, "faces", __LINE__);
    n = ktx2_sample(file, sizeof file);
    file[72] = 1u; /* sgd length with no sgd offset */
    ktx2_expect_bad(file, n, "sgd without offset", __LINE__);
}

/* Spec bytes built by hand, not by zcomp_ktx2_build_header: one level,
 * an 8-byte sgd block at 104 (header bytes 64..79), level data at 112. */
static size_t ktx2_raw_sgd(uint8_t *f, size_t cap) {
    if (cap < 116u) return 0u;
    memset(f, 0, 116u);
    memcpy(f, k_ktx2_ident, 12u);
    poke_u32(f + 12u, 37u);  /* vkFormat */
    poke_u32(f + 16u, 1u);   /* typeSize */
    poke_u32(f + 20u, 2u);   /* pixelWidth */
    poke_u32(f + 24u, 2u);   /* pixelHeight */
    poke_u32(f + 36u, 1u);   /* faceCount */
    poke_u32(f + 40u, 1u);   /* levelCount */
    poke_u32(f + 44u, 1u);   /* supercompressionScheme */
    poke_u64(f + 64u, 104u); /* sgdByteOffset */
    poke_u64(f + 72u, 8u);   /* sgdByteLength */
    poke_u64(f + 80u, 112u);
    poke_u64(f + 88u, 4u);
    poke_u64(f + 96u, 16u);
    memset(f + 104u, 0xA5, 8u);
    return 116u;
}

static void test_ktx2_spec_sgd(void) {
    uint8_t file[116];
    uint8_t again[ZCOMP_KTX2_HEADER_BYTES];
    zcomp_ktx2_header h;
    zcomp_ktx2_level lv;
    size_t n = ktx2_raw_sgd(file, sizeof file);
    memset(&h, 0, sizeof h);
    expect_eq(zcomp_ktx2_parse(file, n, &h, &lv, 1) == ZCOMP_OK, "sgd parse",
              __LINE__);
    expect_eq(h.sgd_byte_offset == 104u, "sgd offset", __LINE__);
    expect_eq(h.sgd_byte_length == 8u, "sgd length", __LINE__);
    expect_eq(zcomp_ktx2_build_header(&h, again, sizeof again) == ZCOMP_OK &&
                  memcmp(file, again, sizeof again) == 0,
              "sgd spec bytes", __LINE__);
    file[71] = 1u;
    ktx2_expect_bad(file, n, "sgd offset high byte", __LINE__);
    n = ktx2_raw_sgd(file, sizeof file);
    file[79] = 1u;
    ktx2_expect_bad(file, n, "sgd length high byte", __LINE__);
    n = ktx2_raw_sgd(file, sizeof file);
    poke_u64(file + 64u, UINT64_MAX - 3u);
    ktx2_expect_bad(file, n, "sgd span wrap", __LINE__);
    n = ktx2_raw_sgd(file, sizeof file);
    poke_u64(file + 64u, 0u);
    ktx2_expect_bad(file, n, "sgd length without offset", __LINE__);
}

static void test_zigzag_varint(void) {
    uint8_t buf[5];
    uint8_t over[5] = {0x80u, 0x80u, 0x80u, 0x80u, 0x10u};
    uint8_t cut[1] = {0x80u};
    uint32_t v = 1u;
    uint32_t one = 0u;
    size_t n;
    size_t got = 99u;
    expect_eq(zcomp_zigzag_encode(0) == 0u, "zz 0", __LINE__);
    expect_eq(zcomp_zigzag_encode(-1) == 1u, "zz -1", __LINE__);
    expect_eq(zcomp_zigzag_encode(1) == 2u, "zz 1", __LINE__);
    expect_eq(zcomp_zigzag_decode(1u) == -1, "zz dec -1", __LINE__);
    expect_eq(zcomp_zigzag_decode(zcomp_zigzag_encode(INT32_MIN)) == INT32_MIN,
              "zz min", __LINE__);
    expect_eq(zcomp_zigzag_decode(zcomp_zigzag_encode(INT32_MAX)) == INT32_MAX,
              "zz max", __LINE__);
    n = zcomp_varint_encode(0u, buf, sizeof buf);
    expect_eq(n == 1u, "varint 0 len", __LINE__);
    expect_eq(buf[0] == 0u, "varint 0 byte", __LINE__);
    expect_eq(zcomp_varint_decode(buf, n, &v) == 1u, "varint 0 dec", __LINE__);
    expect_eq(v == 0u, "varint 0 val", __LINE__);
    n = zcomp_varint_encode(0xffffffffu, buf, sizeof buf);
    expect_eq(n == 5u, "varint max len", __LINE__);
    expect_eq(zcomp_varint_decode(buf, n, &v) == 5u, "varint max dec", __LINE__);
    expect_eq(v == 0xffffffffu, "varint max val", __LINE__);
    expect_eq(zcomp_varint_decode(over, 5, &v) == 0u, "varint over", __LINE__);
    expect_eq(zcomp_varint_decode(cut, 1, &v) == 0u, "varint cut", __LINE__);
    expect_eq(zcomp_varint_encode(1u, 0, 4) == 0u, "varint null", __LINE__);
    expect_eq(zcomp_mesh_decode_indices(over, 5, &one, 1, &got) == ZCOMP_ERR_FORMAT,
              "mesh over", __LINE__);
    expect_eq(zcomp_mesh_decode_indices(cut, 1, &one, 1, &got) == ZCOMP_ERR_FORMAT,
              "mesh cut", __LINE__);
}

static void fill_grid(uint32_t *idx, size_t *count) {
    uint32_t y;
    uint32_t x;
    uint32_t t = 0;
    for (y = 0; y < 64u; y++) {
        for (x = 0; x < 32u; x++) {
            uint32_t i0 = y * 33u + x;
            idx[t++] = i0;
            idx[t++] = i0 + 1u;
            idx[t++] = i0 + 33u;
            idx[t++] = i0 + 1u;
            idx[t++] = i0 + 34u;
            idx[t++] = i0 + 33u;
        }
    }
    *count = t;
}

static void test_mesh_grid(void) {
    static uint32_t idx[12288];
    static uint32_t back[12288];
    static uint8_t comp[12288u * 5u];
    size_t count = 0;
    size_t cn = 0;
    size_t bn = 0;
    size_t raw;
    fill_grid(idx, &count);
    expect_eq(count == 12288u, "grid count", __LINE__);
    expect_eq(zcomp_mesh_encode_indices(idx, count, comp, sizeof comp, &cn) ==
                  ZCOMP_OK,
              "mesh enc", __LINE__);
    raw = count * 4u;
    expect_eq(cn > 0u, "mesh nonempty", __LINE__);
    expect_eq(cn * 5u <= raw * 2u, "mesh 2.5x", __LINE__);
    expect_eq(zcomp_mesh_decode_indices(comp, cn, back, count, &bn) == ZCOMP_OK,
              "mesh dec", __LINE__);
    expect_eq(bn == count, "mesh count", __LINE__);
    expect_eq(memcmp(idx, back, count * sizeof idx[0]) == 0, "mesh bits",
              __LINE__);
    expect_eq(zcomp_mesh_encode_indices(0, 1, comp, sizeof comp, &cn) ==
                  ZCOMP_ERR_ARG,
              "mesh arg", __LINE__);
    if (cn > 0u && cn < sizeof comp) {
        comp[cn] = 0;
        expect_eq(zcomp_mesh_decode_indices(comp, cn - 1u, back, count, &bn) ==
                      ZCOMP_ERR_FORMAT,
                  "mesh trunc", __LINE__);
        expect_eq(zcomp_mesh_decode_indices(comp, cn + 1u, back, count, &bn) ==
                      ZCOMP_ERR_FORMAT,
                  "mesh trail", __LINE__);
    }
}

static void fill_checker_u8(uint8_t *src) {
    uint32_t y;
    uint32_t x;
    for (y = 0; y < 64u; y++) {
        for (x = 0; x < 64u; x++) {
            uint8_t *p = src + ((size_t)y * 64u + x) * 4u;
            uint8_t on = 0;
            if (((x + y) & 1u) == 0u) on = 255;
            p[0] = on;
            p[1] = on;
            p[2] = on;
            p[3] = 255;
        }
    }
}

static void fill_checker_f(float *src) {
    uint32_t y;
    uint32_t x;
    for (y = 0; y < 64u; y++) {
        for (x = 0; x < 64u; x++) {
            float *p = src + ((size_t)y * 64u + x) * 4u;
            float hi = 0.f;
            if (((x + y) & 1u) != 0u) hi = 1.f;
            p[0] = 0.25f + hi * 0.5f;
            p[1] = 1.f + hi * 2.f;
            p[2] = hi * 2.f;
            p[3] = 4.f;
        }
    }
}

static int near_eq(double got, double want) {
    double d = got - want;
    if (d < 0.0) d = -d;
    return d < 1e-5;
}

static void test_mip_srgb(void) {
    static uint8_t src[64u * 64u * 4u];
    static uint8_t dst[8192];
    zcomp_mip_level lv[6];
    size_t off;
    uint8_t b;
    int rc;
    fill_checker_u8(src);
    expect_eq(zcomp_mip_level_count(64, 64) == 6u, "mip levels", __LINE__);
    expect_eq(zcomp_mip_srgb8_bytes(64, 64) == 5460u, "mip bytes", __LINE__);
    rc = zcomp_mipmap_srgb8(src, 64, 64, dst, sizeof dst, lv, 6);
    expect_eq(rc == ZCOMP_OK, "mip srgb", __LINE__);
    expect_eq(lv[0].width == 32u, "mip32 w", __LINE__);
    expect_eq(lv[0].height == 32u, "mip32 h", __LINE__);
    expect_eq(lv[5].width == 1u, "mip1 w", __LINE__);
    expect_eq(lv[5].height == 1u, "mip1 h", __LINE__);
    off = lv[5].elem_offset;
    b = dst[off];
    expect_eq(dst[off + 1u] == b, "mip g", __LINE__);
    expect_eq(dst[off + 2u] == b, "mip b", __LINE__);
    expect_eq(dst[off + 3u] == 255u, "mip a", __LINE__);
    expect_eq(dst[0] == b, "mip stable", __LINE__);
    expect_eq(dst[1] == b, "mip stable g", __LINE__);
    /* Linear 0.5 through the sRGB OETF rounds to 188, not byte-average 127. */
    expect_eq(b == 188u, "mip gamma", __LINE__);
    expect_eq(zcomp_mipmap_srgb8(0, 64, 64, dst, sizeof dst, 0, 0) ==
                  ZCOMP_ERR_ARG,
              "mip arg", __LINE__);
    expect_eq(zcomp_mipmap_srgb8(src, 1, 1, 0, 0, 0, 0) == ZCOMP_OK, "mip one",
              __LINE__);
    expect_eq(zcomp_mip_level_count(1, 1) == 0u, "mip one count", __LINE__);
}

static void test_mip_float(void) {
    static float src[64u * 64u * 4u];
    static float dst[8192];
    zcomp_mip_level lv[6];
    size_t off;
    int rc;
    fill_checker_f(src);
    expect_eq(zcomp_mip_float4_count(64, 64) == 5460u, "hdr floats", __LINE__);
    rc = zcomp_mipmap_float4(src, 64, 64, dst, 8192, lv, 6);
    expect_eq(rc == ZCOMP_OK, "hdr mip", __LINE__);
    expect_eq(lv[5].width == 1u, "hdr 1 w", __LINE__);
    expect_eq(lv[5].height == 1u, "hdr 1 h", __LINE__);
    off = lv[5].elem_offset;
    expect_eq(near_eq(dst[off], 0.5), "hdr r", __LINE__);
    expect_eq(near_eq(dst[off + 1u], 2.0), "hdr g", __LINE__);
    expect_eq(near_eq(dst[off + 2u], 1.0), "hdr b", __LINE__);
    expect_eq(near_eq(dst[off + 3u], 4.0), "hdr a", __LINE__);
    expect_eq(zcomp_mipmap_float4(src, 0, 4, dst, 8192, 0, 0) == ZCOMP_ERR_ARG,
              "hdr zero", __LINE__);
}

static float mip_odd_texel(uint32_t i, uint32_t c) {
    return (float)((i * 37u + c * 11u + (i * i) % 13u) % 101u) / 25.f;
}

static double mean_channel(const float *t, size_t texels, uint32_t c) {
    double sum = 0.0;
    size_t i;
    for (i = 0; i < texels; i++) sum += t[i * 4u + c];
    return sum / (double)texels;
}

static void test_mip_npot_line(void) {
    float src[5u * 4u];
    float dst[3u * 4u];
    zcomp_mip_level lv[2];
    uint32_t i;
    for (i = 0; i < 5u * 4u; i++) src[i] = (i / 4u) < 2u ? 0.f : 3.f;
    expect_eq(zcomp_mipmap_float4(src, 5, 1, dst, 12, lv, 2) == ZCOMP_OK,
              "line mip", __LINE__);
    expect_eq(near_eq(dst[0], 0.6), "line left", __LINE__);
    expect_eq(near_eq(dst[4], 3.0), "line right", __LINE__);
    expect_eq(near_eq(dst[lv[1].elem_offset], 1.8), "line mean", __LINE__);
}

static void test_mip_npot_area(void) {
    static float src[13u * 9u * 4u];
    static float dst[31u * 4u];
    zcomp_mip_level lv[3];
    uint32_t i;
    uint32_t c;
    uint32_t l;
    for (i = 0; i < 13u * 9u; i++)
        for (c = 0; c < 4u; c++) src[i * 4u + c] = mip_odd_texel(i, c);
    expect_eq(zcomp_mip_level_count(13, 9) == 3u, "odd levels", __LINE__);
    expect_eq(zcomp_mipmap_float4(src, 13, 9, dst, 31u * 4u, lv, 3) ==
                  ZCOMP_OK,
              "odd mip", __LINE__);
    for (l = 0; l < 3u; l++)
        for (c = 0; c < 4u; c++)
            expect_eq(near_eq(mean_channel(dst + lv[l].elem_offset,
                                           lv[l].texel_count, c),
                              mean_channel(src, 13u * 9u, c)),
                      "odd mean", __LINE__);
}

int main(void) {
    test_fnv();
    test_null_empty();
    test_empty();
    test_round();
    test_overlap_craft();
    test_rle_malformed();
    test_frame_bad();
    test_args_and_store_bound();
    test_regress_offset_trail_store();
    test_ktx2_round();
    test_ktx2_reject();
    test_ktx2_spec_sgd();
    test_zigzag_varint();
    test_mesh_grid();
    test_mip_srgb();
    test_mip_float();
    test_mip_npot_line();
    test_mip_npot_area();
    if (g_fail) {
        fprintf(stderr, "zcompress tests failed\n");
        return 1;
    }
    printf("zcompress tests passed\n");
    return 0;
}
