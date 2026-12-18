/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcompress/zcompress.h"

static const uint8_t k_ident[ZCOMP_KTX2_IDENT_BYTES] = {
    0xABu, 0x4Bu, 0x54u, 0x58u, 0x20u, 0x32u, 0x30u,
    0xBBu, 0x0Du, 0x0Au, 0x1Au, 0x0Au};

static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void put_u64(uint8_t *p, uint64_t v) {
    uint32_t i;
    for (i = 0; i < 8u; i++) p[i] = (uint8_t)(v >> (8u * i));
}

static uint64_t get_u64(const uint8_t *p) {
    uint64_t v = 0;
    uint32_t i;
    for (i = 0; i < 8u; i++) v |= (uint64_t)p[i] << (8u * i);
    return v;
}

static int ident_ok(const uint8_t *p) {
    uint32_t i;
    for (i = 0; i < ZCOMP_KTX2_IDENT_BYTES; i++) {
        if (p[i] != k_ident[i]) return 0;
    }
    return 1;
}

static void store_fields(const zcomp_ktx2_header *h, uint8_t *d) {
    uint32_t i;
    for (i = 0; i < ZCOMP_KTX2_IDENT_BYTES; i++) d[i] = k_ident[i];
    put_u32(d + 12, h->vk_format);
    put_u32(d + 16, h->type_size);
    put_u32(d + 20, h->pixel_width);
    put_u32(d + 24, h->pixel_height);
    put_u32(d + 28, h->pixel_depth);
    put_u32(d + 32, h->layer_count);
    put_u32(d + 36, h->face_count);
    put_u32(d + 40, h->level_count);
    put_u32(d + 44, h->supercompression);
    put_u32(d + 48, h->dfd_byte_offset);
    put_u32(d + 52, h->dfd_byte_length);
    put_u32(d + 56, h->kvd_byte_offset);
    put_u32(d + 60, h->kvd_byte_length);
    put_u64(d + 64, h->sgd_byte_offset);
    put_u64(d + 72, h->sgd_byte_length);
}

int zcomp_ktx2_build_header(const zcomp_ktx2_header *hdr, uint8_t *dst,
                            size_t dst_cap) {
    if (!hdr || !dst) return ZCOMP_ERR_ARG;
    if (dst_cap < ZCOMP_KTX2_HEADER_BYTES) return ZCOMP_ERR_NOSPACE;
    store_fields(hdr, dst);
    return ZCOMP_OK;
}

int zcomp_ktx2_build_level(const zcomp_ktx2_level *level, uint8_t *dst,
                           size_t dst_cap) {
    if (!level || !dst) return ZCOMP_ERR_ARG;
    if (dst_cap < ZCOMP_KTX2_LEVEL_BYTES) return ZCOMP_ERR_NOSPACE;
    put_u64(dst, level->byte_offset);
    put_u64(dst + 8, level->byte_length);
    put_u64(dst + 16, level->uncompressed_byte_length);
    return ZCOMP_OK;
}

static int load_fields(const uint8_t *p, zcomp_ktx2_header *h) {
    if (!ident_ok(p)) return ZCOMP_ERR_FORMAT;
    h->vk_format = get_u32(p + 12);
    h->type_size = get_u32(p + 16);
    h->pixel_width = get_u32(p + 20);
    h->pixel_height = get_u32(p + 24);
    h->pixel_depth = get_u32(p + 28);
    h->layer_count = get_u32(p + 32);
    h->face_count = get_u32(p + 36);
    h->level_count = get_u32(p + 40);
    h->supercompression = get_u32(p + 44);
    h->dfd_byte_offset = get_u32(p + 48);
    h->dfd_byte_length = get_u32(p + 52);
    h->kvd_byte_offset = get_u32(p + 56);
    h->kvd_byte_length = get_u32(p + 60);
    h->sgd_byte_offset = get_u64(p + 64);
    h->sgd_byte_length = get_u64(p + 72);
    return ZCOMP_OK;
}

static int fields_ok(const zcomp_ktx2_header *h) {
    if (h->pixel_width == 0u) return 0;
    if (h->type_size == 0u) return 0;
    if (h->level_count == 0u) return 0;
    if (h->face_count != 1u && h->face_count != 6u) return 0;
    if (h->supercompression > 3u) return 0;
    if (h->face_count == 6u && h->pixel_width != h->pixel_height) return 0;
    if (h->face_count == 6u && h->pixel_depth != 0u) return 0;
    return 1;
}

static int span_ok(uint64_t off, uint64_t len, uint64_t total) {
    if (len > total) return 0;
    if (off > total - len) return 0;
    return 1;
}

static int range_at(uint32_t off, uint32_t len, size_t total, size_t min_off) {
    if (len == 0u) return off == 0u;
    if ((uint64_t)off + (uint64_t)len > (uint64_t)total) return 0;
    if ((size_t)off < min_off) return 0;
    return 1;
}

/* Supercompression global data carries 64-bit fields; never add them. */
static int sgd_ok(uint64_t off, uint64_t len, size_t total, size_t min_off) {
    if (len == 0u) return off == 0u;
    if (!span_ok(off, len, (uint64_t)total)) return 0;
    return off >= (uint64_t)min_off;
}

static int desc_ok(const zcomp_ktx2_header *h, size_t total, size_t min_off) {
    if (!range_at(h->dfd_byte_offset, h->dfd_byte_length, total, min_off))
        return 0;
    if (!range_at(h->kvd_byte_offset, h->kvd_byte_length, total, min_off))
        return 0;
    if (!sgd_ok(h->sgd_byte_offset, h->sgd_byte_length, total, min_off))
        return 0;
    return 1;
}

static int index_span(uint32_t levels, size_t input_n, size_t *index_n) {
    uint64_t bytes;
    if (input_n < ZCOMP_KTX2_HEADER_BYTES) return 0;
    if (levels > (UINT32_MAX / 24u)) return 0;
    bytes = (uint64_t)levels * 24u;
    if (bytes > (uint64_t)input_n - ZCOMP_KTX2_HEADER_BYTES) return 0;
    *index_n = (size_t)bytes;
    return 1;
}

static int level_ok(const zcomp_ktx2_level *lv, uint32_t scheme,
                    uint64_t prologue, size_t n) {
    if (lv->byte_length == 0u) return 0;
    if (!span_ok(lv->byte_offset, lv->byte_length, (uint64_t)n)) return 0;
    if (lv->byte_offset < prologue) return 0;
    if (scheme == 0u && lv->uncompressed_byte_length != lv->byte_length)
        return 0;
    if (scheme != 0u && lv->uncompressed_byte_length == 0u) return 0;
    return 1;
}

static void load_level(const uint8_t *p, zcomp_ktx2_level *lv) {
    lv->byte_offset = get_u64(p);
    lv->byte_length = get_u64(p + 8);
    lv->uncompressed_byte_length = get_u64(p + 16);
}

static int check_levels(const uint8_t *base, uint32_t count, uint32_t scheme,
                        size_t index_n, size_t input_n, zcomp_ktx2_level *levels,
                        uint32_t cap) {
    uint32_t i;
    uint64_t prologue = (uint64_t)ZCOMP_KTX2_HEADER_BYTES + (uint64_t)index_n;
    if (levels && cap < count) return ZCOMP_ERR_NOSPACE;
    for (i = 0; i < count; i++) {
        zcomp_ktx2_level lv;
        load_level(base + ZCOMP_KTX2_HEADER_BYTES + (size_t)i * 24u, &lv);
        if (!level_ok(&lv, scheme, prologue, input_n)) return ZCOMP_ERR_FORMAT;
        if (levels) levels[i] = lv;
    }
    return ZCOMP_OK;
}

int zcomp_ktx2_parse(const uint8_t *input, size_t input_bytes,
                     zcomp_ktx2_header *hdr, zcomp_ktx2_level *levels,
                     uint32_t levels_cap) {
    size_t index_n = 0;
    int rc;
    if (!input || !hdr) return ZCOMP_ERR_ARG;
    if (input_bytes < ZCOMP_KTX2_HEADER_BYTES) return ZCOMP_ERR_FORMAT;
    rc = load_fields(input, hdr);
    if (rc) return rc;
    if (!fields_ok(hdr)) return ZCOMP_ERR_FORMAT;
    if (!index_span(hdr->level_count, input_bytes, &index_n))
        return ZCOMP_ERR_FORMAT;
    if (!desc_ok(hdr, input_bytes, ZCOMP_KTX2_HEADER_BYTES + index_n))
        return ZCOMP_ERR_FORMAT;
    return check_levels(input, hdr->level_count, hdr->supercompression, index_n,
                        input_bytes, levels, levels_cap);
}
