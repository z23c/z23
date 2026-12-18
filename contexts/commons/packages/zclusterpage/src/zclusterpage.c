/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "page_internal.h"

#include <string.h>

#define ZCP_SCHEMA_ID UINT32_C(0x3150435a)

static uint64_t checksum(const uint8_t *page, size_t bytes)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    (void)zcontract_digest_update(&digest, page, bytes);
    return zcontract_digest_finish(&digest);
}

static size_t raw_bytes(const struct zcp_frame *f)
{
    return 24u * f->vertices + 12u * f->bounds.triangles;
}

static bool io_valid(const void *clusters, size_t count, const void *page,
    size_t size, const struct zcp_page_info *info)
{
    if (!clusters || !page || !info || count > SIZE_MAX / sizeof(struct zcp_cluster))
        return false;
    size_t cluster_bytes = count * sizeof(struct zcp_cluster);
    return !zcp_overlap(clusters, cluster_bytes, page, size) &&
        !zcp_overlap(clusters, cluster_bytes, info, sizeof(*info)) &&
        !zcp_overlap(page, size, info, sizeof(*info));
}

static enum zcontract_err pack(const struct zcp_cluster *clusters, size_t count,
    double max_quant_err, uint8_t *page, struct zcp_page_info *info)
{
    size_t at = ZCP_HEADER, raw = 0;
    for (size_t i = 0; i < count; ++i) {
        struct zcp_frame frame;
        uint64_t words[ZMESHLET_MAX_VERTS];
        enum zcontract_err status = zcp_pack_cluster(clusters + i, max_quant_err, &frame, words);
        if (status != ZCONTRACT_OK) return status;
        size_t bytes = zcp_cluster_bytes(&frame);
        if (bytes > ZCP_PAGE_MAX_BYTES - ZCP_TRAILER - at) return ZCONTRACT_CAPACITY;
        if (page) {
            zcp_write_frame(page + at, &frame);
            uint8_t *p = page + at + ZCP_FRAME;
            unsigned stride = zcp_vertex_bytes(frame.bits);
            for (unsigned v = 0; v < frame.vertices; ++v, p += stride)
                zcp_write_word(p, stride, words[v]);
            memcpy(p, clusters[i].indices, 3u * frame.bounds.triangles);
        }
        raw += raw_bytes(&frame);
        at += bytes;
    }
    size_t total = at + ZCP_TRAILER;
    *info = (struct zcp_page_info){ count, total, raw, (double)raw / total, 0 };
    return ZCONTRACT_OK;
}

enum zcontract_err zcp_page_encode(const struct zcp_cluster *clusters, size_t count,
    double max_quant_err, uint8_t *page, size_t capacity, struct zcp_page_info *info)
{
    if (!io_valid(clusters, count, page, capacity, info) || count == 0 ||
        !isfinite(max_quant_err) || max_quant_err < 0) return ZCONTRACT_INVALID_ARG;
    struct zcp_page_info measured;
    enum zcontract_err status = pack(clusters, count, max_quant_err, nullptr, &measured);
    if (status != ZCONTRACT_OK) return status;
    if (capacity < measured.page_bytes) return ZCONTRACT_CAPACITY;
    (void)pack(clusters, count, max_quant_err, page, &measured);
    struct zcontract_schema_header header = {
        ZCP_SCHEMA_ID, 1, 0, (uint32_t)(measured.page_bytes - ZCONTRACT_SCHEMA_BYTES), 1
    };
    (void)zcontract_schema_encode(&header, page, capacity);
    zcp_write_word(page + ZCONTRACT_SCHEMA_BYTES, 4, count);
    size_t trailer = measured.page_bytes - ZCP_TRAILER;
    measured.checksum = checksum(page, trailer);
    zcp_write_word(page + trailer, ZCP_TRAILER, measured.checksum);
    *info = measured;
    return ZCONTRACT_OK;
}

static bool valid_payload(const uint8_t *p, const struct zcp_frame *f)
{
    unsigned stride = zcp_vertex_bytes(f->bits);
    for (unsigned v = 0; v < f->vertices; ++v, p += stride) {
        if (!zcp_valid_word(f, zcp_read_word(p, stride))) return false;
    }
    return zcp_valid_indices(p, f->bounds.triangles, f->vertices);
}

static bool valid_header(const uint8_t *page, size_t size)
{
    struct zcontract_schema_header h;
    return size >= ZCP_HEADER + ZCP_TRAILER && size <= ZCP_PAGE_MAX_BYTES &&
        zcontract_schema_decode(page, size, &h) == ZCONTRACT_OK &&
        h.schema_id == ZCP_SCHEMA_ID && h.major == 1 && h.minor == 0 &&
        h.payload_bytes == size - ZCONTRACT_SCHEMA_BYTES && h.alignment == 1;
}

static enum zcontract_err inspect(const uint8_t *page, size_t size, struct zcp_page_info *info)
{
    if (!valid_header(page, size)) return ZCONTRACT_CORRUPT;
    size_t end = size - ZCP_TRAILER;
    uint64_t digest = zcp_read_word(page + end, ZCP_TRAILER);
    if (checksum(page, end) != digest) return ZCONTRACT_CORRUPT;
    size_t count = (size_t)zcp_read_word(page + ZCONTRACT_SCHEMA_BYTES, 4);
    size_t at = ZCP_HEADER, raw = 0;
    if (!count || count > (end - at) / ZCP_FRAME) return ZCONTRACT_CORRUPT;
    for (size_t i = 0; i < count; ++i) {
        struct zcp_frame f;
        if (end - at < ZCP_FRAME || !zcp_read_frame(page + at, &f)) return ZCONTRACT_CORRUPT;
        size_t bytes = zcp_cluster_bytes(&f);
        if (bytes > end - at || !valid_payload(page + at + ZCP_FRAME, &f))
            return ZCONTRACT_CORRUPT;
        raw += raw_bytes(&f);
        at += bytes;
    }
    if (at != end) return ZCONTRACT_CORRUPT;
    *info = (struct zcp_page_info){ count, size, raw, (double)raw / size, digest };
    return ZCONTRACT_OK;
}

enum zcontract_err zcp_page_inspect(const uint8_t *page, size_t size, struct zcp_page_info *info)
{
    if (!page || !info || zcp_overlap(page, size, info, sizeof(*info)))
        return ZCONTRACT_INVALID_ARG;
    return inspect(page, size, info);
}

static void unpack_cluster(const uint8_t *page, const struct zcp_frame *f, struct zcp_cluster *c)
{
    *c = (struct zcp_cluster){
        .bounds = f->bounds, .parent_error = f->parent_error, .vertex_count = f->vertices
    };
    unsigned stride = zcp_vertex_bytes(f->bits);
    for (unsigned v = 0; v < f->vertices; ++v, page += stride) {
        uint64_t word = zcp_read_word(page, stride);
        c->positions[v] = zcp_position(f, word);
        c->normals[v] = zcp_normal(f, word);
    }
    memcpy(c->indices, page, 3u * f->bounds.triangles);
}

enum zcontract_err zcp_page_decode(const uint8_t *page, size_t size,
    struct zcp_cluster *clusters, size_t capacity, struct zcp_page_info *info)
{
    if (!io_valid(clusters, capacity, page, size, info)) return ZCONTRACT_INVALID_ARG;
    struct zcp_page_info measured;
    enum zcontract_err status = inspect(page, size, &measured);
    if (status != ZCONTRACT_OK) return status;
    if (capacity < measured.cluster_count) return ZCONTRACT_CAPACITY;
    page += ZCP_HEADER;
    for (size_t i = 0; i < measured.cluster_count; ++i) {
        struct zcp_frame f;
        (void)zcp_read_frame(page, &f);
        unpack_cluster(page + ZCP_FRAME, &f, clusters + i);
        page += zcp_cluster_bytes(&f);
    }
    *info = measured;
    return ZCONTRACT_OK;
}
