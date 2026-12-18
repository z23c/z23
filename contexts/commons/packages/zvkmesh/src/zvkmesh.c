/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvkm_internal.h"

static bool overlaps(struct zvkm_span a, struct zvkm_span b)
{
    uintptr_t x = (uintptr_t)a.ptr, y = (uintptr_t)b.ptr;
    return x <= y ? y - x < a.size : x - y < b.size;
}

bool zvkm_disjoint(const struct zvkm_span *spans, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!spans[i].size)
            continue;
        if (!spans[i].ptr || spans[i].size - 1 > UINTPTR_MAX - (uintptr_t)spans[i].ptr)
            return false;
        for (size_t j = 0; j < i; ++j)
            if (spans[j].size && overlaps(spans[i], spans[j]))
                return false;
    }
    return true;
}

size_t zvkm_pixels(uint32_t width, uint32_t height)
{
    if (!width || !height || width > SIZE_MAX / sizeof(uint32_t) / height ||
        width > SIZE_MAX / sizeof(float) / height)
        return 0;
    return (size_t)width * height;
}

bool zvkm_finite(const float *values, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (!isfinite(values[i]))
            return false;
    return true;
}

bool zvkm_geometry_valid(const struct zvkm_meshlet *meshlet)
{
    if (!meshlet->vertex_count || meshlet->vertex_count > ZVKMS_MAX_VERTS ||
        !meshlet->primitive_count || meshlet->primitive_count > ZVKMS_MAX_PRIMS ||
        (meshlet->flags & ~ZVKMS_TWO_SIDED))
        return false;
    for (uint32_t i = 0; i < meshlet->vertex_count; ++i)
        if (!zvkm_finite(meshlet->vertices[i], 3))
            return false;
    for (uint32_t i = 0; i < meshlet->primitive_count; ++i)
        for (unsigned j = 0; j < 3; ++j)
            if (meshlet->indices[i][j] >= meshlet->vertex_count)
                return false;
    return true;
}

double zvkm_clip_distance(const double p[4], unsigned plane)
{
    switch (plane) {
    case 0: return p[3] + p[0];
    case 1: return p[3] - p[0];
    case 2: return p[3] + p[1];
    case 3: return p[3] - p[1];
    case 4: return p[2];
    default: return p[3] - p[2];
    }
}

struct zvkm_clip zvkm_transform(const float m[16], struct zvkm_vec p)
{
    struct zvkm_clip clip;
    for (unsigned i = 0; i < 4; ++i) {
        const float *row = m + 4*i;
        clip.coord[i] = row[0]*p.x + row[1]*p.y + row[2]*p.z + row[3];
    }
    return clip;
}

static void digest_word(struct zcontract_digest *digest, uint32_t word)
{
    unsigned char bytes[4];
    for (unsigned shift = 0; shift < 4; ++shift)
        bytes[shift] = (unsigned char)((word >> (8*shift)) & 255u);
    zcontract_digest_update(digest, bytes, sizeof(bytes));
}

enum zcontract_err zvkm_visbuf_digest(const uint32_t *visbuf,
    const float *depthbuf, uint32_t width, uint32_t height, uint64_t *out)
{
    size_t pixels = zvkm_pixels(width, height);
    const struct zvkm_span spans[] = {
        {visbuf, pixels * sizeof(*visbuf)}, {depthbuf, pixels * sizeof(*depthbuf)},
        {out, sizeof(*out)},
    };
    if (!pixels || !zvkm_disjoint(spans, 3))
        return ZCONTRACT_INVALID_ARG;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    digest_word(&digest, width);
    digest_word(&digest, height);
    for (size_t i = 0; i < pixels; ++i) {
        if (!zvkm_depth_valid(depthbuf[i]))
            return ZCONTRACT_OUT_OF_RANGE;
        digest_word(&digest, visbuf[i]);
        digest_word(&digest, (uint32_t)floor((double)depthbuf[i]*16777215.0 + 0.5));
    }
    *out = zcontract_digest_finish(&digest);
    return ZCONTRACT_OK;
}
