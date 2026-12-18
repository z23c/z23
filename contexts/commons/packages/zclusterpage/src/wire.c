/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "page_internal.h"

#include <float.h>
#include <limits.h>
#include <string.h>

static_assert(CHAR_BIT == 8 && sizeof(float) == 4);
static_assert(FLT_RADIX == 2 && FLT_MANT_DIG == 24 && FLT_MAX_EXP == 128);

uint64_t zcp_read_word(const uint8_t *p, unsigned n)
{
    uint64_t result = 0;
    for (unsigned i = 0; i < n; ++i) result |= (uint64_t)p[i] << (8 * i);
    return result;
}

void zcp_write_word(uint8_t *p, unsigned n, uint64_t value)
{
    for (unsigned i = 0; i < n; ++i) p[i] = (uint8_t)(value >> (8 * i));
}

static float read_float(const uint8_t *p)
{
    uint32_t bits = (uint32_t)zcp_read_word(p, 4);
    float value;
    memcpy(&value, &bits, sizeof(value));
    return value;
}

static void write_float(uint8_t *p, float value)
{
    uint32_t bits;
    memcpy(&bits, &value, sizeof(bits));
    zcp_write_word(p, 4, bits);
}

static bool bounds_valid(const struct zcp_frame *f)
{
    const zvm_cluster *b = &f->bounds;
    for (unsigned a = 0; a < 3; ++a) {
        if (!isfinite(b->center[a]) || !isfinite(f->lo[a]) ||
            !isfinite(f->hi[a]) || f->hi[a] < f->lo[a]) return false;
    }
    return isfinite(b->radius) && b->radius >= 0 && isfinite(b->error) &&
        b->error >= 0 && isfinite(f->parent_error) && f->parent_error >= b->error;
}

bool zcp_valid_frame(const struct zcp_frame *f)
{
    return f->vertices >= 3 && f->vertices <= ZMESHLET_MAX_VERTS &&
        f->bounds.triangles > 0 && f->bounds.triangles <= ZMESHLET_MAX_TRIS &&
        f->bits >= 11 && f->bits <= 16 && bounds_valid(f);
}

bool zcp_valid_indices(const uint8_t *p, unsigned tris, unsigned vertices)
{
    for (unsigned i = 0; i < tris; ++i, p += 3) {
        unsigned a = p[0], b = p[1], c = p[2];
        if (a >= vertices || b >= vertices || c >= vertices || a == b || b == c || c == a)
            return false;
    }
    return true;
}

bool zcp_read_frame(const uint8_t *p, struct zcp_frame *f)
{
    for (unsigned a = 0; a < 3; ++a) {
        f->lo[a] = read_float(p + 4 * a);
        f->hi[a] = read_float(p + 12 + 4 * a);
        f->bounds.center[a] = read_float(p + 24 + 4 * a);
    }
    f->bounds.radius = read_float(p + 36);
    f->bounds.error = read_float(p + 40);
    f->parent_error = read_float(p + 44);
    f->bounds.page = (uint32_t)zcp_read_word(p + 48, 4);
    f->vertices = p[52];
    f->bounds.triangles = p[53];
    f->bits = p[54];
    return p[55] == 0 && zcp_valid_frame(f);
}

void zcp_write_frame(uint8_t *p, const struct zcp_frame *f)
{
    for (unsigned a = 0; a < 3; ++a) {
        write_float(p + 4 * a, f->lo[a]);
        write_float(p + 12 + 4 * a, f->hi[a]);
        write_float(p + 24 + 4 * a, f->bounds.center[a]);
    }
    write_float(p + 36, f->bounds.radius);
    write_float(p + 40, f->bounds.error);
    write_float(p + 44, f->parent_error);
    zcp_write_word(p + 48, 4, f->bounds.page);
    p[52] = (uint8_t)f->vertices;
    p[53] = (uint8_t)f->bounds.triangles;
    p[54] = (uint8_t)f->bits;
    p[55] = 0;
}
