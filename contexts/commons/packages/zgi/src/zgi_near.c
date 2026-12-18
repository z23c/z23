/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Adapted from https://github.com/nim442/cdmx-eagle (MIT, Copyright (c) 2026 nim442)
 * 94d5096d864e3847968b1efdf0bc9f74d928d27a, src/native/transport.js and
 * src/native/shaders/{nearby,gather,injection}.wgsl. See LICENSE. */
#include "zgi/zgi.h"

#include <math.h>
#include <stddef.h>

static bool color(struct zgi_vec3 v, float limit)
{
    return v.x >= 0 && v.x <= limit && v.y >= 0 && v.y <= limit &&
           v.z >= 0 && v.z <= limit;
}

static double l1(struct zgi_vec3 n)
{
    return fabs(n.x) + fabs(n.y) + fabs(n.z);
}

bool zgi_inject(struct zgi_cell *cell, struct zgi_vec3 normal,
                struct zgi_vec3 emission, struct zgi_vec3 albedo)
{
    double length = l1(normal);
    if (!cell || !isfinite(length) || length == 0 ||
        !color(emission, 0x1p64f) || !color(albedo, 1))
        return false;
    /* Split one unit of outgoing energy between the visible sectors. */
    struct zgi_vec3 axis = {normal.x / length, normal.y / length, normal.z / length};
    /* Round inward if independent float conversions overspent the budget. */
    if (l1(axis) > 1) {
        axis.x = nextafterf(axis.x, 0);
        axis.y = nextafterf(axis.y, 0);
        axis.z = nextafterf(axis.z, 0);
    }
    *cell = (struct zgi_cell){emission, albedo, axis};
    return true;
}

static float cosine(struct zgi_vec3 n, unsigned d)
{
    float c = d < 2 ? n.x : d < 4 ? n.y : n.z;
    return fmaxf(0, d & 1 ? -c : c);
}

static bool valid_field(size_t count, const uint32_t (*links)[6],
                        const struct zgi_cell *cells)
{
    for (size_t i = 0; i < count; ++i) {
        struct zgi_vec3 a = cells[i].axis;
        if (!(l1(a) <= 1) ||
            !color(cells[i].emission, 0x1p64f) || !color(cells[i].albedo, 1))
            return false;
        for (unsigned d = 0; d < 6; ++d) {
            uint32_t j = links[i][d];
            if (j == UINT32_MAX) continue;
            if (j >= count || j == i || links[j][d ^ 1] != i) return false;
        }
    }
    return true;
}

static struct zgi_vec3 gather(uint32_t i, const uint32_t hit[6], const uint32_t stride[3],
                              const struct zgi_cell *cells, const struct zgi_vec3 *prev)
{
    struct zgi_vec3 incoming = {0};
    for (unsigned d = 0; d < 6; ++d) {
        uint32_t j = hit[d];
        if (j == UINT32_MAX) continue;
        float r = (float)(i > j ? i - j : j - i) / stride[d / 2];
        float w = cosine(cells[i].axis, d) * cosine(cells[j].axis, d ^ 1);
        float gain = w / fmaxf(1, r * r);
        incoming.x += prev[j].x * gain;
        incoming.y += prev[j].y * gain;
        incoming.z += prev[j].z * gain;
    }
    return zgi_add(cells[i].emission, zgi_mul(cells[i].albedo, incoming));
}

static size_t cell_count(uint32_t nx, uint32_t ny, uint32_t nz)
{
    if (!nx || !ny || !nz || nx > UINT32_MAX / ny || nx * ny > UINT32_MAX / nz)
        return 0;
    size_t count = nx * ny * nz;
    return count <= SIZE_MAX / sizeof(struct zgi_cell) ? count : 0;
}

bool zgi_near(uint32_t nx, uint32_t ny, uint32_t nz, const uint32_t (*links)[6],
              const struct zgi_cell *cells, unsigned bounces,
              struct zgi_vec3 *scratch, struct zgi_vec3 *out)
{
    size_t count = cell_count(nx, ny, nz);
    if (!count || !links || !cells || !scratch || !out || scratch == out ||
        !valid_field(count, links, cells))
        return false;
    const uint32_t stride[] = {1, nx, nx * ny};
    struct zgi_vec3 *prev = bounces & 1 ? scratch : out;
    struct zgi_vec3 *next = bounces & 1 ? out : scratch;
    for (size_t i = 0; i < count; ++i) prev[i] = cells[i].emission;
    for (unsigned k = 0; k < bounces; ++k) {
        for (size_t i = 0; i < count; ++i)
            next[i] = gather((uint32_t)i, links[i], stride, cells, prev);
        struct zgi_vec3 *swap = prev;
        prev = next;
        next = swap;
    }
    return true;
}
