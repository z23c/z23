/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Adapted from https://github.com/nim442/cdmx-eagle (MIT, Copyright (c) 2026 nim442)
 * 94d5096d864e3847968b1efdf0bc9f74d928d27a, src/native/transport.js and
 * src/native/shaders/{nearby,gather,injection}.wgsl. See LICENSE. */
#include "zlightfield/zlightfield.h"

/* A line sweep claims each occupied sector once, from both ends.
 * Even a black or back-facing surface replaces the previous hit. */
static void sweep(size_t start, size_t step, size_t length, unsigned face,
                  const uint8_t *opaque, uint32_t (*links)[6])
{
    uint32_t last = UINT32_MAX;
    for (size_t k = 0; k < length; ++k) {
        uint32_t i = (uint32_t)(start + k * step);
        if (!opaque[i]) continue;
        links[i][face + 1] = last;
        if (last != UINT32_MAX) links[last][face] = i;
        last = i;
    }
}

static bool dimensions(uint32_t nx, uint32_t ny, uint32_t nz, size_t count)
{
    return nx && ny && nz && count <= UINT32_MAX && nx <= count / ny &&
           nx * ny <= count / nz && (size_t)nx * ny * nz == count;
}

bool zl_visibility(uint32_t nx, uint32_t ny, uint32_t nz, size_t count,
                   const uint8_t *opaque, uint32_t (*links)[6])
{
    if (!opaque || !links || count > SIZE_MAX / sizeof *links ||
        !dimensions(nx, ny, nz, count))
        return false;

    for (size_t i = 0; i < count; ++i)
        for (unsigned d = 0; d < 6; ++d)
            links[i][d] = UINT32_MAX;

    size_t plane = (size_t)nx * ny;
    for (size_t z = 0; z < count; z += plane) {
        for (size_t y = 0; y < plane; y += nx)
            sweep(z + y, 1, nx, 0, opaque, links);
        for (size_t x = 0; x < nx; ++x)
            sweep(z + x, nx, ny, 2, opaque, links);
    }
    for (size_t i = 0; i < plane; ++i)
        sweep(i, plane, nz, 4, opaque, links);
    return true;
}
